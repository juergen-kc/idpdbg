package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// maxS2KIterations caps the PBKDF2 iteration count a KDC may ask for in
// PA-ETYPE-INFO2 s2kparams (RFC 3962 §4, RFC 8009 §4). The KDC picks it,
// so without a cap a hostile one could stall idpdbg for hours per request;
// real KDCs use 4096 (AES) or 32768 (aes-sha2).
const maxS2KIterations = 1_000_000

// checkS2KParams refuses PA-ETYPE-INFO2 entries whose s2kparams ask for
// more than maxS2KIterations, or for 0, which RFC 3962 reads as 2^32.
func checkS2KParams(pas types.PADataSequence) error {
	for _, pa := range pas {
		// gokrb5 takes the first entry of either list without checking that
		// there is one, so an empty list would panic in it.
		if pa.PADataType == patype.PA_ETYPE_INFO {
			var info types.ETypeInfo
			if info.Unmarshal(pa.PADataValue) == nil && len(info) == 0 {
				return errors.New("the KDC sent an empty PA-ETYPE-INFO")
			}
			continue
		}
		if pa.PADataType != patype.PA_ETYPE_INFO2 {
			continue
		}
		var info types.ETypeInfo2
		if info.Unmarshal(pa.PADataValue) != nil {
			continue
		}
		if len(info) == 0 {
			return errors.New("the KDC sent an empty PA-ETYPE-INFO2")
		}
		for _, e := range info {
			if len(e.S2KParams) != 4 {
				continue
			}
			n := uint64(binary.BigEndian.Uint32(e.S2KParams))
			if n == 0 {
				n = 1 << 32
			}
			if n > maxS2KIterations {
				return fmt.Errorf("the KDC asks for %d PBKDF2 iterations (s2kparams), more than the %d idpdbg will run", n, maxS2KIterations)
			}
		}
	}
	return nil
}

// krbReplyS2KError checks the PA-ETYPE-INFO2 in a KDC reply (a KRB-ERROR's
// e-data or an AS-REP's padata), which gokrb5 turns into a password key.
func krbReplyS2KError(rep []byte) error {
	if len(rep) < 5 {
		return nil
	}
	var ke messages.KRBError
	if ke.Unmarshal(rep[4:]) == nil {
		var pas types.PADataSequence
		if len(ke.EData) > 0 && pas.Unmarshal(ke.EData) == nil {
			return checkS2KParams(pas)
		}
		return nil
	}
	var as messages.ASRep
	if as.Unmarshal(rep[4:]) == nil {
		return checkS2KParams(as.PAData)
	}
	return nil
}

// krbReplyLimit caps a KDC reply. gokrb5's own TCP transport allocates
// whatever length the KDC announces (up to 4 GiB), so its exchanges go
// through kdcRelay, which enforces the same cap as krbSend.
const krbReplyLimit = 1 << 20

// maxRelayConns caps the connections one kdcRelay serves at once.
const maxRelayConns = 8

// cappedKDCConfig returns a copy of cfg whose KDCs are local relays to the
// real ones, over TCP only. The relays close once ctx ends or after a
// while without connections.
func cappedKDCConfig(ctx context.Context, cfg *config.Config, timeout time.Duration) (*config.Config, error) {
	out := *cfg
	ld := cfg.LibDefaults
	ld.UDPPreferenceLimit = 1 // every message over TCP, so through a relay
	out.LibDefaults = ld
	relays := map[string]string{}
	out.Realms = nil
	for _, r := range cfg.Realms {
		r.KDC = append([]string{}, r.KDC...)
		for i, k := range r.KDC {
			if relays[k] == "" {
				addr, err := kdcRelay(ctx, k, timeout)
				if err != nil {
					return nil, err
				}
				relays[k] = addr
			}
			r.KDC[i] = relays[k]
		}
		r.MasterKDC = nil
		out.Realms = append(out.Realms, r)
	}
	return &out, nil
}

// kdcRelay listens on loopback and relays each connection's one Kerberos
// message to target, refusing a reply above krbReplyLimit.
func kdcRelay(ctx context.Context, target string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	idle := time.AfterFunc(2*time.Minute+2*timeout, func() { l.Close() })
	var once sync.Once
	stop := func() { once.Do(func() { idle.Stop(); l.Close() }) }
	if ctx != nil {
		go func() {
			select {
			case <-ctx.Done():
				stop()
			case <-time.After(24 * time.Hour):
			}
		}()
	}
	// A Kerberos operation makes a handful of KDC exchanges at a time; any
	// other local process could connect too, so cap the connections in
	// flight (each may hold up to two 1 MiB frames).
	slots := make(chan struct{}, maxRelayConns)
	go func() {
		defer func() { recover() }()
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			idle.Reset(2*time.Minute + 2*timeout)
			select {
			case slots <- struct{}{}:
				go func() {
					defer func() { <-slots }()
					relayKRB(conn, target, timeout)
				}()
			default:
				conn.Close()
			}
		}
	}()
	return l.Addr().String(), nil
}

func relayKRB(conn net.Conn, target string, timeout time.Duration) {
	defer func() { recover() }()
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	msg, err := readKRBFrame(conn)
	if err != nil {
		return
	}
	kdc, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		return
	}
	defer kdc.Close()
	kdc.SetDeadline(time.Now().Add(timeout))
	if _, err := kdc.Write(msg); err != nil {
		return
	}
	rep, err := readKRBFrame(kdc)
	if err != nil {
		return // too large or cut short: the client sees the connection close
	}
	if err := krbReplyS2KError(rep); err != nil {
		// Answer with a KRB-ERROR of our own, so the client reports why.
		e := messages.NewKRBError(types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt"), "", errorcode.KRB_ERR_GENERIC, "idpdbg refused the KDC's reply: "+err.Error())
		if b, merr := e.Marshal(); merr == nil {
			conn.Write(binary.BigEndian.AppendUint32(nil, uint32(len(b))))
			conn.Write(b)
		}
		return
	}
	conn.Write(rep)
}

// readKRBFrame reads one length-prefixed Kerberos TCP message (RFC 4120
// §7.2.2), header included, refusing one above krbReplyLimit.
func readKRBFrame(r io.Reader) ([]byte, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr)
	if n > krbReplyLimit {
		return nil, errors.New("Kerberos message larger than 1 MiB")
	}
	// Read what arrives rather than allocating the announced length up
	// front, so a peer that announces 1 MiB and sends nothing holds little.
	var buf bytes.Buffer
	buf.Write(hdr)
	if _, err := io.CopyN(&buf, r, int64(n)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
