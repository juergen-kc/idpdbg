package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/jcmturner/gokrb5/v8/config"
)

// krbReplyLimit caps a KDC reply. gokrb5's own TCP transport allocates
// whatever length the KDC announces (up to 4 GiB), so its exchanges go
// through kdcRelay, which enforces the same cap as krbSend.
const krbReplyLimit = 1 << 20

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
	go func() {
		defer func() { recover() }()
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			idle.Reset(2*time.Minute + 2*timeout)
			go relayKRB(conn, target, timeout)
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
	b := make([]byte, 4+n)
	copy(b, hdr)
	_, err := io.ReadFull(r, b[4:])
	return b, err
}
