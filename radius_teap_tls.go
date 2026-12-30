package main

// Inner EAP-TLS in TEAP (RFC 9930 §3.6.2): a second TLS handshake, carried
// in EAP-TLS packets inside EAP-Payload TLVs inside the tunnel. Windows uses
// it to authenticate the machine with its certificate, alone or chained
// with the user's EAP-MSCHAPv2. Unlike EAP-MSCHAPv2 it exports an EMSK, so
// its Crypto-Binding carries an EMSK Compound MAC as well.

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// teapInners are the inner values TEAP accepts: the methods idpdbg answers;
// it sends a Nak for the others.
var teapInners = []string{"mschapv2", "password", "tls", "tls+mschapv2", "tls+password"}

func (r *eapRun) teapInnerTLS() bool {
	return r.teap != nil && strings.HasPrefix(r.inner, "tls")
}

// teapPasswordInner is the password method of inner, if any.
func (r *eapRun) teapPasswordInner() string {
	return strings.TrimPrefix(strings.TrimPrefix(r.inner, "tls"), "+")
}

var errTEAPInnerEnded = errors.New("the server ended the inner EAP-TLS")

// teapTLSConn carries the inner handshake's records in EAP-TLS packets in
// EAP-Payload TLVs, writing to and reading from the tunnel itself.
type teapTLSConn struct {
	r       *eapRun
	id      byte // the identifier of the server's latest EAP-TLS request
	in, out bytes.Buffer
	done    bool   // the server sent TEAP TLVs instead of an EAP-TLS request
	noRead  bool   // after the handshake: return EOF instead of a round trip
	buf     []byte // read buffer, reused: nothing keeps a slice of it past the next exchange
}

func (c *teapTLSConn) Read(b []byte) (int, error) {
	for c.in.Len() == 0 {
		if c.done || c.noRead {
			return 0, io.EOF
		}
		if err := c.roundTrip(); err != nil {
			return 0, err
		}
	}
	return c.in.Read(b)
}

func (c *teapTLSConn) Write(b []byte) (int, error)      { return c.out.Write(b) }
func (c *teapTLSConn) Close() error                     { return nil }
func (c *teapTLSConn) LocalAddr() net.Addr              { return eapAddr{} }
func (c *teapTLSConn) RemoteAddr() net.Addr             { return eapAddr{} }
func (c *teapTLSConn) SetDeadline(time.Time) error      { return nil }
func (c *teapTLSConn) SetReadDeadline(time.Time) error  { return nil }
func (c *teapTLSConn) SetWriteDeadline(time.Time) error { return nil }

// tlsPacket is an EAP-TLS response with the given flags and data.
func (c *teapTLSConn) tlsPacket(flags byte, data []byte) []byte {
	p := &eapPacket{Code: eapResponse, ID: c.id, Type: eapTypeTLS, Data: append([]byte{flags}, data...)}
	return p.encode()
}

// exchange sends one EAP-TLS response in an EAP-Payload TLV and reads the
// server's next message. It returns the EAP-TLS request in it, or nil when
// the message carries TEAP TLVs instead (the inner method's end), which it
// keeps for the main loop.
func (c *teapTLSConn) exchange(resp []byte) (*eapPacket, error) {
	r := c.r
	r.exchange = append(r.exchange, "   ⇒ inner EAP-Payload ("+mustEAPString(resp)+")")
	if _, err := r.teap.outer.Write(teapEncode(teapEAPPayload, true, resp)); err != nil {
		return nil, err
	}
	if c.buf == nil {
		c.buf = make([]byte, 1<<16)
	}
	n, err := r.teap.outer.Read(c.buf)
	if err != nil {
		return nil, err
	}
	msg := c.buf[:n]
	tlvs, err := parseTEAPTLVs(msg)
	if err != nil {
		return nil, fmt.Errorf("TLVs in the TEAP tunnel: %w", err)
	}
	if len(tlvs) == 1 && tlvs[0].Type == teapEAPPayload {
		e, err := parseEAP(tlvs[0].Value)
		if err == nil && e.Code == eapRequest && e.Type == eapTypeTLS && len(e.Data) > 0 {
			r.exchange = append(r.exchange, "   ⇐ inner EAP-Payload ("+e.String()+")")
			c.id = e.ID
			return e, nil
		}
	}
	c.done = true
	r.teap.pending = append([]byte(nil), msg...)
	return nil, nil
}

// roundTrip sends what TLS wrote, in fragments, and collects the server's
// answer, acknowledging its fragments (RFC 5216 §2.1.5).
func (c *teapTLSConn) roundTrip() error {
	data := append([]byte(nil), c.out.Bytes()...)
	c.out.Reset()
	frag := c.r.frag
	total, first := len(data), true
	var e *eapPacket
	for {
		n := min(frag, len(data))
		more := n < len(data)
		var flags byte
		var payload []byte
		if more {
			flags |= eapFlagMore
			if first {
				flags |= eapFlagLength
				payload = binary.BigEndian.AppendUint32(payload, uint32(total))
			}
		}
		payload = append(payload, data[:n]...)
		var err error
		if e, err = c.exchange(c.tlsPacket(flags, payload)); err != nil {
			return err
		}
		data, first = data[n:], false
		if e == nil {
			return nil
		}
		if !more {
			break
		}
		if len(e.Data) != 1 {
			return errors.New("the server did not acknowledge a fragment of the inner EAP-TLS")
		}
	}
	for {
		d, flags := e.Data[1:], e.Data[0]
		if flags&eapFlagLength != 0 {
			if len(d) < 4 {
				return errors.New("an inner EAP-TLS packet with a truncated length")
			}
			d = d[4:]
		}
		c.in.Write(d)
		if flags&eapFlagMore == 0 {
			return nil
		}
		var err error
		if e, err = c.exchange(c.tlsPacket(0, nil)); err != nil || e == nil {
			return err
		}
	}
}

// teapTLS runs the inner EAP-TLS handshake from the server's EAP-TLS
// Start to the server's last handshake message, and returns the response
// that acknowledges it, or nil when the server ended the method (the
// pending message says how).
func (r *eapRun) teapTLS(e *eapPacket) ([]byte, error) {
	t := r.teap
	if len(e.Data) == 0 || e.Data[0]&eapFlagStart == 0 {
		// A request after the handshake: acknowledge it.
		return (&eapPacket{Code: eapResponse, ID: e.ID, Type: eapTypeTLS, Data: []byte{0}}).encode(), nil
	}
	t.method = "EAP-TLS"
	cfg, err := r.tlsConfig()
	if err != nil {
		return nil, err
	}
	cfg.Certificates = []tls.Certificate{*t.cert}
	// The inner server certificate gets its own checks, named apart from
	// the tunnel's.
	outerCS, outerCert := r.cs, r.out["server_certificate"]
	inner := Checks{}
	r.cs = &inner
	defer func() {
		r.cs = outerCS
		if c, ok := r.out["server_certificate"]; ok {
			r.out["inner_server_certificate"] = c
		}
		r.out["server_certificate"] = outerCert
		for _, ch := range inner {
			ch.Name = "inner EAP-TLS: " + ch.Name
			*r.cs = append(*r.cs, ch)
		}
	}()
	conn := &teapTLSConn{r: r, id: e.ID}
	tc := tls.Client(conn, cfg)
	if err := tc.Handshake(); err != nil {
		if conn.done {
			r.cs.add("TLS handshake", "fail", "the server ended the inner EAP-TLS during the handshake: it refused the client certificate, or no TLS version or cipher suite is common", eapTLSRef+" §2.1")
			return nil, nil
		}
		if !anyFailed(*r.cs) {
			r.cs.add("TLS handshake", "fail", err.Error(), eapTLSRef+" §2.1")
		}
		return nil, errEAPStopped
	}
	st := tc.ConnectionState()
	r.out["inner_tls"] = M{"version": tls.VersionName(st.Version), "cipher_suite": tls.CipherSuiteName(st.CipherSuite)}
	r.cs.add("TLS handshake", "pass", fmt.Sprintf("%s, %s, with the client certificate %s", tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite), t.cert.Leaf.Subject), map[bool]string{true: eapTLS13Ref, false: eapTLSRef}[st.Version >= tls.VersionTLS13])
	msk, emsk, _, err := eapKeys(st, eapTypeTLS)
	if err != nil {
		r.cs.add("keys", "fail", "not derived: "+err.Error(), eapTLSRef+" §2.3")
		return nil, errEAPStopped
	}
	t.msk, t.emsk = msk, emsk
	// TLS 1.3 ends with the client's flight, which still has to go; the
	// server answers with its commitment message (RFC 9190 §2.5).
	if conn.out.Len() > 0 {
		if err := conn.roundTrip(); err != nil {
			return nil, err
		}
		if conn.done {
			return nil, nil
		}
	}
	if conn.in.Len() > 0 {
		conn.noRead = true
		app, _ := io.ReadAll(tc)
		if st.Version >= tls.VersionTLS13 {
			r.cs.ok(bytes.Equal(app, []byte{0}), "TLS 1.3 commitment message", map[bool]string{true: "one byte of 0x00 application data",
				false: fmt.Sprintf("%d bytes of application data instead of the single 0x00 byte", len(app))}[bytes.Equal(app, []byte{0})], eapTLS13Ref+" §2.5")
		}
	}
	return conn.tlsPacket(0, nil), nil
}

func mustEAPString(b []byte) string {
	if e, err := parseEAP(b); err == nil {
		return e.String()
	}
	return fmt.Sprintf("%d bytes", len(b))
}
