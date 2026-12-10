package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// mockEAP is the EAP server behind mockRadius: EAP-TLS, PEAPv0 with
// MS-CHAPv2 and EAP-TTLS with PAP, for alice with the password wonderland.
// It proposes MD5 first, so the client has to Nak.
type mockEAP struct {
	cert      tls.Certificate
	clientCAs *x509.CertPool
	frag      int
	tlsMax    uint16
	badMPPE   bool // hand the access point keys that differ from the MSK
	mu        sync.Mutex
	sessions  map[string]*eapSrv
	n         int
	closed    chan struct{}
}

type eapSrv struct {
	key      string
	typ, id  byte
	conn     *srvConn
	pending  []byte // TLS data still to send
	first    bool   // pending has not been fragmented yet
	in       []byte // client fragments being put together
	finished chan struct{}
	ok       bool
	msk      []byte
}

// srvConn feeds a tls.Server the client's messages and collects its
// answers; Read signals waiting when it needs the next message.
type srvConn struct {
	in      chan []byte
	waiting chan struct{}
	closed  chan struct{}
	cur     []byte
	mu      sync.Mutex
	out     bytes.Buffer
}

func (c *srvConn) Read(b []byte) (int, error) {
	for len(c.cur) == 0 {
		select {
		case d := <-c.in:
			c.cur = d
			continue
		default:
		}
		select {
		case c.waiting <- struct{}{}:
		case <-c.closed:
			return 0, io.EOF
		}
		select {
		case d := <-c.in:
			c.cur = d
		case <-c.closed:
			return 0, io.EOF
		}
	}
	n := copy(b, c.cur)
	c.cur = c.cur[n:]
	return n, nil
}

func (c *srvConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.out.Write(b)
}

func (c *srvConn) take() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := append([]byte(nil), c.out.Bytes()...)
	c.out.Reset()
	return b
}

func (c *srvConn) Close() error                     { return nil }
func (c *srvConn) LocalAddr() net.Addr              { return eapAddr{} }
func (c *srvConn) RemoteAddr() net.Addr             { return eapAddr{} }
func (c *srvConn) SetDeadline(time.Time) error      { return nil }
func (c *srvConn) SetReadDeadline(time.Time) error  { return nil }
func (c *srvConn) SetWriteDeadline(time.Time) error { return nil }

func eapAttrs(p *eapPacket) []radAttr {
	var out []radAttr
	for b := p.encode(); len(b) > 0; {
		n := min(253, len(b))
		out = append(out, radAttr{Type: attrEAPMessage, Value: b[:n]})
		b = b[n:]
	}
	return out
}

func (m *mockEAP) handle(req *radPacket, secret []byte) (byte, []radAttr) {
	e, err := parseEAP(eapMessage(req))
	if err != nil || e.Code != eapResponse {
		return radAccessReject, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[string(req.get(attrState))]
	challenge := func(t byte, data []byte) (byte, []radAttr) {
		s.id++
		return radAccessChallenge, append(eapAttrs(&eapPacket{Code: eapRequest, ID: s.id, Type: t, Data: data}), radAttr{Type: attrState, Value: []byte(s.key)})
	}
	switch {
	case s == nil:
		if e.Type != eapTypeIdentity {
			return radAccessReject, nil
		}
		m.n++
		s = &eapSrv{key: fmt.Sprintf("eap-%d", m.n), finished: make(chan struct{})}
		m.sessions[s.key] = s
		return challenge(4, append([]byte{16}, randomBytes(16)...)) // MD5-Challenge
	case e.Type == eapTypeNak && s.typ == 0 && len(e.Data) == 1:
		switch e.Data[0] {
		case eapTypeTLS, eapTypePEAP, eapTypeTTLS:
			s.typ = e.Data[0]
			return challenge(s.typ, []byte{eapFlagStart})
		}
		return m.result(s, req, secret)
	case e.Type != s.typ || len(e.Data) == 0:
		return radAccessReject, nil
	}
	flags, d := e.Data[0], e.Data[1:]
	if flags&eapFlagLength != 0 {
		d = d[4:]
	}
	s.in = append(s.in, d...)
	if flags&eapFlagMore != 0 {
		return challenge(s.typ, []byte{0}) // ACK
	}
	data := s.in
	s.in = nil
	if len(data) == 0 { // an ACK
		if len(s.pending) > 0 {
			return m.fragment(s, challenge)
		}
		select {
		case <-s.finished:
			return m.result(s, req, secret)
		default:
			return challenge(s.typ, []byte{0})
		}
	}
	if s.conn == nil {
		s.conn = &srvConn{in: make(chan []byte, 1), waiting: make(chan struct{}), closed: m.closed}
		go m.serve(s)
	}
	s.conn.in <- data
	select {
	case <-s.conn.waiting:
	case <-s.finished:
	}
	s.pending, s.first = s.conn.take(), true
	if len(s.pending) == 0 {
		return m.result(s, req, secret)
	}
	return m.fragment(s, challenge)
}

func (m *mockEAP) fragment(s *eapSrv, challenge func(byte, []byte) (byte, []radAttr)) (byte, []radAttr) {
	n := min(m.frag, len(s.pending))
	flags, d := byte(0), []byte{}
	if n < len(s.pending) {
		flags |= eapFlagMore
		if s.first {
			flags |= eapFlagLength
			d = binary.BigEndian.AppendUint32(d, uint32(len(s.pending)))
		}
	}
	d = append(append([]byte{flags}, d...), s.pending[:n]...)
	s.pending, s.first = s.pending[n:], false
	return challenge(s.typ, d)
}

func (m *mockEAP) result(s *eapSrv, req *radPacket, secret []byte) (byte, []radAttr) {
	delete(m.sessions, s.key)
	if !s.ok {
		return radAccessReject, eapAttrs(&eapPacket{Code: eapFailure, ID: s.id})
	}
	msk := append([]byte(nil), s.msk...)
	if m.badMPPE {
		msk[0] ^= 1
	}
	return radAccessAccept, append(eapAttrs(&eapPacket{Code: eapSuccess, ID: s.id}),
		radAttr{Type: msMPPERecvKey, Vendor: vendorMicrosoft, Value: mppeEncrypt(msk[:32], secret, req.Auth[:], []byte{0x80, 1})},
		radAttr{Type: msMPPESendKey, Vendor: vendorMicrosoft, Value: mppeEncrypt(msk[32:64], secret, req.Auth[:], []byte{0x80, 2})})
}

func (m *mockEAP) serve(s *eapSrv) {
	defer close(s.finished)
	cfg := &tls.Config{Certificates: []tls.Certificate{m.cert}, MaxVersion: m.tlsMax, SessionTicketsDisabled: true}
	if s.typ == eapTypeTLS {
		cfg.ClientCAs, cfg.ClientAuth = m.clientCAs, tls.RequireAndVerifyClientCert
	}
	tc := tls.Server(s.conn, cfg)
	if err := tc.Handshake(); err != nil {
		return
	}
	st := tc.ConnectionState()
	s.msk, _, _ = eapMSK(st, s.typ)
	buf := make([]byte, 4096)
	switch s.typ {
	case eapTypeTLS:
		if st.Version >= tls.VersionTLS13 {
			tc.Write([]byte{0}) // the commitment message, RFC 9190 §2.5
		}
		s.ok = true
	case eapTypeTTLS:
		n, err := tc.Read(buf)
		if err != nil {
			return
		}
		avps, _ := parseAVPs(buf[:n])
		var user, pw string
		for _, a := range avps {
			switch a.Code {
			case attrUserName:
				user = string(a.Data)
			case attrUserPassword:
				pw = string(a.Data)
			}
		}
		s.ok = user == "alice" && pw == "wonderland"
	case eapTypePEAP:
		s.ok = mockPEAP(tc, buf)
	}
}

// mockPEAP runs the inner MS-CHAPv2 the way FreeRADIUS does: Identity and
// Extensions with an EAP header, MS-CHAPv2 without.
func mockPEAP(tc *tls.Conn, buf []byte) bool {
	recv := func() []byte {
		n, err := tc.Read(buf)
		if err != nil {
			return nil
		}
		return buf[:n]
	}
	tc.Write((&eapPacket{Code: eapRequest, ID: 10, Type: eapTypeIdentity}).encode())
	if r := recv(); len(r) < 1 || r[0] != eapTypeIdentity || string(r[1:]) != "alice" {
		return false
	}
	authCh := randomBytes(16)
	ch := append(append([]byte{eapTypeMSCHAPv2, 1, 7, 0, 0, 16}, authCh...), "mock"...)
	binary.BigEndian.PutUint16(ch[3:], uint16(len(ch)-1))
	tc.Write(ch)
	r := recv()
	if len(r) < 54 || r[0] != eapTypeMSCHAPv2 || r[1] != 2 {
		return false
	}
	nt, ar := msCHAPv2("alice", "wonderland", authCh, r[6:22])
	good := string(r[55:]) == "alice" && bytes.Equal(nt, r[30:54])
	if good {
		tc.Write(append([]byte{eapTypeMSCHAPv2, 3, 7, 0, 0}, ar+" M=welcome"...))
	} else {
		tc.Write(append([]byte{eapTypeMSCHAPv2, 4, 7, 0, 0}, "E=691 R=0 C=00000000000000000000000000000000 V=3 M=nope"...))
	}
	recv()
	v := byte(2)
	if good {
		v = 1
	}
	tc.Write((&eapPacket{Code: eapRequest, ID: 11, Type: eapTypeExtensions, Data: []byte{0x80, 3, 0, 2, 0, v}}).encode())
	r = recv()
	return good && bytes.Equal(r, (&eapPacket{Code: eapResponse, ID: 11, Type: eapTypeExtensions, Data: []byte{0x80, 3, 0, 2, 0, 1}}).encode())
}

func TestRadiusEAP(t *testing.T) {
	pki := run(t, "pki.ca", M{"levels": 1, "dns_names": "localhost", "usage": "both"}, nil)
	cert, key, ca := str(pki["leaf"].(M)["chain_pem"]), str(pki["leaf"].(M)["key_pem"]), str(pki["root"].(M)["cert_pem"])
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(ca))
	m := newMockRadius(t, "testing123", false)
	e := &mockEAP{cert: pair, clientCAs: pool, frag: 300, sessions: map[string]*eapSrv{}, closed: make(chan struct{})}
	t.Cleanup(func() { close(e.closed) })
	m.mu.Lock()
	m.eap = e
	m.mu.Unlock()
	set := func(f func()) {
		e.mu.Lock()
		f()
		e.mu.Unlock()
	}
	base := func(extra M) M {
		return merge(M{"server": m.url(), "shared_secret": "testing123", "username": "alice", "password": "wonderland", "ca_cert": ca,
			"server_name": "localhost", "eap_cert": cert, "eap_key": key, "timeout": 2, "retries": 0, "fragment_size": 200}, extra)
	}
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		set(func() { e.tlsMax = v })
		for _, method := range []string{"tls", "peap", "ttls"} {
			t.Run(method+" "+tls.VersionName(v), func(t *testing.T) {
				args := base(M{"method": method})
				if method == "tls" {
					delete(args, "password")
				}
				res := run(t, "radius.eap", args, nil)
				noFailures(t, res)
				for _, n := range []string{"access", "MPPE keys match the MSK", "server certificate chains", "server certificate name", "TLS handshake"} {
					wantStatus(t, res, n, "pass")
				}
				wantStatus(t, res, "EAP method negotiation", "info") // MD5 first, then a Nak
				if method == "peap" {
					wantStatus(t, res, "MS-CHAPv2 authenticator response", "pass")
					if res["inner_result"] != "success" {
						t.Errorf("inner result %v", res["inner_result"])
					}
				}
				if method == "tls" && v == tls.VersionTLS13 {
					wantStatus(t, res, "TLS 1.3 commitment message", "pass")
				}
				if method != "tls" && res["outer_identity"] != "anonymous" {
					t.Errorf("outer identity %v", res["outer_identity"])
				}
				if ex := fmt.Sprint(res["exchange"]); !strings.Contains(ex, "more to come") || !strings.Contains(ex, "(ACK)") {
					t.Errorf("expected fragments both ways: %s", ex)
				}
			})
		}
	}
	set(func() { e.tlsMax = 0 })
	t.Run("wrong password", func(t *testing.T) {
		for _, method := range []string{"peap", "ttls"} {
			res := run(t, "radius.eap", base(M{"method": method, "password": "nope"}), nil)
			wantStatus(t, res, "access", "fail")
			if c := checkOf(res, "access"); method == "peap" && !strings.Contains(c.Detail, "691 ERROR_AUTHENTICATION_FAILURE") {
				t.Errorf("MS-CHAP error not decoded: %s", c.Detail)
			}
		}
	})
	t.Run("client certificate from another CA", func(t *testing.T) {
		other := run(t, "pki.ca", M{"levels": 1, "usage": "both"}, nil)
		res := run(t, "radius.eap", base(M{"method": "tls", "eap_cert": str(other["leaf"].(M)["chain_pem"]), "eap_key": str(other["leaf"].(M)["key_pem"])}), nil)
		wantStatus(t, res, "access", "fail") // the EAP-Failure after the alert
		if checkOf(res, "TLS after the handshake") == nil && checkOf(res, "TLS handshake").Status != "fail" {
			t.Errorf("the alert is not reported: %v", res["checks"])
		}
	})
	t.Run("server not trusted", func(t *testing.T) {
		other := run(t, "pki.ca", M{"levels": 1}, nil)
		for name, args := range map[string]M{
			"server certificate name":                       base(M{"server_name": "radius.example"}),
			"server certificate chains to the supplicant's": base(M{"ca_cert": str(other["root"].(M)["cert_pem"])}),
		} {
			res := run(t, "radius.eap", args, nil)
			wantStatus(t, res, name, "fail")
			if checkOf(res, "access") != nil || strings.Contains(fmt.Sprint(res["exchange"]), "inner") {
				t.Errorf("%s: went on after refusing the server: %v", name, res["exchange"])
			}
		}
		args := base(nil)
		delete(args, "server_name")
		res := run(t, "radius.eap", args, nil)
		wantStatus(t, res, "server certificate name", "warn")
	})
	t.Run("MPPE keys differ from the MSK", func(t *testing.T) {
		set(func() { e.badMPPE = true })
		defer set(func() { e.badMPPE = false })
		res := run(t, "radius.eap", base(nil), nil)
		wantStatus(t, res, "MPPE keys match the MSK", "fail")
	})
	t.Run("RadSec", func(t *testing.T) {
		u := m.radsec(t, cert, key, ca)
		m.setSecret(radsecSecret)
		defer m.setSecret("testing123")
		args := base(M{"server": u, "mtls_cert": cert, "mtls_key": key})
		delete(args, "shared_secret")
		res := run(t, "radius.eap", args, nil)
		noFailures(t, res)
		wantStatus(t, res, "MPPE keys match the MSK", "pass")
	})
}

func TestEAPCodec(t *testing.T) {
	p := &eapPacket{Code: eapRequest, ID: 7, Type: eapTypePEAP, Data: []byte{eapFlagStart}}
	q, err := parseEAP(p.encode())
	if err != nil || q.Code != p.Code || q.ID != 7 || q.Type != eapTypePEAP || !bytes.Equal(q.Data, p.Data) {
		t.Fatalf("round trip: %+v, %v", q, err)
	}
	for _, bad := range [][]byte{{1, 2, 3}, {1, 1, 0, 9, 1}, {1, 1, 0, 4}} {
		if _, err := parseEAP(bad); err == nil {
			t.Errorf("parsed %x", bad)
		}
	}
	avps := append(ttlsAVP(1, 0, []byte("alice")), ttlsAVP(11, vendorMicrosoft, []byte("0123456789abcdef"))...)
	got, err := parseAVPs(avps)
	if err != nil || len(got) != 2 || string(got[0].Data) != "alice" || got[1].Vendor != vendorMicrosoft || len(got[1].Data) != 16 {
		t.Fatalf("AVPs: %+v, %v", got, err)
	}
	key, secret, auth := randomBytes(32), []byte("s"), randomBytes(16)
	if k, err := mppeKey(mppeEncrypt(key, secret, auth, []byte{0x80, 1}), secret, auth); err != nil || !bytes.Equal(k, key) {
		t.Errorf("MPPE round trip: %x, %v", k, err)
	}
}

// A stored password only goes to an EAP server whose certificate name is
// checked, and an MCP caller cannot pick the realm or the name.
func TestRadiusEAPStoredCredential(t *testing.T) {
	pki := run(t, "pki.ca", M{"levels": 1, "dns_names": "localhost", "usage": "both"}, nil)
	cert, key, ca := str(pki["leaf"].(M)["chain_pem"]), str(pki["leaf"].(M)["key_pem"]), str(pki["root"].(M)["cert_pem"])
	pair, _ := tls.X509KeyPair([]byte(cert), []byte(key))
	m := newMockRadius(t, "testing123", false)
	e := &mockEAP{cert: pair, frag: 1000, sessions: map[string]*eapSrv{}, closed: make(chan struct{})}
	t.Cleanup(func() { close(e.closed) })
	m.mu.Lock()
	m.eap = e
	m.mu.Unlock()
	dir := filepath.ToSlash(t.TempDir())
	if err := os.WriteFile(dir+"/ca.pem", []byte(ca), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IDPDBG_CONFIG", dir+"/config.json")
	t.Setenv("IDPDBG_ALLOWED_HOSTS", "")
	t.Setenv("IDPDBG_PASSWORD", "")
	t.Setenv("IDPDBG_SHARED_SECRET", "")
	write := func(extra string) {
		cfg := `{"profiles":{"wifi":{"server":"` + m.url() + `","shared_secret":"testing123","username":"alice","password":"wonderland","ca_cert":"` + dir + `/ca.pem"` + extra + `}}}`
		if err := os.WriteFile(dir+"/config.json", []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`,"server_name":"localhost"`)
	res, err := runOp(context.Background(), findOp("radius.eap"), M{"profile": "wifi", "timeout": 2, "retries": 0}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	noFailures(t, res)
	for n, v := range map[string]any{"username": "x@evil.example", "anonymous_identity": "x@evil.example", "server_name": "evil.example",
		"attributes": map[string]any{"User-Name": "anonymous@evil.example"}} {
		_, err := runOp(context.Background(), findOp("radius.eap"), M{"profile": "wifi", n: v}, false, nil)
		if err == nil || !strings.Contains(err.Error(), "caller-supplied "+n) {
			t.Errorf("%s from the caller: %v", n, err)
		}
	}
	if _, err := runOp(context.Background(), findOp("radius.access"), M{"profile": "wifi", "username": "alice@evil.example"}, false, nil); err == nil {
		t.Error("radius.access: a caller's realm with the stored password")
	}
	// Without server_name in the profile the password stays home.
	write("")
	res, err = runOp(context.Background(), findOp("radius.eap"), M{"profile": "wifi", "timeout": 2, "retries": 0}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, res, "server certificate name", "fail")
	if strings.Contains(fmt.Sprint(res["exchange"]), "inner") || checkOf(res, "access") != nil {
		t.Errorf("the stored password went out: %v", res["exchange"])
	}
	// A password passed in the call is the caller's to send.
	res, err = runOp(context.Background(), findOp("radius.eap"), M{"server": m.url(), "shared_secret": "testing123", "username": "alice", "password": "wonderland", "ca_cert": ca, "timeout": 2, "retries": 0}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, res, "access", "pass")
}
