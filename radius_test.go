package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// The test vectors of RFC 2759 §9.2.
func TestMSCHAPv2Vectors(t *testing.T) {
	auth := unhex(t, "5B5D7C7D7B3F2F3E3C2C602132262628")
	peer := unhex(t, "21402324255E262A28295F2B3A337C7E")
	if got := hex.EncodeToString(challengeHash(peer, auth, "User")); got != "d02e4386bce91226" {
		t.Errorf("ChallengeHash %s", got)
	}
	if got := hex.EncodeToString(ntPasswordHash("clientPass")); got != "44ebba8d5312b8d611474411f56989ae" {
		t.Errorf("NtPasswordHash %s", got)
	}
	nt, ar := msCHAPv2("User", "clientPass", auth, peer)
	if got := hex.EncodeToString(nt); got != "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df" {
		t.Errorf("NT-Response %s", got)
	}
	if ar != "S=407A5589115FD0D6209F510FE9C04566932CDA56" {
		t.Errorf("AuthenticatorResponse %s", ar)
	}
	// A domain prefix is not part of the challenge hash.
	if a, b := challengeHash(peer, auth, `CORP\User`), challengeHash(peer, auth, "User"); !bytes.Equal(a, b) {
		t.Error("domain not stripped")
	}
}

func TestRadiusPasswordHiding(t *testing.T) {
	secret, auth := []byte("s3cret"), randomBytes(16)
	for _, pw := range []string{"a", "exactly16bytes!!", "a password longer than sixteen bytes"} {
		h := hidePassword([]byte(pw), []byte(secret), auth)
		if len(h)%16 != 0 {
			t.Fatalf("%q: %d bytes", pw, len(h))
		}
		if got := string(revealPassword(h, secret, auth)); got != pw {
			t.Errorf("%q came back as %q", pw, got)
		}
	}
}

// mockRadius is a RADIUS server for the tests, over UDP and RadSec. Users:
// alice/wonderland (PAP, CHAP, MS-CHAPv2), otp (Access-Challenge, then the
// code 123456). legacy: it neither requires nor sends Message-Authenticator
// (a server without the BlastRADIUS fixes); late: it sends it last.
type mockRadius struct {
	secret       []byte
	legacy, late bool
	udp          net.PacketConn
	tcp          net.Listener
	mu           sync.Mutex
	seen         []*radPacket
	eap          *mockEAP // answers requests with EAP-Message
}

func (m *mockRadius) setSecret(s string) {
	m.mu.Lock()
	m.secret = []byte(s)
	m.mu.Unlock()
}

func (m *mockRadius) last() *radPacket {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seen[len(m.seen)-1]
}

func newMockRadius(t *testing.T, secret string, legacy bool) *mockRadius {
	m := &mockRadius{secret: []byte(secret), legacy: legacy}
	var err error
	if m.udp, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.udp.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := m.udp.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := m.handle(buf[:n]); resp != nil {
				m.udp.WriteTo(resp, from)
			}
		}
	}()
	return m
}

func (m *mockRadius) url() string { return "radius://" + m.udp.LocalAddr().String() }

// radsec starts a RadSec listener that wants a client certificate from ca.
func (m *mockRadius) radsec(t *testing.T, cert, key, ca string) string {
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(ca))
	m.tcp, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.tcp.Close() })
	go func() {
		for {
			conn, err := m.tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				for {
					hdr := make([]byte, 4)
					if _, err := io.ReadFull(conn, hdr); err != nil {
						return
					}
					body := make([]byte, binary.BigEndian.Uint16(hdr[2:]))
					copy(body, hdr)
					if _, err := io.ReadFull(conn, body[4:]); err != nil {
						return
					}
					if resp := m.handle(body); resp != nil {
						conn.Write(resp)
					}
				}
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(m.tcp.Addr().String())
	return "radsec://localhost:" + port
}

func (m *mockRadius) handle(pkt []byte) []byte {
	req, err := parseRadius(pkt)
	if err != nil {
		return nil
	}
	m.mu.Lock()
	m.seen = append(m.seen, req)
	secret, legacy, late, eap := m.secret, m.legacy, m.late, m.eap
	m.mu.Unlock()
	var maAuth []byte
	if signedRequest(req.Code) {
		if !verifyRequestAuthenticator(pkt, secret) {
			return nil // a wrong shared secret: dropped
		}
		maAuth = make([]byte, 16)
	}
	present, valid := verifyMessageAuthenticator(pkt, secret, maAuth)
	if present && !valid {
		return nil // a wrong shared secret: dropped
	}
	if !present && !legacy && !signedRequest(req.Code) {
		return nil // the BlastRADIUS fix: no Message-Authenticator, no answer
	}
	var code byte = radAccessReject
	var attrs []radAttr
	user := string(req.get(attrUserName))
	switch {
	case eap != nil && eapMessage(req) != nil:
		code, attrs = eap.handle(req, secret)
	case req.Code == radStatusServer:
		code = radAccessAccept
	case req.Code == radAccountingRequest:
		code = radAccountingResponse
	case req.Code == radCoARequest || req.Code == radDisconnectRequest:
		// Sessions: alice's, with Acct-Session-Id S1.
		code = req.Code + 1
		if user != "alice" && string(req.get(attrAcctSessionID)) != "S1" {
			code++
			attrs = append(attrs, radAttr{Type: attrErrorCause, Value: []byte{0, 0, 1, 247}}) // 503
		}
	case req.get(attrUserPassword) != nil:
		pw := string(revealPassword(req.get(attrUserPassword), secret, req.Auth[:]))
		switch {
		case user == "alice" && pw == "wonderland":
			code = radAccessAccept
			attrs = append(attrs, radAttr{Type: 64, Value: []byte{0, 0, 0, 13}}, radAttr{Type: 65, Value: []byte{0, 0, 0, 6}},
				radAttr{Type: 81, Value: []byte("42")}, radAttr{Type: 1, Vendor: 14823, Value: []byte("employee")})
		case user == "otp" && req.get(attrState) == nil:
			code = radAccessChallenge
			attrs = append(attrs, radAttr{Type: attrReplyMessage, Value: []byte("Enter your code")}, radAttr{Type: attrState, Value: []byte{1, 2, 3, 4}})
		case user == "otp" && bytes.Equal(req.get(attrState), []byte{1, 2, 3, 4}) && pw == "123456":
			code = radAccessAccept
		default:
			attrs = append(attrs, radAttr{Type: attrReplyMessage, Value: []byte("Wrong password")})
		}
	case req.get(attrCHAPPassword) != nil:
		cp := req.get(attrCHAPPassword)
		if user == "alice" && bytes.Equal(cp, chapPassword(cp[0], []byte("wonderland"), req.get(attrCHAPChallenge))) {
			code = radAccessAccept
		}
	case req.vendor(vendorMicrosoft, msCHAP2Response) != nil:
		r := req.vendor(vendorMicrosoft, msCHAP2Response)
		authCh := req.vendor(vendorMicrosoft, msCHAPChallenge)
		nt, ar := msCHAPv2(user, "wonderland", authCh, r[2:18])
		if user == "alice" && bytes.Equal(nt, r[26:50]) {
			code = radAccessAccept
			attrs = append(attrs, radAttr{Type: msCHAP2Success, Vendor: vendorMicrosoft, Value: append([]byte{r[0]}, ar...)})
		} else {
			attrs = append(attrs, radAttr{Type: msCHAPError, Vendor: vendorMicrosoft, Value: append([]byte{r[0]}, "E=691 R=0 C=00 V=3"...)})
		}
	}
	resp := &radPacket{Code: code, ID: req.ID, Auth: req.Auth}
	ma := radAttr{Type: attrMessageAuthenticator, Value: make([]byte, 16)}
	switch {
	case legacy:
		resp.Attrs = attrs
	case late:
		resp.Attrs = append(attrs, ma)
	default:
		resp.Attrs = append([]radAttr{ma}, attrs...)
	}
	out, _ := resp.encode()
	setMessageAuthenticator(out, secret, req.Auth[:])
	copy(out[4:20], responseAuthenticator(out, req.Auth[:], secret))
	return out
}

func TestRadius(t *testing.T) {
	m := newMockRadius(t, "testing123", false)
	base := func(extra M) M {
		a := M{"server": m.url(), "shared_secret": "testing123", "username": "alice", "password": "wonderland", "timeout": 2, "retries": 0}
		for k, v := range extra {
			a[k] = v
		}
		return a
	}
	for _, method := range []string{"pap", "chap", "mschapv2"} {
		t.Run(method, func(t *testing.T) {
			res := run(t, "radius.access", base(M{"method": method}), nil)
			noFailures(t, res)
			for _, n := range []string{"access", "response authenticator", "response Message-Authenticator", "Message-Authenticator is the first"} {
				wantStatus(t, res, n, "pass")
			}
			if method == "mschapv2" {
				wantStatus(t, res, "MS-CHAPv2 authenticator response", "pass")
				wantStatus(t, res, "MS-CHAPv2", "warn") // over UDP
				bad := run(t, "radius.access", base(M{"method": method, "password": "nope"}), nil)
				wantStatus(t, bad, "access", "fail")
				if c := checkOf(bad, "access"); !strings.Contains(c.Detail, "691 ERROR_AUTHENTICATION_FAILURE") {
					t.Errorf("MS-CHAP error not decoded: %s", c.Detail)
				}
			}
		})
	}
	t.Run("attributes returned", func(t *testing.T) {
		res := run(t, "radius.access", base(nil), nil)
		got := fmt.Sprint(res["response"].(M)["attributes"])
		for _, w := range []string{"Tunnel-Type", "VLAN", "Tunnel-Medium-Type", "802", "Tunnel-Private-Group-Id", "42", "Aruba-User-Role", "employee"} {
			if !strings.Contains(got, w) {
				t.Errorf("%s missing from %s", w, got)
			}
		}
		if req := fmt.Sprint(res["request"]); strings.Contains(req, "wonderland") || !strings.Contains(req, "hidden") {
			t.Errorf("the password shows in the request: %s", req)
		}
	})
	t.Run("wrong password", func(t *testing.T) {
		res := run(t, "radius.access", base(M{"password": "nope"}), nil)
		wantStatus(t, res, "access", "fail")
		if c := checkOf(res, "access"); !strings.Contains(c.Detail, "Wrong password") {
			t.Errorf("Reply-Message not shown: %s", c.Detail)
		}
	})
	t.Run("wrong shared secret", func(t *testing.T) {
		res := run(t, "radius.access", base(M{"shared_secret": "other", "timeout": 1}), nil)
		wantStatus(t, res, "server answered", "fail")
		if c := checkOf(res, "server answered"); !strings.Contains(c.Detail, "shared secret") {
			t.Errorf("no hint: %s", c.Detail)
		}
	})
	t.Run("challenge", func(t *testing.T) {
		res := run(t, "radius.access", base(M{"username": "otp", "password": "pw"}), nil)
		wantStatus(t, res, "access", "info")
		st := str(res["state"])
		if st != "01020304" {
			t.Fatalf("state %q", st)
		}
		noFailures(t, run(t, "radius.access", base(M{"username": "otp", "password": "123456", "state": st}), nil))
	})
	t.Run("custom attributes", func(t *testing.T) {
		run(t, "radius.access", base(M{"attributes": `{"Called-Station-Id":"00-11-22-33-44-55:corp","NAS-Port-Type":"Wireless-802.11","Service-Type":2}`}), nil)
		last := m.last()
		if string(last.get(30)) != "00-11-22-33-44-55:corp" || !bytes.Equal(last.get(61), []byte{0, 0, 0, 19}) || !bytes.Equal(last.get(6), []byte{0, 0, 0, 2}) {
			t.Errorf("attributes not sent: %+v", last.Attrs)
		}
		if _, err := runOp(t.Context(), findOp("radius.access"), base(M{"attributes": `{"No-Such-Attribute":"x"}`}), false, nil); err == nil {
			t.Error("unknown attribute accepted")
		}
	})
	t.Run("BlastRADIUS probe", func(t *testing.T) {
		res := run(t, "radius.access", base(M{"probe_blastradius": true}), nil)
		wantStatus(t, res, "server requires Message-Authenticator", "pass")
		if last := m.last(); string(last.get(attrUserName)) != "idpdbg-blastradius-probe" {
			t.Errorf("the probe used %q", last.get(attrUserName))
		}
	})
	t.Run("status", func(t *testing.T) {
		res := run(t, "radius.status", M{"server": m.url(), "shared_secret": "testing123", "timeout": 2}, nil)
		noFailures(t, res)
		wantStatus(t, res, "Status-Server answered", "pass")
	})
	t.Run("RadSec", func(t *testing.T) {
		// One certificate for both ends: valid for server and client auth.
		pair := run(t, "pki.ca", M{"levels": 1, "dns_names": "localhost", "usage": "both"}, nil)
		cert, key, ca := str(pair["leaf"].(M)["chain_pem"]), str(pair["leaf"].(M)["key_pem"]), str(pair["root"].(M)["cert_pem"])
		u := m.radsec(t, cert, key, ca)
		m.setSecret(radsecSecret)
		defer m.setSecret("testing123")
		res := run(t, "radius.access", M{"server": u, "ca_cert": ca, "mtls_cert": cert, "mtls_key": key, "username": "alice", "password": "wonderland", "method": "mschapv2", "timeout": 2}, nil)
		noFailures(t, res)
		wantStatus(t, res, "transport", "pass")
		if checkOf(res, "MS-CHAPv2 can") != nil || checkOf(res, "transport").Status != "pass" {
			t.Error("RadSec should not warn about MS-CHAPv2 in the clear")
		}
		noFailures(t, run(t, "radius.status", M{"server": u, "ca_cert": ca, "mtls_cert": cert, "mtls_key": key, "timeout": 2}, nil))
	})

	t.Run("a server without the BlastRADIUS fixes", func(t *testing.T) {
		old := newMockRadius(t, "testing123", true)
		res := run(t, "radius.access", M{"server": old.url(), "shared_secret": "testing123", "username": "alice", "password": "wonderland", "timeout": 2, "probe_blastradius": true}, nil)
		wantStatus(t, res, "access", "pass")
		wantStatus(t, res, "response Message-Authenticator", "fail")
		wantStatus(t, res, "server requires Message-Authenticator", "fail")
		late := newMockRadius(t, "testing123", false)
		late.mu.Lock()
		late.late = true
		late.mu.Unlock()
		res = run(t, "radius.access", M{"server": late.url(), "shared_secret": "testing123", "username": "alice", "password": "wonderland", "timeout": 2}, nil)
		wantStatus(t, res, "response Message-Authenticator", "pass")
		wantStatus(t, res, "Message-Authenticator is the first", "warn")
	})
}

func TestRadiusDecode(t *testing.T) {
	secret := []byte("testing123")
	req := &radPacket{Code: radAccessRequest, ID: 7}
	copy(req.Auth[:], randomBytes(16))
	req.Attrs = []radAttr{{Type: attrMessageAuthenticator, Value: make([]byte, 16)}, {Type: attrUserName, Value: []byte("alice")},
		{Type: attrUserPassword, Value: hidePassword([]byte("wonderland"), secret, req.Auth[:])}, {Type: attrNASIPAddress, Value: []byte{10, 0, 0, 1}}}
	pkt, _ := finishRequest(req, secret)
	res := run(t, "radius.decode", M{"packet": hex.EncodeToString(pkt), "shared_secret": "testing123"}, nil)
	noFailures(t, res)
	wantStatus(t, res, "User-Password decrypts", "pass")
	wantStatus(t, res, "Message-Authenticator", "pass")
	if s := fmt.Sprint(res); strings.Contains(s, "wonderland") || !strings.Contains(s, "10.0.0.1") {
		t.Errorf("decoded: %s", s)
	}
	wrong := run(t, "radius.decode", M{"packet": hex.EncodeToString(pkt), "shared_secret": "other"}, nil)
	wantStatus(t, wrong, "Message-Authenticator", "fail")

	// A response, checked against its request's authenticator.
	m := &mockRadius{secret: secret}
	resp := m.handle(pkt)
	ok := run(t, "radius.decode", M{"packet": hex.EncodeToString(resp), "shared_secret": "testing123", "request_authenticator": hex.EncodeToString(req.Auth[:])}, nil)
	noFailures(t, ok)
	wantStatus(t, ok, "response authenticator", "pass")
	if ok["code"] != "Access-Accept" {
		t.Errorf("code %v", ok["code"])
	}
	if !hmac.Equal(resp[4:20], responseAuthenticator(resp, req.Auth[:], secret)) {
		t.Error("mock response authenticator")
	}
	if _, err := parseRadius([]byte{1, 2, 0, 50}); err == nil {
		t.Error("short packet parsed")
	}
}

// A stored shared secret or password only goes to the profile's server,
// even when an MCP caller names another one without a scheme.
func TestRadiusStoredSecretGuard(t *testing.T) {
	dir := filepath.ToSlash(t.TempDir())
	t.Setenv("IDPDBG_CONFIG", dir+"/config.json")
	t.Setenv("IDPDBG_ALLOWED_HOSTS", "")
	t.Setenv("IDPDBG_SHARED_SECRET", "")
	t.Setenv("IDPDBG_PASSWORD", "")
	cfg := `{"profiles":{"rad":{"server":"127.0.0.1:1","shared_secret":"s","password":"p","username":"alice"}}}`
	if err := os.WriteFile(dir+"/config.json", []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, srv := range []string{"evil.example", "evil.example:1812", "radius://evil.example", "radsec://127.0.0.1:1", "127.0.0.1:2"} {
		for _, op := range []string{"radius.access", "radius.status"} {
			_, err := runOp(context.Background(), findOp(op), M{"profile": "rad", "server": srv, "timeout": 1, "retries": 0}, false, nil)
			if err == nil || !strings.Contains(err.Error(), "not named in the active profile") {
				t.Errorf("%s to %s: %v", op, srv, err)
			}
		}
	}
	// From the environment over MCP too.
	t.Setenv("IDPDBG_SHARED_SECRET", "s")
	if _, err := runOp(context.Background(), findOp("radius.status"), M{"server": "evil.example", "timeout": 1}, false, nil); err == nil || !strings.Contains(err.Error(), "not named") {
		t.Errorf("env secret to a bare host: %v", err)
	}
	t.Setenv("IDPDBG_SHARED_SECRET", "")
	// The profile's own server gets past the guard (and nothing answers there).
	_, err := runOp(context.Background(), findOp("radius.status"), M{"profile": "rad", "timeout": 1, "retries": 0}, false, nil)
	if err != nil && strings.Contains(err.Error(), "refusing") {
		t.Errorf("profile server refused: %v", err)
	}
}

func TestRadiusOwnAttributes(t *testing.T) {
	for _, name := range []string{"User-Name", "State", "EAP-Message", "Message-Authenticator", "User-Password"} {
		_, err := runOp(context.Background(), findOp("radius.access"), M{"server": "radius://127.0.0.1:1", "shared_secret": "s", "username": "alice", "password": "p",
			"attributes": map[string]any{name: "x"}}, false, nil)
		if err == nil || !strings.Contains(err.Error(), "set by idpdbg itself") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
