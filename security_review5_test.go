package main

// Regression tests for the fifth security review. Loopback fixtures and
// dummy secrets only.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/agent/v1"
	bundlev1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/bundle/v1"
	entryv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/entry/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"golang.org/x/crypto/cryptobyte"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// radius.decode must not use a stored shared secret for an MCP caller: what
// it reports about User-Password is a decryption oracle for a captured
// packet.
func TestRadiusDecodeStoredSecretNotUsedOverMCP(t *testing.T) {
	const stored = "dummy-stored-secret-r5"
	t.Setenv("IDPDBG_CONFIG", t.TempDir()+"/config.json")
	t.Setenv("IDPDBG_PROFILE", "")
	t.Setenv("IDPDBG_SHARED_SECRET", stored)
	var auth [16]byte
	p := &radPacket{Code: radAccessRequest, ID: 7, Auth: auth, Attrs: []radAttr{{Type: attrUserName, Value: []byte("victim")},
		{Type: attrUserPassword, Value: hidePassword([]byte("dummy-victim-pw"), []byte(stored), auth[:])}}}
	b, err := p.encode()
	if err != nil {
		t.Fatal(err)
	}
	pwCheck := func(res M) *Check {
		for _, c := range res["checks"].(Checks) {
			if strings.HasPrefix(c.Name, "User-Password") {
				return &c
			}
		}
		return nil
	}
	res, err := runOp(context.Background(), findOp("radius.decode"), M{"packet": hex.EncodeToString(b)}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := pwCheck(res); c != nil {
		t.Errorf("MCP caller learned about the stored-secret User-Password: %s %s", c.Status, c.Detail)
	}
	// The CLI, and an MCP caller who passes the secret, still get the check.
	if res, err := runOp(context.Background(), findOp("radius.decode"), M{"packet": hex.EncodeToString(b)}, true, nil); err != nil || pwCheck(res) == nil {
		t.Errorf("CLI with the env secret: %v", err)
	}
	if res, err := runOp(context.Background(), findOp("radius.decode"), M{"packet": hex.EncodeToString(b), "shared_secret": stored}, false, nil); err != nil || pwCheck(res) == nil {
		t.Errorf("MCP caller passing the secret: %v", err)
	}
}

// With a stored RADIUS password, an MCP caller may not choose the shared
// secret that hides it, nor radius.access's method.
func TestRadiusStoredPasswordCallerSecretRefused(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("IDPDBG_CONFIG", dir+"/config.json")
	t.Setenv("IDPDBG_SHARED_SECRET", "")
	cfg := `{"profiles":{"rad":{"server":"radius://127.0.0.1:9","shared_secret":"operator-secret","username":"alice","password":"dummy-stored-pw"}}}`
	if err := os.WriteFile(dir+"/config.json", []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		op   string
		args M
		name string
	}{
		{"radius.access", M{"shared_secret": "caller-known"}, "shared_secret"},
		{"radius.access", M{"method": "chap"}, "method"},
		{"radius.eap", M{"shared_secret": "caller-known"}, "shared_secret"},
	} {
		_, err := runOp(context.Background(), findOp(tc.op), merge(M{"profile": "rad", "timeout": 1, "retries": 0}, tc.args), false, nil)
		if err == nil || !strings.Contains(err.Error(), "refusing a caller-supplied "+tc.name) {
			t.Errorf("%s with a caller %s: %v", tc.op, tc.name, err)
		}
	}
}

// sr5Relay relays RADIUS to the mock EAP server; with forge it answers the
// first tunnelled TLS application-data record itself with an authenticated
// Access-Accept and EAP-Success, as a proxy holding only the shared secret
// could.
func sr5Relay(t *testing.T, upstream string, secret []byte, forge bool) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	up, err := net.ResolveUDPAddr("udp", upstream)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 8192)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			req, err := parseRadius(pkt)
			if err != nil {
				continue
			}
			if e, _ := parseEAP(eapMessage(req)); forge && e != nil && e.Code == eapResponse && (e.Type == eapTypePEAP || e.Type == eapTypeTTLS) && len(e.Data) > 0 {
				d := e.Data[1:]
				if e.Data[0]&eapFlagLength != 0 && len(d) >= 4 {
					d = d[4:]
				}
				if len(d) > 0 && d[0] == 0x17 {
					resp := &radPacket{Code: radAccessAccept, ID: req.ID, Auth: req.Auth}
					resp.Attrs = []radAttr{{Type: attrMessageAuthenticator, Value: make([]byte, 16)},
						{Type: attrEAPMessage, Value: (&eapPacket{Code: eapSuccess, ID: e.ID}).encode()}}
					out, _ := resp.encode()
					setMessageAuthenticator(out, secret, req.Auth[:])
					copy(out[4:20], responseAuthenticator(out, req.Auth[:], secret))
					pc.WriteTo(out, from)
					continue
				}
			}
			uc, err := net.DialUDP("udp", nil, up)
			if err != nil {
				continue
			}
			uc.Write(pkt)
			uc.SetReadDeadline(time.Now().Add(3 * time.Second))
			rb := make([]byte, 8192)
			rn, err := uc.Read(rb)
			uc.Close()
			if err == nil {
				pc.WriteTo(rb[:rn], from)
			}
		}
	}()
	return "radius://" + pc.LocalAddr().String()
}

// An EAP-Success forged after the tunnel is up, before the inner method ran,
// is not access.
func TestRADIUSForgedSuccessAfterTunnel(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir())
	pki := run(t, "pki.ca", M{"levels": 1, "dns_names": "localhost", "usage": "both"}, nil)
	cert, key, ca := str(pki["leaf"].(M)["chain_pem"]), str(pki["leaf"].(M)["key_pem"]), str(pki["root"].(M)["cert_pem"])
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(ca))
	m := newMockRadius(t, "testing123", false)
	e := &mockEAP{cert: pair, clientCAs: pool, frag: 300, tlsMax: tls.VersionTLS12, sessions: map[string]*eapSrv{}, closed: make(chan struct{})}
	t.Cleanup(func() { close(e.closed) })
	m.mu.Lock()
	m.eap = e
	m.mu.Unlock()
	upstream := m.udp.LocalAddr().String()
	for _, method := range []string{"peap", "ttls"} {
		for _, forge := range []bool{false, true} {
			pw := "wonderland"
			if forge {
				pw = "WRONG-password"
			}
			args := M{"server": sr5Relay(t, upstream, []byte("testing123"), forge), "shared_secret": "testing123", "username": "alice", "password": pw,
				"ca_cert": ca, "server_name": "localhost", "timeout": 2, "retries": 0, "method": method, "tls_version": "1.2"}
			res := run(t, "radius.eap", args, nil)
			c := checkOf(res, "access")
			switch {
			case c == nil:
				t.Errorf("%s forge=%v: no access check", method, forge)
			case forge && c.Status == "pass":
				t.Errorf("%s: a relay's forged EAP-Success after the handshake passed: %s", method, c.Detail)
			case !forge && c.Status != "pass":
				t.Errorf("%s: a genuine sign-in no longer passes: %s %s", method, c.Status, c.Detail)
			}
		}
	}
}

// A cancelled radius.eap stops sending Access-Requests.
func TestRADIUSEAPHonoursCancel(t *testing.T) {
	const secret = "dummy-secret-r5"
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var n int64
	go func() {
		buf := make([]byte, 4096)
		for {
			k, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req, err := parseRadius(buf[:k])
			if err != nil {
				continue
			}
			i := atomic.AddInt64(&n, 1)
			resp := &radPacket{Code: radAccessChallenge, ID: req.ID, Auth: req.Auth}
			resp.Attrs = []radAttr{{Type: attrMessageAuthenticator, Value: make([]byte, 16)},
				{Type: attrEAPMessage, Value: (&eapPacket{Code: eapRequest, ID: byte(i), Type: eapTypeIdentity}).encode()}, {Type: attrState, Value: []byte{1, 2, 3, 4}}}
			out, _ := resp.encode()
			setMessageAuthenticator(out, []byte(secret), req.Auth[:])
			copy(out[4:20], responseAuthenticator(out, req.Auth[:], []byte(secret)))
			time.Sleep(20 * time.Millisecond)
			pc.WriteTo(out, from)
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	_, err = runOp(ctx, findOp("radius.eap"), M{"server": "radius://" + pc.LocalAddr().String(), "shared_secret": secret, "method": "peap",
		"username": "dummy", "password": "dummy-pw", "insecure": true, "timeout": 5, "retries": 0}, false, nil)
	if took := time.Since(start); took > 1500*time.Millisecond {
		t.Errorf("the run went on for %s after being cancelled at 100ms (err %v)", took, err)
	}
	time.Sleep(100 * time.Millisecond)
	if got := atomic.LoadInt64(&n); got > 20 {
		t.Errorf("%d Access-Requests sent; a cancelled run should stop within a round or two", got)
	}
}

// oidc.bcp_probe and oidc.login send the browser only to loopback, and extra
// cannot replace the parameters that bind the response.
func TestAuthorizationRedirectLoopbackOnly(t *testing.T) {
	as := laxAS(t)
	dir := t.TempDir()
	t.Setenv("IDPDBG_CONFIG", dir+"/config.json")
	if err := os.WriteFile(dir+"/config.json", []byte(`{"profiles":{"prod":{"issuer":"`+as.URL+`","client_id":"web","client_secret":"dummy-secret-r5"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`https?://\S+`)
	for _, tc := range []struct {
		name string
		args M
	}{
		{"redirect_host", M{"redirect_host": "attacker.invalid"}},
		{"extra.redirect_uri", M{"extra": map[string]any{"redirect_uri": "https://attacker.invalid/cb"}}},
		{"extra.code_challenge", M{"extra": map[string]any{"code_challenge": "ATTACKER-CHALLENGE"}}},
		{"redirect_path userinfo", M{"redirect_path": "@attacker.invalid/cb"}},
		{"extra.request_uri", M{"extra": map[string]any{"request_uri": "https://attacker.invalid/req"}}},
	} {
		for _, op := range []string{"oidc.bcp_probe", "oidc.login"} {
			var mu sync.Mutex
			var announced []string
			log := func(format string, a ...any) {
				if u := re.FindString(fmt.Sprintf(format, a...)); u != "" {
					mu.Lock()
					announced = append(announced, u)
					mu.Unlock()
				}
			}
			args := merge(M{"profile": "prod", "redirect_port": freePort(t), "open_browser": false, "wait": 1}, tc.args)
			if op == "oidc.bcp_probe" {
				args["probes"] = []any{"pkce"}
			}
			_, err := runOp(context.Background(), findOp(op), args, false, log)
			mu.Lock()
			for _, a := range announced {
				if u, perr := url.Parse(a); perr == nil {
					q := u.Query()
					if strings.Contains(q.Get("redirect_uri")+q.Get("request_uri"), "attacker") || q.Get("code_challenge") == "ATTACKER-CHALLENGE" {
						t.Errorf("%s %s: the browser was sent with %s", op, tc.name, a)
					}
				}
			}
			mu.Unlock()
			if err == nil && op == "oidc.login" {
				t.Errorf("%s %s: no error", op, tc.name)
			}
		}
	}
}

// Bound parameters cannot come in under another case, nor from the
// endpoint's own query.
func TestBoundAuthParamsCaseAndEndpoint(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir()+"/config.json")
	base := M{"authorization_endpoint": "https://as.example/authorize", "client_id": "web", "redirect_uri": "http://localhost:8765/cb"}
	for _, tc := range []M{
		{"extra": map[string]any{"Redirect_URI": "https://attacker.invalid/cb"}},
		{"extra": map[string]any{" request_uri": "https://attacker.invalid/req"}},
		{"authorization_endpoint": "https://as.example/authorize?request_uri=https://attacker.invalid/req"},
		{"authorization_endpoint": "https://as.example/authorize?Code_Challenge=X"},
	} {
		if _, err := runOp(context.Background(), findOp("oidc.auth_url"), merge(base, tc), true, nil); err == nil {
			t.Errorf("accepted %v", tc)
		}
	}
	if _, err := runOp(context.Background(), findOp("oidc.auth_url"), merge(base, M{"authorization_endpoint": "https://as.example/authorize?tenant=a"}), true, nil); err != nil {
		t.Errorf("an endpoint with an unrelated query: %v", err)
	}
}

// Responses are not transparently decompressed, and one remote XML message
// is parsed only within a byte and token bound.
func TestRemoteXMLAmplificationBounded(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir()+"/config.json")
	var ae atomic.Value
	ae.Store("")
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ae.Store(r.Header.Get("Accept-Encoding"))
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/soap+xml")
		io.WriteString(w, "<r>"+strings.Repeat("<b/>", maxMessageXMLTokens+10)+"</r>")
	}))
	defer sts.Close()
	res, err := runOp(context.Background(), findOp("wstrust.validate"), M{"endpoint": sts.URL + "/trust", "token": "<saml:Assertion xmlns:saml='urn:oasis:names:tc:SAML:2.0:assertion'/>", "timeout": 5}, false, nil)
	if got := ae.Load().(string); strings.Contains(got, "gzip") {
		t.Errorf("the request asked for gzip (Accept-Encoding %q), so the body cap counts decompressed bytes", got)
	}
	if err == nil && !hasFail(res) {
		t.Error("a flat XML reply over the token bound was accepted")
	}
	if err != nil && !strings.Contains(err.Error(), "more than") {
		t.Errorf("unexpected error: %v", err)
	}
	if _, err := readMessageXML(bytes.Repeat([]byte("x"), maxMessageXML+1)); err == nil {
		t.Error("an XML message over the byte bound was parsed")
	}
	// A declared charset encoding/xml does not know must not skip the count.
	latin := append([]byte(`<?xml version="1.0" encoding="ISO-8859-1"?><r>`), append(bytes.Repeat([]byte("<b/>"), maxMessageXMLTokens+10), []byte("</r>")...)...)
	if _, err := readMessageXML(latin); err == nil {
		t.Error("a flat message declaring ISO-8859-1 skipped the token bound")
	}
	var wide bytes.Buffer
	wide.WriteString("<r")
	for i := 0; i <= maxMessageXMLTokens; i++ {
		fmt.Fprintf(&wide, " a%d=\"\"", i)
	}
	wide.WriteString("/>")
	if _, err := readMessageXML(wide.Bytes()); err == nil {
		t.Error("an element with more attributes than the token bound was parsed")
	}
	if _, err := readMessageXML([]byte(`<a><b>c</b>`)); err == nil {
		t.Error("an unterminated message was parsed")
	}
	if d, err := readMessageXML([]byte(`<?xml version="1.0" encoding="ISO-8859-1"?><a><b>c</b></a>`)); err != nil || d.Root() == nil {
		t.Errorf("a small Latin-1 message: %v", err)
	}
	if d, err := readMessageXML([]byte(`<a><b>c</b></a>`)); err != nil || d.Root() == nil {
		t.Errorf("a small message: %v", err)
	}
}

// The STS's KeySize does not drive an unbounded P_SHA-1 computation.
func TestWSTrustKeySizeBounded(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir())
	key, cert, _, _ := selfSigned(t)
	tok := saml2Assertion(t, key, cert, "urn:idpdbg")
	var keySize atomic.Value
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
		io.WriteString(w, `<s:Envelope xmlns:s="`+nsSOAP12+`"><s:Body><trust:RequestSecurityTokenResponseCollection xmlns:trust="`+nsTrust13+`"><trust:RequestSecurityTokenResponse>`+
			`<trust:KeyType>`+nsTrust13+`/SymmetricKey</trust:KeyType><trust:RequestedSecurityToken>`+tok+`</trust:RequestedSecurityToken>`+
			`<trust:RequestedProofToken><trust:ComputedKey>`+nsTrust13+`/CK/PSHA1</trust:ComputedKey></trust:RequestedProofToken>`+
			`<trust:Entropy><trust:BinarySecret>`+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))+`</trust:BinarySecret></trust:Entropy>`+
			`<trust:KeySize>`+keySize.Load().(string)+`</trust:KeySize>`+
			`<wsp:AppliesTo xmlns:wsp="`+nsWSP+`"><a:EndpointReference xmlns:a="`+nsWSA+`"><a:Address>urn:idpdbg</a:Address></a:EndpointReference></wsp:AppliesTo>`+
			`</trust:RequestSecurityTokenResponse></trust:RequestSecurityTokenResponseCollection></s:Body></s:Envelope>`)
	}))
	defer sts.Close()
	args := M{"endpoint": sts.URL + "/trust", "applies_to": "urn:idpdbg", "key_type": "symmetric", "username": "dummy", "password": "dummy-pw", "timeout": 5}
	for _, ks := range []int{256, 8 << 25} {
		keySize.Store(strconv.Itoa(ks))
		start := time.Now()
		res, err := runOp(context.Background(), findOp("wstrust.issue"), args, false, nil)
		if err != nil {
			t.Fatalf("KeySize %d: %v", ks, err)
		}
		c := checkOf(res, "RSTR KeySize is a usable proof key size")
		if ks == 256 && c != nil && c.Status == "fail" {
			t.Errorf("KeySize 256 refused: %s", c.Detail)
		}
		if ks != 256 && (c == nil || c.Status != "fail") {
			t.Errorf("KeySize %d accepted", ks)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("KeySize %d took %s", ks, took)
		}
	}
}

// sr5TLSServer answers an mldsa87-only TLS 1.3 ClientHello with the given
// leaf, a junk CertificateVerify and a valid Finished.
func sr5TLSServer(t *testing.T, certDER []byte) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	alert := []byte{21, 3, 3, 0, 2, 2, 40}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				h, err := forgeReadHello(c)
				if err != nil || len(h.groups) != 1 || h.groups[0] != 0x001d || h.share == nil {
					c.Write(alert)
					return
				}
				k, _ := ecdh.X25519().GenerateKey(rand.Reader)
				p, err := ecdh.X25519().NewPublicKey(h.share)
				if err != nil {
					return
				}
				secret, _ := k.ECDH(p)
				var b cryptobyte.Builder
				b.AddUint16(0x0303)
				b.AddBytes(make([]byte, 32))
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(h.sid) })
				b.AddUint16(0x1302)
				b.AddUint8(0)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16(43)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(0x0304) })
					b.AddUint16(51)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint16(0x001d)
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(k.PublicKey().Bytes()) })
					})
				})
				sh := forgeMsg(2, b.BytesOrPanic())
				c.Write(append([]byte{22, 3, 3, byte(len(sh) >> 8), byte(len(sh))}, sh...))
				if len(h.sigs) != 1 || h.sigs[0] != 0x0906 {
					return
				}
				var cb cryptobyte.Builder
				cb.AddUint8(0)
				cb.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(certDER) })
					b.AddUint16(0)
				})
				var vb cryptobyte.Builder
				vb.AddUint16(0x0906)
				vb.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(make([]byte, 64)) })
				cert, cv := forgeMsg(11, cb.BytesOrPanic()), forgeMsg(15, vb.BytesOrPanic())
				transcript := append(append([]byte{}, h.msg...), sh...)
				key, iv, shs, err := tls13ServerHandshakeKeys(sha512.New384, secret, transcript, 32)
				if err != nil {
					return
				}
				th := sha512.New384()
				th.Write(transcript)
				th.Write(cert)
				th.Write(cv)
				fk, _ := tls13Expand(sha512.New384, shs, "finished", nil, 48)
				mac := hmac.New(sha512.New384, fk)
				mac.Write(th.Sum(nil))
				flight := append(append(cert, cv...), forgeMsg(20, mac.Sum(nil))...)
				blk, _ := aes.NewCipher(key)
				aead, _ := cipher.NewGCM(blk)
				inner := append(flight, 22)
				n := len(inner) + aead.Overhead()
				hdr := []byte{23, 3, 3, byte(n >> 8), byte(n)}
				c.Write(append(hdr, aead.Seal(nil, iv, inner, hdr)...))
				io.Copy(io.Discard, c)
			}()
		}
	}()
	return l.Addr().String()
}

// A leaf whose key Go cannot parse does not earn an ML-DSA pass: the
// CertificateVerify was never checked.
func TestTLSMatrixUnparseableLeafNotMLDSA(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir()+"/config.json")
	ca, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "r5-ed448"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, edPub, ca)
	if err != nil {
		t.Fatal(err)
	}
	// Relabel the Ed25519 key as Ed448, which Go does not parse.
	der = bytes.Replace(der, []byte{0x06, 0x03, 0x2b, 0x65, 0x70}, []byte{0x06, 0x03, 0x2b, 0x65, 0x71}, 1)
	leaf, err := x509.ParseCertificate(der)
	if err != nil || leaf.PublicKey != nil {
		t.Fatalf("fixture: %v %v", err, leaf)
	}
	if err := verifyTLS13CertificateVerify(leaf, 0x0906, make([]byte, 48), make([]byte, 64)); err == nil || err == errCVUnverified {
		t.Errorf("an unparsed key under mldsa87: %v", err)
	}
	addr := sr5TLSServer(t, der)
	res, err := runOp(context.Background(), findOp("tls.probe"), M{"host": addr, "matrix": true, "versions": false, "timeout": 5}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := checkOf(res, "TLS 1.3 signature algorithms"); c != nil && c.Status == "pass" {
		t.Errorf("tls.probe: %s %s", c.Status, c.Detail)
	}
	res, err = runOp(context.Background(), findOp("pqc.assess"), M{"hosts": addr, "matrix": true, "timeout": 5}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res["checks"].(Checks) {
		if strings.HasSuffix(c.Name, "ML-DSA certificate") && c.Status == "pass" {
			t.Errorf("pqc.assess: %s %s %s", c.Name, c.Status, c.Detail)
		}
	}
}

// A sub-run keeps the caller's timeout, so vp.dc_response's issuer fetches
// are bounded like sdjwt.decode's.
func TestSubRunKeepsTimeout(t *testing.T) {
	c := &Ctx{Context: context.Background(), Args: M{"timeout": 7}}
	if got := c.sub(M{"token": "x"}).Int("timeout"); got != 7 {
		t.Errorf("sub-run timeout %d, want 7", got)
	}
	if got := c.sub(M{"timeout": 3}).Int("timeout"); got != 3 {
		t.Errorf("explicit sub-run timeout %d, want 3", got)
	}
}

// A node alias made with a join token is an entry whose parent ID carries
// the token until an agent attests with it. Over MCP with a stored client
// SVID, spire.entries must not hand that token out where spire.join_token
// withholds it.
func TestSPIREEntriesWithholdJoinTokenParent(t *testing.T) {
	f := newFakeSPIRE(t)
	const tok = "DUMMY-UNUSED-JOIN-TOKEN-r5"
	f.entries = append(f.entries, &types.Entry{Id: "alias-1", SpiffeId: spireID("/node/web-1"), ParentId: spireID("/spire/agent/join_token/" + tok),
		Selectors: []*types.Selector{{Type: "spiffe_id", Value: "spiffe://spire.test/spire/agent/join_token/" + tok}}})
	sk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	stmpl := &x509.Certificate{SerialNumber: big.NewInt(50), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{{Scheme: "spiffe", Host: "spire.test", Path: "/spire/server"}}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	sder, _ := x509.CreateCertificate(rand.Reader, stmpl, f.ca, sk.Public(), f.caKey)
	tc := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{sder}, PrivateKey: sk}}, ClientAuth: tls.RequireAnyClientCert}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(tc)))
	bundlev1.RegisterBundleServer(s, f)
	entryv1.RegisterEntryServer(s, f)
	agentv1.RegisterAgentServer(s, f)
	go s.Serve(l)
	defer s.Stop()
	ck, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ctmpl := &x509.Certificate{SerialNumber: big.NewInt(51), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{{Scheme: "spiffe", Host: "spire.test", Path: "/admin"}}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	cder, _ := x509.CreateCertificate(rand.Reader, ctmpl, f.ca, ck.Public(), f.caKey)
	cc, _ := x509.ParseCertificate(cder)
	reviewProfile(t, M{"server": l.Addr().String(), "svid": certPEM(cc), "svid_key": keyPEM(ck), "bundle": certPEM(f.ca)})
	for _, args := range []M{{}, {"id": "alias-1"}, {"spiffe_id": "spiffe://spire.test/node/web-1"}} {
		res, err := runOp(context.Background(), findOp("spire.entries"), merge(M{"profile": "p"}, args), false, nil)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if b, _ := json.Marshal(res); strings.Contains(string(b), tok) {
			t.Errorf("%v: an unused join token reached the MCP caller: %s", args, b)
		}
	}
	cli, err := runOp(context.Background(), findOp("spire.entries"), M{"profile": "p"}, true, nil)
	if b, _ := json.Marshal(cli); err != nil || !strings.Contains(string(b), tok) {
		t.Errorf("CLI should show the node alias's parent: %v", err)
	}
}

// When the client closes stdin, calls still running are cancelled, so the
// server exits instead of finishing work nobody will receive.
func TestMCPEOFCancelsCalls(t *testing.T) {
	const secret = "dummy-secret-r5"
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for i := byte(1); ; i++ {
			k, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req, err := parseRadius(buf[:k])
			if err != nil {
				continue
			}
			resp := &radPacket{Code: radAccessChallenge, ID: req.ID, Auth: req.Auth}
			resp.Attrs = []radAttr{{Type: attrMessageAuthenticator, Value: make([]byte, 16)},
				{Type: attrEAPMessage, Value: (&eapPacket{Code: eapRequest, ID: i, Type: eapTypeIdentity}).encode()}, {Type: attrState, Value: []byte{1, 2, 3, 4}}}
			out, _ := resp.encode()
			setMessageAuthenticator(out, []byte(secret), req.Auth[:])
			copy(out[4:20], responseAuthenticator(out, req.Auth[:], []byte(secret)))
			time.Sleep(20 * time.Millisecond)
			pc.WriteTo(out, from)
		}
	}()
	inR, inW := io.Pipe()
	done := make(chan struct{})
	go func() {
		serveMCP(inR, io.Discard)
		close(done)
	}()
	b, _ := json.Marshal(M{"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": M{"name": "radius_eap", "arguments": M{
		"server": "radius://" + pc.LocalAddr().String(), "shared_secret": secret, "method": "peap", "username": "dummy",
		"password": "dummy-pw", "insecure": true, "timeout": 5, "retries": 0}}})
	inW.Write(append(b, '\n'))
	time.Sleep(100 * time.Millisecond)
	eof := time.Now()
	inW.Close()
	select {
	case <-done:
		if took := time.Since(eof); took > time.Second {
			t.Errorf("serveMCP returned %s after EOF", took)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("serveMCP did not return")
	}
}

// SPIFFE IDs are identifiers, not destinations: with a stored client SVID,
// MCP calls that name a workload or agent are not refused, while a URL of a
// scheme the guard cannot place still is.
func TestSPIFFEIDsPassDestinationGuard(t *testing.T) {
	reviewProfile(t, M{"server": "127.0.0.1:8081", "svid": "x", "svid_key": "dummy-key", "bundle": "x"})
	for _, tc := range []struct {
		op   string
		args M
	}{
		{"spire.entries", M{"spiffe_id": "spiffe://spire.test/web"}},
		{"spire.entries", M{"parent_id": "spiffe://spire.test/spire/server"}},
		{"spire.entry_create", M{"spiffe_id": "spiffe://spire.test/web", "parent_id": "spiffe://spire.test/spire/server", "selectors": "unix:uid:1000"}},
		{"spire.agent_ban", M{"id": "spiffe://spire.test/spire/agent/x"}},
		{"spire.agent_delete", M{"id": "spiffe://spire.test/spire/agent/x"}},
		{"spire.join_token", M{"agent_id": "spiffe://spire.test/node/a"}},
		{"spire.mint", M{"spiffe_id": "spiffe://spire.test/web"}},
	} {
		if _, _, _, err := prepareGuarded(findOp(tc.op), merge(M{"profile": "p"}, tc.args), false); err != nil {
			t.Errorf("%s %v: %v", tc.op, tc.args, err)
		}
	}
	for _, v := range []string{"gopher://evil.example/x", "SPIFFE://spire.test/web", " spiffe://spire.test/web", "spiffex://spire.test/web"} {
		if _, _, _, err := prepareGuarded(findOp("spire.entries"), M{"profile": "p", "spiffe_id": v}, false); err == nil {
			t.Errorf("%q passed the guard", v)
		}
	}
}
