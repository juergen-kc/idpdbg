package main

import (
	"bufio"
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Nested embedded CBOR (tag 24) is decoded only to a bounded depth, so a
// small input cannot make memory grow with the square of its size.
func TestMdocTag24NestingBounded(t *testing.T) {
	b := []byte{0x01}
	for i := 0; i < 3000; i++ {
		hdr := []byte{0xd8, 0x18, 0x59, byte(len(b) >> 8), byte(len(b))} // tag 24, bstr with 2-byte length
		if len(b) > 0xffff {
			hdr = []byte{0xd8, 0x18, 0x5a, byte(len(b) >> 24), byte(len(b) >> 16), byte(len(b) >> 8), byte(len(b))}
		}
		b = append(hdr, b...)
	}
	v, _, err := cborDecodeTagged(b)
	if err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	if _, ok := mdocJSON(v).(string); !ok {
		t.Error("deep nesting was decoded to the bottom")
	}
	runtime.ReadMemStats(&after)
	if d, n := time.Since(start), after.TotalAlloc-before.TotalAlloc; d > 2*time.Second || n > 32<<20 {
		t.Errorf("took %v and %d MiB for a %d-byte input", d, n>>20, len(b))
	}
}

// An x5c certificate only counts for metadata trust when its key signed
// this registration.
func TestAttestationCertNeedsSignature(t *testing.T) {
	_, cert, _, _ := selfSigned(t)
	ad := &authData{CredKey: cert.PublicKey, AAGUID: make([]byte, 16)}
	for _, f := range []string{"packed", "none", "tpm"} {
		var cs Checks
		att := map[any]any{"fmt": f, "attStmt": map[any]any{"alg": int64(-257), "sig": []byte{1, 2, 3}, "x5c": []any{cert.Raw}}}
		if _, signed := verifyAttestation(&cs, att, []byte("auth"), make([]byte, 32), ad); signed {
			t.Errorf("fmt %s: an unverified x5c counted as signing the registration", f)
		}
	}
}

// Only the answer to this run's request ends a loopback listener's wait.
func TestSAMLListenerCorrelation(t *testing.T) {
	r := &builtRequest{ID: "_req1"}
	msg := func(irt string) string {
		return base64.StdEncoding.EncodeToString([]byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r" InResponseTo="` + irt + `"/>`))
	}
	if !samlCorrelated(url.Values{"SAMLResponse": {msg("_req1")}}, r) {
		t.Error("the genuine response was refused")
	}
	if samlCorrelated(url.Values{"SAMLResponse": {msg("_other")}}, r) || samlCorrelated(url.Values{"SAMLResponse": {"bm90IHhtbA=="}}, r) {
		t.Error("a response to another request was accepted")
	}
	// Redirect binding: deflated.
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	w.Write([]byte(`<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="_req1"/>`))
	w.Close()
	if !samlCorrelated(url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(buf.Bytes())}}, r) {
		t.Error("a deflated genuine response was refused")
	}
	r.RelayState = "rs-123"
	if !samlCorrelated(url.Values{"SAMLart": {"AAQ"}, "RelayState": {"rs-123"}}, r) || samlCorrelated(url.Values{"SAMLart": {"AAQ"}, "RelayState": {"x"}}, r) {
		t.Error("RelayState correlation")
	}
}

// A receiver token from the environment is a stored secret: over MCP it is
// not echoed in the result.
func TestSSFTransmitStoredTokenNotEchoed(t *testing.T) {
	t.Setenv("IDPDBG_RECEIVER_TOKEN", "stored-receiver-token")
	res, err := runOp(t.Context(), findOp("ssf.transmit"), M{"port": freePort(t), "wait": 1}, false, nil)
	if res == nil {
		t.Fatalf("ssf.transmit: %v", err)
	}
	if b, _ := json.Marshal(res); strings.Contains(string(b), "stored-receiver-token") {
		t.Errorf("the stored token reached the MCP caller: %s", res["receiver_token"])
	}
	cli, _ := runOp(t.Context(), findOp("ssf.transmit"), M{"port": freePort(t), "wait": 1}, true, nil)
	if cli == nil || cli["receiver_token"] != "stored-receiver-token" {
		t.Errorf("CLI: %v", cli["receiver_token"])
	}
}

// A SAML destination becomes the action of a self-submitting form on
// localhost, so only http(s) URLs are accepted.
func TestSAMLDestinationScheme(t *testing.T) {
	base := M{"sp_entity_id": "https://sp.example", "binding": "post"}
	with := func(u string) M {
		m := M{"sso_url": u}
		for k, v := range base {
			m[k] = v
		}
		return m
	}
	for _, u := range []string{"javascript:alert(1)", "JavaScript:alert(1)", "data:text/html,<script>alert(1)</script>", "vbscript:x", " javascript:alert(1)"} {
		if _, err := tryOp(t, "saml.authn_request", with(u)); err == nil {
			t.Errorf("%q accepted as a SingleSignOnService", u)
		}
	}
	res, err := tryOp(t, "saml.authn_request", with("https://idp.example/sso"))
	if err != nil || !strings.Contains(str(res["post_form_html"]), `action="https://idp.example/sso"`) {
		t.Errorf("https destination: %v %v", err, res["post_form_html"])
	}
	if f := (&builtRequest{Destination: "javascript:alert(1)", Param: "SAMLRequest"}).postForm(); strings.Contains(f, "javascript:") {
		t.Errorf("postForm rendered an unsafe action: %s", f)
	}
}

// Attestation recorded from real devices (testdata/webauthn, from
// go-webauthn's tests) verifies with idpdbg's decoder: a Windows Hello TPM
// with SHA-1, software and TEE Android keys, and Apple.
func TestRealDeviceAttestation(t *testing.T) {
	b, err := os.ReadFile("testdata/webauthn/attestations.json")
	if err != nil {
		t.Fatal(err)
	}
	var vecs []struct{ Name, Format, AttestationObject, ClientDataJSON string }
	if err := json.Unmarshal(b, &vecs); err != nil {
		t.Fatal(err)
	}
	for _, v := range vecs {
		t.Run(v.Name, func(t *testing.T) {
			d := run(t, "webauthn.decode", M{"attestation_object": v.AttestationObject, "client_data_json": v.ClientDataJSON}, nil)
			noFailures(t, d)
			if d["attestation"].(M)["fmt"] != v.Format {
				t.Errorf("fmt %v", d["attestation"].(M)["fmt"])
			}
			want := map[string]string{"tpm": "attestation signature (tpm, AIK over certInfo)", "android-key": "attestation signature (android-key)",
				"apple": "certificate nonce is the hash of authenticatorData and clientDataHash"}[v.Format]
			wantStatus(t, d, want, "pass")
		})
	}
}

// Secrets are scrubbed from traces in every form, everywhere.
func TestRecorderScrubsEverywhere(t *testing.T) {
	const secret = "s3cr<e>t&value"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo", secret)
		// The secret straddles the 64 KiB cut of the recorded body.
		pad := strings.Repeat("x", 64<<10-5)
		b, _ := json.Marshal(M{"pad": pad, "echo": secret})
		w.Write(b)
	}))
	defer srv.Close()
	rec := newRecorder(&tls.Config{})
	rec.addSecret(secret)
	res, err := (&http.Client{Transport: rec}).Get(srv.URL + "/?q=" + url.QueryEscape(secret))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	b, _ := json.Marshal(rec.Items)
	for _, form := range []string{secret, url.QueryEscape(secret), `s3cr<e>t&value`, "s3cr<e"} {
		if strings.Contains(string(b), form) {
			t.Errorf("trace contains %q", form)
		}
	}
	if !secretHeader("DPoP") {
		t.Error("DPoP proofs are not treated as secret headers")
	}
	if got := terminalText("ok\x1b]0;pwned\x07\n\tnext\u009b2J"); got != "ok]0;pwned\n\tnext2J" {
		t.Errorf("terminalText: %q", got)
	}
}

// Over MCP a profile's missing file is not named.
func TestProfilePathNotEchoedOverMCP(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("IDPDBG_CONFIG", dir+"/config.json")
	missing := filepath.ToSlash(filepath.Join(dir, "secret-place", "key.pem"))
	os.WriteFile(configPath(), []byte(`{"profiles":{"p":{"issuer":"https://op.example","client_id":"c","client_auth":"private_key_jwt","client_key":"`+missing+`"}}}`), 0o600)
	_, _, _, err := prepareGuarded(findOp("oidc.client_credentials"), M{"profile": "p"}, false)
	if err == nil || strings.Contains(err.Error(), "secret-place") {
		t.Errorf("MCP error: %v", err)
	}
	if _, _, _, err := prepareGuarded(findOp("oidc.client_credentials"), M{"profile": "p"}, true); err == nil || !strings.Contains(err.Error(), "secret-place") {
		t.Errorf("CLI error should name the file: %v", err)
	}
}

// A large body is returned whole, and only its traced start is scrubbed.
func TestRecorderLargeBody(t *testing.T) {
	big := strings.Repeat("y", 8<<20) + "s3cret-tail"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(big)) }))
	defer srv.Close()
	rec := newRecorder(&tls.Config{})
	rec.addSecret("s3cret-tail")
	res, err := (&http.Client{Transport: rec}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	if len(b) != len(big) {
		t.Fatalf("the caller got %d of %d bytes", len(b), len(big))
	}
	if tr := rec.Items[0].ResponseBody; !strings.HasSuffix(tr, "…[truncated]") || len(tr) > traceBodyLimit+20 {
		t.Errorf("trace body: %d bytes", len(tr))
	}
}

// Redactions before the cut must not pull unscrubbed bytes from past it
// into the trace, and a password element left open at the cut is redacted.
func TestScrubPrefixBoundary(t *testing.T) {
	rec := newRecorder(&tls.Config{})
	long := strings.Repeat("L", 2000)
	rec.addSecret(long, "tail-secret-value")
	// Many long secrets shrink the text; a short one straddles the cut.
	body := strings.Repeat(long, 30)
	body += strings.Repeat("x", traceBodyLimit-len(body)-5) + "tail-secret-value" + strings.Repeat("z", 1000)
	got := rec.scrubPrefix([]byte(body), traceBodyLimit)
	if strings.Contains(got, "tail") || strings.Contains(got, "LLL") || strings.Contains(got, "z") {
		t.Errorf("leaked across the cut: ...%q", got[max(0, len(got)-40):])
	}
	open := strings.Repeat("a", traceBodyLimit-20) + "<wsse:Password>hunter2hunter2" + strings.Repeat("p", 200<<10)
	if got := rec.scrubPrefix([]byte(open), traceBodyLimit); strings.Contains(got, "hunter") || !strings.HasSuffix(got, "<redacted>") {
		t.Errorf("open Password element: ...%q", got[max(0, len(got)-40):])
	}
	short := "id=1&pw=tail-secret-value"
	if got := rec.scrubPrefix([]byte(short), traceBodyLimit); got != "id=1&pw=<redacted>" {
		t.Errorf("short body: %q", got)
	}
}

func TestLoopbackHostOnly(t *testing.T) {
	for h, want := range map[string]bool{
		"localhost:8080": true, "LOCALHOST.:8080": true, "app.localhost:1": true, "127.0.0.1:9": true, "[::1]:9": true, "127.0.0.2": true,
		"evil.example:8080": false, "localhost.evil.example": false, "10.0.0.1:80": false, "": false,
	} {
		if got := loopbackHost(h); got != want {
			t.Errorf("loopbackHost(%q) = %v", h, got)
		}
	}
	h := loopbackHostOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://rebound.example:8080/callback", nil)
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusMisdirectedRequest {
		t.Errorf("rebinding Host answered: %d", rr.Code)
	}
}

func TestOriginOfSerializes(t *testing.T) {
	for in, want := range map[string]string{
		"HTTPS://Example.COM:443/path": "https://example.com",
		"http://localhost:80":          "http://localhost",
		"https://example.com:8443/x":   "https://example.com:8443",
		"https://[::1]:443/":           "https://[::1]",
	} {
		if got, err := originOf(in); err != nil || got != want {
			t.Errorf("originOf(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestSSFPushAllowedLoopbackOnly(t *testing.T) {
	tr := &ssfTransmitter{c: &Ctx{}}
	for u, want := range map[string]bool{
		"http://receiver.localhost:9000/push": false, "http://LOCALHOST./push": true, "http://127.0.0.1/x": true, "http://[::1]/x": true,
		"https://receiver.example/push": false, "http://localhost.example/push": false,
	} {
		p, _ := url.Parse(u)
		if got := tr.pushAllowed(p); got != want {
			t.Errorf("pushAllowed(%s) = %v", u, got)
		}
	}
}

func TestJOSEKeyBinding(t *testing.T) {
	// ES256 with a P-384 key: the curve must match the alg.
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	d := sha256.Sum256([]byte("a.b"))
	r, s, _ := ecdsa.Sign(rand.Reader, k384, d[:])
	sig := append(r.FillBytes(make([]byte, 48)), s.FillBytes(make([]byte, 48))...)
	if err := verifySig("ES256", &k384.PublicKey, "a.b", sig); err == nil || !strings.Contains(err.Error(), "P-256") {
		t.Errorf("ES256 with P-384: %v", err)
	}

	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwk := func(extra M) M {
		k := M{"kty": "RSA", "kid": "k1", "n": b64url(key.N.Bytes()), "e": b64url(big.NewInt(int64(key.E)).Bytes())}
		for n, v := range extra {
			k[n] = v
		}
		return k
	}
	tok := signRS256(t, key, "k1", M{"sub": "x"})
	p, _ := parseJWT(tok)
	if _, err := verifyWithJWKS(p, []M{jwk(nil)}); err != nil {
		t.Fatalf("plain key: %v", err)
	}
	for _, extra := range []M{{"use": "enc"}, {"alg": "PS256"}, {"key_ops": []any{"encrypt"}}} {
		if _, err := verifyWithJWKS(p, []M{jwk(extra)}); err == nil {
			t.Errorf("key with %v verified a signature", extra)
		}
	}
	if _, err := verifyWithJWKS(p, []M{jwk(M{"use": "sig", "alg": "RS256", "key_ops": []any{"verify"}})}); err != nil {
		t.Errorf("signing key with matching metadata: %v", err)
	}

	// crit names an extension nobody processes: rejected.
	h, _ := json.Marshal(M{"alg": "RS256", "kid": "k1", "crit": []string{"exp-ext"}, "exp-ext": 1})
	input := b64url(h) + "." + b64url([]byte(`{"sub":"x"}`))
	hd := sha256.Sum256([]byte(input))
	csig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hd[:])
	cp, _ := parseJWT(input + "." + b64url(csig))
	if _, err := verifyWithJWKS(cp, []M{jwk(nil)}); err == nil || !strings.Contains(err.Error(), "crit") {
		t.Errorf("crit header: %v", err)
	}
	res := run(t, "jwt.verify", M{"token": input + "." + b64url(csig), "pem": publicKeyPEM(&key.PublicKey)}, nil)
	wantStatus(t, res, "signature", "fail")
}

func TestJOSERemoteKeySources(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	// A JWKS that publishes only an HMAC key never verifies anything.
	octSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"keys":[{"kty":"oct","kid":"h","k":"` + b64url([]byte("published")) + `"}]}`))
	}))
	defer octSrv.Close()
	hs := run(t, "jwt.sign", M{"claims": map[string]any{"sub": "x"}, "secret": "published", "kid": "h"}, nil)
	if _, err := tryOp(t, "jwt.verify", M{"token": hs["token"], "jwks_uri": octSrv.URL}); err == nil || !strings.Contains(err.Error(), "oct") {
		t.Errorf("published oct key: %v", err)
	}

	// Metadata naming another issuer supplies no keys.
	var self string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(M{"issuer": "https://elsewhere.example", "jwks_uri": self + "/jwks"})
	}))
	defer other.Close()
	self = other.URL
	if _, err := tryOp(t, "jwt.verify", M{"token": signRS256(t, key, "k1", M{"iss": other.URL}), "issuer": other.URL}); err == nil || !strings.Contains(err.Error(), "names issuer") {
		t.Errorf("issuer mismatch: %v", err)
	}

	// Keys looked up from the token's own iss are a fail, not a warn.
	op := mockOP(t, key)
	defer op.Close()
	res := run(t, "jwt.verify", M{"token": signRS256(t, key, "k1", M{"iss": op.URL, "exp": time.Now().Add(time.Hour).Unix()}), "allow_private_urls": true}, nil)
	wantStatus(t, res, "key source", "fail")
}

// gokrb5's exchanges go through a relay that refuses a KDC reply above
// 1 MiB instead of allocating whatever length the KDC announces.
func TestKDCRelayCapsReply(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			readKRBFrame(c)
			c.Write([]byte{0xff, 0xff, 0xff, 0xf0, 1, 2, 3}) // announces ~4 GiB
			time.Sleep(100 * time.Millisecond)
			c.Close()
		}
	}()
	addr, err := kdcRelay(t.Context(), l.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte{0, 0, 0, 2, 0x6a, 0x00})
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if b, _ := io.ReadAll(c); len(b) != 0 {
		t.Errorf("relayed an oversized reply: %d bytes", len(b))
	}
}

func TestPACBounds(t *testing.T) {
	huge := []byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0} // 4 G buffers in 8 bytes
	if _, err := tryOp(t, "krb.pac", M{"pac": hex.EncodeToString(huge)}); err == nil || !strings.Contains(err.Error(), "buffers") {
		t.Errorf("cBuffers bomb: %v", err)
	}
	out := make([]byte, 24)
	out[0] = 1
	binary.LittleEndian.PutUint32(out[12:], 1<<30) // one buffer of 1 GiB
	binary.LittleEndian.PutUint64(out[16:], 24)
	if err := pacBoundsOK(out); err == nil {
		t.Error("a buffer outside the PAC passed")
	}
}

func TestTLVDepthCapped(t *testing.T) {
	b := []byte{0x01, 0x00} // innermost primitive
	for i := 0; i < 5000; i++ {
		b = append([]byte{0x30, 0x82, byte(len(b) >> 8), byte(len(b))}, b...)
		if len(b) > 0xfff0 {
			break
		}
	}
	ts, err := parseTLV(b)
	if err != nil {
		t.Fatal(err)
	}
	depth := 0
	for k := ts; len(k) > 0; k = k[0].Kids {
		depth++
	}
	if depth > tlvMaxDepth+1 {
		t.Errorf("parsed %d levels", depth)
	}
	if findTLV(ts, 0x01) != nil {
		t.Error("found a tag below the depth cap")
	}
}

func TestMCPLineCap(t *testing.T) {
	in := strings.Repeat("x", 300) + "\n" + `{"ok":1}` + "\n"
	rd := bufio.NewReaderSize(strings.NewReader(in), 16)
	if _, tooLong, err := readLineCapped(rd, 100); !tooLong || err != nil {
		t.Errorf("long line: tooLong=%v err=%v", tooLong, err)
	}
	if line, tooLong, err := readLineCapped(rd, 100); tooLong || err != nil || string(line) != `{"ok":1}`+"\n" {
		t.Errorf("next line: %q %v %v", line, tooLong, err)
	}
}
