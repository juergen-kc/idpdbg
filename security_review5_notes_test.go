package main

// Regression tests for the minor notes of the fifth security review.
// Loopback fixtures and dummy secrets only.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/beevik/etree"
)

// The timeout parameter is bounded: 0 (no HTTP timeout at all) and very
// large values are refused, and the MCP schema says so.
func TestTimeoutBounded(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir()+"/config.json")
	op := findOp("tools.hash")
	for _, v := range []any{0, -1, 601, "100000", float64(1e9)} {
		if _, err := runOp(t.Context(), op, M{"input": "x", "timeout": v}, false, nil); err == nil || !strings.Contains(err.Error(), "between 1 and 600") {
			t.Errorf("timeout %v: got %v, want a range error", v, err)
		}
	}
	for _, v := range []any{1, 30, "600"} {
		if _, err := runOp(t.Context(), op, M{"input": "x", "timeout": v}, false, nil); err != nil {
			t.Errorf("timeout %v: %v", v, err)
		}
	}
	prop := toolSchema(op)["properties"].(M)["timeout"].(M)
	if prop["minimum"] != 1 || prop["maximum"] != maxTimeout {
		t.Errorf("schema: %v", prop)
	}
}

// Only the token's own subject confirmation counts: a holder-of-key one
// inside an Advice assertion does not make a bearer token holder-of-key.
func TestHolderOfKeyOwnSubjectOnly(t *testing.T) {
	parse := func(s string) *etree.Element {
		doc := etree.NewDocument()
		if err := doc.ReadFromString(s); err != nil {
			t.Fatal(err)
		}
		return doc.Root()
	}
	const hok2, bearer2 = "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key", "urn:oasis:names:tc:SAML:2.0:cm:bearer"
	nested := parse(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <saml:Subject><saml:SubjectConfirmation Method="` + bearer2 + `"/></saml:Subject>
  <saml:Advice><saml:Assertion><saml:Subject><saml:SubjectConfirmation Method="` + hok2 + `">
    <saml:SubjectConfirmationData><ds:KeyInfo><ds:KeyName>other</ds:KeyName></ds:KeyInfo></saml:SubjectConfirmationData>
  </saml:SubjectConfirmation></saml:Subject></saml:Assertion></saml:Advice>
</saml:Assertion>`)
	if m, ki := holderOfKey(nested); len(m) != 1 || m[0] != bearer2 || ki != nil {
		t.Errorf("nested Advice confirmation counted: methods=%v keyInfo=%v", m, ki)
	}

	own := parse(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <saml:Subject><saml:SubjectConfirmation Method="` + hok2 + `">
    <saml:SubjectConfirmationData><ds:KeyInfo><ds:KeyName>mine</ds:KeyName></ds:KeyInfo></saml:SubjectConfirmationData>
  </saml:SubjectConfirmation></saml:Subject>
</saml:Assertion>`)
	if m, ki := holderOfKey(own); len(m) != 1 || m[0] != hok2 || ki == nil || text(kid(ki, "KeyName")) != "mine" {
		t.Errorf("SAML 2.0 subject confirmation: methods=%v keyInfo=%v", m, ki)
	}

	saml11 := parse(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:1.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <saml:AuthenticationStatement><saml:Subject><saml:SubjectConfirmation>
    <saml:ConfirmationMethod>urn:oasis:names:tc:SAML:1.0:cm:holder-of-key</saml:ConfirmationMethod>
    <ds:KeyInfo><ds:KeyName>mine</ds:KeyName></ds:KeyInfo>
  </saml:SubjectConfirmation></saml:Subject></saml:AuthenticationStatement>
</saml:Assertion>`)
	if m, ki := holderOfKey(saml11); len(m) != 1 || !strings.HasSuffix(m[0], ":cm:holder-of-key") || ki == nil {
		t.Errorf("SAML 1.1 statement subject confirmation: methods=%v keyInfo=%v", m, ki)
	}
}

// An MS-CHAP2-Success whose Ident is not the MS-CHAP2-Response's is
// flagged, while S= still decides mutual authentication.
func TestMSCHAP2SuccessIdent(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir()+"/config.json")
	const secret = "dummy-secret-n5"
	srv := func(flip byte) string {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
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
				r := req.vendor(vendorMicrosoft, msCHAP2Response)
				authCh := req.vendor(vendorMicrosoft, msCHAPChallenge)
				if len(r) != 50 {
					continue
				}
				_, ar := msCHAPv2(string(req.get(attrUserName)), "wonderland", authCh, r[2:18])
				resp := &radPacket{Code: radAccessAccept, ID: req.ID, Auth: req.Auth, Attrs: []radAttr{
					{Type: attrMessageAuthenticator, Value: make([]byte, 16)},
					{Type: msCHAP2Success, Vendor: vendorMicrosoft, Value: append([]byte{r[0] ^ flip}, ar...)}}}
				out, _ := resp.encode()
				setMessageAuthenticator(out, []byte(secret), req.Auth[:])
				copy(out[4:20], responseAuthenticator(out, req.Auth[:], []byte(secret)))
				pc.WriteTo(out, from)
			}
		}()
		return "radius://" + pc.LocalAddr().String()
	}
	args := func(server string) M {
		return M{"server": server, "shared_secret": secret, "username": "alice", "password": "wonderland", "method": "mschapv2", "timeout": 2, "retries": 0}
	}
	good := run(t, "radius.access", args(srv(0)), nil)
	wantStatus(t, good, "MS-CHAPv2 authenticator response", "pass")
	wantStatus(t, good, "MS-CHAP2-Success identifier", "pass")

	bad := run(t, "radius.access", args(srv(0xff)), nil)
	wantStatus(t, bad, "MS-CHAPv2 authenticator response", "pass")
	wantStatus(t, bad, "MS-CHAP2-Success identifier", "warn")
}

// The SD-JWT binding summary needs sd_hash too: a KB-JWT that signs over
// other disclosures does not bind this presentation, even with the right
// aud and nonce.
func TestDCResponseBindingNeedsSDHash(t *testing.T) {
	is := newMockIssuer(t)
	pid := run(t, "vci.issue", M{"offer": is.offer(), "tx_code": "1234", "allow_private_urls": true}, nil)
	cred := pid["credentials"].([]string)[0]
	pk, _ := json.Marshal(pid["holder_key"])
	const origin = "https://verifier.example"
	dr := run(t, "vp.dc_request", M{"origin": origin, "response_mode": "dc_api", "vct": "urn:eudi:pid:1", "claims": "given_name"}, nil)
	rb, _ := json.Marshal(dr["dc_request"])
	wallet := run(t, "vp.present", M{"request": string(rb), "origin": origin, "credential": cred, "holder_key": string(pk)}, nil)
	answer, _ := json.Marshal(wallet["dc_api_response"])
	check := M{"response": string(answer), "verifier_state": dr["verifier_state"], "pem": publicKeyPEM(&is.key.PublicKey)}

	res := run(t, "vp.dc_response", check, nil)
	wantStatus(t, res, "credential[0]: bound to this origin and nonce", "pass")

	// Drop the disclosures: issuer JWT and KB-JWT stay as they were.
	var v any
	json.Unmarshal(answer, &v)
	changed := false
	var walk func(x any) any
	walk = func(x any) any {
		switch t := x.(type) {
		case map[string]any:
			for k, e := range t {
				t[k] = walk(e)
			}
		case []any:
			for i, e := range t {
				t[i] = walk(e)
			}
		case string:
			if parts := strings.Split(t, "~"); len(parts) > 2 {
				changed = true
				return parts[0] + "~" + parts[len(parts)-1]
			}
		}
		return x
	}
	v = walk(v)
	if !changed {
		t.Fatalf("no disclosures to drop in %s", answer)
	}
	stripped, _ := json.Marshal(v)
	res = run(t, "vp.dc_response", merge(check, M{"response": string(stripped)}), nil)
	wantStatus(t, res, "credential[0]: KB-JWT sd_hash covers this presentation", "fail")
	wantStatus(t, res, "credential[0]: KB-JWT nonce matches", "pass")
	wantStatus(t, res, "credential[0]: bound to this origin and nonce", "fail")
}

// A response body is held once: doCtx takes the bytes the Recorder read
// instead of reading them into a second copy.
func TestHTTPBodyReadOnce(t *testing.T) {
	const size = 8 << 20
	body := []byte(strings.Repeat("y", size))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer srv.Close()
	c := &Ctx{Context: context.Background(), Args: M{"timeout": 10}, Rec: newRecorder(&tls.Config{})}
	measure := func(f func() int) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		n := f()
		runtime.ReadMemStats(&after)
		if n != size {
			t.Fatalf("got %d of %d bytes", n, size)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	// The baseline: the Recorder's one read of the body, through the same
	// transport. What a single io.ReadAll costs depends on the runtime
	// (the race detector about doubles it), so compare, not a fixed limit.
	once := func() int {
		resp, err := (&http.Client{Transport: c.Rec}).Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		n, _ := io.Copy(io.Discard, resp.Body) // the Recorder's buffer: no copy
		return int(n)
	}
	viaDo := func() int {
		res, err := c.do("GET", srv.URL, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return len(res.Body)
	}
	once() // warm up the connection
	base, got := measure(once), measure(viaDo)
	// A second copy would about double it.
	if got > base*3/2 {
		t.Errorf("one %d MiB response allocated %d MiB through doCtx, %d MiB for the Recorder's read alone: the body is copied twice", size>>20, got>>20, base>>20)
	}
}
