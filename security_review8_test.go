package main

// Regression tests for the eighth security review. Loopback fixtures and
// dummy secrets only.

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Directory credential attributes found in the eighth review are recognised
// by name, password history values with a timestamp prefix are recognised as
// hashes, and strings that embed credentials= are withheld.
func TestSR8ReadCredKeys(t *testing.T) {
	for _, k := range []string{"msKds-RootKeyData", "ipatokenOTPkey", "ipatokenRadiusSecret", "radiusClientSecret",
		"passwordHistory", "krbPwdHistory", "nsDS5ReplicaCredentials", "nsDS5ReplicaBootstrapCredentials",
		"olcSyncrepl", "olcDbIDAssertBind", "olcDbACLPasswd", "msDS-ExecuteScriptPassword",
		"olcDbACLBind", "olcDbIDAssertPasswd", "nsMultiplexorCredentials"} {
		if !credKey(k) {
			t.Errorf("credKey(%q) = false", k)
		}
	}
	for _, v := range []string{"20260101000000Z{SSHA}c2FsdGVkaGFzaA==", "20260101000000.5Z$6$saltsalt$SR8dummycrypthash",
		`rid=001 provider=ldap://p.example bindmethod=simple binddn="cn=r" credentials=SR8-DUMMY-REPL`,
		"{AES}c3I4ZHVtbXk=", "{DES}c3I4ZHVtbXk="} {
		if !hashedPassword(v) {
			t.Errorf("hashedPassword(%q) = false", v)
		}
	}
	for _, v := range []string{"20260101000000Z", "20260101000000Z plain", "credentials", "no credentials here"} {
		if hashedPassword(v) {
			t.Errorf("hashedPassword(%q) = true", v)
		}
	}

	// Through ldap.search with the stored bind.
	t.Setenv("HOME", t.TempDir())
	const kds, otp, hist, repl = "SR8-DUMMY-KDS-ROOT-KEY", "SR8-DUMMY-OTP-SEED", "20260101000000Z{SSHA}SR8dummyhistory", "SR8-DUMMY-REPL-CRED"
	d := newMockDirectory(t)
	d.put("cn=k1,dc=example,dc=com", map[string][]string{"objectClass": {"msKds-ProvRootKey"}, "cn": {"k1"},
		"msKds-RootKeyData": {kds}, "ipatokenOTPkey": {otp}, "description": {hist},
		"info": {"rid=001 provider=ldap://p.example credentials=" + repl}})
	t.Setenv("IDPDBG_LDAP_PASSWORD", "adminpw")
	t.Setenv("IDPDBG_ALLOWED_HOSTS", d.addr)
	args := M{"url": d.addr, "bind_dn": "cn=admin,dc=example,dc=com", "base_dn": "dc=example,dc=com"}
	search := func(filter string) (M, error) {
		a := M{}
		for k, v := range args {
			a[k] = v
		}
		a["filter"] = filter
		return runOp(context.Background(), findOp("ldap.search"), a, false, nil)
	}
	res, err := search("(cn=k1)")
	if err != nil {
		t.Fatal(err)
	}
	s := sr3JSON(res)
	for _, v := range []string{kds, otp, "SR8dummyhistory", repl} {
		if strings.Contains(s, v) {
			t.Errorf("%s returned over MCP: %s", v, s)
		}
	}
	if _, err := search("(msKds-RootKeyData=SR8*)"); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("a filter on msKds-RootKeyData with the stored bind: %v", err)
	}
	// Values withheld only by their shape cannot be tested by value either,
	// whether or not the guess is right.
	for _, f := range []string{"(info=*credentials=SR8*)", "(info=*credentials=zz*)", "(|(cn=k1)(info=*credentials=S*))",
		"(!(description>=2026))", "(description=20260101000000Z{SSHA}SR8*)"} {
		if _, err := search(f); err == nil || !strings.Contains(err.Error(), "look like credentials") {
			t.Errorf("filter %s with the stored bind: %v", f, err)
		}
	}
	// Other filters still work, presence tests included.
	for _, f := range []string{"(cn=k1*)", "(&(cn=k1)(info=*))"} {
		if res, err := search(f); err != nil || fmt.Sprint(res["count"]) != "1" {
			t.Errorf("filter %s: %v %v", f, err, res["count"])
		}
	}
	compare := func(attr string) error {
		a := M{"dn": "cn=k1,dc=example,dc=com", "attribute": attr, "value": "x"}
		for _, k := range []string{"url", "bind_dn"} {
			a[k] = args[k]
		}
		_, err := runOp(context.Background(), findOp("ldap.compare"), a, false, nil)
		return err
	}
	if err := compare("info"); err == nil || !strings.Contains(err.Error(), "look like credentials") {
		t.Errorf("compare on info with the stored bind: %v", err)
	}
	if err := compare("cn"); err != nil {
		t.Errorf("compare on cn: %v", err)
	}
	// An ordering filter on an attribute is checked by reading its values,
	// not by a server-side substring match: a mixed-case credentials= is
	// found, and too many entries to check is a refusal.
	d.put("cn=k2,dc=example,dc=com", map[string][]string{"objectClass": {"device"}, "cn": {"k2"},
		"seeAlso": {"bindmethod=simple Credentials=SR8-DUMMY-MIXED"}})
	if _, err := search("(seeAlso>=b)"); err == nil || !strings.Contains(err.Error(), "look like credentials") {
		t.Errorf("ordering filter on seeAlso: %v", err)
	}
	old := credProbeLimit
	credProbeLimit = 1
	defer func() { credProbeLimit = old }()
	if _, err := search("(cn>=k)"); err == nil || !strings.Contains(err.Error(), "too many to check") {
		t.Errorf("filter past the probe limit: %v", err)
	}
	if res, err := search("(objectClass>=a)"); err != nil || res == nil {
		t.Errorf("a structured attribute is not read: %v", err)
	}
}

// spiffe.bundle refuses a JSON bundle over maxJSONBody, and a bundle with
// more keys than idpdbg checks, before decoding it.
func TestSR8SPIFFEBundleBounded(t *testing.T) {
	old := maxJSONBody
	maxJSONBody = 64 << 10
	defer func() { maxJSONBody = old }()
	keys := func(n int) string { return `{"keys":[` + strings.TrimSuffix(strings.Repeat(`{},`, n), ",") + `]}` }
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(body)) }))
	defer srv.Close()
	for _, tc := range []struct {
		name, body, want string
	}{
		{"over maxJSONBody", keys(40000), "MiB"},
		{"too many keys", keys(maxBundleKeys + 1), "keys"},
		{"duplicate keys member", strings.TrimSuffix(keys(maxBundleKeys+1), "}") + `,"keys":[]}`, "keys"},
		{"case variant keys member", strings.TrimSuffix(keys(maxBundleKeys+1), "}") + `,"KEYS":[]}`, "keys"},
	} {
		body = tc.body
		res := run(t, "spiffe.bundle", M{"trust_domain": "example.org", "endpoint": srv.URL}, nil)
		if res["bundle"] != nil {
			t.Errorf("%s (%d bytes): bundle decoded", tc.name, len(tc.body))
		}
		wantStatus(t, res, "bundle parses", "fail")
		if s := sr3JSON(res); !strings.Contains(s, tc.want) {
			t.Errorf("%s: %s", tc.name, s)
		}
		if _, err := parseSPIFFEBundle(spiffeid.RequireTrustDomainFromString("example.org"), tc.body); err == nil {
			t.Errorf("%s: parseSPIFFEBundle accepted it", tc.name)
		}
	}
}

// A JSON token response that does not decode (a leading UTF-8 BOM, or a
// truncated body) does not carry a token minted with a stored secret to an
// MCP caller: a BOM is stripped before decoding, and JSON that still does
// not decode is withheld.
func TestSR8UndecodedJSONWithheld(t *testing.T) {
	const minted = "SR8-DUMMY-MINTED-ACCESS-TOKEN"
	var body, ctype string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ctype)
		w.Write([]byte(body))
	}))
	defer srv.Close()
	reviewProfile(t, M{"token_endpoint": srv.URL + "/token", "client_id": "c", "client_secret": "SR8-DUMMY-STORED-SECRET"})
	for _, b := range []string{"\xef\xbb\xbf" + `{"access_token":"` + minted + `","token_type":"Bearer","expires_in":60}`,
		`{"access_token":"` + minted + `","token_type":"Bearer"`, "access_token=" + minted + "&token_type=bearer"} {
		body, ctype = b, "application/json"
		if strings.HasPrefix(b, "access_token=") {
			ctype = "application/x-www-form-urlencoded"
		}
		res, err := runOp(context.Background(), findOp("oidc.client_credentials"), M{"profile": "p"}, false, nil)
		if s := sr3JSON(res); err != nil || strings.Contains(s, minted) || strings.Contains(s, "SR8-DUMMY-STORED-SECRET") {
			t.Errorf("body %q over MCP: err=%v, result %s", b[:12], err, s)
		}
	}
	// Over the CLI the operator still sees the body.
	body, ctype = `{"access_token":"`+minted+`"`, "application/json"
	res, _ := runOp(context.Background(), findOp("oidc.client_credentials"), M{"profile": "p"}, true, nil)
	if !strings.Contains(sr3JSON(res), minted) {
		t.Errorf("CLI result lost the body: %s", sr3JSON(res))
	}
}

// oidc.register_manage does not read with a stored registration token over
// MCP: a server that rotates the token on every response would leave the
// operator with a dead token after one read, the replacement withheld.
func TestSR8StoredRegistrationRead(t *testing.T) {
	const rat = "SR8-DUMMY-RAT-0"
	var mu sync.Mutex
	current, reads := rat, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+current {
			w.WriteHeader(401)
			return
		}
		if r.Method == "DELETE" {
			w.WriteHeader(204)
			return
		}
		reads++
		current = fmt.Sprintf("SR8-DUMMY-RAT-%d", reads)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"client_id":"c","registration_access_token":%q}`, current)
	}))
	defer srv.Close()
	reviewProfile(t, M{"registration_client_uri": srv.URL + "/reg/c", "registration_access_token": rat})
	_, err := runOp(context.Background(), findOp("oidc.register_manage"), M{"profile": "p"}, false, nil)
	if err == nil || !strings.Contains(err.Error(), "stored registration_access_token") {
		t.Errorf("read with a stored token over MCP: %v", err)
	}
	if reads != 0 {
		t.Errorf("the server saw %d read(s)", reads)
	}
	// The operator's stored token still works from the CLI.
	res, err := runOp(context.Background(), findOp("oidc.register_manage"), M{"profile": "p", "action": "delete"}, true, nil)
	if err != nil || fmt.Sprint(res["status"]) != "204" {
		t.Errorf("CLI delete with the stored token: %v %v", err, res["status"])
	}
}

// A slow request body from a local process does not hold saml.idp_logout's
// handler lock: the call still ends when it is cancelled, and its port is
// freed.
func TestSR8IdPLogoutSlowBody(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	_, _, certPEM, _ := selfSigned(t)
	port := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan time.Time, 1)
	go func() {
		runOp(ctx, findOp("saml.idp_logout"), M{"idp_cert": certPEM, "slo_port": port, "wait": 20}, false, nil)
		done <- time.Now()
	}()
	var conn net.Conn
	for i := 0; i < 50; i++ {
		var err error
		if conn, err = net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if conn == nil {
		t.Fatal("the listener did not come up")
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /saml/slo HTTP/1.1\r\nHost: localhost:%d\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100000\r\n\r\nSAMLRequest=", port)
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	cancel()
	select {
	case end := <-done:
		if d := end.Sub(start); d > 5*time.Second {
			t.Errorf("the call took %s to end after cancellation", d)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("the call did not end after cancellation while a slow body was pending")
	}
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Errorf("the port is still bound: %v", err)
	} else {
		l.Close()
	}
}

// XACML selectors are charged for every etree token they walk, so Content
// padded with comments or attributes cannot escape the work budget.
func TestSR8XACMLSelectorTokensCharged(t *testing.T) {
	var attrs strings.Builder
	for i := 0; i < 200000; i++ {
		fmt.Fprintf(&attrs, ` z%d="1"`, i)
	}
	for name, tc := range map[string]struct{ content, path string }{
		"comments, child step": {`<a xmlns="">` + strings.Repeat("<!--c-->", 200000) + `<y>v</y></a>`, "a/y"},
		"comments, text step":  {`<a xmlns="">` + strings.Repeat("<!--c-->", 200000) + `v</a>`, "a/text()"},
		"attributes":           {`<a xmlns=""` + attrs.String() + `>v</a>`, "a/@zz"},
	} {
		rules := strings.Repeat(`<Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="`+sr7Fn+`string-is-in"><AttributeValue DataType="`+xsString+`">q</AttributeValue>`+
			sr7Selector(tc.path)+`</Apply></Condition></Rule>`, 200)
		start := time.Now()
		r := run(t, "xacml.evaluate", M{"policy": sr7Policy(rules), "request": sr7Request(tc.content)}, nil)
		if !strings.Contains(sr3JSON(r), "units of work") {
			t.Errorf("%s: 200 selectors over 200000 tokens: %v %v in %s", name, r["decision"], r["status"], time.Since(start))
		}
	}
}

// A PAC whose buffer entries overlap (sizes adding up to more than the PAC)
// is refused before any buffer is decoded, and krb.pac takes a PAC no
// larger than one from a KDC.
func TestSR8PACOverlapAndSize(t *testing.T) {
	const k, size = 8, 64
	off := 8 + 16*k
	b := make([]byte, off+size)
	binary.LittleEndian.PutUint32(b, k)
	for i := 0; i < k; i++ {
		e := b[8+16*i:]
		binary.LittleEndian.PutUint32(e, 1)
		binary.LittleEndian.PutUint32(e[4:], size)
		binary.LittleEndian.PutUint64(e[8:], uint64(off))
	}
	if err := pacBoundsOK(b); err == nil || !strings.Contains(err.Error(), "overlap") {
		t.Errorf("%d entries over one %d-byte buffer: %v", k, size, err)
	}
	binary.LittleEndian.PutUint32(b, 1) // one entry: fine
	if err := pacBoundsOK(b); err != nil {
		t.Errorf("one entry: %v", err)
	}
	_, err := runOp(context.Background(), findOp("krb.pac"), M{"pac": hex.EncodeToString(make([]byte, krbReplyLimit+1))}, false, nil)
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("a PAC of %d bytes: %v", krbReplyLimit+1, err)
	}
}

// Resolving an element's namespace scans the attributes of all its
// ancestors, so a selector over many children of an element with many
// attributes is charged for those scans and stops at the work budget.
func TestSR8XACMLNamespaceLookupsCharged(t *testing.T) {
	var attrs strings.Builder
	for i := 0; i < 200000; i++ {
		fmt.Fprintf(&attrs, ` z%d="1"`, i)
	}
	content := `<a` + attrs.String() + ` xmlns="">` + strings.Repeat("<y>v</y>", 2000) + `</a>`
	rules := strings.Repeat(`<Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="`+sr7Fn+`string-is-in"><AttributeValue DataType="`+xsString+`">q</AttributeValue>`+
		sr7Selector("a/y")+`</Apply></Condition></Rule>`, 3)
	start := time.Now()
	r := run(t, "xacml.evaluate", M{"policy": sr7Policy(rules), "request": sr7Request(content)}, nil)
	if d := time.Since(start); !strings.Contains(sr3JSON(r), "units of work") || d > 5*time.Second {
		t.Errorf("3 selectors over 2000 children of a 200000-attribute element: %v %v in %s", r["decision"], r["status"], d)
	}
}

// Every excerpt of an undecoded body (check details, SCIM errors, SSF
// stream lists, WebAuthn errors) is withheld by the same rule as payload().
func TestSR8ExcerptWithheld(t *testing.T) {
	h := func(ct string) http.Header { return http.Header{"Content-Type": {ct}} }
	for _, tc := range []struct {
		name     string
		r        httpResult
		withheld bool
	}{
		{"truncated JSON error", httpResult{Status: 400, Header: h("application/scim+json"), Body: []byte(`{"detail":"SR8-SECRET`), guarded: true}, true},
		{"2xx text", httpResult{Status: 200, Header: h("text/plain"), Body: []byte("SR8-SECRET"), guarded: true}, true},
		{"error naming a token field", httpResult{Status: 502, Header: h("text/html"), Body: []byte("upstream said refresh_token=SR8-SECRET"), guarded: true}, true},
		{"plain error page", httpResult{Status: 404, Header: h("text/html"), Body: []byte("<h1>Not Found</h1>"), guarded: true}, false},
		{"CLI", httpResult{Status: 200, Header: h("text/plain"), Body: []byte("SR8-SECRET")}, false},
	} {
		got := tc.r.excerptN(300)
		if w := strings.HasPrefix(got, "[withheld"); w != tc.withheld {
			t.Errorf("%s: %q", tc.name, got)
		}
		if got2 := scimError(&tc.r); strings.HasPrefix(got2, "[withheld") != tc.withheld {
			t.Errorf("%s: scimError %q", tc.name, got2)
		}
	}
}
