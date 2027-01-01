package main

// Regression tests for the eighth security review. Loopback fixtures and
// dummy secrets only.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Directory credential attributes found in the eighth review are recognised
// by name, password history values with a timestamp prefix are recognised as
// hashes, and strings that embed credentials= are withheld.
func TestSR8ReadCredKeys(t *testing.T) {
	for _, k := range []string{"msKds-RootKeyData", "ipatokenOTPkey", "ipatokenRadiusSecret", "radiusClientSecret",
		"passwordHistory", "krbPwdHistory", "nsDS5ReplicaCredentials", "nsDS5ReplicaBootstrapCredentials",
		"olcSyncrepl", "olcDbIDAssertBind", "olcDbACLPasswd", "msDS-ExecuteScriptPassword"} {
		if !credKey(k) {
			t.Errorf("credKey(%q) = false", k)
		}
	}
	for _, v := range []string{"20260101000000Z{SSHA}c2FsdGVkaGFzaA==", "20260101000000.5Z$6$saltsalt$SR8dummycrypthash",
		`rid=001 provider=ldap://p.example bindmethod=simple binddn="cn=r" credentials=SR8-DUMMY-REPL`} {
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
