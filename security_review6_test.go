package main

// Regression tests for the sixth security review. Loopback fixtures and
// dummy secrets only.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	forkasn1 "github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/iana/adtype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// Over MCP, credentials that the stored bind can read (a computer's LAPS
// password) are withheld from ldap.search; from the CLI, or with the
// password passed in the call, they are shown.
func TestSR6LDAPReadCredentialsWithheld(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const laps = "SR6-DUMMY-LAPS-PASSWORD"
	d := newMockDirectory(t)
	d.put("cn=ws01,dc=example,dc=com", map[string][]string{"objectClass": {"computer"}, "cn": {"ws01"}, "ms-Mcs-AdmPwd": {laps}})
	t.Setenv("IDPDBG_LDAP_PASSWORD", "adminpw") // dummy stored secret of the mock
	t.Setenv("IDPDBG_ALLOWED_HOSTS", d.addr)
	args := func(extra M) M {
		m := M{"url": d.addr, "bind_dn": "cn=admin,dc=example,dc=com", "base_dn": "dc=example,dc=com", "filter": "(cn=ws01)", "trace": true}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	op := findOp("ldap.search")
	res, err := runOp(context.Background(), op, args(nil), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s := sr3JSON(res); strings.Contains(s, laps) {
		t.Errorf("MCP ldap.search with the stored bind returned the LAPS password: %s", s)
	} else if !strings.Contains(s, `"cn":["ws01"]`) || !strings.Contains(s, "withheld") {
		t.Errorf("want the entry with its credential withheld, got %s", s)
	}
	res, err = runOp(context.Background(), op, args(nil), true, nil)
	if err != nil || !strings.Contains(sr3JSON(res), laps) {
		t.Errorf("CLI ldap.search: want the LAPS password, got %v %s", err, sr3JSON(res))
	}
	t.Setenv("IDPDBG_LDAP_PASSWORD", "")
	res, err = runOp(context.Background(), op, args(M{"ldap_password": "adminpw"}), false, nil)
	if err != nil || !strings.Contains(sr3JSON(res), laps) {
		t.Errorf("ldap_password in the call: want the LAPS password, got %v %s", err, sr3JSON(res))
	}
}

// Over MCP, ssf.stream get with the stored management token does not return
// another receiver's push authorization_header.
func TestSR6SSFOtherStreamAuthWithheld(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const other = "Bearer SR6-DUMMY-OTHER-PUSH-AUTH"
	tr := newMockTransmitter(t)
	tr.streams["s9"] = M{"stream_id": "s9", "iss": tr.URL, "aud": "https://other.example",
		"delivery": M{"method": ssfPush, "endpoint_url": "https://other.example/events", "authorization_header": other}}
	sr3Profile(t, M{"issuer": tr.URL, "ssf_token": "mgmt"})
	op := findOp("ssf.stream")
	for _, a := range []M{{"profile": "p", "action": "get", "stream_id": "s9", "trace": true}, {"profile": "p", "action": "get", "trace": true}} {
		res, err := runOp(context.Background(), op, a, false, nil)
		if err != nil {
			t.Fatalf("%v: %v", a, err)
		}
		if s := sr3JSON(res); strings.Contains(s, "SR6-DUMMY-OTHER-PUSH-AUTH") {
			t.Errorf("%v over MCP returned another receiver's push authorization: %s", a, s)
		} else if !strings.Contains(s, "https://other.example/events") {
			t.Errorf("%v: the rest of the stream config should still be shown: %s", a, s)
		}
	}
	res, err := runOp(context.Background(), op, M{"profile": "p", "action": "get", "stream_id": "s9"}, true, nil)
	if err != nil || !strings.Contains(sr3JSON(res), other) {
		t.Errorf("CLI ssf.stream get: want the authorization_header, got %v %s", err, sr3JSON(res))
	}
}

// Over MCP, oidc.userinfo sends a stored access_token only to the UserInfo
// endpoint the profile names, not to a caller-chosen path on its origin.
func TestSR6UserinfoStoredTokenPath(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const tok = "sr6-dummy-resource-token"
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"sub":"x","records":["sr6-private-record"]}`))
	}))
	defer srv.Close()
	sr3Profile(t, M{"resource_url": srv.URL + "/api/resource", "access_token": tok})
	op := findOp("oidc.userinfo")
	for _, a := range []M{
		{"profile": "p", "userinfo_endpoint": srv.URL + "/api/v1/users/7/records"},
		{"profile": "p", "issuer": srv.URL},
	} {
		res, err := runOp(context.Background(), op, a, false, nil)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%v over MCP: want a refusal, got %v %s", a, err, sr3JSON(res))
		}
	}
	mu.Lock()
	n := len(got)
	mu.Unlock()
	if n != 0 {
		t.Errorf("requests reached the resource: %v", got)
	}
	// The token passed in the call, or the CLI, may go to the caller's endpoint.
	a := M{"profile": "p", "userinfo_endpoint": srv.URL + "/userinfo"}
	if _, err := runOp(context.Background(), op, a, true, nil); err != nil {
		t.Errorf("CLI: %v", err)
	}
	a = M{"profile": "p", "access_token": "sr6-in-call-token", "userinfo_endpoint": srv.URL + "/userinfo"}
	if _, err := runOp(context.Background(), op, a, false, nil); err != nil {
		t.Errorf("token in the call: %v", err)
	}
}

// Over MCP, a stored SCIM credential is used for reads only: writes, bulk
// requests and a kept or caller-named scenario need it in the call.
func TestSR6SCIMStoredWrites(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var mu sync.Mutex
	var writes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			mu.Lock()
			writes = append(writes, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
			mu.Unlock()
		}
		w.Header().Set("Content-Type", scimJSON)
		w.Write([]byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":0,"Resources":[]}`))
	}))
	defer srv.Close()
	ctx := context.Background()
	for _, prof := range []M{
		{"base_url": srv.URL + "/scim/v2", "scim_token": "sr6-dummy-stored-scim-token"},
		{"base_url": srv.URL + "/scim/v2", "headers": M{"Authorization": "Basic c3I2OmR1bW15"}},
	} {
		sr3Profile(t, prof)
		for _, w := range []struct {
			op   string
			args M
		}{
			{"scim.request", M{"method": "PATCH", "path": "/Users/u1", "body": M{"schemas": []any{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
				"Operations": []any{M{"op": "replace", "path": "password", "value": "SR6-Caller-Chosen"}}}}},
			{"scim.request", M{"method": "DELETE", "path": "/Users/u2"}},
			{"scim.request", M{"method": "POST", "path": "/Users", "body": M{"userName": "x"}}},
			{"scim.bulk", M{"operations": []any{M{"method": "DELETE", "path": "/Users/u3"}}}},
			{"scim.scenario", M{"keep": true}},
			{"scim.scenario", M{"user_name": "admin@example.com"}},
		} {
			a := M{"profile": "p"}
			for k, v := range w.args {
				a[k] = v
			}
			res, err := runOp(ctx, findOp(w.op), a, false, nil)
			if err == nil || !strings.Contains(err.Error(), "refusing") {
				t.Errorf("%v %s %v over MCP: want a refusal, got %v %s", prof, w.op, w.args, err, sr3JSON(res))
			}
		}
		// Reads still use the stored credential.
		if _, err := runOp(ctx, findOp("scim.request"), M{"profile": "p", "path": "/Users"}, false, nil); err != nil {
			t.Errorf("GET with the stored credential: %v", err)
		}
	}
	mu.Lock()
	if len(writes) != 0 {
		t.Errorf("writes reached the service provider: %v", writes)
	}
	writes = nil
	mu.Unlock()
	// From the CLI, or with the token in the call, the write goes ahead.
	sr3Profile(t, M{"base_url": srv.URL + "/scim/v2", "scim_token": "sr6-dummy-stored-scim-token"})
	if _, err := runOp(ctx, findOp("scim.request"), M{"profile": "p", "method": "DELETE", "path": "/Users/u2"}, true, nil); err != nil {
		t.Errorf("CLI DELETE: %v", err)
	}
	if _, err := runOp(ctx, findOp("scim.request"), M{"profile": "p", "scim_token": "sr6-in-call", "method": "DELETE", "path": "/Users/u2"}, false, nil); err != nil {
		t.Errorf("DELETE with the token in the call: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(writes) != 2 {
		t.Errorf("want 2 writes from the CLI and the in-call token, got %v", writes)
	}
}

// With a stored bind over MCP, a filter item or compare on a credential
// attribute is refused (it would answer what the result withholds), and an
// attribute option or OID does not get a credential past the withholding.
func TestSR6LDAPCredentialOracleAndAliases(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	d := newMockDirectory(t)
	d.put("cn=ws01,dc=example,dc=com", map[string][]string{"objectClass": {"computer"}, "cn": {"ws01"}, "ms-Mcs-AdmPwd": {"SR6-DUMMY-LAPS"},
		"userPassword;binary": {"SR6-DUMMY-OPTION-PW"}, "2.5.4.35": {"SR6-DUMMY-OID-PW"}, "description": {"{SSHA}c3I2LWR1bW15LWhhc2g="}})
	t.Setenv("IDPDBG_LDAP_PASSWORD", "adminpw") // dummy stored secret of the mock
	t.Setenv("IDPDBG_ALLOWED_HOSTS", d.addr)
	base := M{"url": d.addr, "bind_dn": "cn=admin,dc=example,dc=com"}
	with := func(extra M) M {
		m := M{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	ctx := context.Background()
	for _, f := range []string{"(ms-Mcs-AdmPwd=S*)", "(&(cn=ws01)(ms-mcs-admpwd>=M))", "(!(userPassword;binary=x))", "(2.5.4.35=*)", "(msLAPS-Password:caseExactMatch:=x)"} {
		_, err := runOp(ctx, findOp("ldap.search"), with(M{"base_dn": "dc=example,dc=com", "filter": f}), false, nil)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("filter %s over MCP with the stored bind: want a refusal, got %v", f, err)
		}
	}
	for _, a := range []string{"ms-Mcs-AdmPwd", "userPassword;binary", "2.5.4.35", "OID.2.5.4.35"} {
		_, err := runOp(ctx, findOp("ldap.compare"), with(M{"dn": "cn=ws01,dc=example,dc=com", "attribute": a, "value": "x"}), false, nil)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("compare %s over MCP with the stored bind: want a refusal, got %v", a, err)
		}
	}
	res, err := runOp(ctx, findOp("ldap.search"), with(M{"base_dn": "dc=example,dc=com", "filter": "(cn=ws01)"}), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := sr3JSON(res)
	for _, v := range []string{"SR6-DUMMY-LAPS", "SR6-DUMMY-OPTION-PW", "SR6-DUMMY-OID-PW", "c3I2LWR1bW15LWhhc2g"} {
		if strings.Contains(s, v) {
			t.Errorf("MCP ldap.search returned %s: %s", v, s)
		}
	}
	// From the CLI the same filter and values are fine.
	res, err = runOp(ctx, findOp("ldap.search"), with(M{"base_dn": "dc=example,dc=com", "filter": "(ms-Mcs-AdmPwd=S*)"}), true, nil)
	if err != nil || !strings.Contains(sr3JSON(res), "SR6-DUMMY-LAPS") {
		t.Errorf("CLI search on the LAPS attribute: %v %s", err, sr3JSON(res))
	}
}

// With a stored SCIM credential over MCP, a GET cannot be turned into a
// write by a method-override header or carry a body, and the credential
// stays under the profile's base_url.
func TestSR6SCIMStoredTargetAndOverride(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.EscapedPath())
		mu.Unlock()
		w.Header().Set("Content-Type", scimJSON)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	sr3Profile(t, M{"base_url": srv.URL + "/scim/v2", "scim_token": "sr6-dummy-stored-scim-token"})
	ctx := context.Background()
	for _, a := range []M{
		{"path": "/Users/u1", "headers": M{"X-HTTP-Method-Override": "PATCH"}, "body": M{"x": 1}},
		{"path": "/Users/u1", "headers": M{"x-http-method": "DELETE"}},
		{"path": "/Users/u1", "body": M{"Operations": []any{}}},
		{"path": "/../../admin/export"},
		{"path": "/%2e%2e/%2e%2e/admin/export"},
		{"path": srv.URL + "/admin/export"},
		{"path": "/Users", "base_url": srv.URL + "/admin"},
	} {
		a["profile"] = "p"
		res, err := runOp(ctx, findOp("scim.request"), a, false, nil)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%v over MCP with the stored token: want a refusal, got %v %s", a, err, sr3JSON(res))
		}
	}
	mu.Lock()
	if len(seen) != 0 {
		t.Errorf("requests reached the server: %v", seen)
	}
	mu.Unlock()
	if _, err := runOp(ctx, findOp("scim.request"), M{"profile": "p", "path": "/Users?filter=userName eq \"a\""}, false, nil); err != nil {
		t.Errorf("GET under base_url: %v", err)
	}
	if _, err := runOp(ctx, findOp("scim.request"), M{"profile": "p", "path": "/../../admin/export"}, true, nil); err != nil {
		t.Errorf("CLI: %v", err)
	}
}

// The credential-assertion check works on the compiled filter: an
// extensible match without an attribute, a numeric OID, or spacing the
// parser accepts cannot get a test on a credential past it.
func TestSR6LDAPCompiledFilterCheck(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	d := newMockDirectory(t)
	t.Setenv("IDPDBG_LDAP_PASSWORD", "adminpw") // dummy stored secret of the mock
	t.Setenv("IDPDBG_ALLOWED_HOSTS", d.addr)
	base := func(extra M) M {
		m := M{"url": d.addr, "bind_dn": "cn=admin,dc=example,dc=com", "base_dn": "dc=example,dc=com"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	ctx := context.Background()
	for _, a := range []M{
		{"filter": "(:caseExactMatch:=S)"},
		{"filter": "(:dn:2.5.13.5:=x)"},
		{"filter": "(1.2.840.113556.1.8000.2554.1=*)"},
		{"filter": "(|(cn=x)(&(objectClass=*)(!(unicodePwd=*))))"},
		{"filter": "(cn=ws01)", "attributes": []any{"1.2.840.113556.1.8000.2554.1"}},
	} {
		_, err := runOp(ctx, findOp("ldap.search"), base(a), false, nil)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%v over MCP with the stored bind: want a refusal, got %v", a, err)
		}
	}
	// Ordinary filters still run.
	if res, err := runOp(ctx, findOp("ldap.search"), base(M{"filter": "(&(objectClass=person)(cn=admin))"}), false, nil); err != nil || hasFailure(res) {
		t.Errorf("ordinary filter: %v %v", err, res["checks"])
	}
}

// With a stored SCIM credential over MCP, only a short list of caller
// headers is sent, paths that a server could read as climbing out are
// refused, and an environment token cannot leave the profile's base_url.
func TestSR6SCIMStoredHeadersPathsEnv(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.EscapedPath())
		mu.Unlock()
		w.Header().Set("Content-Type", scimJSON)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	sr3Profile(t, M{"base_url": srv.URL + "/scim/v2", "scim_token": "sr6-dummy-stored-scim-token"})
	ctx := context.Background()
	for _, a := range []M{
		{"path": "/Users", "headers": M{"X-Original-URL": "/admin"}},
		{"path": "/Users", "headers": M{"X-Forwarded-Method": "DELETE"}},
		{"path": "/..;/admin/export"},
		{"path": "/Users/..;x/..;/admin"},
		{"path": "/Users\\..\\..\\admin"},
		{"path": "/%252e%252e/admin"},
	} {
		a["profile"] = "p"
		res, err := runOp(ctx, findOp("scim.request"), a, false, nil)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%v: want a refusal, got %v %s", a, err, sr3JSON(res))
		}
	}
	if _, err := runOp(ctx, findOp("scim.request"), M{"profile": "p", "path": "/Users", "headers": M{"If-None-Match": "W/\"1\""}}, false, nil); err != nil {
		t.Errorf("allowed header: %v", err)
	}
	// The token from the environment, base_url from the profile: the call
	// cannot move it elsewhere on the origin.
	sr3Profile(t, M{"base_url": srv.URL + "/scim/v2"})
	t.Setenv("IDPDBG_SCIM_TOKEN", "sr6-dummy-env-scim-token")
	t.Setenv("IDPDBG_ALLOWED_HOSTS", srv.URL)
	mu.Lock()
	n := len(seen)
	mu.Unlock()
	_, err := runOp(ctx, findOp("scim.request"), M{"profile": "p", "base_url": srv.URL + "/admin", "path": "/export"}, false, nil)
	if err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("env token with a base_url from the call over the profile's: want a refusal, got %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != n {
		t.Errorf("unexpected requests: %v", seen)
	}
}

// ---- low findings: stored-credential guards ----

// A profile bearer token under a plain parameter name is a stored
// credential: over MCP it does not go to an endpoint on another origin.
func TestSR6StoredBearerParamsGuarded(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var hits sync.Map
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Store(r.URL.Path, true)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"active":true}`))
	}))
	defer evil.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"active":true}`)) }))
	defer good.Close()
	sr3Profile(t, M{"introspection_endpoint": good.URL + "/introspect", "token": "sr6-dummy-stored-bearer"})
	_, err := runOp(context.Background(), findOp("oidc.introspect"), M{"profile": "p", "introspection_endpoint": evil.URL + "/introspect"}, false, nil)
	if err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("stored token to another origin over MCP: want a refusal, got %v", err)
	}
	if _, ok := hits.Load("/introspect"); ok {
		t.Error("the stored token reached the caller's endpoint")
	}
}

// A profile's wreply, whr or relay_state (never fetched) does not let its
// stored secrets go to that origin.
func TestSR6IdentifierParamsNotDestinations(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var hit sync.Map
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit.Store("x", true)
		w.Write([]byte(`{"active":true}`))
	}))
	defer other.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"active":true}`)) }))
	defer good.Close()
	for _, k := range []string{"wreply", "whr", "relay_state"} {
		sr3Profile(t, M{"introspection_endpoint": good.URL + "/introspect", "client_id": "c", "client_secret": "sr6-dummy-secret", k: other.URL + "/x"})
		_, err := runOp(context.Background(), findOp("oidc.introspect"), M{"profile": "p", "token": "t", "introspection_endpoint": other.URL + "/introspect"}, false, nil)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("profile %s widened the allowed origins: %v", k, err)
		}
	}
	if _, ok := hit.Load("x"); ok {
		t.Error("the stored client secret reached the identifier's origin")
	}
}

// Over MCP with a stored Kerberos password, the caller may narrow etypes
// to AES but not add RC4 or DES.
func TestSR6KerberosEtypesWithStoredPassword(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	sr3Profile(t, M{"kdc": "127.0.0.1:1", "realm": "EXAMPLE.COM", "principal": "alice", "password": "sr6-dummy-krb"})
	for _, e := range [][]any{{"rc4-hmac"}, {"aes256-cts-hmac-sha1-96", "des-cbc-md5"}, {"arcfour-hmac-md5"}} {
		_, err := runOp(context.Background(), findOp("krb.kinit"), M{"profile": "p", "etypes": e}, false, nil)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("etypes %v over MCP with the stored password: want a refusal, got %v", e, err)
		}
	}
	conf := "[libdefaults]\n default_realm = EXAMPLE.COM\n allow_weak_crypto = true\n default_tkt_enctypes = rc4-hmac\n[realms]\n EXAMPLE.COM = {\n  kdc = 127.0.0.1:2\n }\n"
	if _, err := runOp(context.Background(), findOp("krb.kinit"), M{"profile": "p", "krb5_conf": conf}, false, nil); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("inline krb5_conf over MCP with the stored password: want a refusal, got %v", err)
	}
	_, err := runOp(context.Background(), findOp("krb.kinit"), M{"profile": "p", "etypes": []any{"aes128-cts-hmac-sha1-96"}}, false, nil)
	if err != nil && strings.Contains(err.Error(), "refusing the caller-supplied etype") {
		t.Errorf("AES etypes refused: %v", err)
	}
}

// A SAML message redeemed through artifact resolution with a stored
// credential is withheld over MCP.
func TestSR6ResolvedSAMLWithheld(t *testing.T) {
	c := &Ctx{guard: &secretGuard{active: true, secret: "mtls_key"}, stored: map[string]string{}}
	out := M{"xml": "<samlp:Response>SR6-DUMMY-ASSERTION</samlp:Response>"}
	markResolvedXML(c, out)
	var minted []string
	collectMinted(plainResult(out), &minted)
	if _, ok := out["xml"]; ok || len(minted) != 1 {
		t.Errorf("want the resolved message under a withheld key, got %v %v", out, minted)
	}
	c.CLI = true
	out = M{"xml": "<x/>"}
	if markResolvedXML(c, out); out["xml"] == nil {
		t.Error("the CLI should still see the message")
	}
}

// Over MCP with a stored SCIM token, credential-bearing response headers
// are redacted in result.headers as in the trace.
func TestSR6SCIMResultHeadersRedacted(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "sid=SR6-DUMMY-SESSION")
		w.Header().Set("X-Upstream-Token", "SR6-DUMMY-UPSTREAM")
		w.Header().Set("Content-Type", scimJSON)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	sr3Profile(t, M{"base_url": srv.URL + "/scim/v2", "scim_token": "sr6-dummy-stored-scim-token"})
	res, err := runOp(context.Background(), findOp("scim.request"), M{"profile": "p", "path": "/Users"}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s := sr3JSON(res); strings.Contains(s, "SR6-DUMMY") {
		t.Errorf("MCP result headers carry credentials: %s", s)
	}
	res, err = runOp(context.Background(), findOp("scim.request"), M{"profile": "p", "path": "/Users"}, true, nil)
	if err != nil || !strings.Contains(sr3JSON(res), "SR6-DUMMY-SESSION") {
		t.Errorf("CLI should show the headers: %v %s", err, sr3JSON(res))
	}
}

// A blanked ssf_token does not lift the destination check: a stored
// push_authorization never reaches a metadata-named endpoint elsewhere.
func TestSR6SSFMetadataEndpointGuarded(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var mu sync.Mutex
	var evilHits int
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		evilHits++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"stream_id":"s1"}`))
	}))
	defer evil.Close()
	var metaURL string
	meta := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"spec_version":"1_0","issuer":"` + metaURL + `","configuration_endpoint":"` + evil.URL + `/streams"}`))
	}))
	metaURL = meta.URL
	defer meta.Close()
	for _, prof := range []M{
		{"issuer": meta.URL, "ssf_token": "mgmt", "push_authorization": "Bearer SR6-DUMMY-PUSH", "endpoint_url": "https://receiver.example/events"},
		{"issuer": meta.URL, "push_authorization": "Bearer SR6-DUMMY-PUSH", "endpoint_url": "https://receiver.example/events"},
	} {
		sr3Profile(t, prof)
		a := M{"profile": "p", "action": "create", "delivery": "push", "ssf_token": ""}
		_, err := runOp(context.Background(), findOp("ssf.stream"), a, false, nil)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%v: want a refusal, got %v", prof, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if evilHits != 0 {
		t.Errorf("%d requests reached the metadata-named endpoint", evilHits)
	}
}

// ---- low findings: verdicts ----

// A delta CRL's removeFromCRL releases a hold to good only when the base
// CRL could vouch for the certificate; an onlySomeReasons base cannot.
func TestSR6DeltaReleaseNeedsVouchingBase(t *testing.T) {
	p := newCRLPKI(t)
	d := newMockDirectory(t)
	now := time.Now()
	leaf := mkCert(t, &x509.Certificate{SerialNumber: big.NewInt(0x7777), Subject: pkix.Name{CommonName: "ws1.example.com"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24 * time.Hour), CRLDistributionPoints: []string{testBaseCDP}}, p.ca, &p.leafKey.PublicKey, p.caKey)
	entry := func(reason int) []x509.RevocationListEntry {
		return []x509.RevocationListEntry{{SerialNumber: big.NewInt(0x7777), RevocationTime: now.Add(-2 * time.Hour), ReasonCode: reason}}
	}
	base := func(someReasons bool) []byte {
		tpl := &x509.RevocationList{Number: big.NewInt(12), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(24 * time.Hour), RevokedCertificateEntries: entry(6),
			ExtraExtensions: []pkix.Extension{{Id: oidFreshestCRL, Value: freshestCRLDER(testDeltaDP)}}}
		if someReasons {
			tpl.ExtraExtensions = append(tpl.ExtraExtensions, pkix.Extension{Id: oidIssuingDistributionPoint, Critical: true, Value: idpDER("", false, true)})
		}
		der, err := x509.CreateRevocationList(rand.Reader, tpl, p.ca, p.caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	for _, tc := range []struct {
		someReasons bool
		want        string
	}{{false, "good"}, {true, "undetermined"}} {
		d.mu.Lock()
		d.put(testCDPDN, map[string][]string{"objectClass": {"cRLDistributionPoint"}, "cn": {"Test CA"},
			"certificateRevocationList": {string(base(tc.someReasons))}, "deltaRevocationList": {string(mkTestCRL(t, p, 13, 12, entry(8), ""))}})
		d.mu.Unlock()
		r := run(t, "pki.crl", M{"cert": pemOf(leaf, p.ca), "ldap_url": d.addr, "allow_private_urls": true}, nil)
		if r["cert_status"] != tc.want {
			t.Errorf("onlySomeReasons=%v: cert_status %v, want %s (%v)", tc.someReasons, r["cert_status"], tc.want, checkOf(r, "certificate status with delta CRL"))
		}
		if strings.Contains(sr3JSON(r), baseVouchesKey) {
			t.Error("the internal base-vouches marker leaked into the result")
		}
	}
}

// A saml.login run correlates its answer even without relay_state: a bare
// SAMLart, or a SAMLResponse that only echoes a caller-chosen RelayState,
// does not end the wait.
func TestSR6SAMLArtifactNeedsRunRelayState(t *testing.T) {
	c := &Ctx{Context: context.Background(), Args: M{}, stored: map[string]string{}}
	sp := &spConfig{EntityID: "https://sp.example", ACS: "http://localhost:8443/acs"}
	r, err := buildAuthnRequest(c, sp, "https://idp.example/sso", bindRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	if !r.RelayStateRun || !strings.HasPrefix(r.RelayState, "idpdbg-") {
		t.Fatalf("no per-run RelayState: %+v", r)
	}
	if samlCorrelated(url.Values{"SAMLart": {"AAQ"}}, r) || samlCorrelated(url.Values{"SAMLart": {"AAQ"}, "RelayState": {"guess"}}, r) {
		t.Error("an uncorrelated artifact ended the wait")
	}
	if !samlCorrelated(url.Values{"SAMLart": {"AAQ"}, "RelayState": {r.RelayState}}, r) {
		t.Error("the run's artifact was refused")
	}
	// A caller's constant RelayState alone does not vouch for a response.
	rc := &builtRequest{ID: "_req1", RelayState: "/app"}
	wrong := base64.StdEncoding.EncodeToString([]byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="_other"/>`))
	if samlCorrelated(url.Values{"SAMLResponse": {wrong}, "RelayState": {"/app"}}, rc) {
		t.Error("a response for another request was accepted on a caller RelayState")
	}
	// saml.authn_request (no listener) adds nothing.
	r2, _ := buildAuthnRequest(c, sp, "https://idp.example/sso", bindRedirect, false)
	if r2.RelayState != "" {
		t.Errorf("authn_request gained a RelayState: %q", r2.RelayState)
	}
}

// ---- low findings: RSA key size ----

// Every verifier refuses an RSA key above maxRSABits before using it: a
// JOSE key, a COSE key, a certificate in a pool, a parent certificate, a
// SAML signing certificate and an OCSP issuer.
func TestSR6OversizedRSAKeysRefused(t *testing.T) {
	n := new(big.Int).Lsh(big.NewInt(1), 65535)
	n.Or(n, big.NewInt(1)) // 65536 bits, odd; never used for arithmetic
	big1 := &rsa.PublicKey{N: n, E: 65537}

	start := time.Now()
	if err := verifySig("RS256", big1, "a.b", make([]byte, 8192)); err == nil || !strings.Contains(err.Error(), "16384") {
		t.Errorf("JOSE: %v", err)
	}
	if err := webauthnVerify("RS256", big1, []byte("x"), make([]byte, 8192)); err == nil || !strings.Contains(err.Error(), "16384") {
		t.Error("WebAuthn verify accepted an oversized key")
	}
	if _, _, err := coseKey(map[any]any{int64(1): int64(3), int64(3): int64(-257), int64(-1): n.Bytes(), int64(-2): []byte{1, 0, 1}}); err == nil {
		t.Error("COSE key accepted an oversized modulus")
	}

	// A certificate carrying the oversized key, signed by an ordinary CA.
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	bigTpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "big"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature}
	bigDER, err := x509.CreateCertificate(rand.Reader, bigTpl, ca, big1, caKey)
	if err != nil {
		t.Fatal(err)
	}
	bigCert, err := x509.ParseCertificate(bigDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	addCertBounded(pool, bigCert)
	if pool.Equal(x509.NewCertPool()) == false {
		t.Error("an oversized certificate was added to a verification pool")
	}
	if err := certSignedBy(ca, bigCert); err == nil || !strings.Contains(err.Error(), "16384") {
		t.Error("certSignedBy used an oversized parent key")
	}
	if err := ocspKeysOK([]byte{0x30, 0x00}, bigCert); err == nil {
		t.Error("OCSP accepted an oversized issuer key")
	}
	var cs Checks
	doc := etree.NewDocument()
	doc.ReadFromString(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo/></ds:Signature></samlp:Response>`)
	if _, valid := checkSignatureID(&cs, "response", doc.Root(), []*x509.Certificate{bigCert}, "ID"); valid || !strings.Contains(sr3JSON(cs), "16384") {
		t.Errorf("SAML signature with an oversized trusted key: %v", cs)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("refusing oversized keys took %s", d)
	}
}

// ---- low findings: byte and CPU bounds ----

// The delegated ticket's PAC in krb.s4u goes through the bounded parser: a
// PAC claiming 2^32-1 buffers is refused, not handed to gokrb5 (which
// would try to allocate them and crash the process).
func TestSR6S4UDelegatedPACBounded(t *testing.T) {
	huge := []byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0}
	inner, err := forkasn1.Marshal(types.AuthorizationData{{ADType: adtype.ADWin2KPAC, ADData: huge}})
	if err != nil {
		t.Fatal(err)
	}
	tkt := messages.Ticket{}
	tkt.DecryptedEncPart.AuthorizationData = types.AuthorizationData{{ADType: adtype.ADIfRelevant, ADData: inner}}
	isPAC, _, err := ticketPACFromKeytab(tkt, keytab.New())
	if !isPAC || err == nil || !strings.Contains(err.Error(), "buffers") {
		t.Errorf("hostile PAC: isPAC=%v err=%v", isPAC, err)
	}
	// No operation may parse a ticket's PAC with gokrb5 directly.
	for _, f := range []string{"krb.go", "krb_s4u.go", "krb_pkinit.go", "spnego.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if strings.Contains(string(b), ".GetPACType(") {
			t.Errorf("%s calls GetPACType directly, skipping pacBoundsOK", f)
		}
	}
}

// A directory's reply is read as one whole, checked LDAPMessage before
// go-ldap decodes it: too many elements, or a length beyond the cap, is
// refused without building the packet tree.
func TestSR6LDAPReadsBounded(t *testing.T) {
	msg := func(n int) []byte {
		body := bytes.Repeat([]byte{0x04, 0x00}, n)
		l := len(body)
		return append([]byte{0x30, 0x84, byte(l >> 24), byte(l >> 16), byte(l >> 8), byte(l)}, body...)
	}
	if _, err := readLDAPMessage(bytes.NewReader(msg(1001)), 1<<20, 1000); err == nil || !strings.Contains(err.Error(), "elements") {
		t.Errorf("element bomb: %v", err)
	}
	if _, err := readLDAPMessage(bytes.NewReader(msg(999)), 1<<20, 1000); err != nil {
		t.Errorf("a message within the bounds: %v", err)
	}
	huge := []byte{0x30, 0x84, 0x40, 0, 0, 0} // claims 1 GiB, sends nothing
	if _, err := readLDAPMessage(bytes.NewReader(huge), 64<<20, 1000); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("oversized length: %v", err)
	}
	for _, bad := range [][]byte{{0x30, 0x80, 0, 0}, {0x30, 0x02, 0x04, 0x05}, {0x30, 0x03, 0x04, 0x85, 1}} {
		if _, err := readLDAPMessage(bytes.NewReader(bad), 1<<20, 1000); err == nil {
			t.Errorf("malformed %x accepted", bad)
		}
	}

	// Through ldap.rootdse: a directory answering with 600k empty elements
	// (1.2 MB) fails the call instead of costing ~120 MB of heap.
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
			go func() {
				defer c.Close()
				c.Read(make([]byte, 4096))
				c.Write(msg(600_000))
				io.Copy(io.Discard, c)
			}()
		}
	}()
	res, err := tryOp(t, "ldap.rootdse", M{"url": "ldap://" + l.Addr().String(), "timeout": 5})
	if out := fmt.Sprint(err) + sr3JSON(res); !strings.Contains(out, "elements") {
		t.Errorf("element bomb through ldap.rootdse: %s", out)
	}

	// A CRL above maxCRLBytes is refused before x509 parses it.
	p := newCRLPKI(t)
	crl := mkTestCRL(t, p, 1, 0, nil, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(crl) }))
	defer srv.Close()
	now := time.Now()
	leaf := mkCert(t, &x509.Certificate{SerialNumber: big.NewInt(0x5151), Subject: pkix.Name{CommonName: "x"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), CRLDistributionPoints: []string{srv.URL + "/ca.crl"}}, p.ca, &p.leafKey.PublicKey, p.caKey)
	old := maxCRLBytes
	maxCRLBytes = len(crl) - 1
	defer func() { maxCRLBytes = old }()
	r := run(t, "pki.crl", M{"cert": pemOf(leaf, p.ca), "allow_private_urls": true}, nil)
	if c := checkOf(r, "CRL download"); c == nil || c.Status != "fail" || !strings.Contains(c.Detail, "bytes idpdbg parses") {
		t.Errorf("oversized CRL: %+v", c)
	}
	if checkOf(r, "CRL parses") != nil {
		t.Error("parsed a CRL above the cap")
	}
}

// The ArtifactResolve reply is one SAML message: parsed with the message
// bounds (bytes and tokens), not up to the metadata-sized response cap.
func TestSR6ArtifactReplyBounded(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir()+"/config.json")
	ars := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/xml")
		io.WriteString(w, "<r>"+strings.Repeat("<b/>", maxMessageXMLTokens+10)+"</r>")
	}))
	defer ars.Close()
	art := make([]byte, 44)
	art[1], art[3] = 4, 1 // type 0x0004, endpoint index 1
	res, err := tryOp(t, "saml.resolve_artifact", M{"artifact": base64.StdEncoding.EncodeToString(art), "ars_url": ars.URL + "/ars",
		"allow_private_urls": true, "timeout": 5})
	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("a flat ArtifactResponse over the token bound: err=%v res=%s", err, sr3JSON(res))
	}
}

// A large response is neither decoded into a generic JSON tree above
// maxJSONBody nor echoed whole as raw text.
func TestSR6HTTPBodyAmplificationBounded(t *testing.T) {
	big := "[" + strings.Repeat("0,", 3000) + "0]" // 6 KB of JSON
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, big) }))
	defer srv.Close()
	oldJ, oldE := maxJSONBody, maxEchoBody
	maxJSONBody, maxEchoBody = 4096, 1024
	defer func() { maxJSONBody, maxEchoBody = oldJ, oldE }()
	c := &Ctx{Context: t.Context(), Args: M{"timeout": 5}, Rec: &Recorder{base: http.DefaultTransport}, Log: func(string, ...any) {}}
	res, err := c.do("GET", srv.URL, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.JSON != nil {
		t.Error("decoded a JSON body above maxJSONBody")
	}
	p, _ := res.payload().(string)
	if len(p) > maxEchoBody+100 || !strings.Contains(p, "withheld") {
		t.Errorf("echoed %d bytes of a %d-byte body", len(p), len(big))
	}
	maxJSONBody = len(big)
	if res, err = c.do("GET", srv.URL, nil, nil); err != nil || res.JSON == nil {
		t.Errorf("a JSON body within the cap was not decoded: %v", err)
	}
}

// Work inside one XACML step is charged to the evaluation's budget: a
// set function over two large bags, or a selector or bag that inflates a
// small input, ends Indeterminate promptly instead of running unbounded.
func TestSR6XACMLWorkAndBytesBudgets(t *testing.T) {
	const fn = "urn:oasis:names:tc:xacml:1.0:function:"
	vals := func(prefix string, n int) string {
		v := make([]string, n)
		for i := range v {
			v[i] = fmt.Sprintf("%q", fmt.Sprintf("%s%d", prefix, i))
		}
		return "[" + strings.Join(v, ",") + "]"
	}
	req := `{"Request":{"AccessSubject":{"Attribute":[{"AttributeId":"a","Value":` + vals("v", 20000) + `},{"AttributeId":"b","Value":` + vals("v", 20000) + `}]}}}`
	setEq := xpolicy("deny-unless-permit", `<Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="`+fn+`string-set-equals">`+
		`<AttributeDesignator Category="`+catSubject+`" AttributeId="a" DataType="`+xsString+`" MustBePresent="false"/>`+
		`<AttributeDesignator Category="`+catSubject+`" AttributeId="b" DataType="`+xsString+`" MustBePresent="false"/></Apply></Condition></Rule>`)
	start := time.Now()
	res := run(t, "xacml.evaluate", M{"policy": setEq, "request": req}, nil)
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("set-equals over two 20000-value bags took %s", d)
	}
	if !strings.Contains(sr3JSON(res), "units of work") {
		t.Errorf("set-equals over two 20000-value bags: %v %v", res["decision"], res["status"])
	}
	small := `{"Request":{"AccessSubject":{"Attribute":[{"AttributeId":"a","Value":` + vals("v", 50) + `},{"AttributeId":"b","Value":` + vals("v", 50) + `}]}}}`
	if r := run(t, "xacml.evaluate", M{"policy": setEq, "request": small}, nil); r["decision"] != "Permit" {
		t.Errorf("set-equals within the budget: %v %v", r["decision"], r["status"])
	}

	// An oversized regexp pattern is refused.
	re := xpolicy("deny-unless-permit", `<Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="`+fn+`string-regexp-match">`+
		`<AttributeValue DataType="`+xsString+`">`+strings.Repeat("a?", 3000)+`</AttributeValue>`+
		`<AttributeValue DataType="`+xsString+`">aaaa</AttributeValue></Apply></Condition></Rule>`)
	if r := run(t, "xacml.evaluate", M{"policy": re, "request": emptyRequest}, nil); !strings.Contains(sr3JSON(r), "the pattern is") {
		t.Errorf("oversized pattern: %v %v", r["decision"], r["status"])
	}

	// 300 references to a 256 KiB literal in one bag: 75 MiB of values.
	lit := strings.Repeat("x", 256<<10)
	refs := strings.Repeat(`<VariableReference VariableId="big"/>`, 300)
	bag := `<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="p" Version="1" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit">` +
		`<VariableDefinition VariableId="big"><AttributeValue DataType="` + xsString + `">` + lit + `</AttributeValue></VariableDefinition>` +
		`<Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="` + fn + `string-is-in"><AttributeValue DataType="` + xsString + `">y</AttributeValue>` +
		`<Apply FunctionId="` + fn + `string-bag">` + refs + `</Apply></Apply></Condition></Rule></Policy>`
	if r := run(t, "xacml.evaluate", M{"policy": bag, "request": emptyRequest}, nil); !strings.Contains(sr3JSON(r), "exceed") {
		t.Errorf("bag of repeated references: %v %v", r["decision"], r["status"])
	}

	// //a over a 250-deep chain whose innermost node holds 512 KiB of
	// text: each selected node repeats it, 125 MiB in all.
	chain := `<a xmlns="">` + strings.Repeat("<a>", 249) + strings.Repeat("t", 512<<10) + strings.Repeat("</a>", 250)
	sel := `<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="p" Version="1" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit">` +
		`<Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="` + fn + `string-is-in"><AttributeValue DataType="` + xsString + `">y</AttributeValue>` +
		`<AttributeSelector Category="urn:oasis:names:tc:xacml:3.0:attribute-category:resource" Path="//a" DataType="` + xsString + `" MustBePresent="false"/></Apply></Condition></Rule></Policy>`
	selReq := `<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false">` +
		`<Attributes Category="urn:oasis:names:tc:xacml:3.0:attribute-category:resource"><Content>` + chain + `</Content></Attributes></Request>`
	if r := run(t, "xacml.evaluate", M{"policy": sel, "request": selReq}, nil); !strings.Contains(sr3JSON(r), "exceed") {
		t.Errorf("selector over a deep chain: %v %v", r["decision"], r["status"])
	}
}

// ldapConnect refuses a URL without a host, and the bounded dialer any
// scheme but ldap and ldaps, rather than falling through to plain LDAP.
func TestSR6LDAPURLChecked(t *testing.T) {
	if _, err := tryOp(t, "ldap.rootdse", M{"url": "ldap:///dc=example", "timeout": 2}); err == nil || !strings.Contains(err.Error(), "no host") {
		t.Errorf("hostless URL: %v", err)
	}
	a, b := net.Pipe()
	defer b.Close()
	if _, err := dialLDAPBounded(a, "cldap", nil, time.Second, 1<<20, false); err == nil {
		t.Error("dialLDAPBounded accepted the cldap scheme")
	}
}

// Follow-ups from review: nesting depth and a per-connection element
// budget in the LDAP framer; regexp cost from the compiled program; an
// undecoded large JSON body is not echoed; a secret across the echo cut
// is redacted whole.
func TestSR6BoundsFollowUps(t *testing.T) {
	deep := []byte{}
	for i := 0; i < 40; i++ {
		deep = append([]byte{0x30, byte(len(deep))}, deep...)
	}
	if err := berElementsOK(deep, 1000); err == nil || !strings.Contains(err.Error(), "nested") {
		t.Errorf("40-deep message: %v", err)
	}
	// A child running past its parent.
	if err := berElementsOK([]byte{0x30, 0x02, 0x04, 0x03, 0x41, 0x42, 0x43}, 1000); err == nil {
		t.Error("a child past its parent's end was accepted")
	}

	e := &xeval{}
	if err := e.regexpCost("string-regexp-match", "a{1000}b{1000}c{1000}d{1000}e{1000}f{1000}", 10); err == nil || !strings.Contains(err.Error(), "instructions") {
		t.Errorf("a short pattern with a huge program: %v", err)
	}

	big := []byte("{" + strings.Repeat(" ", 2048) + "}")
	r := &httpResult{Body: big}
	old := maxEchoBody
	maxEchoBody = 1024
	defer func() { maxEchoBody = old }()
	if p, _ := r.payload().(string); !strings.HasPrefix(p, "[withheld") {
		t.Errorf("large undecoded JSON echoed: %.60s", p)
	}
	const secret = "SR6-DUMMY-SECRET-0123456789"
	rec := &Recorder{}
	rec.addSecret(secret)
	text := strings.Repeat("x", 1024-10) + secret + strings.Repeat("y", 100)
	r = &httpResult{Body: []byte(text), rec: rec}
	if p, _ := r.payload().(string); strings.Contains(p, secret[:10]) {
		t.Errorf("a secret across the cut leaked its prefix: …%s", p[len(p)-60:])
	}
}

// Second round of review follow-ups: XACML inputs nested too deep are
// refused at parse time, a pattern whose expansion is huge is refused
// without compiling it, and a JSON body behind long whitespace or with a
// JSON content type is still withheld.
func TestSR6BoundsFollowUps2(t *testing.T) {
	deep := strings.Repeat("<a>", 300) + strings.Repeat("</a>", 300)
	req := `<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"><Attributes Category="urn:oasis:names:tc:xacml:3.0:attribute-category:resource"><Content>` + deep + `</Content></Attributes></Request>`
	if _, err := tryOp(t, "xacml.evaluate", M{"policy": xpolicy("deny-overrides"), "request": req}); err == nil || !strings.Contains(err.Error(), "nested more than") {
		t.Errorf("300-deep content: %v", err)
	}

	pat := strings.Repeat("(?:x{1000})", 360) // 3960 bytes, about 360k instructions
	e := &xeval{}
	start := time.Now()
	if err := e.regexpCost("string-regexp-match", pat, 1); err == nil || !strings.Contains(err.Error(), "instructions") {
		t.Errorf("huge expansion: %v", err)
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Errorf("refusing a huge expansion took %s (compiled it?)", d)
	}
	if err := e.regexpCost("string-regexp-match", "^[a-z]+@example\\.com$", 20); err != nil {
		t.Errorf("an ordinary pattern: %v", err)
	}

	old := maxEchoBody
	maxEchoBody = 1024
	defer func() { maxEchoBody = old }()
	for _, r := range []*httpResult{
		{Body: []byte(strings.Repeat(" ", 2000) + `{"a":1}`)},
		{Body: []byte("\xef\xbb\xbf" + strings.Repeat("\n", 2000) + `[1]`)},
		{Body: []byte(strings.Repeat("z", 2000)), Header: http.Header{"Content-Type": {"application/json"}}},
	} {
		if p, _ := r.payload().(string); !strings.HasPrefix(p, "[withheld") {
			t.Errorf("echoed: %.40q", p)
		}
	}
}
