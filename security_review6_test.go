package main

// Regression tests for the sixth security review. Loopback fixtures and
// dummy secrets only.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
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
