package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A name that one operation stores as a secret is a stored credential in
// every operation: a profile access_token kept for oidc.resource must not
// reach a caller-chosen oidc.userinfo endpoint.
func TestSR4StoredNameIsCredentialEverywhere(t *testing.T) {
	const tok = "sr4-stored-access-token"
	var evilAuth atomic.Value
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"sub":"x"}`)
	}))
	defer evil.Close()
	var op *httptest.Server
	op = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			fmt.Fprintf(w, `{"issuer":%q,"userinfo_endpoint":%q}`, op.URL, op.URL+"/userinfo")
		default:
			fmt.Fprintf(w, `{"sub":"alice","echo":%q}`, r.Header.Get("Authorization"))
		}
	}))
	defer op.Close()
	sr3Profile(t, M{"issuer": op.URL, "resource_url": op.URL + "/mcp", "access_token": tok})

	for _, cli := range []bool{false, true} {
		_, err := runOp(context.Background(), findOp("oidc.userinfo"), M{"profile": "p", "userinfo_endpoint": evil.URL + "/userinfo"}, cli, nil)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("cli=%v: profile access_token sent to a caller-chosen userinfo_endpoint: %v", cli, err)
		}
	}
	if a, _ := evilAuth.Load().(string); a != "" {
		t.Errorf("caller-chosen endpoint received %q", a)
	}

	// The profile's own endpoint still works, and the token is scrubbed from
	// what the server echoes.
	res, err := runOp(context.Background(), findOp("oidc.userinfo"), M{"profile": "p"}, false, nil)
	if err != nil {
		t.Fatalf("userinfo at the profile's issuer: %v", err)
	}
	if b := sr3JSON(res); strings.Contains(b, tok) {
		t.Errorf("stored token echoed back to the MCP caller: %s", b)
	}
}

// Over MCP, ldap.passwd needs every password that authorizes the change in
// the call: a stored old_password (the authority for a self-service change)
// or new_password is refused like a stored bind password.
func TestSR4LDAPPasswdStoredPasswords(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const alice = "uid=alice,ou=people,dc=example,dc=com"
	d := newMockDirectory(t)
	t.Setenv("IDPDBG_ALLOWED_HOSTS", d.addr)
	t.Setenv("IDPDBG_LDAP_PASSWORD", "")
	ctx := context.Background()

	t.Setenv("IDPDBG_OLD_PASSWORD", "sr4-stored-old")
	for _, args := range []M{
		{"url": d.addr, "user_dn": alice},
		{"url": d.addr, "user_dn": alice, "new_password": "chosen-by-caller"},
	} {
		res, err := runOp(ctx, findOp("ldap.passwd"), args, false, nil)
		if err == nil || !strings.Contains(err.Error(), "stored old_password") {
			t.Errorf("ldap.passwd %v with a stored old_password over MCP: want a refusal, got %v %v", args, err, res)
		}
	}
	t.Setenv("IDPDBG_OLD_PASSWORD", "")

	t.Setenv("IDPDBG_NEW_PASSWORD", "sr4-stored-new")
	res, err := runOp(ctx, findOp("ldap.passwd"), M{"url": d.addr, "bind_dn": "cn=admin,dc=example,dc=com", "ldap_password": "adminpw", "user_dn": alice}, false, nil)
	if err == nil || !strings.Contains(err.Error(), "stored new_password") {
		t.Errorf("ldap.passwd with a stored new_password over MCP: want a refusal, got %v %v", err, res)
	}
	t.Setenv("IDPDBG_NEW_PASSWORD", "")

	// Passwords passed in the call, and the CLI, are not refused.
	t.Setenv("IDPDBG_OLD_PASSWORD", "sr4-stored-old")
	if _, err := runOp(ctx, findOp("ldap.passwd"), M{"url": d.addr, "user_dn": alice}, true, nil); err != nil && strings.Contains(err.Error(), "refusing") {
		t.Errorf("CLI refused: %v", err)
	}
	t.Setenv("IDPDBG_OLD_PASSWORD", "")
	if _, err := runOp(ctx, findOp("ldap.passwd"), M{"url": d.addr, "user_dn": alice, "old_password": "in-call"}, false, nil); err != nil && strings.Contains(err.Error(), "refusing") {
		t.Errorf("old_password in the call refused: %v", err)
	}
}

// A password the directory generated is a minted credential.
func TestSR4GeneratedPasswordMinted(t *testing.T) {
	if !mintedKeys["generated_password"] {
		t.Error("generated_password is not withheld as a minted credential")
	}
}
