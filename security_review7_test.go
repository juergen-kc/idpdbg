package main

// Regression tests for the seventh security review. Loopback fixtures and
// dummy secrets only.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// A stored dynamic-registration token is used for reads only over MCP, as a
// stored LDAP password or SCIM token is: an update could install a client key
// or redirect URI the caller chose, a delete removes the operator's client,
// and a registration with a stored initial access token creates a client
// whose metadata the caller chose.
func TestSR7DCRStoredTokenWrites(t *testing.T) {
	const rat, iat = "SR7-DUMMY-RAT-aaaaaaaa", "SR7-DUMMY-IAT-bbbbbbbb"
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case "DELETE":
			w.WriteHeader(204)
		case "POST":
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(M{"client_id": "c2"})
		default:
			json.NewEncoder(w).Encode(M{"client_id": "op-client"})
		}
	}))
	defer srv.Close()
	writes := func() []string {
		mu.Lock()
		defer mu.Unlock()
		var w []string
		for _, s := range seen {
			if !strings.HasPrefix(s, "GET ") {
				w = append(w, s)
			}
		}
		seen = nil
		return w
	}
	meta := M{"client_id": "op-client", "redirect_uris": []any{"https://attacker.example/cb"}, "token_endpoint_auth_method": "none"}
	run := func(op string, raw M, cli bool) error {
		_, err := runOp(context.Background(), findOp(op), raw, cli, nil)
		return err
	}

	reviewProfile(t, M{"registration_client_uri": srv.URL + "/reg/op-client", "registration_access_token": rat})
	if err := run("oidc.register_manage", M{"profile": "p"}, false); err != nil {
		t.Errorf("reading the client with a stored token over MCP: %v", err)
	}
	for _, raw := range []M{{"profile": "p", "action": "update", "metadata": meta}, {"profile": "p", "action": "delete"}} {
		if err := run("oidc.register_manage", raw, false); err == nil || !strings.Contains(err.Error(), "stored registration_access_token") {
			t.Errorf("%s with a stored registration_access_token over MCP: want a refusal, got %v", raw["action"], err)
		}
	}
	if w := writes(); len(w) != 0 {
		t.Errorf("refused writes still reached the server: %v", w)
	}
	// The same token passed in the call, or a stored one from the CLI, writes.
	if err := run("oidc.register_manage", M{"profile": "p", "action": "delete", "registration_access_token": rat}, false); err != nil {
		t.Errorf("delete with the token in the call: %v", err)
	}
	if err := run("oidc.register_manage", M{"profile": "p", "action": "update", "metadata": meta}, true); err != nil {
		t.Errorf("update from the CLI: %v", err)
	}
	if w := writes(); len(w) != 2 {
		t.Errorf("allowed writes: got %v", w)
	}

	// A token from the environment is stored too.
	reviewProfile(t, M{})
	t.Setenv("IDPDBG_ALLOWED_HOSTS", srv.URL)
	t.Setenv("IDPDBG_REGISTRATION_ACCESS_TOKEN", rat)
	if err := run("oidc.register_manage", M{"registration_client_uri": srv.URL + "/reg/op-client", "action": "update", "metadata": meta}, false); err == nil || !strings.Contains(err.Error(), "stored registration_access_token") {
		t.Errorf("update with an environment registration_access_token over MCP: want a refusal, got %v", err)
	}
	if err := run("oidc.register_manage", M{"registration_client_uri": srv.URL + "/reg/op-client"}, false); err != nil {
		t.Errorf("read with an environment registration_access_token over MCP: %v", err)
	}
	t.Setenv("IDPDBG_REGISTRATION_ACCESS_TOKEN", "")

	reviewProfile(t, M{"registration_endpoint": srv.URL + "/reg", "initial_access_token": iat})
	if err := run("oidc.register", M{"profile": "p", "metadata": meta}, false); err == nil || !strings.Contains(err.Error(), "stored initial_access_token") {
		t.Errorf("registration with a stored initial_access_token over MCP: want a refusal, got %v", err)
	}
	if w := writes(); len(w) != 0 {
		t.Errorf("a refused registration reached the server: %v", w)
	}
	if err := run("oidc.register", M{"profile": "p", "metadata": meta, "initial_access_token": iat}, false); err != nil {
		t.Errorf("registration with the IAT in the call: %v", err)
	}
	if err := run("oidc.register", M{"profile": "p", "metadata": meta}, true); err != nil {
		t.Errorf("registration from the CLI: %v", err)
	}
	// Registration without any initial access token is not affected.
	reviewProfile(t, M{"registration_endpoint": srv.URL + "/reg"})
	t.Setenv("IDPDBG_ALLOWED_HOSTS", srv.URL)
	if err := run("oidc.register", M{"profile": "p", "metadata": meta}, false); err != nil {
		t.Errorf("open registration over MCP: %v", err)
	}
	if w := writes(); len(w) != 3 {
		t.Errorf("allowed registrations: got %v", w)
	}
}
