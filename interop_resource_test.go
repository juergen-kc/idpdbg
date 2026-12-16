//go:build interop

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestKeycloakProtectedResource puts an MCP server in front of the real
// Keycloak: the server is a stand-in that answers 401 and serves RFC 9728
// metadata naming the realm, and oidc resource discovers and checks the
// realm the way an MCP client must (path-inserted RFC 8414 metadata first).
func TestKeycloakProtectedResource(t *testing.T) {
	rs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+base+`/.well-known/oauth-protected-resource/mcp", scope="openid"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource/mcp":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(M{"resource": base + "/mcp", "authorization_servers": []string{kcIssuer()},
				"scopes_supported": []string{"openid"}, "bearer_methods_supported": []string{"header"}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer rs.Close()

	res := kcRun(t, "oidc.resource", M{"resource_url": rs.URL + "/mcp", "mcp": true}, nil)
	as := res["authorization_servers"].([]M)
	if len(as) != 1 {
		t.Fatalf("authorization servers: %+v", as)
	}
	// Keycloak serves RFC 8414 metadata with path insertion, MCP's first choice.
	if want := kcBase() + "/.well-known/oauth-authorization-server/realms/" + kcRealm; as[0]["metadata_url"] != want {
		t.Fatalf("metadata_url %v, want %s (tried %+v)", as[0]["metadata_url"], want, as[0]["tried"])
	}
	p := "authorization server " + kcIssuer() + ": "
	for name, want := range map[string]string{
		"a request without a token is refused with 401":        "pass",
		"challenge points to the resource metadata":            "pass",
		"resource matches the URL it was discovered from":      "pass",
		p + "issuer is identical to the one listed":            "pass",
		p + "MCP: code_challenge_methods_supported is present": "pass",
		p + "MCP: PKCE S256 offered":                           "pass",
		p + "iss in authorization responses":                   "pass",
		p + "MCP: Dynamic Client Registration offered":         "info",
	} {
		c := checkOf(res, name)
		if c == nil || c.Status != want {
			t.Errorf("%s: %+v, want %s", name, c, want)
		}
	}
	// Client ID Metadata Documents are not on by default in Keycloak 26.8;
	// report whatever this Keycloak says rather than assume it.
	if c := checkOf(res, p+"MCP: Client ID Metadata Documents supported"); c == nil {
		t.Errorf("no Client ID Metadata Documents check")
	} else {
		t.Logf("Keycloak: Client ID Metadata Documents: %s %s", c.Status, c.Detail)
	}
}
