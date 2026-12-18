package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// cimdHost serves Client ID Metadata Documents: doc builds the document
// for the URL it is served at; jwks is served at /jwks.json.
type cimdHost struct {
	srv  *httptest.Server
	doc  func(self string) M
	jwks M
	raw  string // served instead of doc when set
}

func newCIMDHost(t *testing.T) *cimdHost {
	h := &cimdHost{}
	h.doc = func(self string) M {
		return M{"client_id": self, "client_name": "Example MCP Client", "client_uri": "https://app.example.com",
			"redirect_uris": []string{"http://127.0.0.1:3000/callback", "https://app.example.com/cb"},
			"grant_types":   []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
			"token_endpoint_auth_methods_supported": []string{"none", "private_key_jwt"},
			"jwks_uri":                              strings.TrimSuffix(self, "/client.json") + "/jwks.json"}
	}
	h.jwks = M{"keys": []M{{"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig",
		"x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}}}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		self := "http://" + r.Host + r.URL.Path
		switch r.URL.Path {
		case "/oauth/client.json":
			if r.Header.Get("Accept") != "application/json" {
				t.Errorf("Accept: %q", r.Header.Get("Accept"))
			}
			w.Header().Set("Content-Type", "application/json")
			if h.raw != "" {
				w.Write([]byte(h.raw))
				return
			}
			json.NewEncoder(w).Encode(h.doc(self))
		case "/oauth/jwks.json":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(h.jwks)
		case "/moved.json":
			http.Redirect(w, r, "/oauth/client.json", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func TestClientMetadataGood(t *testing.T) {
	h := newCIMDHost(t)
	res := run(t, "oidc.client_metadata", M{"client_id_url": h.srv.URL + "/oauth/client.json", "redirect_uri": "http://127.0.0.1:51234/callback", "mcp": true}, nil)
	for _, c := range res["checks"].(Checks) {
		// The mock serves plain http: only the https rule for the URL fails.
		if (c.Status == "fail" || c.Status == "warn") && c.Name != "client_id uses https" {
			t.Errorf("%s: %s (%s)", c.Status, c.Name, c.Detail)
		}
	}
	if s := statusOfCheck(t, res, "client_id uses https"); s != "fail" {
		t.Fatalf("http client_id: %s", s)
	}
	if s := statusOfCheck(t, res, "redirect_uri is registered"); s != "pass" {
		t.Fatalf("a loopback redirect on another port: %s", s)
	}
	if keys, _ := res["keys"].([]M); len(keys) != 1 {
		t.Fatalf("keys from jwks_uri: %+v", res["keys"])
	}
}

func TestClientIDURLRules(t *testing.T) {
	for raw, want := range map[string]string{
		"https://app.example.com/":                "client_id has a path other than /",
		"https://user@app.example.com/c.json":     "client_id has no userinfo",
		"https://app.example.com/a/../c.json":     "client_id has no . or .. path segments",
		"https://app.example.com/a/%2E%2E/c.json": "client_id has no . or .. path segments",
		"https://app.example.com/c.json#x":        "client_id has no fragment",
		"http://app.example.com/c.json":           "client_id uses https",
	} {
		var cs Checks
		checkClientIDURL(raw, &cs)
		c := checkOf(M{"checks": cs}, want)
		if c == nil || c.Status != "fail" {
			t.Errorf("%s: %s: %+v", raw, want, c)
		}
	}
	for raw, want := range map[string]string{
		"https://app.example.com/c.json?v=1": "client_id has no query",
		"https://App.Example.com/c.json":     "client_id is normalized",
		"https://app.example.com:443/c.json": "client_id is normalized",
	} {
		var cs Checks
		checkClientIDURL(raw, &cs)
		if c := checkOf(M{"checks": cs}, want); c == nil || c.Status != "warn" {
			t.Errorf("%s: %s: %+v", raw, want, c)
		}
	}
	var cs Checks
	checkClientIDURL("https://app.example.com/oauth/client.json", &cs)
	for _, c := range cs {
		if c.Status != "pass" {
			t.Errorf("a good URL: %+v", c)
		}
	}
}

func TestClientMetadataFindings(t *testing.T) {
	url := func(h *cimdHost) string { return h.srv.URL + "/oauth/client.json" }
	edit := func(h *cimdHost, f func(M)) {
		inner := h.doc
		h.doc = func(self string) M { m := inner(self); f(m); return m }
	}
	t.Run("client_id mismatch", func(t *testing.T) {
		h := newCIMDHost(t)
		edit(h, func(m M) { m["client_id"] = "https://app.example.com/oauth/client.json" })
		res := run(t, "oidc.client_metadata", M{"client_id_url": url(h)}, nil)
		if s := statusOfCheck(t, res, "client_id is identical to the URL"); s != "fail" {
			t.Fatalf("mismatch: %s", s)
		}
	})
	t.Run("secrets", func(t *testing.T) {
		h := newCIMDHost(t)
		edit(h, func(m M) {
			m["client_secret"] = "s3cr3t-in-public"
			m["token_endpoint_auth_methods_supported"] = []string{"client_secret_basic", "private_key_jwt"}
		})
		res := run(t, "oidc.client_metadata", M{"client_id_url": url(h), "trace": true}, nil)
		for _, name := range []string{"no client_secret", "no client authentication with a shared secret"} {
			if s := statusOfCheck(t, res, name); s != "fail" {
				t.Errorf("%s: %s", name, s)
			}
		}
		b, _ := json.Marshal(res)
		if strings.Contains(string(b), "s3cr3t-in-public") {
			t.Fatal("idpdbg repeated the published client_secret")
		}
	})
	t.Run("private key published", func(t *testing.T) {
		h := newCIMDHost(t)
		edit(h, func(m M) {
			delete(m, "jwks_uri")
			m["jwks"] = M{"keys": []M{{"kty": "EC", "crv": "P-256", "kid": "k1", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
				"y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0", "d": "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}}}
		})
		res := run(t, "oidc.client_metadata", M{"client_id_url": url(h), "trace": true}, nil)
		if s := statusOfCheck(t, res, "keys are public keys only"); s != "fail" {
			t.Fatalf("private key: %s", s)
		}
		b, _ := json.Marshal(res)
		if strings.Contains(string(b), "jpsQnnGQmL") {
			t.Fatal("idpdbg repeated the published private key")
		}
	})
	t.Run("both jwks and jwks_uri, and private_key_jwt without keys", func(t *testing.T) {
		h := newCIMDHost(t)
		edit(h, func(m M) { m["jwks"] = M{"keys": []M{}} })
		res := run(t, "oidc.client_metadata", M{"client_id_url": url(h)}, nil)
		if s := statusOfCheck(t, res, "not both jwks and jwks_uri"); s != "fail" {
			t.Fatalf("both: %s", s)
		}
		if s := statusOfCheck(t, res, "private_key_jwt has keys"); s != "fail" {
			t.Fatalf("empty inline jwks: %s", s)
		}
	})
	t.Run("auth method fields disagree", func(t *testing.T) {
		h := newCIMDHost(t)
		edit(h, func(m M) { m["token_endpoint_auth_method"] = "tls_client_auth" })
		res := run(t, "oidc.client_metadata", M{"client_id_url": url(h)}, nil)
		if s := statusOfCheck(t, res, "token_endpoint_auth_method is among"); s != "fail" {
			t.Fatalf("disagreeing methods: %s", s)
		}
	})
	t.Run("only the singular auth method, or none", func(t *testing.T) {
		h := newCIMDHost(t)
		edit(h, func(m M) {
			delete(m, "token_endpoint_auth_methods_supported")
			m["token_endpoint_auth_method"] = "none"
		})
		res := run(t, "oidc.client_metadata", M{"client_id_url": url(h)}, nil)
		if c := checkOf(res, "token_endpoint_auth_methods_supported"); c.Status != "warn" || !strings.Contains(c.Detail, "NOT RECOMMENDED") || !strings.Contains(c.Detail, `["none"]`) {
			t.Fatalf("singular only: %+v", c)
		}
		edit(h, func(m M) { delete(m, "token_endpoint_auth_method") })
		res = run(t, "oidc.client_metadata", M{"client_id_url": url(h)}, nil)
		if c := checkOf(res, "token_endpoint_auth_methods_supported"); c.Status != "warn" || !strings.Contains(c.Detail, "assume none") {
			t.Fatalf("neither: %+v", c)
		}
	})
	t.Run("redirect URIs under mcp", func(t *testing.T) {
		h := newCIMDHost(t)
		edit(h, func(m M) {
			m["redirect_uris"] = []string{"http://app.example.com/cb", "http://localhost:3000/cb", "com.example.app:/cb", "https://app.example.com/cb#x"}
			delete(m, "client_name")
		})
		res := run(t, "oidc.client_metadata", M{"client_id_url": url(h), "mcp": true, "redirect_uri": "http://localhost:4000/cb"}, nil)
		for name, want := range map[string]string{
			"redirect URI http://app.example.com/cb":    "fail",
			"redirect URI http://localhost:3000/cb":     "info",
			"redirect URI com.example.app:/cb":          "info",
			"redirect URI https://app.example.com/cb#x": "fail",
			// The port may vary only on a loopback IP literal.
			"redirect_uri is registered": "fail",
			"MCP: client_name":           "fail",
		} {
			if s := statusOfCheck(t, res, name); s != want {
				t.Errorf("%s: %s, want %s", name, s, want)
			}
		}
	})
	t.Run("no redirect URIs for the code flow", func(t *testing.T) {
		h := newCIMDHost(t)
		edit(h, func(m M) { delete(m, "redirect_uris") })
		if s := statusOfCheck(t, run(t, "oidc.client_metadata", M{"client_id_url": url(h)}, nil), "redirect_uris registered"); s != "warn" {
			t.Fatalf("without mcp: %s", s)
		}
		if s := statusOfCheck(t, run(t, "oidc.client_metadata", M{"client_id_url": url(h), "mcp": true}, nil), "redirect_uris registered"); s != "fail" {
			t.Fatalf("with mcp: %s", s)
		}
		edit(h, func(m M) { m["grant_types"] = []string{"client_credentials"} })
		if checkOf(run(t, "oidc.client_metadata", M{"client_id_url": url(h)}, nil), "redirect_uris registered") != nil {
			t.Fatal("client credentials needs no redirect URI")
		}
	})
	t.Run("redirect, size and not JSON", func(t *testing.T) {
		h := newCIMDHost(t)
		res := run(t, "oidc.client_metadata", M{"client_id_url": h.srv.URL + "/moved.json"}, nil)
		if c := checkOf(res, "served with 200 OK"); c.Status != "fail" || !strings.Contains(c.Detail, "redirect") {
			t.Fatalf("redirect: %+v", c)
		}
		edit(h, func(m M) { m["client_name"] = strings.Repeat("x", 6000) })
		if s := statusOfCheck(t, run(t, "oidc.client_metadata", M{"client_id_url": url(h)}, nil), "within the 5 KB"); s != "warn" {
			t.Fatalf("large document: %s", s)
		}
		h.raw = "<html>not json</html>"
		if s := statusOfCheck(t, run(t, "oidc.client_metadata", M{"client_id_url": url(h)}, nil), "the document is a JSON object"); s != "fail" {
			t.Fatalf("not JSON: %s", s)
		}
	})
}

// A document's jwks_uri must not point idpdbg at the private network.
func TestClientMetadataPrivateJWKS(t *testing.T) {
	h := newCIMDHost(t)
	inner := h.doc
	h.doc = func(self string) M { m := inner(self); m["jwks_uri"] = "http://10.0.0.1/jwks.json"; return m }
	res := run(t, "oidc.client_metadata", M{"client_id_url": h.srv.URL + "/oauth/client.json"}, nil)
	if c := checkOf(res, "jwks_uri is reachable"); c == nil || c.Status != "fail" || !strings.Contains(c.Detail, "10.0.0.1") {
		t.Fatalf("a private jwks_uri was fetched: %+v", c)
	}
}
