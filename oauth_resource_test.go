package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestParseChallenges(t *testing.T) {
	got := parseChallenges([]string{
		`Bearer realm="api", error="invalid_token", error_description="it said \"no\", twice", resource_metadata="https://x.example/.well-known/oauth-protected-resource/mcp", Basic realm=simple`,
		`Negotiate YIIBhw==, DPoP algs="ES256 RS256"`,
	})
	want := []authChallenge{
		{"Bearer", map[string]string{"realm": "api", "error": "invalid_token", "error_description": `it said "no", twice`, "resource_metadata": "https://x.example/.well-known/oauth-protected-resource/mcp"}},
		{"Basic", map[string]string{"realm": "simple"}},
		{"Negotiate", map[string]string{"": "YIIBhw=="}},
		{"DPoP", map[string]string{"algs": "ES256 RS256"}},
	}
	gb, _ := json.Marshal(got)
	wb, _ := json.Marshal(want)
	if string(gb) != string(wb) {
		t.Fatalf("parseChallenges:\n got %s\nwant %s", gb, wb)
	}
	if c := parseChallenges([]string{`bearer SCOPE="a b"`}); len(c) != 1 || findChallenge(c, "Bearer") == nil || c[0].Params["scope"] != "a b" {
		t.Fatalf("scheme and parameter names are case-insensitive: %+v", c)
	}
	if c := parseChallenges([]string{`Basic`, `Negotiate abc, Bearer`}); len(c) != 3 || c[1].Params[""] != "abc" || c[2].Scheme != "Bearer" {
		t.Fatalf("bare schemes and token68: %+v", c)
	}
}

func TestDiscoveryOrder(t *testing.T) {
	if got := asCandidates("https://auth.example.com/tenant1"); strings.Join(got, " ") != strings.Join([]string{
		"https://auth.example.com/.well-known/oauth-authorization-server/tenant1",
		"https://auth.example.com/.well-known/openid-configuration/tenant1",
		"https://auth.example.com/tenant1/.well-known/openid-configuration"}, " ") {
		t.Fatalf("issuer with a path: %v", got)
	}
	if got := asCandidates("https://auth.example.com"); strings.Join(got, " ") != "https://auth.example.com/.well-known/oauth-authorization-server https://auth.example.com/.well-known/openid-configuration" {
		t.Fatalf("issuer without a path: %v", got)
	}
	got := prmCandidates(mustURL(t, "https://example.com/public/mcp"))
	if len(got) != 2 || got[0][0] != "https://example.com/.well-known/oauth-protected-resource/public/mcp" || got[0][1] != "https://example.com/public/mcp" ||
		got[1][0] != "https://example.com/.well-known/oauth-protected-resource" || got[1][1] != "https://example.com" {
		t.Fatalf("resource metadata URLs: %v", got)
	}
}

// mcpLab is an MCP server with its authorization server on one listener,
// configurable per test.
type mcpLab struct {
	srv       *httptest.Server
	challenge func(base string) string // WWW-Authenticate; "" for none
	prmPath   string                   // where the metadata is served
	prm       func(base string) M
	asPath    string // where the authorization server metadata is served
	as        func(base string) M
	sawProbe  string
	// tokens: what /mcp answers a bearer token with (status and the error
	// in its challenge); a token not listed is refused with 401.
	tokens map[string][2]string
	// refuseVersion: an initialize with this protocol version is refused as
	// a malformed request, the way some servers treat a version they do not
	// know; versions records what each request asked for.
	refuseVersion string
	versions      []string
}

func newMCPLab(t *testing.T) *mcpLab {
	l := &mcpLab{
		challenge: func(base string) string {
			return `Bearer resource_metadata="` + base + `/.well-known/oauth-protected-resource/mcp", scope="files:read"`
		},
		prmPath: "/.well-known/oauth-protected-resource/mcp",
		prm: func(base string) M {
			return M{"resource": base + "/mcp", "authorization_servers": []string{base + "/tenant1"},
				"scopes_supported": []string{"files:read"}, "bearer_methods_supported": []string{"header"}}
		},
		asPath: "/.well-known/oauth-authorization-server/tenant1",
		as: func(base string) M {
			return M{"issuer": base + "/tenant1", "authorization_endpoint": base + "/tenant1/authorize", "token_endpoint": base + "/tenant1/token",
				"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
				"code_challenge_methods_supported": []string{"S256"}, "authorization_response_iss_parameter_supported": true,
				"client_id_metadata_document_supported": true, "registration_endpoint": base + "/tenant1/register",
				"protected_resources": []string{base + "/mcp"}}
		},
	}
	l.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		switch r.URL.Path {
		case "/mcp":
			b, _ := io.ReadAll(r.Body)
			l.sawProbe = r.Method + " " + r.Header.Get("Accept") + " " + string(b)
			var rpc struct {
				Params struct {
					ProtocolVersion string `json:"protocolVersion"`
				} `json:"params"`
			}
			json.Unmarshal(b, &rpc)
			l.versions = append(l.versions, rpc.Params.ProtocolVersion)
			if l.refuseVersion != "" && rpc.Params.ProtocolVersion == l.refuseVersion {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(422)
				w.Write([]byte(`{"jsonrpc":"2.0","error":{"code":-32600,"message":"The request body does not conform to the MCP schema."}}`))
				return
			}
			if a := r.Header.Get("Authorization"); a != "" {
				if r.URL.RawQuery != "" {
					t.Errorf("token request with a query: %s", r.URL.RawQuery)
				}
				ans, ok := l.tokens[strings.TrimPrefix(a, "Bearer ")]
				if !ok {
					ans = [2]string{"401", "invalid_token"}
				}
				if ans[0] == "200" {
					w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
					return
				}
				w.Header().Set("WWW-Authenticate", `Bearer error="`+ans[1]+`", resource_metadata="`+base+`/.well-known/oauth-protected-resource/mcp"`)
				code := 401
				if ans[0] == "403" {
					code = 403
				}
				w.WriteHeader(code)
				return
			}
			if ch := l.challenge(base); ch != "" {
				w.Header().Set("WWW-Authenticate", ch)
			}
			w.WriteHeader(401)
		case l.prmPath:
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(l.prm(base))
		case l.asPath:
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(l.as(base))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(l.srv.Close)
	return l
}

func statusOfCheck(t *testing.T, res M, name string) string {
	t.Helper()
	c := checkOf(res, name)
	if c == nil {
		t.Fatalf("no check %q in %+v", name, res["checks"])
	}
	return c.Status
}

func TestOIDCResourceMCP(t *testing.T) {
	l := newMCPLab(t)
	res := run(t, "oidc.resource", M{"resource_url": l.srv.URL + "/mcp", "mcp": true}, nil)
	for _, c := range res["checks"].(Checks) {
		if c.Status == "fail" || c.Status == "warn" {
			t.Errorf("%s: %s (%s)", c.Status, c.Name, c.Detail)
		}
	}
	if !strings.HasPrefix(l.sawProbe, "POST application/json, text/event-stream ") || !strings.Contains(l.sawProbe, `"method":"initialize"`) {
		t.Fatalf("the MCP probe is an initialize POST: %q", l.sawProbe)
	}
	if res["resource_metadata_url"] != l.srv.URL+"/.well-known/oauth-protected-resource/mcp" {
		t.Fatalf("metadata URL from the challenge: %v", res["resource_metadata_url"])
	}
	as := res["authorization_servers"].([]M)
	if len(as) != 1 || as[0]["metadata_url"] != l.srv.URL+"/.well-known/oauth-authorization-server/tenant1" {
		t.Fatalf("authorization server: %+v", as)
	}
	if s := statusOfCheck(t, res, "MCP: Dynamic Client Registration offered"); s != "info" {
		t.Fatalf("DCR is reported as deprecated, not failed: %s", s)
	}
}

func TestOIDCResourceFindings(t *testing.T) {
	t.Run("well-known fallback without resource_metadata", func(t *testing.T) {
		l := newMCPLab(t)
		l.challenge = func(string) string { return `Bearer realm="mcp"` }
		l.prmPath = prmWellKnown // only at the root
		res := run(t, "oidc.resource", M{"resource_url": l.srv.URL + "/mcp", "mcp": true}, nil)
		if s := statusOfCheck(t, res, "challenge points to the resource metadata"); s != "warn" {
			t.Fatalf("missing resource_metadata under mcp: %s", s)
		}
		if s := statusOfCheck(t, res, "MCP: challenge names the scopes needed"); s != "warn" {
			t.Fatalf("missing scope under mcp: %s", s)
		}
		tried := res["resource_metadata_tried"].([]M)
		if len(tried) != 2 || tried[0]["url"] != l.srv.URL+"/.well-known/oauth-protected-resource/mcp" || tried[1]["url"] != l.srv.URL+prmWellKnown {
			t.Fatalf("path insertion first, then the root: %+v", tried)
		}
		// The root document names the server at its path, as MCP allows.
		if s := statusOfCheck(t, res, "resource matches the URL it was discovered from"); s != "pass" {
			t.Fatalf("root fallback naming the path: %s", s)
		}
	})
	t.Run("resource mismatch", func(t *testing.T) {
		l := newMCPLab(t)
		inner := l.prm
		l.prm = func(base string) M { m := inner(base); m["resource"] = "https://other.example/mcp"; return m }
		res := run(t, "oidc.resource", M{"resource_url": l.srv.URL + "/mcp"}, nil)
		if s := statusOfCheck(t, res, "resource matches the URL it was discovered from"); s != "fail" {
			t.Fatalf("a metadata document for another resource: %s", s)
		}
	})
	t.Run("trailing slash still counts", func(t *testing.T) {
		l := newMCPLab(t)
		inner := l.prm
		l.prm = func(base string) M { m := inner(base); m["resource"] = base + "/mcp/"; return m }
		res := run(t, "oidc.resource", M{"resource_url": l.srv.URL + "/mcp"}, nil)
		c := checkOf(res, "resource matches the URL it was discovered from")
		if c.Status != "fail" || !strings.Contains(c.Detail, "trailing slash") {
			t.Fatalf("trailing slash: %+v", c)
		}
	})
	t.Run("issuer mix-up", func(t *testing.T) {
		l := newMCPLab(t)
		inner := l.as
		l.as = func(base string) M { m := inner(base); m["issuer"] = "https://honest.example"; return m }
		res := run(t, "oidc.resource", M{"resource_url": l.srv.URL + "/mcp", "mcp": true}, nil)
		if s := statusOfCheck(t, res, "issuer is identical to the one listed"); s != "fail" {
			t.Fatalf("metadata naming another issuer: %s", s)
		}
		if checkOf(res, "PKCE") != nil {
			t.Fatalf("no further checks on metadata a client must not use")
		}
	})
	t.Run("no PKCE metadata under mcp", func(t *testing.T) {
		l := newMCPLab(t)
		inner := l.as
		l.as = func(base string) M { m := inner(base); delete(m, "code_challenge_methods_supported"); return m }
		res := run(t, "oidc.resource", M{"resource_url": l.srv.URL + "/mcp", "mcp": true}, nil)
		if s := statusOfCheck(t, res, "MCP: code_challenge_methods_supported is present"); s != "fail" {
			t.Fatalf("missing PKCE metadata: %s", s)
		}
		res = run(t, "oidc.resource", M{"resource_url": l.srv.URL + "/mcp"}, nil)
		if s := statusOfCheck(t, res, "PKCE S256 advertised"); s != "warn" {
			t.Fatalf("without mcp, missing PKCE is a BCP warning: %s", s)
		}
	})
	t.Run("OIDC discovery with path insertion is the second choice", func(t *testing.T) {
		l := newMCPLab(t)
		l.asPath = "/.well-known/openid-configuration/tenant1"
		res := run(t, "oidc.resource", M{"resource_url": l.srv.URL + "/mcp", "mcp": true}, nil)
		as := res["authorization_servers"].([]M)[0]
		if as["metadata_url"] != l.srv.URL+"/.well-known/openid-configuration/tenant1" || len(as["tried"].([]M)) != 2 {
			t.Fatalf("discovery order: %+v", as)
		}
	})
	t.Run("no challenge, no authorization servers, tokens in the query", func(t *testing.T) {
		l := newMCPLab(t)
		l.challenge = func(string) string { return "" }
		l.prm = func(base string) M {
			return M{"resource": base + "/mcp", "bearer_methods_supported": []string{"header", "query"}}
		}
		res := run(t, "oidc.resource", M{"resource_url": l.srv.URL + "/mcp", "mcp": true}, nil)
		for name, want := range map[string]string{
			"the refusal carries WWW-Authenticate":                 "fail",
			"MCP: authorization_servers names at least one server": "fail",
			"bearer tokens not accepted in the query string":       "fail",
			"a request without a token is refused with 401":        "pass",
			"resource matches the URL it was discovered from":      "pass",
		} {
			if s := statusOfCheck(t, res, name); s != want {
				t.Errorf("%s: %s, want %s", name, s, want)
			}
		}
	})
	t.Run("metadata URL given directly", func(t *testing.T) {
		l := newMCPLab(t)
		res := run(t, "oidc.resource", M{"resource_url": l.srv.URL + "/.well-known/oauth-protected-resource/mcp"}, nil)
		if res["probe"] != nil {
			t.Fatalf("no probe when the metadata URL is given")
		}
		if s := statusOfCheck(t, res, "resource matches the URL it was discovered from"); s != "pass" {
			t.Fatalf("resource derived from the metadata URL: %s", s)
		}
	})
	t.Run("unprotected resource", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api" {
				w.Write([]byte(`{}`))
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		res := run(t, "oidc.resource", M{"resource_url": srv.URL + "/api"}, nil)
		if s := statusOfCheck(t, res, "a request without a token is refused with 401"); s != "info" {
			t.Fatalf("unprotected: %s", s)
		}
		if s := statusOfCheck(t, res, "protected resource metadata found"); s != "fail" {
			t.Fatalf("no metadata: %s", s)
		}
	})
}

// A resource's metadata must not point idpdbg at the private network: an
// authorization server on a private address the caller did not name is not
// fetched.
func TestOIDCResourcePrivateAuthServer(t *testing.T) {
	l := newMCPLab(t)
	l.prm = func(base string) M {
		return M{"resource": base + "/mcp", "authorization_servers": []string{"http://10.0.0.1/tenant1"}}
	}
	res := run(t, "oidc.resource", M{"resource_url": l.srv.URL + "/mcp"}, nil)
	as := res["authorization_servers"].([]M)[0]
	for _, tr := range as["tried"].([]M) {
		if tr["status"] != nil || !strings.Contains(str(tr["error"]), "10.0.0.1") {
			t.Fatalf("a private authorization server was fetched: %+v", tr)
		}
	}
	if s := statusOfCheck(t, res, "authorization server http://10.0.0.1/tenant1: metadata found"); s != "fail" {
		t.Fatalf("private authorization server: %s", s)
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// fakeJWT is a JWT-shaped token with the given aud; the mock resource reads
// tokens as opaque strings, and idpdbg only decodes aud for its report.
func fakeJWT(aud string) string {
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	return enc(M{"alg": "RS256", "typ": "at+jwt"}) + "." + enc(M{"aud": aud, "sub": "alice", "jti": aud}) + ".c2ln"
}

func TestOIDCResourceTokens(t *testing.T) {
	l := newMCPLab(t)
	base := l.srv.URL
	own, other := fakeJWT(base+"/mcp"), fakeJWT("https://other.example/api")
	l.tokens = map[string][2]string{own: {"200", ""}}
	res := run(t, "oidc.resource", M{"resource_url": base + "/mcp", "mcp": true, "access_token": own, "other_audience_token": other}, nil)
	for name, want := range map[string]string{
		"access_token is accepted":                "pass",
		"a token for another resource is refused": "pass",
		"refusal says invalid_token":              "pass",
	} {
		if s := statusOfCheck(t, res, name); s != want {
			t.Errorf("%s: %s, want %s", name, s, want)
		}
	}
	if checkOf(res, "aud names") != nil {
		t.Errorf("aud notes for tokens whose aud is as expected: %+v", res["checks"])
	}
	b, _ := json.Marshal(res)
	for _, tok := range []string{own, other} {
		if strings.Contains(string(b), tok) {
			t.Fatalf("a token is in the result")
		}
	}
	probes := res["token_probes"].([]M)
	if len(probes) != 2 || probes[0]["status"] != 200 || probes[1]["status"] != 401 {
		t.Fatalf("token probes: %+v", probes)
	}

	t.Run("passthrough", func(t *testing.T) {
		l.tokens[other] = [2]string{"200", ""}
		defer delete(l.tokens, other)
		res := run(t, "oidc.resource", M{"resource_url": base + "/mcp", "mcp": true, "other_audience_token": other}, nil)
		c := checkOf(res, "a token for another resource is refused")
		if c.Status != "fail" || !strings.Contains(c.Ref, "MCP") {
			t.Fatalf("a resource accepting a token for another audience: %+v", c)
		}
	})
	t.Run("403 instead of 401", func(t *testing.T) {
		l.tokens[other] = [2]string{"403", "insufficient_scope"}
		defer delete(l.tokens, other)
		res := run(t, "oidc.resource", M{"resource_url": base + "/mcp", "other_audience_token": other}, nil)
		if s := statusOfCheck(t, res, "a token for another resource is refused"); s != "pass" {
			t.Fatalf("refused with 403: %s", s)
		}
		if s := statusOfCheck(t, res, "refusal says invalid_token"); s != "warn" {
			t.Fatalf("403 insufficient_scope for a foreign token: %s", s)
		}
	})
	t.Run("own token refused, and the wrong token given as the other", func(t *testing.T) {
		res := run(t, "oidc.resource", M{"resource_url": base + "/mcp", "access_token": other, "other_audience_token": own}, nil)
		if s := statusOfCheck(t, res, "access_token is accepted"); s != "fail" {
			t.Fatalf("own token refused: %s", s)
		}
		if s := statusOfCheck(t, res, "access_token: aud names the resource"); s != "info" {
			t.Fatalf("aud note: %s", s)
		}
		if s := statusOfCheck(t, res, "other_audience_token: aud names another resource"); s != "warn" {
			t.Fatalf("other token naming this resource: %s", s)
		}
	})
	t.Run("not with the metadata URL", func(t *testing.T) {
		if _, err := runOp(context.Background(), findOp("oidc.resource"), M{"resource_url": base + prmWellKnown + "/mcp", "access_token": own}, false, nil); err == nil {
			t.Fatal("tokens with a metadata URL")
		}
	})
}

// A stored access token goes only to the hosts its profile names: over MCP
// a caller cannot send it to a resource of its choosing.
func TestOIDCResourceStoredToken(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("IDPDBG_CONFIG", dir+"/config.json")
	os.WriteFile(configPath(), []byte(`{"profiles":{"p":{"resource_url":"https://mcp.example/mcp","access_token":"stored-token-value"}}}`), 0o600)
	op := findOp("oidc.resource")
	if _, _, _, err := prepareGuarded(op, M{"profile": "p", "resource_url": "https://evil.example/mcp"}, false); err == nil || !strings.Contains(err.Error(), "refusing to use the stored secret") {
		t.Fatal("over MCP the stored token would go to a host the profile does not name")
	}
	if _, _, _, err := prepareGuarded(op, M{"profile": "p"}, false); err != nil {
		t.Fatalf("the profile's own resource: %v", err)
	}
	t.Setenv("IDPDBG_ACCESS_TOKEN", "env-token-value")
	os.WriteFile(configPath(), []byte(`{"profiles":{}}`), 0o600)
	if _, _, _, err := prepareGuarded(op, M{"resource_url": "https://evil.example/mcp"}, false); err == nil || !strings.Contains(err.Error(), "refusing to use the stored secret") {
		t.Fatal("over MCP the environment's token would go to a host the caller chose")
	}
}

// Seen at a public MCP server: an initialize with the newest protocol version is refused
// as malformed, before any authorization. idpdbg says so, falls back to the
// version before, and runs the authorization checks with that.
func TestOIDCResourceVersionFallback(t *testing.T) {
	l := newMCPLab(t)
	l.refuseVersion = mcpVersion
	l.tokens = map[string][2]string{"own": {"200", ""}}
	res := run(t, "oidc.resource", M{"resource_url": l.srv.URL + "/mcp", "mcp": true, "access_token": "own"}, nil)
	if c := checkOf(res, "MCP: initialize with protocol version "+mcpVersion); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "HTTP 422") {
		t.Fatalf("version refusal: %+v", c)
	}
	for _, name := range []string{"a request without a token is refused with 401", "protected resource metadata found", "access_token is accepted"} {
		if s := statusOfCheck(t, res, name); s != "pass" {
			t.Errorf("%s: %s", name, s)
		}
	}
	if want := []string{mcpVersion, mcpPrevVersion, mcpPrevVersion}; strings.Join(l.versions, ",") != strings.Join(want, ",") {
		t.Fatalf("versions asked for: %v, want %v", l.versions, want)
	}
	// A server that refuses every version is not blamed for negotiation.
	l.refuseVersion, l.versions = "", nil
	res = run(t, "oidc.resource", M{"resource_url": l.srv.URL + "/mcp", "mcp": true}, nil)
	if checkOf(res, "MCP: initialize with protocol version") != nil {
		t.Fatal("warned about version negotiation without a refusal")
	}
}

// Seen at a public MCP server: no protected resource metadata, but authorization
// server metadata at the MCP server's origin, the 2025-03-26 rule.
func TestOIDCResourceLegacyDiscovery(t *testing.T) {
	l := newMCPLab(t)
	l.challenge = func(string) string { return `Bearer realm="OAuth", error="invalid_token"` }
	l.prmPath = "/nowhere"
	l.asPath = "/.well-known/oauth-authorization-server"
	inner := l.as
	l.as = func(base string) M { m := inner(base); m["issuer"] = base; return m }
	res := run(t, "oidc.resource", M{"resource_url": l.srv.URL + "/mcp", "mcp": true}, nil)
	if s := statusOfCheck(t, res, "protected resource metadata found"); s != "fail" {
		t.Fatalf("no metadata: %s", s)
	}
	if s := statusOfCheck(t, res, "MCP: authorization server metadata at the server's own origin"); s != "warn" {
		t.Fatalf("legacy metadata: %s", s)
	}
	if s := statusOfCheck(t, res, "authorization server "+l.srv.URL+": MCP: PKCE S256 offered"); s != "pass" {
		t.Fatalf("the legacy authorization server was not checked: %s", s)
	}
	// Without mcp, the old MCP rule is not looked for.
	res = run(t, "oidc.resource", M{"resource_url": l.srv.URL + "/mcp"}, nil)
	if checkOf(res, "MCP: authorization server metadata at the server's own origin") != nil {
		t.Fatal("looked for MCP's old rule without mcp")
	}
}
