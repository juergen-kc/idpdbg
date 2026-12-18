package main

import (
	"encoding/json"
	"fmt"
	"mime"
	"net/url"
	"strings"
)

// oidc.resource: a protected resource (an API, an MCP server) as a client
// first meets it. A request without a token, the 401 and its
// WWW-Authenticate challenge (RFC 6750 §3, RFC 9728 §5.1), the protected
// resource metadata (RFC 9728), and each authorization server it names,
// discovered the way the MCP authorization specification requires.

const (
	mcpVersion = "2026-07-28"
	mcpAuthRef = "MCP " + mcpVersion + " Authorization"
	mcpDiscRef = "MCP " + mcpVersion + " Authorization Server Discovery"
	mcpRegRef  = "MCP " + mcpVersion + " Client Registration"
	mcpSecRef  = "MCP " + mcpVersion + " Authorization Security Considerations"
	mcpLifeRef = "MCP " + mcpVersion + " Lifecycle (Version Negotiation)"
	// mcpPrevVersion is tried when a server refuses mcpVersion outright.
	mcpPrevVersion = "2025-11-25"
	prmWellKnown   = "/.well-known/oauth-protected-resource"
	// maxAuthServers bounds how many authorization servers one resource can
	// make idpdbg discover.
	maxAuthServers = 5
)

// authChallenge is one challenge of a WWW-Authenticate header (RFC 9110
// §11.6.1): a scheme and its parameters, names lowercased. A token68 is kept
// under the empty name.
type authChallenge struct {
	Scheme string            `json:"scheme"`
	Params map[string]string `json:"params,omitempty"`
}

func isTchar(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~/", b) >= 0
}

// parseChallenges parses WWW-Authenticate field values into challenges.
// Several values, or several challenges in one value, are all returned.
func parseChallenges(values []string) []authChallenge {
	h := strings.Join(values, ", ")
	var out []authChallenge
	i, n := 0, len(h)
	space := func() {
		for i < n && (h[i] == ' ' || h[i] == '\t') {
			i++
		}
	}
	token := func() string {
		s := i
		for i < n && isTchar(h[i]) {
			i++
		}
		return h[s:i]
	}
	for i < n {
		space()
		if i < n && h[i] == ',' {
			i++
			continue
		}
		tok := token()
		if tok == "" {
			i++ // a stray character: skip it
			continue
		}
		space()
		if i >= n || h[i] != '=' || len(out) == 0 {
			// A scheme. A token68 may follow it directly.
			out = append(out, authChallenge{Scheme: tok, Params: map[string]string{}})
			if i < n && h[i] != ',' && h[i] != '=' {
				s := i
				t := token()
				j := i
				for j < n && h[j] == '=' {
					j++
				}
				k := j
				for k < n && (h[k] == ' ' || h[k] == '\t') {
					k++
				}
				// A token68 stands alone: what follows it (after any
				// padding) is the end or the next challenge, not a value.
				if t != "" && (k >= n || h[k] == ',') {
					out[len(out)-1].Params[""] = h[s:j]
					i = j
				} else {
					i = s // an auth-param: read it on the next turn
				}
			}
			continue
		}
		// name=value for the current challenge.
		i++
		space()
		var val string
		if i < n && h[i] == '"' {
			i++
			var b strings.Builder
			for i < n && h[i] != '"' {
				if h[i] == '\\' && i+1 < n {
					i++
				}
				b.WriteByte(h[i])
				i++
			}
			i++ // closing quote
			val = b.String()
		} else {
			val = token()
		}
		out[len(out)-1].Params[strings.ToLower(tok)] = val
	}
	return out
}

func findChallenge(cs []authChallenge, scheme string) *authChallenge {
	for i := range cs {
		if strings.EqualFold(cs[i].Scheme, scheme) {
			return &cs[i]
		}
	}
	return nil
}

// httpsOrLoopback: endpoints must use https (OAuth 2.1 §1.5), except on the
// loopback interface, where a test server may run.
func httpsOrLoopback(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && loopbackHost(u.Hostname())
}

// prmCandidates are the well-known URLs for a resource's metadata, in the
// order MCP clients try them: path insertion (RFC 9728 §3.1), then the root.
// Each comes with the resource identifier it was built from.
func prmCandidates(u *url.URL) [][2]string {
	origin := u.Scheme + "://" + u.Host
	p := strings.TrimSuffix(u.EscapedPath(), "/")
	var out [][2]string
	if p != "" {
		out = append(out, [2]string{origin + prmWellKnown + p, origin + p})
	}
	return append(out, [2]string{origin + prmWellKnown, origin})
}

// asCandidates are the metadata URLs for an issuer, in the order MCP
// clients must try them.
func asCandidates(issuer string) []string {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return nil
	}
	origin := u.Scheme + "://" + u.Host
	p := strings.TrimSuffix(u.EscapedPath(), "/")
	if p == "" {
		return []string{origin + "/.well-known/oauth-authorization-server", origin + "/.well-known/openid-configuration"}
	}
	return []string{
		origin + "/.well-known/oauth-authorization-server" + p,
		origin + "/.well-known/openid-configuration" + p,
		origin + p + "/.well-known/openid-configuration",
	}
}

func jsonContentType(h string) bool {
	mt, _, err := mime.ParseMediaType(h)
	return err == nil && mt == "application/json"
}

func metaList(m M, k string) []string {
	out, _ := coerce(Param{Name: k, Type: "list"}, m[k], false)
	l, _ := out.([]string)
	return l
}

func runResource(c *Ctx) (M, error) {
	target := strings.TrimSpace(c.Str("resource_url"))
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("resource_url must be an absolute http or https URL, got %q", target)
	}
	mcp := c.Bool("mcp")
	if err := refuseStoredTokenRequest(c, mcp); err != nil {
		return nil, err
	}
	var cs Checks
	out := M{"resource_url": target}

	type cand struct{ url, resource, how string }
	var cands []cand
	if strings.Contains(u.Path, prmWellKnown) {
		if c.Str("access_token") != "" || c.Str("other_audience_token") != "" {
			return nil, fmt.Errorf("to test tokens, pass the resource's own URL, not its metadata URL")
		}
		// The metadata URL itself: the resource is what it was built from.
		before, after, _ := strings.Cut(u.EscapedPath(), prmWellKnown)
		res := u.Scheme + "://" + u.Host + before + after
		cands = []cand{{target, res, "given"}}
	} else {
		if p := probeResource(c, target, mcp, &cs, out); p != "" {
			cands = []cand{{p, target, "resource_metadata"}}
		} else {
			for _, pc := range prmCandidates(u) {
				how := "well-known (path)"
				if pc[1] == u.Scheme+"://"+u.Host {
					how = "well-known (root)"
				}
				cands = append(cands, cand{pc[0], pc[1], how})
			}
		}
	}

	var prm M
	var got cand
	tried := []M{}
	for _, cd := range cands {
		res, err := c.do("GET", cd.url, map[string]string{"Accept": "application/json"}, nil)
		t := M{"url": cd.url, "found_via": cd.how}
		tried = append(tried, t)
		if err != nil {
			t["error"] = err.Error()
			continue
		}
		t["status"] = res.Status
		if m := res.obj(); res.Status == 200 && m != nil {
			prm, got = m, cd
			cs.ok(jsonContentType(res.Header.Get("Content-Type")), "protected resource metadata is application/json",
				res.Header.Get("Content-Type"), "RFC 9728 §3.2")
			break
		}
	}
	out["resource_metadata_tried"] = tried
	ref := "RFC 9728 §3"
	if mcp {
		ref = mcpDiscRef
	}
	if prm == nil {
		cs.add("protected resource metadata found", "fail", fmt.Sprintf("tried %d URL(s); none answered 200 with a JSON object", len(tried)), ref)
		if mcp {
			legacyAuthServer(c, u, target, &cs, out)
		}
		probeTokens(c, target, "", mcp, &cs, out)
		out["checks"] = cs
		return out, nil
	}
	cs.add("protected resource metadata found", "pass", got.url+" ("+got.how+")", ref)
	out["resource_metadata_url"] = got.url
	out["resource_metadata"] = prm

	resource := str(prm["resource"])
	if cs.ok(resource != "", "metadata has resource", "", "RFC 9728 §2") {
		switch {
		case resource == got.resource:
			cs.add("resource matches the URL it was discovered from", "pass", resource, "RFC 9728 §3.3")
		case got.how == "well-known (root)" && resource == target:
			// MCP's root fallback: the root document describes the server at
			// its path. RFC 9728 alone would expect the origin.
			cs.add("resource matches the URL it was discovered from", "pass", resource+" (root metadata naming the resource's path, as MCP's fallback allows)", mcpDiscRef)
		default:
			detail := fmt.Sprintf("metadata resource=%q, expected %q: a client must not use this metadata", resource, got.resource)
			if strings.TrimSuffix(resource, "/") == strings.TrimSuffix(got.resource, "/") {
				detail += " (they differ only in a trailing slash, which still counts)"
			}
			cs.add("resource matches the URL it was discovered from", "fail", detail, "RFC 9728 §3.3")
		}
		if ru, err := url.Parse(resource); err != nil || ru.Fragment != "" || strings.Contains(resource, "#") {
			cs.add("resource has no fragment", "fail", resource, "RFC 9728 §1.2, RFC 8707 §2")
		}
		if !httpsOrLoopback(resource) {
			cs.add("resource uses https", "fail", resource, "RFC 9728 §1.2")
		}
	}

	servers := metaList(prm, "authorization_servers")
	if mcp {
		cs.ok(len(servers) > 0, "MCP: authorization_servers names at least one server", strings.Join(servers, ", "), mcpDiscRef)
	} else if len(servers) == 0 {
		cs.add("authorization_servers", "info", "none listed: the client must know the authorization server some other way", "RFC 9728 §2")
	}
	if bm, ok := prm["bearer_methods_supported"]; ok {
		methods := metaList(prm, "bearer_methods_supported")
		switch {
		case len(methods) == 0:
			cs.add("bearer_methods_supported", "info", "empty: the resource accepts no bearer tokens", "RFC 9728 §2")
		case contains(methods, "query"):
			level := "warn"
			if mcp {
				level = "fail"
			}
			cs.add("bearer tokens not accepted in the query string", level, fmt.Sprint(bm), "RFC 6750 §2.3, OAuth 2.1 §5.1")
		default:
			cs.add("bearer_methods_supported", "info", strings.Join(methods, ", "), "RFC 9728 §2")
		}
	}
	scopes := metaList(prm, "scopes_supported")
	if mcp && contains(scopes, "offline_access") {
		cs.add("MCP: scopes_supported leaves out offline_access", "warn", "refresh tokens are not a resource requirement", mcpAuthRef+" (Refresh Tokens)")
	}
	for _, k := range []string{"jwks_uri", "resource_documentation", "resource_policy_uri", "resource_tos_uri"} {
		if v := str(prm[k]); v != "" && !httpsOrLoopback(v) {
			cs.add("https: "+k, "fail", v, "RFC 9728 §2")
		}
	}
	if sm := str(prm["signed_metadata"]); sm != "" {
		detail := "present; idpdbg shows it but does not verify it (no key to trust it with)"
		if claims, err := decodeJWTPart(sm, 1); err == nil {
			out["signed_metadata_claims"] = claims
		}
		cs.add("signed_metadata", "info", detail, "RFC 9728 §2.2")
	}
	var offered []string
	if prm["dpop_bound_access_tokens_required"] == true {
		offered = append(offered, "DPoP-bound tokens required")
	}
	if prm["tls_client_certificate_bound_access_tokens"] == true {
		offered = append(offered, "mTLS-bound tokens")
	}
	if len(offered) > 0 {
		cs.add("sender-constrained tokens", "info", strings.Join(offered, ", "), "RFC 9728 §2")
	}

	if len(servers) > maxAuthServers {
		cs.add("authorization servers checked", "info", fmt.Sprintf("%d listed; checking the first %d", len(servers), maxAuthServers), "")
		servers = servers[:maxAuthServers]
	}
	asOut := []M{}
	for _, iss := range servers {
		asOut = append(asOut, checkAuthServer(c, iss, resource, mcp, &cs))
	}
	if len(asOut) > 0 {
		out["authorization_servers"] = asOut
	}
	probeTokens(c, target, resource, mcp, &cs, out)
	out["checks"] = cs
	return out, nil
}

// decodeJWTPart decodes one part (0 header, 1 claims) of a compact JWS.
func decodeJWTPart(tok string, i int) (M, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("not a compact JWS")
	}
	b, err := b64urlDecode(parts[i])
	if err != nil {
		return nil, err
	}
	var m M
	return m, json.Unmarshal(b, &m)
}

// probeResource makes the request a client makes before it has a token and
// checks the answer. It returns the resource_metadata URL from the
// challenge, if there is one.
func probeResource(c *Ctx, target string, mcp bool, cs *Checks, out M) string {
	method, hdr, body := probeRequest(c, mcp, mcpVersion)
	res, err := c.do(method, target, hdr, body)
	probe := M{"method": method}
	out["probe"] = probe
	if err != nil {
		probe["error"] = err.Error()
		cs.add("resource answers", "fail", err.Error(), "")
		return ""
	}
	if body != nil && (res.Status == 400 || res.Status == 422) && jsonRPCError(res) != "" {
		// Refused before authorization, as if the request were malformed:
		// often a server that does not know this protocol version. Try the
		// one before, so the authorization checks still run.
		first := fmt.Sprintf("HTTP %d (%s)", res.Status, jsonRPCError(res))
		_, hdr2, body2 := probeRequest(c, mcp, mcpPrevVersion)
		if res2, err2 := c.do(method, target, hdr2, body2); err2 == nil && res2.Status != res.Status {
			cs.add("MCP: initialize with protocol version "+mcpVersion, "warn",
				fmt.Sprintf("%s, while %s got HTTP %d: a server answers initialize with a version it supports, not an error", first, mcpPrevVersion, res2.Status), mcpLifeRef)
			probe["protocol_version"] = mcpPrevVersion
			probe["refused_version"] = M{"version": mcpVersion, "status": res.Status}
			res = res2
		}
	}
	probe["status"] = res.Status
	www := res.Header.Values("WWW-Authenticate")
	challenges := parseChallenges(www)
	if len(www) > 0 {
		probe["www_authenticate"] = www
		probe["challenges"] = challenges
	}
	switch {
	case res.Status == 401:
		cs.add("a request without a token is refused with 401", "pass", "", "RFC 6750 §3")
	case res.Status >= 200 && res.Status < 300:
		detail := fmt.Sprintf("HTTP %d without a token: the resource is not protected at this URL and method", res.Status)
		if mcp {
			detail += " (authorization is optional in MCP)"
		}
		cs.add("a request without a token is refused with 401", "info", detail, "RFC 6750 §3")
	case res.Status >= 300 && res.Status < 400:
		cs.add("a request without a token is refused with 401", "warn",
			fmt.Sprintf("HTTP %d to %s: an API should answer 401 with a challenge, not redirect to a sign-in page", res.Status, res.Header.Get("Location")), "RFC 6750 §3")
	default:
		cs.add("a request without a token is refused with 401", "warn", fmt.Sprintf("HTTP %d", res.Status), "RFC 6750 §3")
	}
	if res.Status != 401 && res.Status != 403 {
		return ""
	}
	if !cs.ok(len(www) > 0, "the refusal carries WWW-Authenticate", "", "RFC 9110 §11.6.1, RFC 6750 §3") {
		return ""
	}
	schemes := []string{}
	for _, ch := range challenges {
		schemes = append(schemes, ch.Scheme)
	}
	bearer := findChallenge(challenges, "Bearer")
	if bearer == nil && findChallenge(challenges, "DPoP") != nil {
		bearer = findChallenge(challenges, "DPoP")
	}
	if !cs.ok(bearer != nil, "a Bearer (or DPoP) challenge is offered", strings.Join(schemes, ", "), "RFC 6750 §3, RFC 9449 §7.1") {
		return ""
	}
	if e := bearer.Params["error"]; e != "" && res.Status == 401 {
		cs.add("no error code when the request had no token", "warn", "error="+e, "RFC 6750 §3.1")
	}
	sc := bearer.Params["scope"]
	switch {
	case sc != "":
		cs.add("challenge names the scopes needed", "pass", sc, "RFC 6750 §3")
		if mcp && contains(strings.Fields(sc), "offline_access") {
			cs.add("MCP: challenge scope leaves out offline_access", "warn", "refresh tokens are not a resource requirement", mcpAuthRef+" (Refresh Tokens)")
		}
	case mcp:
		cs.add("MCP: challenge names the scopes needed", "warn", "no scope parameter: clients fall back to scopes_supported", mcpAuthRef+" (Scope Selection Strategy)")
	}
	rm := bearer.Params["resource_metadata"]
	if rm == "" {
		level := "info"
		if mcp {
			level = "warn"
		}
		cs.add("challenge points to the resource metadata", level, "no resource_metadata parameter: clients fall back to the well-known URLs", "RFC 9728 §5.1")
		return ""
	}
	ru, err := url.Parse(rm)
	if err != nil || !ru.IsAbs() {
		cs.add("challenge points to the resource metadata", "fail", "resource_metadata is not an absolute URL: "+rm, "RFC 9728 §5.1")
		return ""
	}
	cs.add("challenge points to the resource metadata", "pass", rm, "RFC 9728 §5.1")
	return rm
}

// checkAuthServer discovers one authorization server's metadata the way MCP
// clients must and checks what an MCP client relies on.
// legacyAuthServer looks for what MCP 2025-03-26 had clients use before
// protected resource metadata: authorization server metadata at the MCP
// server's own origin. Clients that follow the current specification do not
// look there, but finding it says what the server expects, and the
// authorization server can still be checked.
func legacyAuthServer(c *Ctx, u *url.URL, target string, cs *Checks, out M) {
	origin := u.Scheme + "://" + u.Host
	mu := origin + "/.well-known/oauth-authorization-server"
	res, err := c.do("GET", mu, map[string]string{"Accept": "application/json"}, nil)
	if err != nil || res.Status != 200 || res.obj() == nil {
		return
	}
	cs.add("MCP: authorization server metadata at the server's own origin", "warn",
		mu+": the 2025-03-26 discovery rule. Since 2025-06-18 clients find the authorization server through protected resource metadata, so current clients will not find this one", mcpDiscRef)
	iss := str(res.obj()["issuer"])
	if iss == "" {
		iss = origin
	}
	out["legacy_authorization_server_metadata_url"] = mu
	out["authorization_servers"] = []M{checkAuthServer(c, iss, target, true, cs)}
}

func checkAuthServer(c *Ctx, issuer, resource string, mcp bool, cs *Checks) M {
	p := "authorization server " + issuer + ": "
	r := M{"issuer": issuer}
	iu, err := url.Parse(issuer)
	if err != nil || !iu.IsAbs() || iu.RawQuery != "" || iu.Fragment != "" {
		cs.add(p+"is a valid issuer identifier", "fail", "an issuer is an https URL without query or fragment", "RFC 8414 §2")
		return r
	}
	if !httpsOrLoopback(issuer) {
		cs.add(p+"issuer uses https", "fail", issuer, "RFC 8414 §2")
	}
	var meta M
	tried := []M{}
	for _, mu := range asCandidates(issuer) {
		res, err := c.do("GET", mu, map[string]string{"Accept": "application/json"}, nil)
		t := M{"url": mu}
		tried = append(tried, t)
		if err != nil {
			t["error"] = err.Error()
			continue
		}
		t["status"] = res.Status
		if m := res.obj(); res.Status == 200 && m != nil {
			meta = m
			r["metadata_url"] = mu
			break
		}
	}
	r["tried"] = tried
	ref := "RFC 8414 §3.1"
	if mcp {
		ref = mcpDiscRef
	}
	if meta == nil {
		cs.add(p+"metadata found", "fail", fmt.Sprintf("tried %d URL(s); none answered 200 with a JSON object", len(tried)), ref)
		return r
	}
	cs.add(p+"metadata found", "pass", str(r["metadata_url"]), ref)
	r["metadata"] = meta
	if !cs.ok(str(meta["issuer"]) == issuer, p+"issuer is identical to the one listed", fmt.Sprintf("metadata issuer=%q", str(meta["issuer"])), "RFC 8414 §3.3, OIDC Discovery §4.3") {
		cs.add(p+"metadata used", "info", "a client must not use metadata naming another issuer; the remaining checks are skipped", ref)
		return r
	}
	for _, k := range sortedKeys(meta) {
		if v := str(meta[k]); (strings.HasSuffix(k, "_endpoint") || k == "jwks_uri") && v != "" && !httpsOrLoopback(v) {
			cs.add(p+"https: "+k, "fail", v, "RFC 8414 §2, OAuth 2.1 §1.5")
		}
	}
	grants := metaList(meta, "grant_types_supported")
	if _, ok := meta["grant_types_supported"]; !ok {
		grants = []string{"authorization_code", "implicit"} // RFC 8414 §2 default
	}
	if contains(grants, "authorization_code") {
		cs.ok(str(meta["authorization_endpoint"]) != "", p+"authorization_endpoint", "", "RFC 8414 §2")
	}
	cs.ok(str(meta["token_endpoint"]) != "", p+"token_endpoint", "", "RFC 8414 §2")
	methods := metaList(meta, "code_challenge_methods_supported")
	_, hasPKCE := meta["code_challenge_methods_supported"]
	if mcp {
		if cs.ok(hasPKCE, p+"MCP: code_challenge_methods_supported is present", strings.Join(methods, " "), mcpSecRef+" (Authorization Code Protection)") {
			cs.ok(contains(methods, "S256"), p+"MCP: PKCE S256 offered", strings.Join(methods, " "), mcpSecRef+", OAuth 2.1 §4.1.1")
		}
	} else {
		cs.bcp(contains(methods, "S256"), p+"PKCE S256 advertised", strings.Join(methods, " "), "code_challenge_methods_supported="+strings.Join(methods, " "), "RFC 9700 §2.1.1", "warn")
	}
	if meta["authorization_response_iss_parameter_supported"] == true {
		cs.add(p+"iss in authorization responses", "pass", "", "RFC 9207 §3")
	} else {
		level := "info"
		if mcp {
			level = "warn"
		}
		cs.add(p+"iss in authorization responses", level, "authorization_response_iss_parameter_supported is not true: no mix-up defence", "RFC 9207 §3")
	}
	cimd := meta["client_id_metadata_document_supported"] == true
	dcr := str(meta["registration_endpoint"]) != ""
	var ways []string
	if cimd {
		ways = append(ways, "Client ID Metadata Documents")
	}
	if dcr {
		ways = append(ways, "Dynamic Client Registration")
	}
	if mcp {
		if cimd {
			cs.add(p+"MCP: Client ID Metadata Documents supported", "pass", "", mcpRegRef)
		} else {
			cs.add(p+"MCP: Client ID Metadata Documents supported", "warn", "client_id_metadata_document_supported is not true", mcpRegRef)
		}
		if dcr {
			cs.add(p+"MCP: Dynamic Client Registration offered", "info", "registration_endpoint is offered; MCP deprecates it in favour of Client ID Metadata Documents", mcpRegRef)
		}
		if !cimd && !dcr {
			cs.add(p+"MCP: how clients register", "info", "neither Client ID Metadata Documents nor Dynamic Client Registration: clients need a pre-registered client_id", mcpRegRef)
		}
	} else {
		detail := strings.Join(ways, ", ")
		if detail == "" {
			detail = "neither Client ID Metadata Documents nor Dynamic Client Registration: clients need a pre-registered client_id"
		}
		cs.add(p+"client registration", "info", detail, "RFC 7591, draft-ietf-oauth-client-id-metadata-document")
	}
	if prs := metaList(meta, "protected_resources"); len(prs) > 0 && resource != "" {
		cs.warn(contains(prs, resource), p+"protected_resources lists the resource", strings.Join(prs, ", "), "RFC 9728 §4")
	}
	return r
}

func init() {
	register(&Op{
		Name: "oidc.resource",
		// The requests may carry the caller's method and path with a
		// token, so MCP clients should ask before running it.
		SideEffects: true,
		Summary:     "Discover a protected resource (an API or an MCP server) as a client meets it: a request without a token, the 401 and its WWW-Authenticate challenge (RFC 6750, RFC 9728 §5.1), the protected resource metadata (RFC 9728), and each authorization server it names, discovered and checked as an MCP client relies on it (issuer, PKCE, iss, client registration). With mcp, also judged against the MCP authorization specification (" + mcpVersion + "). Given tokens, checks that the resource accepts its own and refuses one issued for another resource; otherwise sends no credentials.",
		Params: []Param{
			{Name: "resource_url", Type: "string", Required: true, Desc: "The resource or MCP server URL, e.g. https://mcp.example.com/mcp, or its metadata URL (.../.well-known/oauth-protected-resource...)"},
			{Name: "mcp", Type: "bool", Desc: "Also judge against the MCP authorization specification (" + mcpVersion + "): authorization_servers required, PKCE metadata required, scope in the challenge, Client ID Metadata Documents, RFC 9207 iss. The request without a token is then an MCP initialize (POST)"},
			{Name: "method", Type: "string", Enum: []string{"GET", "POST", "HEAD"}, Desc: "Method of the requests to the resource; default GET, or POST (an MCP initialize) with mcp"},
			{Name: "access_token", Type: "string", Secret: true, File: true, Desc: "A token issued for this resource: it must be accepted. Sent only in the Authorization header"},
			{Name: "other_audience_token", Type: "string", Secret: true, File: true, Desc: "A token from the same authorization server issued for another resource: it must be refused with 401 invalid_token (audience binding, no token passthrough)"},
		},
		Run: runResource,
	})
}

// refuseStoredTokenRequest keeps a stored token to the request it was
// stored for. Over MCP the caller picks the method and path, so with a
// token from a profile or the environment only a safe request is sent (GET,
// HEAD, or the fixed MCP initialize), and a profile token goes only to the
// profile's own resource_url, not to another path on its origin.
func refuseStoredTokenRequest(c *Ctx, mcp bool) error {
	if c.CLI {
		return nil
	}
	for _, which := range []string{"access_token", "other_audience_token"} {
		if c.Str(which) == "" || c.fromCall(which) {
			continue
		}
		// The MCP initialize's body is fixed (probeRequest), never the caller's.
		if m := strings.ToUpper(c.Str("method")); !(m == "" || m == "GET" || m == "HEAD" || m == "POST" && mcp) {
			return fmt.Errorf("refusing method %s with the stored %s over MCP: only GET, HEAD or an MCP initialize is sent with a stored token; pass the token in the call", m, which)
		}
		if c.stored[which] == "profile" && c.fromCall("resource_url") {
			return fmt.Errorf("refusing to send the stored %s to a resource_url given in the call: set resource_url in the profile, or pass the token in the call", which)
		}
	}
	return nil
}

// probeRequest is the request sent to the resource: a GET, or with mcp an
// MCP initialize, unless method says otherwise. Headers are fresh each call.
func probeRequest(c *Ctx, mcp bool, ver string) (string, map[string]string, []byte) {
	method := strings.ToUpper(c.Str("method"))
	if method == "" {
		method = "GET"
		if mcp {
			method = "POST"
		}
	}
	hdr := map[string]string{"Accept": "application/json"}
	var body []byte
	if mcp && method == "POST" {
		hdr = map[string]string{
			"Accept":               "application/json, text/event-stream",
			"Content-Type":         "application/json",
			"MCP-Protocol-Version": ver,
		}
		body, _ = json.Marshal(M{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": M{
			"protocolVersion": ver, "capabilities": M{},
			"clientInfo": M{"name": "idpdbg", "version": version}}})
	}
	return method, hdr, body
}

// jsonRPCError is a JSON-RPC error's code and message in a response, or "".
func jsonRPCError(res *httpResult) string {
	e, _ := res.obj()["error"].(map[string]any)
	if e == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprintf("%v %s", e["code"], str(e["message"])))
}

// tokenAudience is a JWT access token's aud, unverified, for the report;
// nil for an opaque token.
func tokenAudience(tok string) []string {
	claims, err := decodeJWTPart(tok, 1)
	if err != nil {
		return nil
	}
	switch a := claims["aud"].(type) {
	case string:
		return []string{a}
	case []any:
		var out []string
		for _, v := range a {
			out = append(out, str(v))
		}
		return out
	}
	return []string{}
}

// probeTokens sends the resource the tokens given in the call: its own must
// be accepted, one issued for another resource refused (RFC 8707, RFC 9068
// §4, and MCP's audience binding). Only the status and the challenge are
// kept from each answer.
func probeTokens(c *Ctx, target, resource string, mcp bool, cs *Checks, out M) {
	audRef := "RFC 8707 §2, RFC 9068 §4"
	if mcp {
		audRef = mcpSecRef + " (Access Token Privilege Restriction), RFC 8707 §2"
	}
	ids := []string{target}
	if resource != "" && resource != target {
		ids = append(ids, resource)
	}
	names := func(aud []string) bool {
		for _, id := range ids {
			if contains(aud, id) {
				return true
			}
		}
		return false
	}
	var probes []M
	for _, which := range []string{"access_token", "other_audience_token"} {
		tok := strings.TrimSpace(c.Str(which))
		if tok == "" {
			continue
		}
		ver := mcpVersion
		if p, _ := out["probe"].(M); p != nil && p["protocol_version"] != nil {
			ver = str(p["protocol_version"])
		}
		method, hdr, body := probeRequest(c, mcp, ver)
		hdr["Authorization"] = "Bearer " + tok
		p := M{"token": which, "method": method}
		probes = append(probes, p)
		aud := tokenAudience(tok)
		if aud != nil {
			p["aud"] = aud
		}
		res, err := c.do(method, target, hdr, body)
		if err != nil {
			p["error"] = err.Error()
			cs.add(which+": resource answers", "fail", err.Error(), "")
			continue
		}
		p["status"] = res.Status
		ch := parseChallenges(res.Header.Values("WWW-Authenticate"))
		if len(ch) > 0 {
			p["challenges"] = ch
		}
		errCode := ""
		if b := findChallenge(ch, "Bearer"); b != nil {
			errCode = b.Params["error"]
		}
		ok := res.Status >= 200 && res.Status < 300
		if which == "access_token" {
			switch {
			case ok:
				cs.add("access_token is accepted", "pass", fmt.Sprintf("HTTP %d", res.Status), "RFC 6750 §2.1")
			case res.Status == 401 || res.Status == 403:
				cs.add("access_token is accepted", "fail", fmt.Sprintf("HTTP %d %s", res.Status, errCode), "RFC 6750 §3.1")
			default:
				cs.add("access_token is accepted", "warn", fmt.Sprintf("HTTP %d", res.Status), "RFC 6750 §2.1")
			}
			if aud != nil && !names(aud) {
				cs.add("access_token: aud names the resource", "info", fmt.Sprintf("aud=%v (unverified); the resource is %s", aud, strings.Join(ids, " or ")), audRef)
			}
			continue
		}
		if aud != nil && names(aud) {
			cs.add("other_audience_token: aud names another resource", "warn", fmt.Sprintf("aud=%v names this resource, so its refusal proves nothing about audience checks", aud), audRef)
		}
		switch {
		case ok:
			cs.add("a token for another resource is refused", "fail", fmt.Sprintf("HTTP %d: the resource accepted a token issued for another audience (token passthrough is possible)", res.Status), audRef)
		case res.Status == 401:
			cs.add("a token for another resource is refused", "pass", "HTTP 401", audRef)
			cs.warn(errCode == "invalid_token", "refusal says invalid_token", "error="+errCode, "RFC 6750 §3.1")
		case res.Status == 403:
			cs.add("a token for another resource is refused", "pass", "HTTP 403", audRef)
			cs.add("refusal says invalid_token", "warn", fmt.Sprintf("HTTP 403 error=%s: a token for another audience is invalid here (401 invalid_token); 403 insufficient_scope is for a valid token lacking scope", errCode), "RFC 6750 §3.1")
		default:
			cs.add("a token for another resource is refused", "warn", fmt.Sprintf("HTTP %d", res.Status), audRef)
		}
	}
	if len(probes) > 0 {
		out["token_probes"] = probes
	}
}
