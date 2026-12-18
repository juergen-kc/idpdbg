package main

import (
	"fmt"
	"net/url"
	"strings"
)

// oidc.client_metadata: an OAuth client that identifies itself with a URL
// (draft-ietf-oauth-client-id-metadata-document), checked the way an
// authorization server must check it before trusting the client: the
// Client Identifier URL, the document behind it, its client authentication
// and keys, and its redirect URIs. MCP clients use this to sign in to MCP
// servers they have no prior relationship with.

const (
	cimdRef = "draft-ietf-oauth-client-id-metadata-document-03"
	// cimdMaxRead is what the draft recommends an authorization server read
	// at most (§10.11).
	cimdMaxRead = 5 * 1024
)

// symmetricAuth are token endpoint auth methods built on a shared secret,
// which a public document cannot carry (§4.1).
var symmetricAuth = map[string]bool{"client_secret_post": true, "client_secret_basic": true, "client_secret_jwt": true}

// privateJWKMembers are the JWK members that hold private key material.
var privateJWKMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

// checkClientIDURL holds a Client Identifier URL to §3.
func checkClientIDURL(raw string, cs *Checks) {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() {
		cs.add("client_id is an absolute URL", "fail", raw, cimdRef+" §3")
		return
	}
	cs.ok(u.Scheme == "https", "client_id uses https", u.Scheme, cimdRef+" §3")
	cs.ok(u.User == nil, "client_id has no userinfo", "", cimdRef+" §3")
	cs.ok(u.EscapedPath() != "" && u.EscapedPath() != "/", "client_id has a path other than /", u.EscapedPath(), cimdRef+" §3")
	dots := false
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		if seg == "." || seg == ".." || strings.EqualFold(seg, "%2e") || strings.EqualFold(seg, "%2e%2e") || strings.EqualFold(seg, ".%2e") || strings.EqualFold(seg, "%2e.") {
			dots = true
		}
	}
	cs.ok(!dots, "client_id has no . or .. path segments", "", cimdRef+" §3")
	cs.ok(u.Fragment == "" && !strings.Contains(raw, "#"), "client_id has no fragment", "", cimdRef+" §3")
	cs.warn(u.RawQuery == "", "client_id has no query", u.RawQuery, cimdRef+" §3")
	var notes []string
	if u.Scheme != strings.ToLower(u.Scheme) || u.Host != strings.ToLower(u.Host) {
		notes = append(notes, "scheme and host should be lowercase")
	}
	if u.Port() == "443" && u.Scheme == "https" {
		notes = append(notes, "the default port :443 should be left out")
	}
	cs.warn(len(notes) == 0, "client_id is normalized", strings.Join(notes, "; ")+" (authorization servers compare it as a plain string)", cimdRef+" §3, RFC 3986 §6.2.2-6.2.3")
}

// redirectMatches applies exact matching, with RFC 8252 §7.3's exception:
// on a loopback IP literal any port matches.
func redirectMatches(registered, requested string) bool {
	if registered == requested {
		return true
	}
	r, err1 := url.Parse(registered)
	q, err2 := url.Parse(requested)
	if err1 != nil || err2 != nil || r.Scheme != "http" || q.Scheme != "http" {
		return false
	}
	h := r.Hostname()
	if h != "127.0.0.1" && h != "::1" {
		return false
	}
	return h == q.Hostname() && r.EscapedPath() == q.EscapedPath() && r.RawQuery == q.RawQuery
}

// cimdMaxKeys bounds the keys a document's checks look at: a client has a
// few, and each private member found becomes a secret to redact.
const cimdMaxKeys = 100

func runClientMetadata(c *Ctx) (M, error) {
	raw := strings.TrimSpace(c.Str("client_id_url"))
	mcp := c.Bool("mcp")
	var cs Checks
	out := M{"client_id_url": raw}
	checkClientIDURL(raw, &cs)
	if u, err := url.Parse(raw); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		out["checks"] = cs
		return out, nil
	}

	res, err := c.do("GET", raw, map[string]string{"Accept": "application/json"}, nil)
	if err != nil {
		cs.add("metadata document fetched", "fail", err.Error(), cimdRef+" §6")
		out["checks"] = cs
		return out, nil
	}
	out["status"] = res.Status
	out["size"] = len(res.Body)
	out["content_type"] = res.Header.Get("Content-Type")
	switch {
	case res.Status == 200:
		cs.add("served with 200 OK", "pass", "", cimdRef+" §4")
	case res.Status >= 300 && res.Status < 400:
		cs.add("served with 200 OK", "fail", fmt.Sprintf("HTTP %d to %s: authorization servers must not follow redirects here", res.Status, res.Header.Get("Location")), cimdRef+" §6")
	default:
		cs.add("served with 200 OK", "fail", fmt.Sprintf("HTTP %d", res.Status), cimdRef+" §4")
	}
	doc := res.obj()
	if res.Status != 200 || doc == nil {
		if res.Status == 200 {
			cs.add("the document is a JSON object", "fail", "", cimdRef+" §4")
		}
		out["checks"] = cs
		return out, nil
	}
	ct := res.Header.Get("Content-Type")
	mt, _, _ := strings.Cut(strings.ToLower(ct), ";")
	mt = strings.TrimSpace(mt)
	cs.warn(mt == "application/json" || strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json"), "served as JSON", ct, cimdRef+" §4")
	cs.warn(len(res.Body) <= cimdMaxRead, "within the 5 KB authorization servers are advised to read",
		fmt.Sprintf("%d bytes", len(res.Body)), cimdRef+" §10.11")
	out["metadata"] = doc

	// §4: the document names itself.
	cs.ok(str(doc["client_id"]) == raw, "client_id is identical to the URL it was fetched from",
		fmt.Sprintf("client_id=%q", str(doc["client_id"])), cimdRef+" §4")

	// §4.1: nothing secret in a public document.
	_, hasSecret := doc["client_secret"]
	_, hasSecretExp := doc["client_secret_expires_at"]
	cs.ok(!hasSecret && !hasSecretExp, "no client_secret", "", cimdRef+" §4.1")
	if v, ok := doc["client_secret"].(string); ok && v != "" {
		// Published by mistake, but idpdbg need not repeat it.
		c.Rec.addSecret(v)
		doc["client_secret"] = "[redacted]"
	}
	supported := metaList(doc, "token_endpoint_auth_methods_supported")
	_, hasSupported := doc["token_endpoint_auth_methods_supported"]
	single := str(doc["token_endpoint_auth_method"])
	var sym []string
	for _, m := range append(append([]string{}, supported...), single) {
		if symmetricAuth[m] && !contains(sym, m) {
			sym = append(sym, m)
		}
	}
	cs.ok(len(sym) == 0, "no client authentication with a shared secret", strings.Join(sym, ", "), cimdRef+" §4.1")
	jwks, hasJWKS := doc["jwks"]
	jwksURI := str(doc["jwks_uri"])
	if hasJWKS && jwksURI != "" {
		cs.add("not both jwks and jwks_uri", "fail", "", cimdRef+" §4.1, RFC 7591 §2")
	}
	var keys []M
	if hasJWKS {
		for _, k := range jwksKeys(jwks) {
			keys = append(keys, k)
		}
	}
	if jwksURI != "" && !hasJWKS {
		if !httpsOrLoopback(jwksURI) {
			cs.add("https: jwks_uri", "fail", jwksURI, cimdRef+" §4.4")
		}
		kr, err := c.do("GET", jwksURI, map[string]string{"Accept": "application/json"}, nil)
		switch {
		case err != nil:
			cs.add("jwks_uri is reachable", "fail", err.Error(), cimdRef+" §5")
		case kr.Status != 200:
			cs.add("jwks_uri is reachable", "fail", fmt.Sprintf("HTTP %d", kr.Status), cimdRef+" §5")
		default:
			keys = jwksKeys(kr.JSON)
			cs.add("jwks_uri is reachable", "pass", fmt.Sprintf("%d key(s)", len(keys)), cimdRef+" §5")
		}
	}
	if len(keys) > cimdMaxKeys {
		cs.add("keys checked", "info", fmt.Sprintf("%d keys; checking the first %d", len(keys), cimdMaxKeys), "")
		keys = keys[:cimdMaxKeys]
	}
	var leaked []string
	var descs []M
	seen := map[string]bool{}
	for i, k := range keys {
		pub := M{}
		for name, v := range k {
			if contains(privateJWKMembers, name) {
				leaked = append(leaked, fmt.Sprintf("key %d (kid %q): %s", i, str(k["kid"]), name))
				if sv, ok := v.(string); ok && sv != "" && !seen[sv] {
					seen[sv] = true
					c.Rec.addSecret(sv)
				}
				k[name] = "[redacted]"
				continue
			}
			pub[name] = v
		}
		descs = append(descs, describeJWK(pub))
	}
	if hasSecret || len(leaked) > 0 {
		c.Rec.rescrub() // the trace recorded them before they were known
	}
	if len(keys) > 0 {
		cs.ok(len(leaked) == 0, "keys are public keys only", strings.Join(leaked, "; "), cimdRef+" §4.1")
		out["keys"] = descs
	}

	// §5: client authentication.
	switch {
	case hasSupported && single != "":
		cs.ok(contains(supported, single), "token_endpoint_auth_method is among token_endpoint_auth_methods_supported",
			single+" in "+strings.Join(supported, ", "), cimdRef+" §5")
	case hasSupported:
		cs.add("token_endpoint_auth_methods_supported", "pass", strings.Join(supported, ", "), cimdRef+" §5")
	case single != "":
		detail := "only token_endpoint_auth_method=" + single + ", which is NOT RECOMMENDED: it ties the client to one method at every server"
		if single == "none" {
			detail += `; a public client lists it as "token_endpoint_auth_methods_supported": ["none"]`
		}
		cs.add("token_endpoint_auth_methods_supported", "warn", detail, cimdRef+" §5")
	default:
		cs.add("token_endpoint_auth_methods_supported", "warn", "neither it nor token_endpoint_auth_method: authorization servers assume none, a public client", cimdRef+" §5")
	}
	methods := supported
	if single != "" && !contains(methods, single) {
		methods = append(methods, single)
	}
	if contains(methods, "private_key_jwt") {
		cs.ok(len(keys) > 0, "private_key_jwt has keys to verify with", "jwks or jwks_uri with at least one key", cimdRef+" §5")
	}

	// §4.2: redirect URIs.
	grants := metaList(doc, "grant_types")
	if _, ok := doc["grant_types"]; !ok {
		grants = []string{"authorization_code"} // RFC 7591 §2 default
	}
	for _, g := range []string{"implicit", "password"} {
		if contains(grants, g) {
			cs.add("grant_types leave out "+g, "warn", "", "RFC 9700 §2.1.2, §2.4")
		}
	}
	redirects := metaList(doc, "redirect_uris")
	needsRedirect := contains(grants, "authorization_code") || contains(grants, "implicit")
	if needsRedirect || mcp {
		level := "warn"
		if mcp {
			level = "fail"
		}
		if len(redirects) == 0 {
			cs.add("redirect_uris registered", level, "none: the authorization code flow has nowhere to return to", cimdRef+" §4.2")
		} else {
			cs.add("redirect_uris registered", "pass", strings.Join(redirects, ", "), cimdRef+" §4.2")
		}
	}
	for _, r := range redirects {
		ru, err := url.Parse(r)
		switch {
		case err != nil || !ru.IsAbs():
			cs.add("redirect URI "+r, "fail", "not an absolute URI", "RFC 6749 §3.1.2")
			continue
		case ru.Fragment != "" || strings.Contains(r, "#"):
			cs.add("redirect URI "+r, "fail", "has a fragment", "RFC 6749 §3.1.2")
			continue
		}
		switch ru.Scheme {
		case "https":
		case "http":
			h := ru.Hostname()
			switch {
			case h == "127.0.0.1" || h == "::1":
			case h == "localhost":
				cs.add("redirect URI "+r, "info", "localhost: a loopback IP literal (127.0.0.1) is preferred, and only on it may the port vary", "RFC 8252 §7.3, §8.3")
			default:
				level := "warn"
				if mcp {
					level = "fail"
				}
				cs.add("redirect URI "+r, level, "http on a host other than loopback", mcpSecRef+" (Communication Security), RFC 9700 §2.6")
			}
		default:
			cs.add("redirect URI "+r, "info", "private-use scheme "+ru.Scheme+": a native app's redirect", "RFC 8252 §7.1")
		}
	}
	if want := strings.TrimSpace(c.Str("redirect_uri")); want != "" {
		match := ""
		for _, r := range redirects {
			if redirectMatches(r, want) {
				match = r
				break
			}
		}
		detail := "no registered redirect URI matches it exactly"
		if match != "" {
			detail = "matches " + match
		}
		cs.ok(match != "", "redirect_uri is registered", detail, cimdRef+" §4.2, RFC 9700 §4.1.3")
	}

	// §4.4: informative URIs are shown to the person signing in.
	for _, k := range []string{"client_uri", "logo_uri", "policy_uri", "tos_uri"} {
		if v := str(doc[k]); v != "" && !httpsOrLoopback(v) {
			cs.add("https: "+k, "warn", v, cimdRef+" §4.4")
		}
	}
	if mcp {
		cs.ok(str(doc["client_name"]) != "", "MCP: client_name", str(doc["client_name"]), mcpRegRef)
	} else if str(doc["client_name"]) == "" {
		cs.add("client_name", "info", "none: the authorization server can show only the URL's host", cimdRef+" §10.6")
	}
	out["checks"] = cs
	return out, nil
}

func init() {
	register(&Op{
		Name:    "oidc.client_metadata",
		Summary: "Check an OAuth Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document-03), as MCP clients use to sign in without registration: the Client Identifier URL, the document behind it (200 OK, no redirect, client_id identical to the URL, size), no shared secrets or private keys, client authentication methods and their keys (jwks or jwks_uri), and redirect URIs, the way an authorization server must check them. With mcp, also MCP's required fields and redirect rules.",
		Params: []Param{
			{Name: "client_id_url", Type: "string", Required: true, Desc: "The client's Client Identifier URL, e.g. https://app.example.com/oauth/client-metadata.json"},
			{Name: "redirect_uri", Type: "string", Desc: "A redirect URI the client will use: checked against redirect_uris by exact match (any port on a loopback IP literal)"},
			{Name: "mcp", Type: "bool", Desc: "Also judge against the MCP authorization specification (" + mcpVersion + "): client_name and redirect_uris required, redirect URIs on https or loopback"},
		},
		Run: runClientMetadata,
	})
}
