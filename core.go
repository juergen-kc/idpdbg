package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// version is set at release time with -ldflags "-X main.version=v1.2.3".
// Otherwise it is the module version recorded in the binary ("go install
// module@version", or a VCS pseudo-version for a local build), else "dev".
var version = ""

func init() {
	if version != "" {
		return
	}
	version = "dev"
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	if v := bi.Main.Version; v != "" && v != "(devel)" {
		version = v
		return
	}
	var rev, dirty string
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			if s.Value == "true" {
				dirty = "-dirty"
			}
		}
	}
	if len(rev) >= 12 {
		version = "dev-" + rev[:12] + dirty
	}
}

// M is the JSON object every operation returns.
type M = map[string]any

// Param describes one input of an operation. The CLI turns it into a flag and
// the MCP server into a JSON-schema property, so both stay in step.
type Param struct {
	Name     string
	Type     string // string | bool | int | list | json
	Desc     string
	Required bool
	Secret   bool // falls back to env IDPDBG_<NAME>; redacted in traces
	File     bool // CLI only: "@path" reads a file, "-" reads stdin
	Path     bool // value may be a file path instead of inline content (CLI or profile only)
	Explicit bool // signs or decrypts: over MCP it must be passed in the call, never taken from a profile or the environment
	Default  any
	Enum     []string
	Min, Max int // int only: the allowed range, checked when Max > 0
}

// Op is one debugger operation, exposed as `idpdbg <group> <name>` and as the
// MCP tool `<group>_<name>`.
type Op struct {
	Name     string // "group.name"
	Summary  string
	Params   []Param
	Mutating bool // changes state at the remote system
	// SideEffects: not read-only, though nothing is destroyed: it ends a
	// session, uses up a single-use code or artifact, rotates a token, or
	// pushes events. Over MCP the tool is not advertised as read-only.
	SideEffects bool
	Browser     bool // opens a browser and waits for a person
	Run         func(c *Ctx) (M, error)
}

var commonParams = []Param{
	{Name: "profile", Type: "string", Desc: "Named profile from ~/.config/idpdbg/config.json supplying defaults (or env IDPDBG_PROFILE)"},
	{Name: "trace", Type: "bool", Desc: "Include every HTTP request and response in the result (secrets in requests are redacted)"},
	{Name: "insecure", Type: "bool", Desc: "Skip TLS certificate verification"},
	{Name: "ca_cert", Type: "string", Path: true, Desc: "Also trust these CA certificates (PEM or base64 DER), e.g. an internal or Active Directory CA: inline, or a path from the CLI or a profile"},
	{Name: "timeout", Type: "int", Desc: "Per-request network timeout in seconds (1 to 600)", Default: 30, Min: 1, Max: maxTimeout},
	allowPrivateURLs,
}

// maxTimeout caps the timeout parameter. Some runs make many requests in a
// row (an EAP conversation, a TLS matrix), so an unbounded per-request
// timeout would let a slow peer hold one run for hours.
const maxTimeout = 600

var registry []*Op

func register(ops ...*Op) { registry = append(registry, ops...) }

func (o *Op) group() string { g, _, _ := strings.Cut(o.Name, "."); return g }
func (o *Op) short() string { _, n, _ := strings.Cut(o.Name, "."); return n }
func (o *Op) tool() string  { return strings.ReplaceAll(o.Name, ".", "_") }

func (o *Op) allParams() []Param {
	ps := append(append([]Param{}, o.Params...), groupParams[o.group()]...)
	return append(ps, commonParams...)
}

func findOp(name string) *Op {
	name = strings.ReplaceAll(strings.ReplaceAll(name, "_", "."), "-", ".")
	for _, o := range registry {
		if strings.ReplaceAll(strings.ReplaceAll(o.Name, "_", "."), "-", ".") == name {
			return o
		}
	}
	return nil
}

// Ctx is what an operation runs with.
type Ctx struct {
	context.Context
	Op    *Op
	Args  M
	Rec   *Recorder
	TLS   *tls.Config // base TLS client configuration: insecure and ca_cert applied
	CLI   bool
	dpop  crypto.Signer // DPoP key for this run, created on first use
	guard *secretGuard  // where stored credentials may go, when one is in use
	// stored says which arguments came from a profile or the environment
	// rather than from the call ("profile" or "env").
	stored map[string]string
	Log    func(format string, a ...any) // progress for a person (stderr / MCP log notification)
}

// profileSets prefixes the stored-map key that records a profile setting a
// parameter the call overrode.
const profileSets = "profile-sets:"

// profileNames reports whether the selected profile sets a parameter,
// whether or not the call overrode it.
func (c *Ctx) profileNames(n string) bool {
	return c.stored[n] == "profile" || c.stored[profileSets+n] != ""
}

// fromCall reports whether an argument was passed in the call itself, not
// taken from a profile or the environment.
func (c *Ctx) fromCall(n string) bool { return c.stored[n] == "" }

// localSocketOK holds an MCP caller to Unix sockets for a local service
// (a SPIRE agent's Workload API): no TCP endpoint from the call. A profile
// or the CLI may name any address.
func localSocketOK(c *Ctx, param, addr string) error {
	if c.CLI || !c.fromCall(param) || !strings.Contains(addr, "://") || strings.HasPrefix(addr, "unix://") {
		return nil
	}
	return fmt.Errorf("%s: over MCP only a unix:// socket may be passed in the call; set a TCP address in a profile or use the CLI", param)
}

func (c *Ctx) Str(n string) string {
	if v, ok := c.Args[n].(string); ok {
		return v
	}
	return ""
}
func (c *Ctx) Bool(n string) bool { v, _ := c.Args[n].(bool); return v }
func (c *Ctx) Int(n string) int   { v, _ := c.Args[n].(int); return v }
func (c *Ctx) List(n string) []string {
	v, _ := c.Args[n].([]string)
	return v
}
func (c *Ctx) Has(n string) bool { _, ok := c.Args[n]; return ok }

// ---- checks ----

// Check is one spec-conformance finding attached to a result.
type Check struct {
	Name   string `json:"check"`
	Status string `json:"status"` // pass | fail | warn | info
	Detail string `json:"detail,omitempty"`
	Ref    string `json:"ref,omitempty"`
	bcp    bool   // an unmet OAuth 2.0 Security BCP recommendation: strict mode fails it
}

type Checks []Check

func (cs *Checks) add(name, status, detail, ref string) {
	*cs = append(*cs, Check{Name: name, Status: status, Detail: detail, Ref: ref})
}

// bcp records an OAuth 2.0 Security BCP (RFC 9700) requirement or
// recommendation: pass with okDetail when met, otherwise level ("warn" or
// "info") with badDetail, marked so that strict mode turns it into a failure.
func (cs *Checks) bcp(met bool, name, okDetail, badDetail, ref, level string) bool {
	if met {
		cs.add(name, "pass", okDetail, ref)
		return true
	}
	*cs = append(*cs, Check{Name: name, Status: level, Detail: badDetail, Ref: ref, bcp: true})
	return false
}

// pStrict is taken by every oidc operation.
var pStrict = Param{Name: "strict", Type: "bool", Desc: "Judge against the OAuth 2.0 Security BCP (RFC 9700): every recommendation it makes that is not met becomes a failure, so exit status 2 means the server or client setup falls short of it"}

// groupParams are taken by every operation of a group, after its own.
var groupParams = map[string][]Param{"oidc": {pStrict, pFAPI}}

// applyStrict fails every unmet BCP recommendation in res, including those in
// nested results, and returns how many it changed.
func applyStrict(v any) int {
	n := 0
	switch x := v.(type) {
	case M:
		for _, k := range sortedKeys(x) {
			if cs, ok := x[k].(Checks); ok {
				for i := range cs {
					if cs[i].bcp && cs[i].Status != "fail" && cs[i].Status != "pass" {
						cs[i].Status = "fail"
						cs[i].Detail = "strict: " + cs[i].Detail
						n++
					}
				}
				continue
			}
			n += applyStrict(x[k])
		}
	case []any:
		for _, e := range x {
			n += applyStrict(e)
		}
	case []M:
		for _, e := range x {
			n += applyStrict(e)
		}
	}
	return n
}

// ok records pass when cond holds, otherwise fail.
func (cs *Checks) ok(cond bool, name, detail, ref string) bool {
	if cond {
		cs.add(name, "pass", detail, ref)
	} else {
		cs.add(name, "fail", detail, ref)
	}
	return cond
}

// warn records pass when cond holds, otherwise warn.
func (cs *Checks) warn(cond bool, name, detail, ref string) {
	if cond {
		cs.add(name, "pass", detail, ref)
	} else {
		cs.add(name, "warn", detail, ref)
	}
}

func hasFailure(res M) bool {
	cs, _ := res["checks"].(Checks)
	for _, c := range cs {
		if c.Status == "fail" {
			return true
		}
	}
	return false
}

// ---- argument preparation ----

func coerce(p Param, v any, cli bool) (any, error) {
	bad := func() (any, error) {
		return nil, fmt.Errorf("parameter %q: expected %s, got %v", p.Name, p.Type, v)
	}
	switch p.Type {
	case "string":
		s, ok := v.(string)
		if !ok {
			if v == nil {
				return bad()
			}
			s = fmt.Sprint(v)
		}
		if cli && p.File {
			if s == "-" {
				b, err := io.ReadAll(os.Stdin)
				if err != nil {
					return nil, err
				}
				s = strings.TrimSpace(string(b))
			} else if strings.HasPrefix(s, "@") {
				b, err := os.ReadFile(s[1:])
				if err != nil {
					return nil, fmt.Errorf("parameter %q: %w", p.Name, err)
				}
				s = strings.TrimSpace(string(b))
			}
		}
		if len(p.Enum) > 0 && s != "" {
			found := false
			for _, e := range p.Enum {
				found = found || e == s
			}
			if !found {
				return nil, fmt.Errorf("parameter %q: must be one of %s", p.Name, strings.Join(p.Enum, ", "))
			}
		}
		return s, nil
	case "bool":
		switch t := v.(type) {
		case bool:
			return t, nil
		case string:
			b, err := strconv.ParseBool(t)
			if err != nil {
				return bad()
			}
			return b, nil
		}
		return bad()
	case "int":
		var i int
		switch t := v.(type) {
		case int:
			i = t
		case float64:
			i = int(t)
		case string:
			n, err := strconv.Atoi(t)
			if err != nil {
				return bad()
			}
			i = n
		default:
			return bad()
		}
		if p.Max > 0 && (i < p.Min || i > p.Max) {
			return nil, fmt.Errorf("parameter %q: must be between %d and %d", p.Name, p.Min, p.Max)
		}
		return i, nil
	case "list":
		switch t := v.(type) {
		case []string:
			return t, nil
		case []any:
			out := make([]string, 0, len(t))
			for _, e := range t {
				out = append(out, fmt.Sprint(e))
			}
			return out, nil
		case string:
			if t == "" {
				return []string{}, nil
			}
			parts := strings.Split(t, ",")
			for i := range parts {
				parts[i] = strings.TrimSpace(parts[i])
			}
			return parts, nil
		}
		return bad()
	case "json":
		if s, ok := v.(string); ok {
			if cli && strings.HasPrefix(s, "@") {
				b, err := os.ReadFile(s[1:])
				if err != nil {
					return nil, fmt.Errorf("parameter %q: %w", p.Name, err)
				}
				s = string(b)
			}
			var out any
			if err := json.Unmarshal([]byte(s), &out); err != nil {
				return nil, fmt.Errorf("parameter %q: not valid JSON: %w", p.Name, err)
			}
			return out, nil
		}
		return v, nil
	}
	return v, nil
}

func configPath() string {
	if p := os.Getenv("IDPDBG_CONFIG"); p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "idpdbg", "config.json")
}

func loadProfiles() (map[string]M, error) {
	b, err := os.ReadFile(configPath())
	if errors.Is(err, os.ErrNotExist) {
		return map[string]M{}, nil
	}
	if err != nil {
		return nil, err
	}
	var cfg struct {
		Profiles map[string]M `json:"profiles"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", configPath(), err)
	}
	return cfg.Profiles, nil
}

// prepare resolves arguments: explicit > profile > env (secrets) > default.
// stored reports which values came from the profile or the environment, that
// is, were configured by the person rather than chosen by the caller.
func prepare(op *Op, raw M, cli bool) (args M, stored map[string]string, err error) {
	args, stored, _, err = prepareGuarded(op, raw, cli)
	return args, stored, err
}

// secretGuard remembers, for the length of a run, which origins a stored
// credential may reach, so destinations resolved later (from metadata, say)
// are held to the same rule as the ones passed in.
type secretGuard struct {
	active  bool
	secret  string
	allowed map[string]bool
}

// allowDestination refuses to send what to u when a stored credential is in
// use and u's origin is not allowed.
func (c *Ctx) allowDestination(what, u string) error {
	g := c.guard
	if g == nil || !g.active {
		return nil
	}
	o := targetOrigin(u)
	if o == "" || !g.allowed[o] {
		return fmt.Errorf("refusing to send %s to %s while the stored credential %q is in use: its origin is not named in the active profile or in IDPDBG_ALLOWED_HOSTS", what, u, g.secret)
	}
	return nil
}

func prepareGuarded(op *Op, raw M, cli bool) (M, map[string]string, *secretGuard, error) {
	args, stored, prof, err := resolveArgs(op, raw, cli)
	if err != nil {
		return nil, nil, nil, err
	}
	guard, err := guardStoredSecrets(op, args, raw, prof, stored, cli)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := resolvePaths(op, args, stored, cli); err != nil {
		return nil, nil, nil, err
	}
	return args, stored, guard, nil
}

var defaultPorts = map[string]string{"http": "80", "https": "443", "ldap": "389", "ldaps": "636", "kerberos": "88", "spire": "8081", "radius": "1812", "radsec": "2083"}

// targetOrigin is the scheme://host:port of a URL-valued argument, or "".
func targetOrigin(v any) string {
	s, _ := v.(string)
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		port = defaultPorts[scheme]
	}
	if port == "" {
		return "" // not a scheme this tool connects to
	}
	return scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port
}

// notDestinations are parameters whose values may look like URLs but are
// identifiers or this tool's own listeners, never somewhere a stored secret is
// sent. Every other string parameter is treated as a possible destination, so
// a parameter added later is guarded unless it is deliberately listed here.
var notDestinations = map[string]bool{
	"redirect_uri": true, "acs_url": true, "post_logout_redirect_uri": true,
	"scope": true, "audience": true, "resource": true, "client_id": true, "client_assertion_aud": true,
	"sp_entity_id": true, "filter": true, "username": true, "login_hint": true,
	"endpoint_url": true, "applies_to": true, "wtrealm": true, "events": true, // where others send data, or identifiers
	"bundle_endpoint_url": true, "endpoint_spiffe_id": true, // where a SPIRE server fetches a federated bundle
	"expected_aud": true, "origin": true, "expected_origin": true, // compared with what a token or ceremony names, never fetched
	"nonce": true, "expected_nonce": true,
	"wreply": true, "whr": true, "relay_state": true, "name_id": true, "session_index": true, // identifiers or return URLs sent or compared, never fetched
	"in_response_to": true, "expected_id": true, "state": true, "subject": true,
}

// credentialParams hold private keys or other credentials. They are not
// Secret (they carry no environment fallback and may be file paths or JSON),
// but they are credentials or sign them, so when they come from a profile
// they are guarded like secrets.
var credentialParams = map[string]bool{"client_key": true, "mtls_key": true, "dpop_key": true, "sp_key": true, "keytab": true, "armor_keytab": true, "pkinit_key": true, "holder_key": true, "svid_key": true, "tls_key": true, "eap_key": true,
	"subject_token": true, "actor_token": true, "token": true, "pre_authorized_code": true, // bearer credentials sent to a server
	"device_code": true, "code_verifier": true, "id_token_hint": true,
	"headers": true} // SCIM request headers, e.g. Authorization: Basic ...

// storedSecretNames holds every name that some operation takes as a secret
// from a profile or the environment (Secret and not Explicit). A profile
// value under one of these names is a stored credential in every operation,
// including one that declares the name as a plain parameter: a profile kept
// for oidc.resource's access_token must not become oidc.userinfo's
// unguarded access_token.
var storedSecretNames = sync.OnceValue(func() map[string]bool {
	names := map[string]bool{}
	for _, op := range registry {
		for _, p := range op.allParams() {
			if p.Secret && !p.Explicit {
				names[p.Name] = true
			}
		}
	}
	return names
})

// isCredential reports whether a value of parameter p is a credential.
func isCredential(p Param) bool {
	return p.Secret || credentialParams[p.Name] || storedSecretNames()[p.Name]
}

// guardStoredSecrets stops a stored secret (profile or environment) from being
// sent anywhere the caller picked. A profile's secrets only go to the exact
// origins (scheme, host and port) named in that profile or in
// IDPDBG_ALLOWED_HOSTS, so neither a downgrade from https to http nor another
// port on the same host gets through. Over MCP the same holds for environment
// secrets, and TLS verification cannot be switched off, because there the
// caller is a model whose arguments may have been steered by untrusted content.
func guardStoredSecrets(op *Op, args, raw, prof M, stored map[string]string, cli bool) (*secretGuard, error) {
	secret, fromProfile := "", false
	for _, p := range op.allParams() {
		if isCredential(p) && stored[p.Name] != "" {
			secret = p.Name
			fromProfile = fromProfile || stored[p.Name] == "profile"
		}
	}
	if secret == "" {
		return nil, nil
	}
	// An MCP caller may not weaken the transport a stored secret travels over.
	if !cli {
		if _, explicit := raw["insecure"]; explicit && args["insecure"] == true {
			return nil, fmt.Errorf("refusing insecure=true while the stored secret %q is in use: TLS verification can only be disabled from the CLI or in the profile", secret)
		}
		if _, explicit := raw["ca_cert"]; explicit {
			return nil, fmt.Errorf("refusing a caller-supplied ca_cert while the stored secret %q is in use: extra trust anchors can only be added from the CLI or in the profile", secret)
		}
		// The SPIRE server is verified against bundle and trust_domain, so
		// they are trust anchors too.
		for _, n := range []string{"bundle", "trust_domain"} {
			if _, explicit := raw[n]; explicit && op.group() == "spire" {
				return nil, fmt.Errorf("refusing a caller-supplied %s while the stored credential %q is in use: it decides which server is trusted, so it can only come from the CLI or the profile", n, secret)
			}
		}
		if _, explicit := raw["client_assertion_aud"]; explicit {
			return nil, fmt.Errorf("refusing a caller-supplied client_assertion_aud while the stored credential %q is in use: set it in the profile instead", secret)
		}
		// RADIUS proxies route by the realm in the user name or outer
		// identity, so a caller's realm could send a stored password to
		// another organisation's server, and server_name decides which EAP
		// server is trusted with it.
		if op.group() == "radius" && (stored["password"] != "" || stored["eap_key"] != "") {
			for _, n := range []string{"username", "anonymous_identity", "server_name", "attributes"} {
				if _, explicit := raw[n]; explicit {
					return nil, fmt.Errorf("refusing a caller-supplied %s while the stored credential %q is in use: it decides where RADIUS proxies send the credential, or which server is trusted with it, so it can only come from the CLI or the profile", n, secret)
				}
			}
			// Over UDP the shared secret is the only key hiding User-Password,
			// and radius.access's method decides whether the password is sent
			// in a form that can be attacked offline: a caller must not choose
			// either while the stored password is used.
			hide := []string{"shared_secret"}
			if op.Name == "radius.access" {
				hide = append(hide, "method")
			}
			for _, n := range hide {
				if _, explicit := raw[n]; explicit {
					return nil, fmt.Errorf("refusing a caller-supplied %s while the stored credential %q is in use: it decides how the credential is protected on the wire, so it can only come from the CLI or the profile", n, secret)
				}
			}
		}
		// A krb5.conf decides both the KDCs a stored password or key is used
		// with and the etypes that protect it.
		if _, explicit := raw["krb5_conf"]; explicit {
			return nil, fmt.Errorf("refusing a caller-supplied krb5_conf while the stored credential %q is in use: it decides the KDCs and encryption types, so it can only come from the CLI or the profile", secret)
		}
		// Kerberos etypes decide how the stored password or key protects
		// the exchange: a caller may narrow them to AES, never add RC4 or DES.
		if _, explicit := raw["etypes"]; explicit {
			ets, _ := args["etypes"].([]string)
			for _, e := range ets {
				if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(e)), "aes") {
					return nil, fmt.Errorf("refusing the caller-supplied etype %s while the stored credential %q is in use: only AES types may be chosen in the call; set others from the CLI or in the profile", e, secret)
				}
			}
		}
		if _, explicit := raw["starttls"]; explicit && args["starttls"] != true {
			return nil, fmt.Errorf("refusing starttls=false while the stored secret %q is in use: StartTLS can only be switched off from the CLI or in the profile", secret)
		}
	}
	if cli && !fromProfile {
		return nil, nil
	}
	allowed := map[string]bool{}
	for k, v := range prof {
		if notDestinations[k] {
			continue // identifiers and this tool's own listeners are never where a stored secret goes
		}
		if o := targetOrigin(v); o != "" {
			allowed[o] = true
		}
		// A profile's SPIRE server is host[:port], with or without a scheme;
		// so is a RADIUS server, where no scheme means RADIUS over UDP. A
		// bare RADIUS host is that server's authentication, accounting and
		// dynamic authorization ports, which the radius operations default to.
		if k == "server" {
			if o, _ := spireOrigin(str(v)); o != "" {
				allowed[o] = true
			}
			if s := strings.TrimSpace(str(v)); s != "" && !strings.Contains(s, "://") {
				if o := targetOrigin("radius://" + s); o != "" {
					allowed[o] = true
				}
				if u, err := url.Parse("radius://" + s); err == nil && u.Hostname() != "" && u.Port() == "" {
					for _, port := range []string{"1813", "3799"} {
						allowed["radius://"+strings.ToLower(u.Hostname())+":"+port] = true
					}
				}
			}
		}
		// A profile's KDCs are host[:port] without a scheme.
		if k == "kdc" {
			kdcs, _ := coerce(Param{Name: k, Type: "list"}, v, false)
			l, _ := kdcs.([]string)
			for _, h := range l {
				if !strings.Contains(h, ":") {
					h += ":88"
				}
				if o := targetOrigin("kerberos://" + h); o != "" {
					allowed[o] = true
				}
			}
		}
	}
	// Entries are full origins (https://host:8443) or bare hosts, which mean
	// the encrypted default ports only.
	for _, h := range strings.Split(os.Getenv("IDPDBG_ALLOWED_HOSTS"), ",") {
		h = strings.TrimSpace(h)
		switch {
		case h == "":
		case strings.Contains(h, "://"):
			if o := targetOrigin(h); o != "" {
				allowed[o] = true
			}
		default:
			allowed["https://"+strings.ToLower(h)+":443"] = true
			allowed["ldaps://"+strings.ToLower(h)+":636"] = true
			allowed["kerberos://"+strings.ToLower(h)+":88"] = true
			allowed["spire://"+strings.ToLower(h)+":8081"] = true
			allowed["radsec://"+strings.ToLower(h)+":2083"] = true
		}
	}
	params := map[string]Param{}
	for _, p := range op.allParams() {
		params[p.Name] = p
	}
	for name := range raw {
		if notDestinations[name] {
			continue
		}
		// A list is checked element by element, as each may be a destination.
		var vals []string
		switch v := args[name].(type) {
		case string:
			vals = []string{v}
		case []string:
			vals = v
		}
		for _, s := range vals {
			if err := guardDestination(secret, name, s, params[name], allowed); err != nil {
				return nil, err
			}
		}
	}
	return &secretGuard{active: true, secret: secret, allowed: allowed}, nil
}

// guardDestination checks one destination-like value against the origins
// a stored secret may go to.
func guardDestination(secret, name, s string, p Param, allowed map[string]bool) error {
	{
		if !strings.Contains(s, "://") {
			return nil
		}
		// A SPIFFE ID names a workload or agent; no operation connects to
		// one (SPIRE is reached through server or a unix:// socket), so it
		// is an identifier, not a destination.
		if strings.HasPrefix(s, "spiffe://") {
			return nil
		}
		// Anything that reads as an http(s) or ldap(s) URL is checked, whatever
		// the parameter. Only parameters that carry content (a file, inline
		// XML/PEM/JSON) may hold other text with "://" in it; the URLs inside
		// such content are checked when they are about to be used.
		o := targetOrigin(s)
		if o == "" && (p.Path || p.File || p.Type == "json") {
			return nil
		}
		// Fail closed: a URL this guard cannot place (unknown scheme, parse
		// error) is refused rather than waved through.
		if o == "" {
			return fmt.Errorf("refusing to use the stored secret %q with %s=%v: only http, https, ldap and ldaps URLs are accepted while a stored secret is in use", secret, name, s)
		}
		if !allowed[o] {
			return fmt.Errorf("refusing to use the stored secret %q with %s=%v: the origin %s is not named in the active profile or in IDPDBG_ALLOWED_HOSTS. Pass the secret explicitly, or add the origin", secret, name, s, o)
		}
	}
	return nil
}

func looksInline(s string) bool {
	s = strings.TrimSpace(s)
	return strings.HasPrefix(s, "<") || strings.HasPrefix(s, "{") || strings.Contains(s, "-----BEGIN") ||
		strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// looksLikePath reports whether a value is written the way file paths are.
func looksLikePath(s string) bool {
	s = strings.TrimSpace(s)
	if strings.ContainsAny(s, "\n\r") {
		return false
	}
	return strings.HasPrefix(s, "@") || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, "~") ||
		strings.HasPrefix(s, `.\`) || strings.HasPrefix(s, `..\`) || strings.HasPrefix(s, `\\`) || // Windows relative and UNC paths
		(len(s) > 2 && s[1] == ':' && (s[2] == '\\' || s[2] == '/'))
}

// resolvePaths replaces file-path values of Path parameters with the file's
// contents. Only the CLI and profiles may name files; over MCP a value that
// looks like a path is refused and anything else (base64, say) is content,
// so the server cannot be used to read arbitrary local files.
func resolvePaths(op *Op, args M, stored map[string]string, cli bool) error {
	for _, p := range op.allParams() {
		s, ok := args[p.Name].(string)
		if !p.Path || !ok || looksInline(s) {
			continue
		}
		if !cli && stored[p.Name] != "profile" {
			if looksLikePath(s) {
				return fmt.Errorf("parameter %q: a file path is only accepted from the CLI or a profile; over MCP pass the content inline", p.Name)
			}
			continue
		}
		b, err := os.ReadFile(strings.TrimPrefix(s, "@"))
		if err != nil {
			if looksLikePath(s) {
				if !cli {
					// Over MCP, do not show where the profile's files live.
					return fmt.Errorf("parameter %q: the file the profile names cannot be read", p.Name)
				}
				return fmt.Errorf("parameter %q: %w", p.Name, err)
			}
			continue // not a file: inline content such as base64
		}
		args[p.Name] = string(b)
	}
	return nil
}

func resolveArgs(op *Op, raw M, cli bool) (M, map[string]string, M, error) {
	params := op.allParams()
	known := map[string]Param{}
	for _, p := range params {
		known[p.Name] = p
	}
	for k := range raw {
		if _, ok := known[k]; !ok {
			return nil, nil, nil, fmt.Errorf("unknown parameter %q for %s", k, op.Name)
		}
	}
	profName, _ := raw["profile"].(string)
	if profName == "" {
		profName = os.Getenv("IDPDBG_PROFILE")
	}
	var prof M
	if profName != "" {
		all, err := loadProfiles()
		if err != nil {
			return nil, nil, nil, err
		}
		var ok bool
		if prof, ok = all[profName]; !ok {
			return nil, nil, nil, fmt.Errorf("profile %q not found in %s", profName, configPath())
		}
	}
	args := M{}
	stored := map[string]string{}
	for _, p := range params {
		source := ""
		v, ok := raw[p.Name]
		if s, isStr := v.(string); ok && isStr && s == "" && p.Type != "string" {
			ok = false
		}
		if _, has := prof[p.Name]; ok && has {
			// The call overrode a value the profile sets: rules that keep a
			// stored credential to its profile's target need to know.
			stored[profileSets+p.Name] = "profile"
		}
		if !ok && prof != nil && (cli || !p.Explicit) {
			if v, ok = prof[p.Name]; ok {
				source = "profile"
			}
		}
		if !ok && p.Secret && (cli || !p.Explicit) {
			if e := os.Getenv("IDPDBG_" + strings.ToUpper(p.Name)); e != "" {
				v, ok, source = e, true, "env"
			}
		}
		if !ok && p.Default != nil {
			v, ok = p.Default, true
		}
		if !ok {
			if p.Required {
				return nil, nil, nil, fmt.Errorf("missing required parameter %q", p.Name)
			}
			continue
		}
		cv, err := coerce(p, v, cli)
		if err != nil {
			return nil, nil, nil, err
		}
		if s, isStr := cv.(string); isStr && s == "" {
			if p.Required {
				return nil, nil, nil, fmt.Errorf("missing required parameter %q", p.Name)
			}
			continue
		}
		args[p.Name] = cv
		if source != "" {
			stored[p.Name] = source
		}
	}
	return args, stored, prof, nil
}

// runOp prepares arguments, runs the operation and attaches the HTTP trace.
func runOp(ctx context.Context, op *Op, raw M, cli bool, log func(string, ...any)) (M, error) {
	args, stored, guard, err := prepareGuarded(op, raw, cli)
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = func(string, ...any) {}
	}
	c := &Ctx{Context: ctx, Op: op, Args: args, CLI: cli, Log: log, guard: guard, stored: stored}
	if c.TLS, err = baseTLSConfig(c.Bool("insecure"), c.Str("ca_cert")); err != nil {
		return nil, err
	}
	c.Rec = newRecorder(c.TLS)
	c.Rec.serverNamed = serverNamedPolicy(c)
	for _, p := range op.allParams() {
		if s, ok := args[p.Name].(string); ok && (isCredential(p) || p.Explicit) {
			c.Rec.addSecret(s)
		}
		// Header values from a profile may be credentials under any name.
		if h, ok := args[p.Name].(map[string]any); ok && credentialParams[p.Name] && stored[p.Name] != "" {
			for _, v := range h {
				c.Rec.addSecret(fmt.Sprint(v))
			}
		}
	}
	if err := applyMTLS(c); err != nil {
		return nil, err
	}
	res, err := safeRun(op, c)
	if res == nil && err == nil {
		res = M{}
	}
	// An error can carry a request URL or a server's words; never a secret.
	if err != nil {
		if s := c.Rec.scrub(err.Error()); s != err.Error() {
			err = errors.New(s)
		}
	}
	if res != nil && c.Bool("fapi") {
		fapiSummary(res)
	}
	if res != nil && (c.Bool("strict") || c.Bool("fapi")) {
		n := applyStrict(res)
		if cs, ok := res["checks"].(Checks); ok {
			cs.add("strict mode (RFC 9700)", map[bool]string{true: "fail", false: "pass"}[n > 0],
				fmt.Sprintf("%d recommendation(s) of the OAuth 2.0 Security BCP not met", n), "RFC 9700")
			res["checks"] = cs
		}
	}
	// Tokens minted with a stored secret are live credentials: like the
	// secret itself, they must not reach an MCP caller, who could send them
	// to any origin in a later call. The operation used them internally.
	withheld := 0
	if res != nil && !cli && guard != nil {
		// One pass to plain JSON first, so a token kept in a typed map or a
		// struct is found and scrubbed like one in an M.
		res = plainResult(res)
		var minted []string
		collectMinted(res, &minted)
		withheld = len(minted)
		c.Rec.addSecret(minted...)
		// A server may echo a stored credential (a stream's
		// authorization_header, say) anywhere in what it returns.
		// Credentials that already existed at the remote system and that
		// the stored credential could read (a computer's LAPS password,
		// another receiver's push authorization) are the operator's to see,
		// not the caller's.
		var read []string
		nread := withholdReadCreds(res, &read)
		c.Rec.addSecret(read...)
		res = scrubValues(res, c.Rec.scrub).(M)
		if nread > 0 {
			if cs, ok := res["checks"].(Checks); ok {
				cs.add("credentials", "info", fmt.Sprintf("not returned: over MCP, %d credential value(s) read with a stored credential are withheld (pass the credential in the call, or use the CLI, to see them)", nread), "")
				res["checks"] = cs
			}
		}
		if withheld > 0 {
			if cs, ok := res["checks"].(Checks); ok {
				cs.add("tokens", "info", "not returned: over MCP, tokens minted with a stored credential are withheld (pass the credential in the call to see them)", "")
				res["checks"] = cs
			}
		}
	}
	if res != nil && c.Bool("trace") {
		if !cli && guard != nil {
			// A response may carry a credential under any name; with a
			// stored credential in use the MCP caller only sees its shape.
			res["http_trace"] = scrubValues(traceValue(withheldTrace(c.Rec.Items)), c.Rec.scrub)
		} else {
			res["http_trace"] = c.Rec.Items
		}
	}
	return res, err
}

// withheldTrace copies exchanges without response bodies or
// credential-bearing response headers.
func withheldTrace(items []*Exchange) []Exchange {
	out := make([]Exchange, len(items))
	for i, ex := range items {
		e := *ex
		if e.ResponseBody != "" {
			e.ResponseBody = "[withheld over MCP: a stored credential was in use; run from the CLI to see it]"
		}
		if e.ResponseHeaders != nil {
			h := map[string]string{}
			for k, v := range e.ResponseHeaders {
				if secretHeader(k) {
					v = "<redacted>"
				}
				h[k] = v
			}
			e.ResponseHeaders = h
		}
		out[i] = e
	}
	return out
}

// mintedKeys name result fields that hold credentials an operation obtained:
// OAuth and GNAP tokens (GNAP nests them as {"value": ...}), a client secret
// issued at registration, security tokens shown as XML (a SAML message
// redeemed through artifact resolution among them), and a password a
// directory generated.
var mintedKeys = map[string]bool{"access_token": true, "refresh_token": true, "id_token": true,
	"registration_access_token": true, "issued_token": true, "device_code": true, "client_secret": true,
	"decrypted_token_xml": true, "decrypted_assertion_xml": true, "wresult_xml": true,
	"generated_password": true, "resolved_xml": true}

// readCredKeys name fields, matched without regard to case, whose values
// are credentials a stored credential can read at the remote system: LAPS
// and other directory password attributes, and a push stream's
// authorization_header.
var readCredKeys = map[string]bool{"authorization_header": true,
	"ms-mcs-admpwd": true, "mslaps-password": true, "mslaps-encryptedpassword": true,
	"mslaps-encrypteddsrmpassword": true, "mslaps-encryptedpasswordhistory": true,
	"mslaps-encrypteddsrmpasswordhistory": true, "msds-managedpassword": true,
	"msfve-recoverypassword": true, "userpassword": true, "unicodepwd": true,
	"supplementalcredentials": true, "ntpwdhistory": true, "lmpwdhistory": true,
	"dbcspwd": true, "trustauthincoming": true, "trustauthoutgoing": true,
	"sambantpassword": true, "sambalmpassword": true, "sambapasswordhistory": true,
	"unixuserpassword": true, "olcrootpw": true, "pwdhistory": true,
	"krbprincipalkey": true, "krbmkey": true, "ipanthash": true,
	"authpassword": true, "rootpw": true,
	"mstpm-ownerinformation": true, "mstpm-ownerinformationtemp": true, "mssfu30password": true,
	"userpkcs12": true, "mspkiaccountcredentials": true, "mspkidpapimasterkeys": true,
	"msfve-keypackage": true, "currentvalue": true, "priorvalue": true,
	"initialauthincoming": true, "initialauthoutgoing": true,
	"mskds-rootkeydata": true, "ipatokenotpkey": true, "ipatokenradiussecret": true, "radiusclientsecret": true,
	"passwordhistory": true, "krbpwdhistory": true, "nsds5replicacredentials": true,
	"nsds5replicabootstrapcredentials": true, "olcsyncrepl": true, "olcdbidassertbind": true,
	"olcdbaclpasswd": true, "olcdbaclbind": true, "olcdbidassertpasswd": true,
	"nsmultiplexorcredentials": true, "msds-executescriptpassword": true}

// credOIDs map the numeric forms of credential attributes to their names.
var credOIDs = map[string]string{"2.5.4.35": "userpassword", "1.3.6.1.4.1.4203.1.3.4": "authpassword",
	"1.2.840.113556.1.4.90": "unicodepwd", "1.2.840.113556.1.4.94": "ntpwdhistory",
	"1.2.840.113556.1.4.160": "lmpwdhistory", "1.2.840.113556.1.4.125": "supplementalcredentials",
	"1.2.840.113556.1.4.55": "dbcspwd", "1.3.6.1.4.1.42.2.27.8.1.20": "pwdhistory",
	"2.16.840.1.113730.3.1.216": "userpkcs12"}

// credKey says whether a field or LDAP attribute description names a
// credential: options (";binary") are ignored and numeric OIDs resolved.
func credKey(k string) bool {
	k, _, _ = strings.Cut(k, ";")
	k = strings.ToLower(strings.TrimSpace(k))
	oid := strings.TrimPrefix(k, "oid.")
	if n, ok := credOIDs[oid]; ok {
		k = n
	} else if numericOID.MatchString(oid) {
		// Fail closed: a directory returns an attribute under the numeric
		// form it was asked for, and not every credential's OID is listed.
		return true
	}
	return readCredKeys[k]
}

var numericOID = regexp.MustCompile(`^[0-9]+(\.[0-9]+)+$`)

// cryptHash matches a crypt(3) modular hash ("$id$...", e.g. $6$, $2b$,
// $y$, $argon2id$) as stored in userPassword-like attributes without an
// RFC 2307 scheme.
var cryptHash = regexp.MustCompile(`^\$(1|2[abxy]?|3|5|6|7|y|gy|md5|sha1|sm3|argon2(i|d|id)|pbkdf2(-sha(1|256|512))?|scrypt)\$[./0-9A-Za-z$=,+-]{8,}$`)

// historyStamp matches the generalized-time prefix a password history
// value carries before its hash ("20260101000000Z{SSHA}...").
var historyStamp = regexp.MustCompile(`^[0-9]{14}(\.[0-9]+)?Z`)

// embeddedCred matches a credentials= setting inside a configuration string
// (OpenLDAP syncrepl, idassert-bind, acl-bind and similar).
var embeddedCred = regexp.MustCompile(`(?i)(^|[\s,])credentials=`)

// hashedPassword says whether a value is a stored password hash in the
// RFC 2307 {SCHEME} form, or a crypt(3) $id$ hash (either possibly after a
// password history timestamp), or a string that embeds credentials=,
// whatever attribute holds it.
func hashedPassword(s string) bool {
	if embeddedCred.MatchString(s) {
		return true
	}
	if m := historyStamp.FindString(s); m != "" {
		s = s[len(m):]
	}
	if strings.HasPrefix(s, "$") {
		return cryptHash.MatchString(s)
	}
	if !strings.HasPrefix(s, "{") {
		return false
	}
	scheme, _, ok := strings.Cut(s[1:], "}")
	if !ok {
		return false
	}
	scheme = strings.ToUpper(scheme)
	for _, p := range []string{"SSHA", "SHA", "SMD5", "MD5", "CRYPT", "PBKDF2", "ARGON2", "BCRYPT", "CLEARTEXT", "SASL", "SCRYPT", "NS-MTA-MD5", "MD4", "NT", "LANMAN", "PKCS5S2", "X-PBKDF2", "K5KEY", "SM3", "AES", "DES", "3DES"} {
		if strings.HasPrefix(scheme, p) {
			return true
		}
	}
	return false
}

const withheldValue = "<withheld over MCP: read with a stored credential>"

// withholdReadCreds replaces, in v (plain JSON), every value under a
// readCredKeys field (and every RFC 2307 password hash) with withheldValue, adds the strings it held to found,
// and returns how many fields it replaced.
func withholdReadCreds(v any, found *[]string) int {
	n := 0
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if credKey(k) {
				collectLongStrings(x, found)
				t[k] = withheldValue
				n++
				continue
			}
			if str, ok := x.(string); ok && hashedPassword(str) {
				collectLongStrings(x, found)
				t[k] = withheldValue
				n++
				continue
			}
			n += withholdReadCreds(x, found)
		}
	case []any:
		for i, x := range t {
			if str, ok := x.(string); ok && hashedPassword(str) {
				collectLongStrings(x, found)
				t[i] = withheldValue
				n++
				continue
			}
			n += withholdReadCreds(x, found)
		}
	}
	return n
}

// collectLongStrings adds every string in v that is long enough to scrub
// safely elsewhere in a result.
func collectLongStrings(v any, found *[]string) {
	switch t := v.(type) {
	case string:
		if len(t) >= 8 {
			*found = append(*found, t)
		}
	case map[string]any:
		for _, x := range t {
			collectLongStrings(x, found)
		}
	case []any:
		for _, x := range t {
			collectLongStrings(x, found)
		}
	}
}

// collectMinted gathers the values of minted-credential fields in v.
func collectMinted(v any, minted *[]string) {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if s, ok := x.(string); ok && mintedKeys[k] && len(s) >= 8 {
				*minted = append(*minted, s)
				continue
			}
			if m, ok := x.(map[string]any); ok && mintedKeys[k] {
				if s, ok := m["value"].(string); ok && len(s) >= 8 {
					*minted = append(*minted, s)
				}
			}
			collectMinted(x, minted)
		}
	case []map[string]any:
		for _, x := range t {
			collectMinted(x, minted)
		}
	case []any:
		for _, x := range t {
			collectMinted(x, minted)
		}
	}
}

// scrubValues returns a copy of v with every string passed through scrub,
// object keys included. A value of any other type (a struct, a typed map or
// slice) is scrubbed in its JSON form, which is what the caller receives, so
// no Go type can carry a secret past it.
func scrubValues(v any, scrub func(string) string) any {
	switch t := v.(type) {
	case nil, bool, int, int64, float64, json.Number:
		return v
	case string:
		return scrub(t)
	case map[string]any:
		cp := make(map[string]any, len(t))
		for k, x := range t {
			cp[scrub(k)] = scrubValues(x, scrub)
		}
		return cp
	case []map[string]any:
		cp := make([]map[string]any, len(t))
		for i, x := range t {
			cp[i] = scrubValues(x, scrub).(map[string]any)
		}
		return cp
	case []any:
		cp := make([]any, len(t))
		for i, x := range t {
			cp[i] = scrubValues(x, scrub)
		}
		return cp
	case []string:
		cp := make([]string, len(t))
		for i, x := range t {
			cp[i] = scrub(x)
		}
		return cp
	case Checks:
		cp := make(Checks, len(t))
		for i, x := range t {
			x.Name, x.Detail, x.Ref = scrub(x.Name), scrub(x.Detail), scrub(x.Ref)
			cp[i] = x
		}
		return cp
	}
	return scrubValues(traceValue(v), scrub)
}

// plainResult is res with every value but its checks turned into plain JSON
// values: the form the MCP caller receives, with nothing left in a Go type
// that collectMinted or scrubValues would have to know about.
func plainResult(res M) M {
	out := make(M, len(res))
	for k, v := range res {
		if cs, ok := v.(Checks); ok {
			out[k] = cs
			continue
		}
		out[k] = traceValue(v)
	}
	return out
}

// traceValue turns a value (recorded exchanges, a typed result field) into
// plain JSON values. Numbers stay json.Number, so they keep their exact
// value; a value that cannot be marshalled is dropped.
func traceValue(items any) any {
	b, err := json.Marshal(items)
	if err != nil {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil
	}
	return v
}

// safeRun turns a panic in an operation into an error, so malformed input
// cannot take down a long-running MCP server.
func safeRun(op *Op, c *Ctx) (res M, err error) {
	defer func() {
		if r := recover(); r != nil {
			res, err = nil, fmt.Errorf("internal error in %s: %v (please report this with the input that caused it)", op.Name, r)
		}
	}()
	return op.Run(c)
}

// goSafe runs f on its own goroutine, where safeRun's recover does not
// reach: a panic there would otherwise end the whole MCP server.
func goSafe(f func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				fmt.Fprintf(os.Stderr, "idpdbg: internal error in a background task: %v (please report this)\n", r)
			}
		}()
		f()
	}()
}

// ---- small helpers ----

// joinParams concatenates parameter lists into a new slice.
func joinParams(groups ...[]Param) []Param {
	var out []Param
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b64url(b)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func relTime(t time.Time) string {
	d := time.Until(t).Round(time.Second)
	if d >= 0 {
		return "in " + d.String()
	}
	return (-d).String() + " ago"
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// inlineContent returns s when it is the expected kind of inline content.
// File paths have already been resolved (and policed) by resolvePaths, so
// nothing here touches the filesystem.
func inlineContent(s string, inline func(string) bool) ([]byte, error) {
	if inline(s) {
		return []byte(s), nil
	}
	return nil, errors.New("value is neither valid inline content nor a readable file")
}

// baseTLSConfig is where every TLS connection starts: the system roots plus
// ca_cert, or no verification at all with insecure.
func baseTLSConfig(insecure bool, caCert string) (*tls.Config, error) {
	cfg := &tls.Config{InsecureSkipVerify: insecure}
	if strings.TrimSpace(caCert) == "" {
		return cfg, nil
	}
	o, err := parsePKI(caCert)
	if err != nil || len(o.Certs) == 0 {
		return nil, fmt.Errorf("ca_cert: no certificate found (%v)", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for _, ca := range o.Certs {
		addCertBounded(pool, ca)
	}
	cfg.RootCAs = pool
	return cfg, nil
}

// tlsConfig returns a copy of the base TLS configuration to modify.
func (c *Ctx) tlsConfig() *tls.Config {
	if c.TLS == nil {
		return &tls.Config{InsecureSkipVerify: c.Bool("insecure")}
	}
	return c.TLS.Clone()
}
