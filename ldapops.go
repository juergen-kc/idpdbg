package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

var ldapParams = []Param{
	{Name: "url", Type: "string", Required: true, Desc: "Directory URL, e.g. ldaps://ldap.example.com:636 or ldap://host:389"},
	{Name: "starttls", Type: "bool", Desc: "Upgrade an ldap:// connection with StartTLS before binding"},
	{Name: "bind_dn", Type: "string", Desc: "DN to bind as; omit for an anonymous bind"},
	{Name: "ldap_password", Type: "string", Secret: true, Desc: "Bind password (prefer env IDPDBG_LDAP_PASSWORD or a profile; over MCP, changes to the directory need it in the call)"},
}

var ldapOIDs = map[string]string{
	"1.2.840.113556.1.4.319":    "Paged results control",
	"1.2.840.113556.1.4.473":    "Server-side sort control",
	"1.2.840.113556.1.4.417":    "Show deleted objects control (AD)",
	"1.2.840.113556.1.4.1339":   "Domain scope control (AD)",
	"1.2.840.113556.1.4.841":    "DirSync control (AD)",
	"2.16.840.1.113730.3.4.2":   "ManageDsaIT control",
	"2.16.840.1.113730.3.4.18":  "Proxied authorization control",
	"1.3.6.1.4.1.42.2.27.8.5.1": "Password policy control",
	"1.3.6.1.1.12":              "Assertion control",
	"1.3.6.1.1.13.1":            "Pre-read control",
	"1.3.6.1.1.13.2":            "Post-read control",
	"1.3.6.1.4.1.4203.1.9.1.1":  "Content sync (syncrepl) control",
	"1.3.6.1.4.1.1466.20037":    "StartTLS",
	"1.3.6.1.4.1.4203.1.11.1":   "Password modify",
	"1.3.6.1.4.1.4203.1.11.3":   "Who am I?",
	"1.3.6.1.1.8":               "Cancel",
	"1.3.6.1.4.1.1466.20036":    "Notice of disconnection",
	"1.3.6.1.1.14":              "Modify-increment",
	"1.3.6.1.4.1.4203.1.5.1":    "All operational attributes (+)",
	"1.3.6.1.4.1.4203.1.5.3":    "Absolute true/false filters",
	"1.2.840.113556.1.4.800":    "Active Directory",
	"1.2.840.113556.1.4.1670":   "Active Directory v51",
	"1.2.840.113556.1.4.1791":   "AD LDAP integrity (signing)",
	"1.2.840.113556.1.4.1935":   "Active Directory v60",
}

type ldapSession struct {
	conn *ldap.Conn
	log  []M
	info M
}

func (s *ldapSession) step(name string, start time.Time, err error) {
	e := M{"operation": name, "duration_ms": time.Since(start).Milliseconds(), "result": "success"}
	if err != nil {
		e["result"] = err.Error()
	}
	s.log = append(s.log, e)
}

func tlsVersionName(v uint16) string { return tls.VersionName(v) }

// ldapConnect dials, optionally upgrades to TLS, and binds.
func ldapConnect(c *Ctx, cs *Checks) (*ldapSession, error) {
	s := &ldapSession{info: M{}}
	// Only the two schemes this tool reasons about; go-ldap would also dial
	// ldapi:// and cldap://.
	if scheme, _, _ := strings.Cut(strings.ToLower(c.Str("url")), "://"); scheme != "ldap" && scheme != "ldaps" {
		return s, errors.New("url must start with ldap:// or ldaps://")
	}
	cfg := c.tlsConfig()
	// go-ldap sets the name to verify for ldaps:// itself, but StartTLS uses
	// the configuration as given.
	if u, err := url.Parse(c.Str("url")); err == nil && cfg.ServerName == "" {
		cfg.ServerName = u.Hostname()
	}
	timeout := time.Duration(c.Int("timeout")) * time.Second
	t := time.Now()
	u, err := url.Parse(c.Str("url"))
	if err != nil {
		return s, fmt.Errorf("url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if u.Hostname() == "" {
		return s, errors.New("url: no host")
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"ldap": "389", "ldaps": "636"}[scheme]
	}
	raw, err := (&net.Dialer{Timeout: timeout}).Dial("tcp", net.JoinHostPort(u.Hostname(), port))
	s.step("connect "+c.Str("url"), t, err)
	if err != nil {
		return s, fmt.Errorf("connect: %w", err)
	}
	starttls := c.Bool("starttls") && scheme == "ldap"
	if starttls {
		t = time.Now()
	}
	conn, err := dialLDAPBounded(raw, scheme, cfg, timeout, maxResponseBody, starttls)
	if starttls {
		s.step("StartTLS", t, err)
	}
	if err != nil {
		if starttls {
			return s, err
		}
		return s, fmt.Errorf("connect: %w", err)
	}
	conn.SetTimeout(timeout)
	s.conn = conn
	if st, ok := ldapTLSState(conn); ok {
		tlsInfo := M{"version": tlsVersionName(st.Version), "cipher_suite": tls.CipherSuiteName(st.CipherSuite)}
		if len(st.PeerCertificates) > 0 {
			tlsInfo["server_certificate"] = certInfo(st.PeerCertificates[0])
			tlsInfo["dns_names"] = st.PeerCertificates[0].DNSNames
		}
		s.info["tls"] = tlsInfo
		cs.add("transport is encrypted", "pass", fmt.Sprint(tlsInfo["version"]), "RFC 4513 §3")
		if c.Bool("insecure") {
			cs.add("server certificate verified", "warn", "verification was skipped (insecure)", "RFC 4513 §3.1.3")
		}
	} else {
		status := "info"
		if c.Str("bind_dn") != "" {
			status = "warn"
		}
		cs.add("transport is encrypted", status, "plain LDAP: a simple bind sends the password in clear text", "RFC 4513 §5.1.3")
	}
	t = time.Now()
	if dn := c.Str("bind_dn"); dn != "" {
		if c.Str("ldap_password") == "" {
			conn.Close()
			return s, errors.New("bind_dn is set but there is no ldap_password (pass it, or set IDPDBG_LDAP_PASSWORD)")
		}
		err = conn.Bind(dn, c.Str("ldap_password"))
		s.step("simple bind as "+dn, t, err)
		if !cs.ok(err == nil, "bind", detailOr(err, "bound as "+dn), "RFC 4511 §4.2") {
			conn.Close()
			s.conn = nil
			return s, nil
		}
	} else {
		err = conn.UnauthenticatedBind("")
		s.step("anonymous bind", t, err)
		if err != nil {
			cs.add("anonymous bind", "info", err.Error(), "RFC 4513 §5.1.1")
		}
	}
	return s, nil
}

func (s *ldapSession) close(out M) {
	if s.conn != nil {
		s.conn.Close()
	}
	for k, v := range s.info {
		out[k] = v
	}
	out["operations"] = s.log
}

func entryMap(e *ldap.Entry) M {
	attrs, decoded := M{}, M{}
	for _, a := range e.Attributes {
		kind := adBinaryKind(a.Name)
		vals := make([]any, 0, len(a.ByteValues))
		for _, b := range a.ByteValues {
			if kind == "" && utf8.Valid(b) && !strings.ContainsFunc(string(b), func(r rune) bool { return r < 0x20 && r != '\n' && r != '\t' && r != '\r' }) {
				vals = append(vals, string(b))
			} else {
				vals = append(vals, adBinaryValue(kind, b, base64.StdEncoding.EncodeToString(b)))
			}
		}
		attrs[a.Name] = vals
		if d := adDecoded(a.Name, a.Values); d != nil {
			decoded[a.Name] = d
		}
	}
	out := M{"dn": e.DN, "attributes": attrs}
	if len(decoded) > 0 {
		out["decoded"] = decoded
	}
	return out
}

func ldapErrDetail(err error) string {
	var le *ldap.Error
	if errors.As(err, &le) {
		return fmt.Sprintf("result code %d (%s): %s", le.ResultCode, ldap.LDAPResultCodeMap[le.ResultCode], cleanDiagnostic(fmt.Sprint(le.Err)))
	}
	return err.Error()
}

// cleanDiagnostic puts a server's diagnostic message on one line. Active
// Directory spreads its messages over several lines and ends them with NUL.
func cleanDiagnostic(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\x00", " ")), " ")
}

func init() {
	register(
		&Op{
			Name:    "ldap.rootdse",
			Summary: "Read a directory's root DSE: naming contexts, supported LDAP versions, SASL mechanisms, controls and extensions (with well-known OIDs named), vendor information and TLS details.",
			Params:  ldapParams,
			Run: func(c *Ctx) (M, error) {
				var cs Checks
				out := M{}
				s, err := ldapConnect(c, &cs)
				defer func() { s.close(out); out["checks"] = cs }()
				if err != nil || s.conn == nil {
					return out, err
				}
				t := time.Now()
				res, err := s.conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, c.Int("timeout"), false, "(objectClass=*)", []string{"*", "+"}, nil))
				s.step("search root DSE", t, err)
				if !cs.ok(err == nil && len(res.Entries) == 1, "root DSE readable", detailOr(err, ""), "RFC 4512 §5.1") {
					return out, nil
				}
				e := res.Entries[0]
				dse := M{}
				for _, a := range e.Attributes {
					switch a.Name {
					case "supportedControl", "supportedExtension", "supportedFeatures", "supportedCapabilities":
						named := []string{}
						for _, v := range a.Values {
							if n := ldapOIDs[v]; n != "" {
								v += " (" + n + ")"
							}
							named = append(named, v)
						}
						dse[a.Name] = named
					default:
						dse[a.Name] = a.Values
					}
				}
				out["root_dse"] = dse
				cs.ok(contains(e.GetAttributeValues("supportedLDAPVersion"), "3"), "LDAPv3 supported", "supportedLDAPVersion="+strings.Join(e.GetAttributeValues("supportedLDAPVersion"), " "), "RFC 4512 §5.1.5")
				cs.warn(len(e.GetAttributeValues("namingContexts")) > 0, "namingContexts published", strings.Join(e.GetAttributeValues("namingContexts"), " | "), "RFC 4512 §5.1.2")
				return out, nil
			},
		},
		&Op{
			Name:    "ldap.bind",
			Summary: "Test a bind against a directory: connect (LDAPS or StartTLS), bind, and ask the server who it thinks you are. Reports timings and TLS details.",
			Params:  ldapParams,
			Run: func(c *Ctx) (M, error) {
				var cs Checks
				out := M{}
				s, err := ldapConnect(c, &cs)
				defer func() { s.close(out); out["checks"] = cs }()
				if err != nil || s.conn == nil {
					return out, err
				}
				t := time.Now()
				who, err := s.conn.WhoAmI(nil)
				s.step("Who am I? extended operation", t, err)
				if err == nil {
					out["authorization_id"] = who.AuthzID
					cs.add("Who am I?", "pass", "authzId="+who.AuthzID, "RFC 4532")
				} else {
					cs.add("Who am I?", "info", "not supported or refused: "+ldapErrDetail(err), "RFC 4532")
				}
				return out, nil
			},
		},
		&Op{
			Name:    "ldap.search",
			Summary: "Search a directory and return the matching entries (binary values come back base64-encoded; Active Directory SIDs, GUIDs, account flags and timestamps are also decoded).",
			Params: append(append([]Param{}, ldapParams...),
				Param{Name: "base_dn", Type: "string", Required: true, Desc: "Search base DN"},
				Param{Name: "filter", Type: "string", Desc: "LDAP filter", Default: "(objectClass=*)"},
				Param{Name: "scope", Type: "string", Enum: []string{"base", "one", "sub"}, Desc: "Search scope", Default: "sub"},
				Param{Name: "attributes", Type: "list", Desc: "Attributes to return (default all user attributes; add + for operational ones)"},
				Param{Name: "limit", Type: "int", Desc: "Maximum number of entries to return", Default: 100},
				Param{Name: "page_size", Type: "int", Desc: "Fetch results in pages of this size with the paged results control (RFC 2696), for directories that cap result sizes"}),
			Run: func(c *Ctx) (M, error) {
				if _, err := ldap.CompileFilter(c.Str("filter")); err != nil {
					return nil, fmt.Errorf("filter: %w", err)
				}
				if err := refuseStoredCredAttrs(c, c.List("attributes")); err != nil {
					return nil, err
				}
				if err := refuseStoredCredAssertion(c, c.Str("filter")); err != nil {
					return nil, err
				}
				var cs Checks
				out := M{}
				s, err := ldapConnect(c, &cs)
				defer func() { s.close(out); out["checks"] = cs }()
				if err != nil || s.conn == nil {
					return out, err
				}
				scope := map[string]int{"base": ldap.ScopeBaseObject, "one": ldap.ScopeSingleLevel, "sub": ldap.ScopeWholeSubtree}[c.Str("scope")]
				if storedBindOverMCP(c) {
					f, _ := ldap.CompileFilter(c.Str("filter"))
					asserted, err := filterAttrs(f, false)
					if err == nil {
						err = refuseCredShapedAssertion(c, s.conn, c.Str("base_dn"), scope, asserted)
					}
					if err != nil {
						return out, err
					}
				}
				limit := c.Int("limit")
				req := ldap.NewSearchRequest(c.Str("base_dn"), scope, ldap.NeverDerefAliases, limit, c.Int("timeout"), false, c.Str("filter"), c.List("attributes"), nil)
				t := time.Now()
				var res *ldap.SearchResult
				if ps := c.Int("page_size"); ps > 0 {
					req.SizeLimit = 0 // ldapPagedSearch bounds each page by what is left of limit
					res, err = ldapPagedSearch(c, s.conn, req, uint32(ps), limit)
					s.step(fmt.Sprintf("paged search (%d per page) %s %s", ps, c.Str("base_dn"), c.Str("filter")), t, err)
				} else {
					// Stop reading past limit even if the server ignores it.
					req.EnforceSizeLimit = limit > 0
					res, err = s.conn.Search(req)
					if errors.Is(err, ldap.ErrSizeLimitExceeded) {
						err = ldap.NewError(ldap.LDAPResultSizeLimitExceeded, errors.New("limit reached"))
					}
					s.step("search "+c.Str("base_dn")+" "+c.Str("filter"), t, err)
				}
				if c.Context != nil && c.Err() != nil {
					return out, c.Err()
				}
				truncated := err != nil && ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded)
				if err != nil && !truncated {
					cs.add("search", "fail", ldapErrDetail(err), "RFC 4511 §4.5")
					return out, nil
				}
				entries := []M{}
				if res != nil {
					for _, e := range res.Entries {
						entries = append(entries, entryMap(e))
					}
				}
				out["entries"], out["count"], out["truncated"] = entries, len(entries), truncated
				detail := fmt.Sprintf("%d entries", len(entries))
				if truncated {
					detail += " (size limit reached; raise limit or narrow the filter)"
				}
				cs.add("search", "pass", detail, "RFC 4511 §4.5")
				return out, nil
			},
		},
		&Op{
			Name:     "ldap.modify",
			Mutating: true,
			Summary:  "Modify one directory entry: add, replace or delete attribute values. This changes data in the directory.",
			Params: append(append([]Param{}, ldapParams...),
				Param{Name: "dn", Type: "string", Required: true, Desc: "DN of the entry to modify"},
				Param{Name: "changes", Type: "json", Required: true, Desc: `JSON array of changes, e.g. [{"op":"replace","attr":"description","values":["new"]}]; op is add, replace or delete`}),
			Run: func(c *Ctx) (M, error) {
				if err := refuseStoredBindWrite(c); err != nil {
					return nil, err
				}
				changes, ok := c.Args["changes"].([]any)
				if !ok || len(changes) == 0 {
					return nil, errors.New("changes must be a non-empty JSON array")
				}
				req := ldap.NewModifyRequest(c.Str("dn"), nil)
				for i, ch := range changes {
					m, _ := ch.(map[string]any)
					attr := str(m["attr"])
					if attr == "" {
						return nil, fmt.Errorf("changes[%d]: attr is required", i)
					}
					v, _ := coerce(Param{Name: "values", Type: "list"}, m["values"], false)
					vals, _ := v.([]string)
					switch str(m["op"]) {
					case "add":
						req.Add(attr, vals)
					case "replace":
						req.Replace(attr, vals)
					case "delete":
						req.Delete(attr, vals)
					default:
						return nil, fmt.Errorf("changes[%d]: op must be add, replace or delete", i)
					}
				}
				var cs Checks
				out := M{"dn": c.Str("dn")}
				s, err := ldapConnect(c, &cs)
				defer func() { s.close(out); out["checks"] = cs }()
				if err != nil || s.conn == nil {
					return out, err
				}
				t := time.Now()
				err = s.conn.Modify(req)
				s.step("modify "+c.Str("dn"), t, err)
				detail := fmt.Sprintf("%d change(s) applied", len(changes))
				if err != nil {
					detail = ldapErrDetail(err)
				}
				cs.ok(err == nil, "modify", detail, "RFC 4511 §4.6")
				return out, nil
			},
		},
	)
}

// ldapPagedSearch runs a search with the paged results control (RFC 2696).
// Unlike go-ldap's SearchWithPaging it stops asking for pages once limit
// entries are in, and a cancelled call closes the connection, so a server
// that keeps offering pages cannot keep the call going.
func ldapPagedSearch(c *Ctx, conn *ldap.Conn, req *ldap.SearchRequest, size uint32, limit int) (*ldap.SearchResult, error) {
	if c.Context != nil {
		stop := context.AfterFunc(c.Context, func() { conn.Close() })
		defer stop()
	}
	ctl := ldap.NewControlPaging(size)
	req.Controls = append(req.Controls, ctl)
	res := &ldap.SearchResult{}
	for {
		if c.Context != nil && c.Err() != nil {
			return res, c.Err()
		}
		// Bound each page by what is left of limit, read client-side too,
		// so a server that ignores page_size cannot send an unbounded page.
		if limit > 0 {
			req.SizeLimit, req.EnforceSizeLimit = limit-len(res.Entries), true
		}
		r, err := conn.Search(req)
		if r != nil {
			res.Entries = append(res.Entries, r.Entries...)
			res.Referrals = append(res.Referrals, r.Referrals...)
		}
		if errors.Is(err, ldap.ErrSizeLimitExceeded) {
			return res, ldap.NewError(ldap.LDAPResultSizeLimitExceeded, errors.New("limit reached"))
		}
		if err != nil {
			return res, err
		}
		p, _ := ldap.FindControl(r.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if p == nil || len(p.Cookie) == 0 {
			break
		}
		ctl.SetCookie(p.Cookie)
		if limit > 0 && len(res.Entries) >= limit {
			// Abandon the paged search: a page size of 0 with the cookie.
			ctl.PagingSize = 0
			req.SizeLimit, req.EnforceSizeLimit = 1, true // it should return none
			conn.Search(req)
			break
		}
	}
	if limit > 0 && len(res.Entries) >= limit {
		more := len(res.Entries) > limit
		res.Entries = res.Entries[:limit]
		if more || ctl.PagingSize == 0 {
			return res, ldap.NewError(ldap.LDAPResultSizeLimitExceeded, errors.New("limit reached"))
		}
	}
	return res, nil
}

// refuseStoredBindWrite stops an MCP caller from changing the directory
// with a password the operator stored (profile or environment): like a
// security key's PIN, the authority to write must come in the call. That
// covers the bind password and ldap.passwd's old_password, which is itself
// the authority for a password change, and new_password. Reads may use the
// stored bind.
// refuseStoredCredAssertion keeps the withholding of read credentials from
// being undone by asking about them: with a stored bind over MCP, a filter
// item or a compare on a credential attribute would answer, one guess at a
// time, what the result withholds. The filter is checked in its compiled
// form, as it goes to the server. Numeric OIDs are refused (they could name
// any attribute), and so is an extensible match without an attribute,
// which tests every attribute of an entry.
func refuseStoredCredAssertion(c *Ctx, filter string, attrs ...string) error {
	if !storedBindOverMCP(c) {
		return nil
	}
	if filter != "" {
		f, err := ldap.CompileFilter(filter)
		if err != nil {
			return fmt.Errorf("filter: %w", err)
		}
		got, err := filterAttrs(f, true)
		if err != nil {
			return err
		}
		attrs = append(attrs, got...)
	}
	for _, a := range attrs {
		if credKey(a) || numericAttr(a) {
			return fmt.Errorf("refusing to test %s with the stored ldap_password over MCP: credential values are withheld; pass ldap_password in the call, or use the CLI", a)
		}
	}
	return nil
}

// numericAttr says whether an attribute description names its type by OID.
func numericAttr(a string) bool {
	a, _, _ = strings.Cut(strings.TrimSpace(a), ";")
	a = strings.TrimPrefix(strings.ToLower(a), "oid.")
	return a != "" && strings.Trim(a, "0123456789.") == ""
}

// storedBindOverMCP says whether an LDAP op runs over MCP with a bind
// password the operator stored (profile or environment).
func storedBindOverMCP(c *Ctx) bool {
	return !c.CLI && c.Str("ldap_password") != "" && !c.fromCall("ldap_password")
}

// credProbeLimit is the most entries refuseCredShapedAssertion reads to
// check an attribute's values; past it, the assertion is refused.
var credProbeLimit = 2000

// structuredAttrs are attributes whose syntax (object identifier, integer,
// boolean, time, DN, GUID or SID) cannot hold a password hash or a
// configuration string, so refuseCredShapedAssertion need not read them.
var structuredAttrs = map[string]bool{"objectclass": true, "objectcategory": true, "useraccountcontrol": true,
	"samaccounttype": true, "grouptype": true, "primarygroupid": true, "admincount": true, "instancetype": true,
	"whenchanged": true, "whencreated": true, "createtimestamp": true, "modifytimestamp": true,
	"usnchanged": true, "usncreated": true, "pwdlastset": true, "lastlogon": true, "lastlogontimestamp": true,
	"accountexpires": true, "badpwdcount": true, "logoncount": true, "uidnumber": true, "gidnumber": true,
	"objectguid": true, "objectsid": true, "entryuuid": true, "member": true, "memberof": true,
	"manager": true, "directreports": true, "creatorsname": true, "modifiersname": true}

// ldapAttrName matches an attribute description idpdbg will put in a probe
// filter: a name or numeric OID with options.
var ldapAttrName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.;-]*$`)

// refuseCredShapedAssertion closes what refuseStoredCredAssertion cannot
// see by name: a value withheld only because it looks like a credential (a
// password hash in description, credentials= in a configuration string).
// With a stored bind over MCP, before a filter or compare tests another
// attribute by value, idpdbg reads that attribute's values in the same base
// and scope (up to credProbeLimit entries, paged) and checks each one with
// hashedPassword. It refuses if one looks like a credential, if an entry
// holds the attribute but its values cannot be read, or if there are too
// many entries to check. The check is made here rather than by a server-side
// substring filter, whose matching rules (or lack of them) may differ from
// the ordering or extensible match the caller's filter uses. The refusal
// depends only on what the directory holds there, never on the value the
// caller guessed; and a plain search already shows that a value is withheld.
func refuseCredShapedAssertion(c *Ctx, conn *ldap.Conn, base string, scope int, attrs []string) error {
	seen := map[string]bool{}
	for _, a := range attrs {
		name, _, _ := strings.Cut(strings.ToLower(strings.TrimPrefix(strings.ToLower(a), "oid.")), ";")
		if seen[strings.ToLower(a)] || structuredAttrs[name] {
			continue
		}
		seen[strings.ToLower(a)] = true
		refuse := func(why string) error {
			return fmt.Errorf("refusing to test %s by value with the stored ldap_password over MCP: %s; pass ldap_password in the call, or use the CLI", a, why)
		}
		if !ldapAttrName.MatchString(a) {
			return refuse("not a plain attribute description")
		}
		req := ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 0, c.Int("timeout"), false, "("+a+"=*)", []string{a}, nil)
		res, err := ldapPagedSearch(c, conn, req, 500, credProbeLimit)
		if err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				continue
			}
			if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
				return refuse(fmt.Sprintf("more than %d entries in scope hold it, too many to check its values for credentials (narrow base_dn or scope)", credProbeLimit))
			}
			return refuse("could not read its values to check them for credentials (" + ldapErrDetail(err) + ")")
		}
		for _, e := range res.Entries {
			var vals []string
			for _, at := range e.Attributes {
				vals = append(vals, at.Values...)
			}
			if len(vals) == 0 {
				return refuse("an entry holds it but its values cannot be read to check them for credentials")
			}
			for _, v := range vals {
				if hashedPassword(v) {
					return refuse("it holds values that look like credentials, which are withheld")
				}
			}
		}
	}
	return nil
}

// filterAttrs returns the attribute description of every item in a compiled
// filter (RFC 4511 §4.5.1), and refuses a node it does not know. Without
// present, presence items (which test no value) are left out.
func filterAttrs(p *ber.Packet, present bool) ([]string, error) {
	if p.ClassType != ber.ClassContext {
		return nil, errors.New("refusing a filter it cannot check while a stored bind is in use over MCP")
	}
	switch p.Tag {
	case ldap.FilterAnd, ldap.FilterOr, ldap.FilterNot:
		var out []string
		for _, ch := range p.Children {
			got, err := filterAttrs(ch, present)
			if err != nil {
				return nil, err
			}
			out = append(out, got...)
		}
		return out, nil
	case ldap.FilterEqualityMatch, ldap.FilterSubstrings, ldap.FilterGreaterOrEqual, ldap.FilterLessOrEqual, ldap.FilterApproxMatch:
		if len(p.Children) == 0 {
			return nil, errors.New("refusing a malformed filter while a stored bind is in use over MCP")
		}
		return []string{berString(p.Children[0])}, nil
	case ldap.FilterPresent:
		if !present {
			return nil, nil
		}
		return []string{berString(p)}, nil
	case ldap.FilterExtensibleMatch:
		for _, ch := range p.Children {
			if ch.Tag == ldap.MatchingRuleAssertionType {
				return []string{berString(ch)}, nil
			}
		}
		return nil, errors.New("refusing an extensible match without an attribute (it tests every attribute) while a stored bind is in use over MCP")
	}
	return nil, errors.New("refusing a filter it cannot check while a stored bind is in use over MCP")
}

func berString(p *ber.Packet) string {
	if s, ok := p.Value.(string); ok {
		return s
	}
	if p.Data != nil {
		return p.Data.String()
	}
	return string(p.ByteValue)
}

// refuseStoredCredAttrs refuses requested attributes named by OID with a
// stored bind over MCP: a server may return them under that name, which
// the withholding cannot tell from a credential.
func refuseStoredCredAttrs(c *Ctx, attrs []string) error {
	if c.CLI || c.Str("ldap_password") == "" || c.fromCall("ldap_password") {
		return nil
	}
	for _, a := range attrs {
		if numericAttr(a) {
			return fmt.Errorf("refusing attribute %s by OID with the stored ldap_password over MCP: name it, pass ldap_password in the call, or use the CLI", a)
		}
	}
	return nil
}

func refuseStoredBindWrite(c *Ctx) error {
	if c.CLI {
		return nil
	}
	for _, n := range []string{"ldap_password", "old_password", "new_password"} {
		if c.Str(n) != "" && !c.fromCall(n) {
			return fmt.Errorf("refusing to change the directory with the stored %s over MCP: pass it in the call, or use the CLI", n)
		}
	}
	return nil
}

// ldapWrite connects, binds and runs one change, recording it as a check.
func ldapWrite(c *Ctx, out M, name, ref string, do func(*ldap.Conn) (string, error)) (M, error) {
	return ldapWriteStep(c, out, func(conn *ldap.Conn) (string, string, string, error) {
		detail, err := do(conn)
		return name, ref, detail, err
	})
}

// ldapWriteStep is ldapWrite for operations that pick their check name and
// reference once connected.
func ldapWriteStep(c *Ctx, out M, do func(*ldap.Conn) (name, ref, detail string, err error)) (M, error) {
	var cs Checks
	s, err := ldapConnect(c, &cs)
	defer func() { s.close(out); out["checks"] = cs }()
	if err != nil || s.conn == nil {
		return out, err
	}
	if c.Str("bind_dn") == "" {
		cs.add("bound as a user", "warn", "anonymous bind: directories rarely allow changes without one", "RFC 4513 §5.1.1")
	}
	t := time.Now()
	name, ref, detail, err := do(s.conn)
	s.step(name, t, err)
	if err != nil {
		detail = ldapErrDetail(err)
		if h := adPasswordHint(err); h != "" {
			detail += ": " + h
		}
	}
	cs.ok(err == nil, name, detail, ref)
	return out, nil
}

func init() {
	register(
		&Op{
			Name:     "ldap.add",
			Mutating: true,
			Summary:  "Add an entry to the directory. This creates data.",
			Params: append(append([]Param{}, ldapParams...),
				Param{Name: "dn", Type: "string", Required: true, Desc: "DN of the new entry"},
				Param{Name: "attributes", Type: "json", Required: true, Desc: `Attributes as a JSON object of name to value or list of values, e.g. {"objectClass":["inetOrgPerson"],"cn":"Jane","sn":"Doe"}`}),
			Run: func(c *Ctx) (M, error) {
				if err := refuseStoredBindWrite(c); err != nil {
					return nil, err
				}
				attrs, ok := c.Args["attributes"].(map[string]any)
				if !ok || len(attrs) == 0 {
					return nil, errors.New("attributes must be a non-empty JSON object")
				}
				req := ldap.NewAddRequest(c.Str("dn"), nil)
				for _, name := range sortedKeys(attrs) {
					v, _ := coerce(Param{Name: name, Type: "list"}, attrs[name], false)
					vals, _ := v.([]string)
					req.Attribute(name, vals)
				}
				return ldapWrite(c, M{"dn": c.Str("dn")}, "add", "RFC 4511 §4.7", func(conn *ldap.Conn) (string, error) {
					return fmt.Sprintf("added with %d attribute(s)", len(attrs)), conn.Add(req)
				})
			},
		},
		&Op{
			Name:     "ldap.delete",
			Mutating: true,
			Summary:  "Delete a leaf entry from the directory. This removes data and cannot be undone.",
			Params: append(append([]Param{}, ldapParams...),
				Param{Name: "dn", Type: "string", Required: true, Desc: "DN of the entry to delete (it must have no children)"}),
			Run: func(c *Ctx) (M, error) {
				if err := refuseStoredBindWrite(c); err != nil {
					return nil, err
				}
				return ldapWrite(c, M{"dn": c.Str("dn")}, "delete", "RFC 4511 §4.8", func(conn *ldap.Conn) (string, error) {
					return "deleted", conn.Del(ldap.NewDelRequest(c.Str("dn"), nil))
				})
			},
		},
		&Op{
			Name:     "ldap.rename",
			Mutating: true,
			Summary:  "Rename an entry or move it under a new parent (ModifyDN). This changes data.",
			Params: append(append([]Param{}, ldapParams...),
				Param{Name: "dn", Type: "string", Required: true, Desc: "DN of the entry to rename"},
				Param{Name: "new_rdn", Type: "string", Required: true, Desc: "New RDN, e.g. uid=jane.doe"},
				Param{Name: "delete_old_rdn", Type: "bool", Desc: "Remove the old RDN value from the entry", Default: true},
				Param{Name: "new_superior", Type: "string", Desc: "DN of the new parent, to move the entry"}),
			Run: func(c *Ctx) (M, error) {
				if err := refuseStoredBindWrite(c); err != nil {
					return nil, err
				}
				newDN := c.Str("new_rdn") + ","
				if sup := c.Str("new_superior"); sup != "" {
					newDN += sup
				} else if _, parent, ok := strings.Cut(c.Str("dn"), ","); ok {
					newDN += parent
				}
				req := ldap.NewModifyDNRequest(c.Str("dn"), c.Str("new_rdn"), c.Bool("delete_old_rdn"), c.Str("new_superior"))
				return ldapWrite(c, M{"dn": c.Str("dn"), "new_dn": strings.TrimSuffix(newDN, ",")}, "rename", "RFC 4511 §4.9", func(conn *ldap.Conn) (string, error) {
					return "renamed to " + strings.TrimSuffix(newDN, ","), conn.ModifyDN(req)
				})
			},
		},
		&Op{
			Name:    "ldap.compare",
			Summary: "Ask the directory whether an entry has an attribute value (Compare), without reading the attribute. Useful where search access is restricted.",
			Params: append(append([]Param{}, ldapParams...),
				Param{Name: "dn", Type: "string", Required: true, Desc: "DN of the entry"},
				Param{Name: "attribute", Type: "string", Required: true, Desc: "Attribute to compare"},
				Param{Name: "value", Type: "string", Required: true, Desc: "Value to compare against"}),
			Run: func(c *Ctx) (M, error) {
				if err := refuseStoredCredAssertion(c, "", c.Str("attribute")); err != nil {
					return nil, err
				}
				var cs Checks
				out := M{"dn": c.Str("dn"), "attribute": c.Str("attribute")}
				s, err := ldapConnect(c, &cs)
				defer func() { s.close(out); out["checks"] = cs }()
				if err != nil || s.conn == nil {
					return out, err
				}
				if storedBindOverMCP(c) {
					if err := refuseCredShapedAssertion(c, s.conn, c.Str("dn"), ldap.ScopeBaseObject, []string{c.Str("attribute")}); err != nil {
						return out, err
					}
				}
				t := time.Now()
				match, err := s.conn.Compare(c.Str("dn"), c.Str("attribute"), c.Str("value"))
				s.step("compare "+c.Str("attribute"), t, err)
				if !cs.ok(err == nil, "compare", detailOr(err, fmt.Sprintf("the value %s", map[bool]string{true: "matches", false: "does not match"}[match])), "RFC 4511 §4.10") {
					cs[len(cs)-1].Detail = ldapErrDetail(err)
					return out, nil
				}
				out["match"] = match
				return out, nil
			},
		},
		&Op{
			Name:     "ldap.passwd",
			Mutating: true,
			Summary:  "Change or reset a password. Uses the Password Modify extended operation (RFC 3062) where the server offers it, and Active Directory's unicodePwd attribute (over an encrypted connection only) where it does not. With old_password the user's own password is changed; without it an administrator resets it. RFC 3062 servers generate a password when new_password is omitted; Active Directory cannot. Without user_dn the bound user's password is changed.",
			Params: append(append([]Param{}, ldapParams...),
				Param{Name: "user_dn", Type: "string", Desc: "Whose password to change; default is the bound user"},
				Param{Name: "old_password", Type: "string", Secret: true, Desc: "Current password, if the server requires it (prefer env IDPDBG_OLD_PASSWORD)"},
				Param{Name: "new_password", Type: "string", Secret: true, Desc: "New password; omit to have the server generate one (prefer env IDPDBG_NEW_PASSWORD)"},
				Param{Name: "method", Type: "string", Default: "auto", Enum: []string{"auto", "extended", "unicodepwd"}, Desc: "extended (RFC 3062), unicodepwd (Active Directory), or auto: chosen from the root DSE"}),
			Run: func(c *Ctx) (M, error) {
				if err := refuseStoredBindWrite(c); err != nil {
					return nil, err
				}
				out := M{}
				if u := c.Str("user_dn"); u != "" {
					out["user_dn"] = u
				}
				res, err := ldapWriteStep(c, out, func(conn *ldap.Conn) (string, string, string, error) {
					method := c.Str("method")
					dse, _ := readRootDSE(conn)
					if method == "auto" {
						method = "extended"
						if !contains(dse.extensions, oidPasswordModify) && contains(dse.capabilities, oidADCapability) {
							method = "unicodepwd"
						}
					}
					out["method"] = method
					if method == "unicodepwd" {
						const name, ref = "password change (unicodePwd)", "MS-ADTS §3.1.1.3.1.5"
						if _, encrypted := ldapTLSState(conn); !encrypted {
							return name, ref, "", errors.New("not sent: Active Directory accepts unicodePwd only over an encrypted connection; use ldaps:// or starttls")
						}
						if c.Str("new_password") == "" {
							return name, ref, "", errors.New("not sent: Active Directory cannot generate a password; pass new_password")
						}
						dn := c.Str("user_dn")
						if dn == "" {
							if c.Str("bind_dn") == "" {
								return name, ref, "", errors.New("pass user_dn, or bind as the user")
							}
							var err error
							if dn, err = adUserDN(conn, dse.defaultNC, c.Str("bind_dn")); err != nil {
								return name, ref, "", err
							}
						}
						out["user_dn"] = dn
						detail, err := adSetPassword(conn, dn, c.Str("old_password"), c.Str("new_password"))
						return name, ref, detail, err
					}
					r, err := conn.PasswordModify(ldap.NewPasswordModifyRequest(c.Str("user_dn"), c.Str("old_password"), c.Str("new_password")))
					if err != nil {
						return "password modify", "RFC 3062", "", err
					}
					if r.GeneratedPassword != "" {
						out["generated_password"] = r.GeneratedPassword
						return "password modify", "RFC 3062", "changed; the server generated the new password", nil
					}
					return "password modify", "RFC 3062", "changed", nil
				})
				if c.Str("new_password") == "" && out["method"] == "extended" {
					if _, ok := out["generated_password"]; !ok && err == nil {
						if cs, _ := res["checks"].(Checks); cs != nil && !hasFailure(res) {
							cs.add("generated password returned", "fail", "no new_password was sent, so the server should have generated and returned one", "RFC 3062 §3.2")
							res["checks"] = cs
						}
					}
				}
				return res, err
			},
		},
	)
}
