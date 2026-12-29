package main

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // SAML 1.1 artifacts identify the source by a SHA-1 hash
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/beevik/etree"
)

// SAML 1.1 browser profiles (SAML 1.1 Bindings and Profiles §4.1): the
// Browser/POST profile, where the IdP posts a signed Response to the SP's
// assertion consumer, and Browser/Artifact, where it sends an artifact the
// SP resolves over SOAP. They are started the Shibboleth way: an
// AuthnRequest of query parameters (providerId, shire, target, time).

const (
	nsSAMLP11         = "urn:oasis:names:tc:SAML:1.0:protocol"
	saml11Ref         = "SAML 1.1 Bindings and Profiles"
	saml11CMArtifact  = "urn:oasis:names:tc:SAML:1.0:cm:artifact"
	saml11CMArtifact1 = "urn:oasis:names:tc:SAML:1.0:cm:artifact-01"
	bindShibAuthn     = "urn:mace:shibboleth:1.0:profiles:AuthnRequest"
	bindSAML11SOAP    = "urn:oasis:names:tc:SAML:1.0:bindings:SOAP-binding"
)

// qnameLocal resolves a QName attribute value (like samlp:Success) to its
// namespace and local name.
func qnameLocal(el *etree.Element, v string) (ns, local string) {
	prefix, local, ok := strings.Cut(v, ":")
	if !ok {
		prefix, local = "", v
	}
	for e := el; e != nil; e = e.Parent() {
		for _, a := range e.Attr {
			if (prefix == "" && a.Space == "" && a.Key == "xmlns") || (a.Space == "xmlns" && a.Key == prefix) {
				return a.Value, local
			}
		}
	}
	return "", local
}

// analyzeSAML11Response checks a SAML 1.1 Response, as the Browser/POST
// profile delivers it or artifact resolution returns it. confirmation is
// the method the profile requires of the assertions ("" for any).
func analyzeSAML11Response(cs *Checks, root *etree.Element, ex *samlExpect, out M, confirmation []string) {
	cs.ok(root.SelectAttrValue("MajorVersion", "") == "1" && root.SelectAttrValue("MinorVersion", "") == "1", "response: SAML 1.1", "MajorVersion="+root.SelectAttrValue("MajorVersion", "")+" MinorVersion="+root.SelectAttrValue("MinorVersion", ""), "SAML 1.1 Core §3.4.2")
	out["version"] = "SAML 1.1"
	out["response_id"] = root.SelectAttrValue("ResponseID", "")
	status := M{}
	ok := false
	if sc := kid(root, "Status", "StatusCode"); sc != nil {
		ns, local := qnameLocal(sc, sc.SelectAttrValue("Value", ""))
		status["code"] = sc.SelectAttrValue("Value", "")
		ok = local == "Success" && (ns == nsSAMLP11 || ns == "")
		if sub := kid(sc, "StatusCode"); sub != nil {
			status["sub_code"] = sub.SelectAttrValue("Value", "")
		}
	}
	if m := text(kid(root, "Status", "StatusMessage")); m != "" {
		status["message"] = m
	}
	out["status"] = status
	cs.ok(ok, "response: status is samlp:Success", fmt.Sprint(status["code"]), "SAML 1.1 Core §3.4.3")
	if ex.ACS != "" {
		cs.ok(root.SelectAttrValue("Recipient", "") == ex.ACS, "response: Recipient is the assertion consumer", "Recipient="+root.SelectAttrValue("Recipient", ""), saml11Ref+" §4.1.4.5")
	}
	if ex.InResponseTo != "" {
		cs.ok(root.SelectAttrValue("InResponseTo", "") == ex.InResponseTo, "response: InResponseTo is the artifact request", "InResponseTo="+root.SelectAttrValue("InResponseTo", ""), "SAML 1.1 Core §3.4.2")
	}
	if t, okT := samlTime(root.SelectAttrValue("IssueInstant", "")); okT {
		age := time.Since(t)
		cs.warn(age < 5*time.Minute+ex.Leeway && age > -ex.Leeway, "response: IssueInstant is recent", relTime(t), saml11Ref+" §4.1.4.5")
	}
	respSigned, respValid := checkSignatureID(cs, "response", root, ex.Trusted, "ResponseID")
	var list []M
	for _, a := range kids(root, "Assertion") {
		var sub Checks
		d := describeSAML11(&sub, a, ex)
		for _, ck := range sub {
			// The profile signs the Response; an assertion inside a valid
			// signed Response needs no signature of its own.
			if ck.Name == "assertion: signed" && respValid {
				ck.Status, ck.Detail = "info", "covered by the Response signature"
			}
			if ck.Name == "assertion: bearer confirmation" {
				continue // judged against the profile below
			}
			*cs = append(*cs, ck)
		}
		if len(confirmation) > 0 {
			cm := str(d["confirmation_method"])
			cs.ok(contains(confirmation, cm), "assertion: confirmation method fits the profile", cm+" (the profile needs "+strings.Join(confirmation, " or ")+")", saml11Ref+" §4.1.1")
		}
		list = append(list, d)
	}
	out["assertions"] = list
	if ok {
		cs.ok(len(list) > 0, "response: contains an assertion", "", saml11Ref+" §4.1")
		if confirmation != nil && contains(confirmation, saml11CMBearer) {
			// Browser/POST: the profile requires the Response signature.
			if !respSigned {
				cs.add("response: signed", "fail", "the Browser/POST profile requires a signed Response", saml11Ref+" §4.1.3.5")
			}
		}
	}
}

// ---- artifacts ----

type saml11Artifact struct {
	TypeCode uint16
	SourceID []byte
	Handle   []byte
}

func parseSAML11Artifact(s string) (*saml11Artifact, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("not base64: %w", err)
	}
	if len(b) < 2 {
		return nil, errors.New("too short")
	}
	a := &saml11Artifact{TypeCode: uint16(b[0])<<8 | uint16(b[1])}
	if a.TypeCode == 1 {
		if len(b) != 42 {
			return nil, fmt.Errorf("type 0x0001 is 42 bytes, got %d", len(b))
		}
		a.SourceID, a.Handle = b[2:22], b[22:42]
	}
	return a, nil
}

// resolveSAML11Artifacts sends a SAML 1.1 Request for the artifacts over
// SOAP 1.1 and returns the Response.
func resolveSAML11Artifacts(c *Ctx, cs *Checks, meta *idpMeta, arts []string, info M) (*etree.Element, string, error) {
	var parsed []*saml11Artifact
	for i, s := range arts {
		a, err := parseSAML11Artifact(s)
		if !cs.ok(err == nil, fmt.Sprintf("artifact %d: well-formed", i+1), detailOr(err, ""), saml11Ref+" §4.1.1.6") {
			return nil, "", err
		}
		cs.ok(a.TypeCode == 1, fmt.Sprintf("artifact %d: type code 0x0001", i+1), fmt.Sprintf("0x%04x", a.TypeCode), saml11Ref+" §4.1.1.6")
		parsed = append(parsed, a)
	}
	info["artifacts"] = len(parsed)
	if len(parsed) > 0 && parsed[0].SourceID != nil {
		info["source_id"] = hex.EncodeToString(parsed[0].SourceID)
		if meta != nil {
			sum := sha1.Sum([]byte(meta.EntityID))
			cs.ok(bytes.Equal(sum[:], parsed[0].SourceID), "artifact: SourceID is the IdP's (SHA-1 of its entity ID)", meta.EntityID, saml11Ref+" §4.1.1.6")
		}
	}
	ars := c.Str("ars_url")
	if ars == "" && meta != nil {
		for _, loc := range meta.ARS11 {
			ars = loc
			break
		}
	}
	if ars == "" {
		return nil, "", errors.New("no SAML 1.1 artifact resolution service: pass ars_url, or idp_metadata with an ArtifactResolutionService for " + bindSAML11SOAP)
	}
	if err := c.allowDestination("the artifact request", ars); err != nil {
		return nil, "", err
	}
	reqID := "_" + randToken(16)
	doc := etree.NewDocument()
	env := doc.CreateElement("SOAP-ENV:Envelope")
	env.CreateAttr("xmlns:SOAP-ENV", nsSOAP)
	req := env.CreateElement("SOAP-ENV:Body").CreateElement("samlp:Request")
	req.CreateAttr("xmlns:samlp", nsSAMLP11)
	req.CreateAttr("MajorVersion", "1")
	req.CreateAttr("MinorVersion", "1")
	req.CreateAttr("RequestID", reqID)
	req.CreateAttr("IssueInstant", time.Now().UTC().Format("2006-01-02T15:04:05Z"))
	for _, a := range arts {
		req.CreateElement("samlp:AssertionArtifact").SetText(strings.TrimSpace(a))
	}
	payload, _ := doc.WriteToBytes()
	res, err := c.do("POST", ars, map[string]string{"Content-Type": "text/xml; charset=utf-8", "SOAPAction": "http://www.oasis-open.org/committees/security"}, payload)
	if err != nil {
		return nil, "", err
	}
	info["resolution_service"] = ars
	if res.Status != 200 {
		cs.add("artifact resolved", "fail", fmt.Sprintf("the artifact resolution service answered HTTP %d", res.Status), saml11Ref+" §3.1")
		return nil, reqID, errors.New("artifact resolution failed")
	}
	rd, err := readMessageXML(res.Body)
	if err != nil || rd.Root() == nil {
		cs.add("artifact resolved", "fail", fmt.Sprintf("HTTP %d with a body that is not usable XML: %v", res.Status, err), saml11Ref+" §3.1")
		return nil, reqID, errors.New("artifact resolution failed")
	}
	if f := soapFault(rd.Root()); f != "" {
		cs.add("artifact resolved", "fail", "SOAP fault: "+f, saml11Ref+" §3.1")
		return nil, reqID, errors.New("artifact resolution failed")
	}
	var resp []*etree.Element
	findAll(rd.Root(), "Response", &resp)
	if !cs.ok(len(resp) > 0 && resp[0].NamespaceURI() == nsSAMLP11, "artifact resolved (SAML 1.1 Response)", fmt.Sprintf("HTTP %d from %s", res.Status, ars), saml11Ref+" §3.1") {
		return nil, reqID, errors.New("artifact resolution failed")
	}
	return resp[0], reqID, nil
}

// ---- the login ----

func runSAMLLogin11(c *Ctx) (M, error) {
	_, _, meta, trusted, err := resolveIDP(c)
	if err != nil {
		return nil, err
	}
	sso := c.Str("sso_url")
	if sso == "" && meta != nil {
		sso = meta.SSO[bindShibAuthn]
	}
	if sso == "" {
		return nil, errors.New("pass sso_url, or idp_metadata with a SingleSignOnService for " + bindShibAuthn + " (Shibboleth 1.x)")
	}
	if err := samlDestinationOK("the SingleSignOnService", sso); err != nil {
		return nil, err
	}
	sp, err := loadSP(c)
	if err != nil {
		return nil, err
	}
	port, path := c.Int("acs_port"), c.Str("acs_path")
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, " {}") {
		return nil, fmt.Errorf("acs_path %q: want a plain path starting with /", path)
	}
	acs := fmt.Sprintf("http://localhost:%d%s", port, path)
	target := "idpdbg-" + randToken(12) // also this run's correlation value
	u, err := url.Parse(sso)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("providerId", sp.EntityID)
	q.Set("shire", acs)
	q.Set("target", target)
	q.Set("time", strconv.FormatInt(time.Now().Unix(), 10))
	u.RawQuery = q.Encode()

	ch := make(chan url.Values, 1)
	mux := http.NewServeMux()
	mux.HandleFunc(path, func(w http.ResponseWriter, req *http.Request) {
		_ = req.ParseForm()
		if req.Form.Get("SAMLResponse") == "" && req.Form.Get("SAMLart") == "" {
			http.Error(w, "idpdbg: expected a SAMLResponse or SAMLart", http.StatusBadRequest)
			return
		}
		if req.Form.Get("TARGET") != target {
			http.Error(w, "idpdbg: ignored a response that does not carry this run's TARGET", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, donePage)
		select {
		case ch <- req.Form:
		default:
		}
	})
	stop, err := serveLoopback(port, mux)
	if err != nil {
		return nil, err
	}
	defer stop()
	c.Log("Local assertion consumer listening on %s (provider ID %q); both must be registered with the IdP", acs, sp.EntityID)
	vals, err := awaitBrowser(c, u.String(), ch)
	if err != nil {
		return M{"authn_request_url": u.String()}, err
	}
	var cs Checks
	out := M{"authn_request_url": u.String(), "acs_url": acs, "provider_id": sp.EntityID}
	defer func() { out["checks"] = cs }()
	cs.add("TARGET returned unchanged", "pass", target, saml11Ref+" §4.1.1")
	ex := &samlExpect{Trusted: trusted, Audience: sp.EntityID, Leeway: time.Duration(c.Int("leeway")) * time.Second}
	var root *etree.Element
	if arts := vals["SAMLart"]; len(arts) > 0 {
		out["profile"] = "Browser/Artifact"
		info := M{}
		out["artifact"] = info
		resp, reqID, err := resolveSAML11Artifacts(c, &cs, meta, arts, info)
		if err != nil {
			return out, nil
		}
		root, ex.InResponseTo = resp, reqID
		analyzeSAML11Response(&cs, root, ex, out, []string{saml11CMArtifact, saml11CMArtifact1})
	} else {
		out["profile"] = "Browser/POST"
		b, _, err := decodeSAMLInput(vals.Get("SAMLResponse"))
		if err != nil {
			return out, err
		}
		d, err := readMessageXML(b)
		if err != nil || d.Root() == nil {
			cs.add("response is XML", "fail", fmt.Sprint(err), saml11Ref+" §4.1.3")
			return out, nil
		}
		root = d.Root()
		if !cs.ok(root.Tag == "Response" && root.NamespaceURI() == nsSAMLP11, "a SAML 1.1 Response was posted", root.NamespaceURI()+" "+root.Tag, saml11Ref+" §4.1.3") {
			return out, nil
		}
		ex.ACS = acs
		analyzeSAML11Response(&cs, root, ex, out, []string{saml11CMBearer})
	}
	out["xml"] = prettyXML(root)
	if len(trusted) == 0 {
		cs.add("IdP signing certificate", "warn", "no idp_metadata or idp_cert: signatures were not checked against a trusted key", saml11Ref+" §4.1.3.5")
	}
	return out, nil
}

func init() {
	register(&Op{
		Name:    "saml.login11",
		Browser: true,
		Summary: "Run SAML 1.1 browser SSO (Shibboleth 1.x, AD FS 1.x style): send the browser to the IdP with a Shibboleth AuthnRequest (providerId, shire, target, time), listen on a local assertion consumer, and check what comes back: a signed Response by Browser/POST (Recipient, status, bearer assertions), or artifacts by Browser/Artifact, resolved over SOAP with a SAML 1.1 Request (SourceID, InResponseTo, artifact confirmation). Blocks until the person finishes signing in.",
		Params: joinParams(samlIDPParams, []Param{
			{Name: "sso_url", Type: "string", Desc: "IdP SSO URL (Shibboleth AuthnRequest), overriding metadata"},
			{Name: "ars_url", Type: "string", Desc: "SAML 1.1 artifact resolution service URL, overriding metadata"},
			{Name: "sp_entity_id", Type: "string", Default: "idpdbg", Desc: "providerId this tool presents as the service provider"},
			{Name: "acs_port", Type: "int", Default: 8766, Desc: "Loopback port for the local assertion consumer"},
			{Name: "acs_path", Type: "string", Default: "/saml/acs11", Desc: "Path of the local assertion consumer"},
			{Name: "leeway", Type: "int", Default: 120, Desc: "Clock skew allowance in seconds"},
		}, browserParams),
		Run: runSAMLLogin11,
	})
}
