package main

import (
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

func signSAML11(t *testing.T, key *rsa.PrivateKey, cert *x509.Certificate, el *etree.Element, idAttr string) *etree.Element {
	sctx := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key}))
	sctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	sctx.IdAttribute = idAttr
	signed, err := sctx.SignEnveloped(el)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// saml11Response builds a SAML 1.1 Response with one assertion; sign says
// which of the two carry a signature.
func saml11Response(t *testing.T, key *rsa.PrivateKey, cert *x509.Certificate, recipient, audience, cm, inResponseTo string, signResp, signAssertion bool) string {
	now := time.Now().UTC()
	ts := func(d time.Duration) string { return now.Add(d).Format("2006-01-02T15:04:05Z") }
	a := etree.NewElement("saml:Assertion")
	a.CreateAttr("xmlns:saml", nsSAML11)
	for _, kv := range [][2]string{{"MajorVersion", "1"}, {"MinorVersion", "1"}, {"AssertionID", "_a" + randToken(8)}, {"Issuer", "https://idp.example/shibboleth"}, {"IssueInstant", ts(0)}} {
		a.CreateAttr(kv[0], kv[1])
	}
	cond := a.CreateElement("saml:Conditions")
	cond.CreateAttr("NotBefore", ts(-time.Minute))
	cond.CreateAttr("NotOnOrAfter", ts(5*time.Minute))
	cond.CreateElement("saml:AudienceRestrictionCondition").CreateElement("saml:Audience").SetText(audience)
	as := a.CreateElement("saml:AuthenticationStatement")
	as.CreateAttr("AuthenticationMethod", "urn:oasis:names:tc:SAML:1.0:am:password")
	as.CreateAttr("AuthenticationInstant", ts(0))
	s := as.CreateElement("saml:Subject")
	s.CreateElement("saml:NameIdentifier").SetText("alice@example.edu")
	s.CreateElement("saml:SubjectConfirmation").CreateElement("saml:ConfirmationMethod").SetText(cm)
	if signAssertion {
		a = signSAML11(t, key, cert, a, "AssertionID")
	}
	r := etree.NewElement("samlp:Response")
	r.CreateAttr("xmlns:samlp", nsSAMLP11)
	for _, kv := range [][2]string{{"MajorVersion", "1"}, {"MinorVersion", "1"}, {"ResponseID", "_r" + randToken(8)}, {"IssueInstant", ts(0)}} {
		r.CreateAttr(kv[0], kv[1])
	}
	if recipient != "" {
		r.CreateAttr("Recipient", recipient)
	}
	if inResponseTo != "" {
		r.CreateAttr("InResponseTo", inResponseTo)
	}
	r.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", "samlp:Success")
	r.AddChild(a)
	if signResp {
		r = signSAML11(t, key, cert, r, "ResponseID")
	}
	d := etree.NewDocument()
	d.SetRoot(r)
	out, _ := d.WriteToString()
	return out
}

func TestSAML11BrowserProfiles(t *testing.T) {
	key, cert, certPEM, _ := selfSigned(t)
	var mu sync.Mutex
	mode := "post" // post, artifact, post_unsigned, forged_target
	var artifacts = map[string]bool{}
	var lastReq string
	var idp *httptest.Server
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		m := mode
		mu.Unlock()
		switch r.URL.Path {
		case "/sso":
			// The IdP authenticates and sends the browser on: done here
			// directly, as the browser would.
			q := r.URL.Query()
			shire, target := q.Get("shire"), q.Get("target")
			if q.Get("providerId") != "idpdbg" || shire == "" || q.Get("time") == "" {
				http.Error(w, "bad AuthnRequest", 400)
				return
			}
			go func() {
				switch m {
				case "artifact":
					sum := sha1.Sum([]byte("https://idp.example/shibboleth"))
					art := base64.StdEncoding.EncodeToString(append(append([]byte{0, 1}, sum[:]...), []byte("handle-0123456789abc")...))
					mu.Lock()
					artifacts[art] = true
					mu.Unlock()
					http.Get(shire + "?SAMLart=" + url.QueryEscape(art) + "&TARGET=" + url.QueryEscape(target))
				case "forged_target":
					http.PostForm(shire, url.Values{"SAMLResponse": {"x"}, "TARGET": {"someone-else"}})
					fallthrough
				default:
					resp := saml11Response(t, key, cert, shire, "idpdbg", saml11CMBearer, "", m != "post_unsigned", true)
					http.PostForm(shire, url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(resp))}, "TARGET": {target}})
				}
			}()
			fmt.Fprint(w, "ok")
		case "/ars":
			d := etree.NewDocument()
			d.ReadFrom(r.Body)
			var req, arts []*etree.Element
			findAll(d.Root(), "Request", &req)
			findAll(d.Root(), "AssertionArtifact", &arts)
			mu.Lock()
			known := len(arts) == 1 && artifacts[text(arts[0])]
			lastReq = req[0].SelectAttrValue("RequestID", "")
			mu.Unlock()
			if !known {
				http.Error(w, "unknown artifact", 500)
				return
			}
			resp := saml11Response(t, key, cert, "", "idpdbg", saml11CMArtifact, lastReq, true, true)
			w.Header().Set("Content-Type", "text/xml")
			fmt.Fprint(w, `<SOAP-ENV:Envelope xmlns:SOAP-ENV="`+nsSOAP+`"><SOAP-ENV:Body>`+resp+`</SOAP-ENV:Body></SOAP-ENV:Envelope>`)
		}
	}))
	defer idp.Close()
	meta := `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example/shibboleth"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol">` +
		`<md:ArtifactResolutionService Binding="` + bindSAML11SOAP + `" Location="` + idp.URL + `/ars" index="1"/>` +
		`<md:SingleSignOnService Binding="` + bindShibAuthn + `" Location="` + idp.URL + `/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`
	args := func() M {
		return M{"idp_metadata": meta, "idp_cert": certPEM, "acs_port": freePort(t), "open_browser": false, "wait": 10, "allow_private_urls": true}
	}
	set := func(m string) { mu.Lock(); mode = m; mu.Unlock() }

	res := run(t, "saml.login11", args(), followURL(t, nil))
	noFailures(t, res)
	if res["profile"] != "Browser/POST" {
		t.Errorf("profile %v", res["profile"])
	}
	for _, n := range []string{"response: signature", "response: Recipient is the assertion consumer", "assertion: confirmation method fits the profile", "assertion: audience includes the realm"} {
		wantStatus(t, res, n, "pass")
	}
	wantStatus(t, res, "assertion: signature", "pass")

	set("artifact")
	res = run(t, "saml.login11", args(), followURL(t, nil))
	noFailures(t, res)
	if res["profile"] != "Browser/Artifact" {
		t.Errorf("profile %v", res["profile"])
	}
	for _, n := range []string{"artifact: SourceID is the IdP's (SHA-1 of its entity ID)", "artifact resolved (SAML 1.1 Response)", "response: InResponseTo is the artifact request", "assertion: confirmation method fits the profile"} {
		wantStatus(t, res, n, "pass")
	}

	set("post_unsigned")
	wantStatus(t, run(t, "saml.login11", args(), followURL(t, nil)), "response: signed", "fail")

	// A post with another TARGET does not end the wait; the real one does.
	set("forged_target")
	noFailures(t, run(t, "saml.login11", args(), followURL(t, nil)))

	// saml decode reads SAML 1.1 too: an artifact-confirmed assertion is
	// fine for decode, and a Response's Recipient is checked when given.
	resp := saml11Response(t, key, cert, "https://sp.example/acs", "idpdbg", saml11CMBearer, "", true, false)
	d := run(t, "saml.decode", M{"message": base64.StdEncoding.EncodeToString([]byte(resp)), "idp_cert": certPEM, "acs_url": "https://sp.example/acs", "sp_entity_id": "idpdbg"}, nil)
	noFailures(t, d)
	wantStatus(t, d, "assertion: signed", "info")
	wantStatus(t, d, "response: Recipient is the assertion consumer", "pass")
	if !strings.Contains(fmt.Sprint(d["version"]), "1.1") {
		t.Errorf("version %v", d["version"])
	}
	wantStatus(t, run(t, "saml.decode", M{"message": resp, "acs_url": "https://other.example/acs", "idp_cert": certPEM}, nil), "response: Recipient is the assertion consumer", "fail")
}
