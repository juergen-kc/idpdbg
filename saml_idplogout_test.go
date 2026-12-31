package main

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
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

// idpLogoutRequest builds the LogoutRequest an IdP sends the SP.
func idpLogoutRequest(dest, nameID, session string) string {
	return `<samlp:LogoutRequest xmlns:samlp="` + nsSAMLP + `" xmlns:saml="` + nsSAML + `" ID="_idp-lr-1" Version="2.0" IssueInstant="` + samlNow() +
		`" Destination="` + dest + `" NotOnOrAfter="` + time.Now().UTC().Add(5*time.Minute).Format(samlTimeLayout) + `"><saml:Issuer>` + idpEntity +
		`</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">` + nameID + `</saml:NameID><samlp:SessionIndex>` + session +
		`</samlp:SessionIndex></samlp:LogoutRequest>`
}

// signEnvelopedXML signs a message with an enveloped signature, as the POST
// and SOAP bindings carry it.
func signEnvelopedXML(t *testing.T, key *rsa.PrivateKey, cert *x509.Certificate, xmlStr string) string {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromString(xmlStr); err != nil {
		t.Fatal(err)
	}
	sctx := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key}))
	sctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signed, err := sctx.SignEnveloped(doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	out := etree.NewDocument()
	out.SetRoot(signed)
	s, _ := out.WriteToString()
	return s
}

func TestSAMLIdPInitiatedLogout(t *testing.T) {
	idpKey, idpCert, _, _ := selfSigned(t)
	_, _, spCertPEM, spKeyPEM := selfSigned(t)

	// The IdP: /start sends the browser to the SP with a LogoutRequest,
	// /slo takes the SP's LogoutResponse.
	var mu sync.Mutex
	var mode, spSLO string
	var got url.Values
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/start":
			dest, session := spSLO, "s-1"
			switch mode {
			case "wrong-destination":
				dest = "http://localhost:1/elsewhere"
			case "other-session":
				session = "s-2"
			}
			q := redirectEncode(t, idpKey, "SAMLRequest", idpLogoutRequest(dest, "alice@example.com", session), "rs-1")
			if mode == "unsigned" {
				q = q[:strings.Index(q, "&SigAlg=")]
			}
			http.Redirect(w, r, spSLO+"?"+q, http.StatusFound)
		case "/slo":
			r.ParseForm()
			got = r.Form
			fmt.Fprint(w, "logged out")
		}
	}))
	defer idp.Close()
	meta := `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + idpEntity + `"><md:IDPSSODescriptor protocolSupportEnumeration="` + nsSAMLP + `">` +
		`<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>` + base64.StdEncoding.EncodeToString(idpCert.Raw) +
		`</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` +
		`<md:SingleLogoutService Binding="` + bindRedirect + `" Location="` + idp.URL + `/slo"/>` +
		`<md:SingleLogoutService Binding="` + bindPOST + `" Location="` + idp.URL + `/slo-post"/>` +
		`<md:SingleSignOnService Binding="` + bindRedirect + `" Location="` + idp.URL + `/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`

	args := func(port int, extra M) M {
		a := M{"idp_metadata": meta, "start_url": idp.URL + "/start", "sp_key": spKeyPEM, "sp_cert": spCertPEM, "sign": true,
			"name_id": "alice@example.com", "session_index": "s-1", "slo_port": port, "open_browser": false, "wait": 10}
		for k, v := range extra {
			a[k] = v
		}
		return a
	}
	setup := func(m string) int {
		port := freePort(t)
		mu.Lock()
		mode, spSLO, got = m, fmt.Sprintf("http://localhost:%d/saml/slo", port), nil
		mu.Unlock()
		return port
	}

	t.Run("Redirect binding through the browser", func(t *testing.T) {
		landed := make(chan string, 1)
		res := run(t, "saml.idp_logout", args(setup("ok"), nil), followURL(t, func(body string) { landed <- body }))
		noFailures(t, res)
		if b := <-landed; b != "logged out" { // the browser followed the answer to the IdP
			t.Errorf("browser ended on %q", b)
		}
		for _, n := range []string{"redirect binding signature", "LogoutRequest signed", "LogoutRequest: Issuer", "LogoutRequest: Destination",
			"LogoutRequest: not expired", "LogoutRequest names the expected NameID", "LogoutRequest names the expected session", "LogoutResponse signed", "LogoutResponse sent"} {
			wantStatus(t, res, n, "pass")
		}
		mu.Lock()
		defer mu.Unlock()
		if got.Get("SAMLResponse") == "" || got.Get("Signature") == "" || got.Get("RelayState") != "rs-1" {
			t.Fatalf("the IdP got: %v", got)
		}
		compressed, _ := base64.StdEncoding.DecodeString(got.Get("SAMLResponse"))
		x, _ := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
		doc := etree.NewDocument()
		doc.ReadFromBytes(x)
		r := doc.Root()
		if r.Tag != "LogoutResponse" || r.SelectAttrValue("InResponseTo", "") != "_idp-lr-1" || r.SelectAttrValue("Destination", "") != idp.URL+"/slo" ||
			kid(r, "Status", "StatusCode").SelectAttrValue("Value", "") != samlStatusOK {
			t.Errorf("LogoutResponse: %s", x)
		}
	})

	for m, want := range map[string][2]string{
		"unsigned":          {"LogoutRequest signed", "fail"},
		"wrong-destination": {"LogoutRequest: Destination", "fail"},
		"other-session":     {"LogoutRequest names the expected session", "fail"},
	} {
		t.Run(m, func(t *testing.T) {
			// Wait for the browser to finish, so its answer neither lands
			// after the next subtest resets got nor is missed here.
			landed := make(chan string, 1)
			var extra M
			if m == "unsigned" {
				extra = M{"wait": 2} // refused, so the run waits it out
			}
			res := run(t, "saml.idp_logout", args(setup(m), extra), followURL(t, func(body string) { landed <- body }))
			var page string
			select {
			case page = <-landed:
			case <-time.After(10 * time.Second):
				t.Fatal("the browser never finished")
			}
			wantStatus(t, res, want[0], want[1])
			if m == "unsigned" {
				// With the IdP's certificate known, an unverified request
				// does not end the wait and is not answered; it is reported.
				wantStatus(t, res, "LogoutRequest accepted", "fail")
				if checkOf(res, "LogoutResponse sent") != nil {
					t.Error("answered an unverified request")
				}
				if !strings.Contains(page, "does not verify") {
					t.Errorf("refusal page: %s", page)
				}
			}
		})
	}

	t.Run("replayed request ID", func(t *testing.T) {
		l := &idpLogout{c: &Ctx{Args: M{"leeway": 60, "status": "success"}}, sp: &spConfig{EntityID: "https://sp.example"}, spSLO: "http://localhost:1/slo"}
		soap := `<soap11:Envelope xmlns:soap11="` + nsSOAP11 + `"><soap11:Body>` + idpLogoutRequest("", "alice@example.com", "s-1") + `</soap11:Body></soap11:Envelope>`
		send := func() (int, Checks) {
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/slo", strings.NewReader(soap))
			req.Header.Set("Content-Type", "text/xml")
			out, _ := l.receive(rr, req)
			return rr.Code, out["checks"].(Checks)
		}
		if code, _ := send(); code != http.StatusOK {
			t.Fatalf("first request: HTTP %d", code)
		}
		code, cs := send()
		replay := ""
		for _, c := range cs {
			if c.Name == "LogoutRequest: not a replay" {
				replay = c.Status
			}
		}
		if code != http.StatusBadRequest || replay != "fail" {
			t.Errorf("replay: HTTP %d, %v", code, cs)
		}
	})

	t.Run("POST binding, partial logout", func(t *testing.T) {
		port := setup("ok")
		body := make(chan string, 1)
		post := func(string, ...any) {}
		go func() {
			time.Sleep(200 * time.Millisecond)
			signed := signEnvelopedXML(t, idpKey, idpCert, idpLogoutRequest(spSLO, "alice@example.com", "s-1"))
			resp, err := http.PostForm(spSLO, url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(signed))}, "RelayState": {"rs-2"}})
			if err != nil {
				body <- err.Error()
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body <- string(b)
		}()
		a := args(port, M{"status": "partial"})
		delete(a, "start_url")
		res := run(t, "saml.idp_logout", a, post)
		noFailures(t, res)
		wantStatus(t, res, "LogoutRequest signed", "pass")
		if res["binding"] != "HTTP-POST" || res["response_status"] != samlStatusOK {
			t.Errorf("result: %v", res)
		}
		page := <-body
		if !strings.Contains(page, `action="`+idp.URL+`/slo-post"`) || !strings.Contains(page, `name="SAMLResponse"`) || !strings.Contains(page, "rs-2") {
			t.Errorf("auto-post form: %s", page)
		}
		if !strings.Contains(fmt.Sprint(res["response"]), samlStatusPartial) {
			t.Errorf("PartialLogout not in the response: %v", res["response"])
		}
	})

	// Junk from any local process or web page gets an error; the wait goes
	// on until the IdP's LogoutRequest arrives.
	t.Run("junk before the LogoutRequest", func(t *testing.T) {
		port := setup("ok")
		codes := make(chan int, 4)
		go func() {
			time.Sleep(200 * time.Millisecond)
			if resp, err := http.Get(spSLO + "?junk=1"); err == nil {
				codes <- resp.StatusCode
				resp.Body.Close()
			}
			if resp, err := http.PostForm(spSLO, url.Values{"SAMLRequest": {"bm90IHhtbA=="}}); err == nil {
				codes <- resp.StatusCode
				resp.Body.Close()
			}
			// The same unsigned request twice: neither the original nor its
			// "replay" ends the wait, and neither marks the ID as seen.
			unsigned := base64.StdEncoding.EncodeToString([]byte(idpLogoutRequest(spSLO, "alice@example.com", "s-1")))
			for i := 0; i < 2; i++ {
				if resp, err := http.PostForm(spSLO, url.Values{"SAMLRequest": {unsigned}}); err == nil {
					codes <- resp.StatusCode
					resp.Body.Close()
				}
			}
			signed := signEnvelopedXML(t, idpKey, idpCert, idpLogoutRequest(spSLO, "alice@example.com", "s-1"))
			if resp, err := http.PostForm(spSLO, url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(signed))}}); err == nil {
				resp.Body.Close()
			}
		}()
		a := args(port, nil)
		delete(a, "start_url")
		res := run(t, "saml.idp_logout", a, func(string, ...any) {})
		noFailures(t, res)
		wantStatus(t, res, "LogoutRequest signed", "pass")
		for i, want := range []int{http.StatusBadRequest, http.StatusBadRequest, http.StatusForbidden, http.StatusForbidden} {
			if c := <-codes; c != want {
				t.Errorf("request %d before the genuine one: HTTP %d, want %d", i, c, want)
			}
		}
	})

	t.Run("SOAP back channel", func(t *testing.T) {
		port := setup("ok")
		body := make(chan string, 1)
		go func() {
			time.Sleep(200 * time.Millisecond)
			signed := signEnvelopedXML(t, idpKey, idpCert, idpLogoutRequest(spSLO, "alice@example.com", "s-1"))
			env := `<s:Envelope xmlns:s="` + nsSOAP11 + `"><s:Body>` + strings.TrimPrefix(signed, xmlDeclaration(signed)) + `</s:Body></s:Envelope>`
			resp, err := http.Post(spSLO, "text/xml", strings.NewReader(env))
			if err != nil {
				body <- err.Error()
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body <- string(b)
		}()
		a := args(port, M{"sign": false})
		delete(a, "start_url")
		res := run(t, "saml.idp_logout", a, func(string, ...any) {})
		wantStatus(t, res, "LogoutRequest signed", "pass")
		wantStatus(t, res, "LogoutResponse sent", "pass")
		reply := <-body
		doc := etree.NewDocument()
		if err := doc.ReadFromString(reply); err != nil {
			t.Fatalf("SOAP reply: %v: %s", err, reply)
		}
		var lr []*etree.Element
		findAll(doc.Root(), "LogoutResponse", &lr)
		if len(lr) != 1 || lr[0].SelectAttrValue("InResponseTo", "") != "_idp-lr-1" {
			t.Errorf("SOAP reply: %s", reply)
		}
	})
}

func TestSAMLSignatureSignerAndValidity(t *testing.T) {
	mk := func(cn string, notAfter time.Time) (*rsa.PrivateKey, *x509.Certificate) {
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn}, NotBefore: notAfter.Add(-48 * time.Hour), NotAfter: notAfter}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return key, c
	}
	msg := `<samlp:LogoutRequest xmlns:samlp="` + nsSAMLP + `" ID="_x1" Version="2.0"/>`
	parse := func(s string) *etree.Element {
		d := etree.NewDocument()
		if err := d.ReadFromString(s); err != nil {
			t.Fatal(err)
		}
		return d.Root()
	}
	status := func(cs Checks, name string) (string, string) {
		for _, c := range cs {
			if c.Name == name {
				return c.Status, c.Detail
			}
		}
		return "", ""
	}

	// Expired trusted certificate: valid signature, but not a pass.
	key, old := mk("expired idp", time.Now().Add(-time.Hour))
	var cs Checks
	checkSignature(&cs, "msg", parse(signEnvelopedXML(t, key, old, msg)), []*x509.Certificate{old})
	if st, _ := status(cs, "msg: signature"); st != "warn" {
		t.Errorf("expired signer: signature %s", st)
	}

	// A decoy KeyInfo in another namespace does not change the signer reported.
	key, cur := mk("real idp", time.Now().Add(24*time.Hour))
	_, decoy := mk("decoy", time.Now().Add(24*time.Hour))
	el := parse(signEnvelopedXML(t, key, cur, msg))
	cs = nil
	checkSignature(&cs, "msg", el.Copy(), []*x509.Certificate{cur})
	if st, d := status(cs, "msg: signature"); st != "pass" {
		t.Fatalf("without decoy: %s %s", st, d)
	}
	// A look-alike X509Data in another namespace inside the KeyInfo.
	ki := dsigKid(kid(el, "Signature"), "KeyInfo")
	fake := etree.NewElement("x:X509Data")
	fake.CreateAttr("xmlns:x", "urn:decoy")
	fake.CreateElement("x:X509Certificate").SetText(base64.StdEncoding.EncodeToString(decoy.Raw))
	ki.InsertChildAt(0, fake)
	cs = nil
	checkSignature(&cs, "msg", el, []*x509.Certificate{cur})
	// goxmldsig refuses it outright; idpdbg never reports the decoy.
	if st, d := status(cs, "msg: signature"); st != "fail" || strings.Contains(d, "CN=decoy") {
		t.Errorf("decoy X509Data: %s %s", st, d)
	}
}
