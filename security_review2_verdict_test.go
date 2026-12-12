package main

// Regression tests for the second security review: verdicts that passed
// what the protocol does not allow. Dummy keys and loopback servers only.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
)

func hs256JWT(key []byte, header, claims M) string {
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	in := b64url(hb) + "." + b64url(cb)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(in))
	return in + "." + b64url(m.Sum(nil))
}

func hasFail(res M) bool {
	for _, c := range res["checks"].(Checks) {
		if c.Status == "fail" {
			return true
		}
	}
	return false
}

// A signed assertion without Conditions has no audience restriction, so it
// must not pass for an SP that asked for its entity ID to be checked.
func TestSAMLNoConditionsFailsAudience(t *testing.T) {
	key, cert, certPEM, _ := selfSigned(t)
	other := saml2Assertion(t, key, cert, "urn:other-sp")
	noCond := resignAssertion(t, key, cert, other, func(a *etree.Element) { a.RemoveChild(kid(a, "Conditions")) })
	res := run(t, "saml.decode", M{"message": noCond, "idp_cert": certPEM, "sp_entity_id": "urn:this-sp"}, nil)
	wantStatus(t, res, "assertion: audience includes the SP entity ID", "fail")
	res = run(t, "saml.decode", M{"message": noCond, "idp_cert": certPEM}, nil)
	wantStatus(t, res, "assertion: Conditions present", "warn")
}

// An oct key in jwt-vc-issuer metadata is published, so it verifies nothing,
// as through jwks_uri.
func TestSDJWTInlineMetadataOctKeyRefused(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir())
	secret := []byte("published-hmac-key-anyone-can-read!!")
	var base string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwt-vc-issuer" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(M{"issuer": base, "jwks": M{"keys": []any{M{"kty": "oct", "kid": "k1", "k": b64url(secret)}}}})
	}))
	defer srv.Close()
	base = srv.URL
	tok := hs256JWT(secret, M{"alg": "HS256", "typ": "dc+sd-jwt", "kid": "k1"},
		M{"iss": base, "vct": "urn:test", "exp": time.Now().Add(time.Hour).Unix()}) + "~"
	res := run(t, "sdjwt.decode", M{"token": tok, "issuer": base}, nil)
	if c := checkOf(res, "issuer signature"); c != nil && c.Status == "pass" {
		t.Error("an HS256 issuer JWT verified with an oct key from public metadata")
	}
}

// A symmetric cnf key is known to whoever sees the credential, so a KB-JWT
// made with it proves no holder.
func TestSDJWTSymmetricCnfBindingFails(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir())
	issuerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderSecret := make([]byte, 32)
	rand.Read(holderSecret)
	disc, _ := json.Marshal([]any{"c2FsdHNhbHRzYWx0c2FsdHNhbHQ", "given_name", "Erika"})
	d := b64url(disc)
	payload := M{"iss": "https://issuer.example", "vct": "urn:test", "_sd_alg": "sha-256", "exp": time.Now().Add(time.Hour).Unix(),
		"cnf": M{"jwk": M{"kty": "oct", "k": b64url(holderSecret)}}, "_sd": []string{sdDigest("sha-256", d)}}
	ij, err := signJWS(issuerKey, "ES256", M{"typ": "dc+sd-jwt"}, payload)
	if err != nil {
		t.Fatal(err)
	}
	cred := ij + "~" + d + "~"
	const origin, nonce = "https://verifier.example", "n-1"
	kb := hs256JWT(holderSecret, M{"alg": "HS256", "typ": "kb+jwt"}, M{"iat": time.Now().Unix(), "aud": "origin:" + origin, "nonce": nonce, "sd_hash": sdDigest("sha-256", cred)})
	ans, _ := json.Marshal(M{"vp_token": M{"credential": []string{cred + kb}}})
	res := run(t, "vp.dc_response", M{"response": string(ans), "origin": origin, "nonce": nonce, "pem": publicKeyPEM(&issuerKey.PublicKey)}, nil)
	wantStatus(t, res, "credential[0]: KB-JWT signed by the holder key in cnf.jwk", "fail")
	if c := checkOf(res, "credential[0]: bound to this origin and nonce (KB-JWT by the holder key)"); c != nil && c.Status == "pass" {
		t.Error("a KB-JWT made with a symmetric cnf key counted as holder binding")
	}
}

// A long chain of nested disclosures is refused instead of costing memory
// quadratic in its length.
func TestSDJWTDisclosureBounds(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir())
	chain := func(n int) string {
		b64 := base64.RawURLEncoding.EncodeToString
		var discs []string
		var next any = "leaf"
		for range n {
			salt := make([]byte, 16)
			rand.Read(salt)
			raw, _ := json.Marshal([]any{b64(salt), "a", next})
			discs = append(discs, b64(raw))
			next = map[string]any{"_sd": []any{sdDigest("sha-256", b64(raw))}}
		}
		hdr, _ := json.Marshal(M{"alg": "ES256", "typ": "dc+sd-jwt"})
		cl, _ := json.Marshal(M{"vct": "urn:x", "iss": "https://issuer.example", "_sd": next.(map[string]any)["_sd"]})
		return b64(hdr) + "." + b64(cl) + "." + b64(make([]byte, 64)) + "~" + strings.Join(discs, "~") + "~"
	}
	if res, err := tryOp(t, "sdjwt.decode", M{"token": chain(2000)}); err == nil {
		t.Errorf("2000 disclosures were processed: %d listed", len(res["disclosures"].([]M)))
	}
	res := run(t, "sdjwt.decode", M{"token": chain(100)}, nil)
	wantStatus(t, res, "nesting depth", "fail")
}

// A Document or DeviceResponse that leaves out docType is still held to the
// expected doc_type through its MSO.
func TestMdocMissingDocTypeChecked(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir())
	m := newTestMdocIssuer(t)
	iacaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.iaca.Raw}))
	is := m.issuerSigned(t) // MSO docType org.iso.18013.5.1.mDL
	doc := cborEncode(map[any]any{"issuerSigned": mustCBOR(t, is)})
	resp := cborEncode(map[any]any{"version": "1.0", "status": int64(0), "documents": []any{mustCBOR(t, doc)}})
	for name, cred := range map[string][]byte{"Document": doc, "DeviceResponse": resp} {
		res := run(t, "mdoc.decode", M{"credential": hex.EncodeToString(cred), "trust_anchors": iacaPEM, "doc_type": "eu.europa.ec.eudi.pid.1"}, nil)
		if !hasFail(res) {
			t.Errorf("%s without docType and an mDL MSO passed as a PID", name)
		}
	}
	// The right doc_type on a bare IssuerSigned still passes.
	res := run(t, "mdoc.decode", M{"credential": hex.EncodeToString(is), "trust_anchors": iacaPEM, "doc_type": "org.iso.18013.5.1.mDL"}, nil)
	wantStatus(t, res, "MSO docType is the document's", "pass")
}

// The holder-of-key and renewal verdicts are about the token the RSTR
// carries, not about a decoy RequestedSecurityToken in the SOAP header.
func TestWSTrustHeaderDecoyIgnored(t *testing.T) {
	key, cert, certPEM, _ := selfSigned(t)
	old := saml2Assertion(t, key, cert, "urn:rp")
	envelope := func(hdr, body string) string {
		return `<s:Envelope xmlns:s="` + nsSOAP12 + `">` + hdr + `<s:Body><trust:RequestSecurityTokenResponseCollection xmlns:trust="` + nsTrust13 + `"><trust:RequestSecurityTokenResponse>` +
			body + `</trust:RequestSecurityTokenResponse></trust:RequestSecurityTokenResponseCollection></s:Body></s:Envelope>`
	}
	header := func(a string) string {
		return `<s:Header><y:Junk xmlns:y="urn:y"><trust:RequestedSecurityToken xmlns:trust="` + nsTrust13 + `">` + a + `</trust:RequestedSecurityToken></y:Junk></s:Header>`
	}

	t.Run("issue", func(t *testing.T) {
		sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			doc := etree.NewDocument()
			doc.ReadFrom(r.Body)
			pub, err := proofOfPossession(doc.Root())
			if err != nil {
				w.WriteHeader(500)
				return
			}
			decoy := `<saml:Assertion xmlns:saml="` + nsSAML + `" ID="_decoy" Version="2.0"><saml:Subject><saml:NameID>decoy@example.test</saml:NameID>` +
				`<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"><saml:SubjectConfirmationData><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:KeyValue><ds:RSAKeyValue><ds:Modulus>` +
				base64.StdEncoding.EncodeToString(pub.N.Bytes()) + `</ds:Modulus><ds:Exponent>AQAB</ds:Exponent></ds:RSAKeyValue></ds:KeyValue></ds:KeyInfo></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject></saml:Assertion>`
			w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
			w.Write([]byte(envelope(header(decoy), `<trust:KeyType>`+nsTrust13+`/PublicKey</trust:KeyType><trust:RequestedSecurityToken>`+old+`</trust:RequestedSecurityToken>`)))
		}))
		defer sts.Close()
		res := run(t, "wstrust.issue", M{"endpoint": sts.URL + "/trust", "username": "dummy", "password": "dummy-pw", "applies_to": "urn:rp", "sts_cert": certPEM, "key_type": "asymmetric"}, nil)
		if c := checkOf(res, "token: confirmation key is the requestor's public key"); c != nil && c.Status == "pass" {
			t.Error("a decoy in the SOAP header proved possession for a bearer token")
		}
	})

	t.Run("renew", func(t *testing.T) {
		sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			exp := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
			decoy := `<saml:Assertion xmlns:saml="` + nsSAML + `" ID="_decoy_new" Version="2.0"><saml:Conditions NotOnOrAfter="` + exp + `"/></saml:Assertion>`
			w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
			w.Write([]byte(envelope(header(decoy), `<trust:RequestedSecurityToken>`+old+`</trust:RequestedSecurityToken>`)))
		}))
		defer sts.Close()
		res := run(t, "wstrust.renew", M{"endpoint": sts.URL + "/trust", "username": "dummy", "password": "dummy-pw", "applies_to": "urn:rp", "sts_cert": certPEM, "token": old}, nil)
		if c := checkOf(res, "renewed token is a new token (new ID)"); c != nil && c.Status == "pass" {
			t.Error("a decoy in the SOAP header counted as the renewed token")
		}
	})
}

// Appending an unrelated composite certificate does not swap Go's verdict
// on a classical chain for idpdbg's narrower composite path check.
func TestPKIVerifyUnrelatedCompositeKeepsGoVerdict(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir())
	serial := int64(1)
	tmpl := func(cn string, ca bool) *x509.Certificate {
		serial++
		return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), BasicConstraintsValid: true, IsCA: ca,
			KeyUsage: map[bool]x509.KeyUsage{true: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, false: x509.KeyUsageDigitalSignature}[ca]}
	}
	issue := func(c, parent *x509.Certificate, pub, priv any) (*x509.Certificate, string) {
		der, err := x509.CreateCertificate(rand.Reader, c, parent, pub, priv)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		return cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	key := func() *ecdsa.PrivateKey { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k }
	leafTmpl := func() *x509.Certificate {
		l := tmpl("evil.test", false)
		l.DNSNames, l.ExtKeyUsage = []string{"evil.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		return l
	}
	unrelated := run(t, "pki.ca", M{"levels": 1, "ca_key_type": "mldsa65-ecdsa-p384-sha512"}, nil)["root"].(M)["cert_pem"].(string)

	// Name constraints: the root permits only example.com.
	rk := key()
	rt := tmpl("NC Root", true)
	rt.PermittedDNSDomains = []string{"example.com"}
	root, rootPEM := issue(rt, rt, &rk.PublicKey, rk)
	lk := key()
	_, leafPEM := issue(leafTmpl(), root, &lk.PublicKey, rk)
	// Intermediate EKU: clientAuth only, leaf serverAuth.
	rk2 := key()
	rt2 := tmpl("EKU Root", true)
	root2, root2PEM := issue(rt2, rt2, &rk2.PublicKey, rk2)
	ik := key()
	it := tmpl("ClientOnly CA", true)
	it.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	inter, interPEM := issue(it, root2, &ik.PublicKey, rk2)
	lk2 := key()
	_, leaf2PEM := issue(leafTmpl(), inter, &lk2.PublicKey, ik)
	// An unknown critical extension on the leaf.
	lt3 := leafTmpl()
	lt3.ExtraExtensions = []pkix.Extension{{Id: []int{1, 3, 6, 1, 4, 1, 99999, 1}, Critical: true, Value: []byte{5, 0}}}
	lk3 := key()
	_, leaf3PEM := issue(lt3, root2, &lk3.PublicKey, rk2)

	for _, tc := range []struct{ name, chain, roots string }{
		{"name constraints", leafPEM, rootPEM},
		{"intermediate EKU", leaf2PEM + interPEM, root2PEM},
		{"critical extension", leaf3PEM, root2PEM},
	} {
		res := run(t, "pki.verify", M{"chain": tc.chain + unrelated, "roots": tc.roots, "hostname": "evil.test", "usage": "server"}, nil)
		if c := checkOf(res, "chain verifies against"); c == nil || c.Status != "fail" {
			t.Errorf("%s: a classical chain Go rejects verified once a composite certificate was appended", tc.name)
		}
	}
}
