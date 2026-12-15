package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/ocsp"
)

// Regression tests for the third security review (PKI group).

// TestReview3OCSPDelegatedResponderNotAuthorized: an answer signed by a
// delegated responder without id-kp-OCSPSigning, or whose certificate is
// not valid now, cannot vouch for the certificate, whatever its status.
func TestReview3OCSPDelegatedResponderNotAuthorized(t *testing.T) {
	p := newOCSPPKI(t)
	chain := pemOf(p.leaf, p.ca)
	now := time.Now().Truncate(time.Second)
	respond := func(status int, eku x509.ExtKeyUsage, notBefore, notAfter time.Time) string {
		k := newKey(t)
		rc := mkCert(t, &x509.Certificate{SerialNumber: big.NewInt(555), Subject: pkix.Name{CommonName: "sibling.example"},
			NotBefore: notBefore, NotAfter: notAfter, ExtKeyUsage: []x509.ExtKeyUsage{eku}, KeyUsage: x509.KeyUsageDigitalSignature}, p.ca, &k.PublicKey, p.caKey)
		tpl := ocsp.Response{Status: status, SerialNumber: p.leaf.SerialNumber, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(24 * time.Hour),
			Certificate: rc, RevokedAt: now.Add(-time.Hour), RevocationReason: ocsp.KeyCompromise}
		der, err := ocsp.CreateResponse(p.ca, rc, tpl, k)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(der)
	}
	for name, resp := range map[string]string{
		"good, no OCSPSigning":    respond(ocsp.Good, x509.ExtKeyUsageServerAuth, now.Add(-time.Hour), now.Add(24*time.Hour)),
		"revoked, no OCSPSigning": respond(ocsp.Revoked, x509.ExtKeyUsageServerAuth, now.Add(-time.Hour), now.Add(24*time.Hour)),
		"unknown, no OCSPSigning": respond(ocsp.Unknown, x509.ExtKeyUsageServerAuth, now.Add(-time.Hour), now.Add(24*time.Hour)),
		"good, responder expired": respond(ocsp.Good, x509.ExtKeyUsageOCSPSigning, now.Add(-48*time.Hour), now.Add(-24*time.Hour)),
	} {
		r := run(t, "pki.ocsp", M{"cert": chain, "response": resp}, nil)
		if r["cert_status"] != "undetermined" {
			t.Errorf("%s: cert_status %v, want undetermined", name, r["cert_status"])
		}
		wantStatus(t, r, "certificate status", "warn")
	}
	// An authorized delegated responder still vouches.
	r := run(t, "pki.ocsp", M{"cert": chain, "response": respond(ocsp.Good, x509.ExtKeyUsageOCSPSigning, now.Add(-time.Hour), now.Add(24*time.Hour))}, nil)
	if r["cert_status"] != "good" {
		t.Errorf("authorized responder: %v", r["cert_status"])
	}
}

// TestReview3OCSPNoNextUpdateAge: without nextUpdate only a recent
// thisUpdate counts as current.
func TestReview3OCSPNoNextUpdateAge(t *testing.T) {
	p := newOCSPPKI(t)
	chain := pemOf(p.leaf, p.ca)
	answer := func(thisUpdate time.Time) string {
		tpl := ocsp.Response{Status: ocsp.Good, SerialNumber: p.leaf.SerialNumber, ThisUpdate: thisUpdate, ProducedAt: thisUpdate}
		der, err := ocsp.CreateResponse(p.ca, p.ca, tpl, p.caKey)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(der)
	}
	now := time.Now().Truncate(time.Second)
	r := run(t, "pki.ocsp", M{"cert": chain, "response": answer(now.Add(-3 * 365 * 24 * time.Hour))}, nil)
	if r["cert_status"] != "undetermined" {
		t.Errorf("3-year-old answer without nextUpdate: cert_status %v", r["cert_status"])
	}
	wantStatus(t, r, "OCSP response recent (no nextUpdate)", "fail")
	r = run(t, "pki.ocsp", M{"cert": chain, "response": answer(now.Add(-time.Hour))}, nil)
	if r["cert_status"] != "good" {
		t.Errorf("recent answer without nextUpdate: cert_status %v", r["cert_status"])
	}
	wantStatus(t, r, "OCSP response recent (no nextUpdate)", "pass")
}

// resignTBS rewrites a certificate's or CRL's TBS (edit returns the new
// element for index i, or nil to drop it) and signs it with a composite key.
func resignTBS(t *testing.T, der []byte, signer *compositePrivateKey, edit func(i int, tag cbasn1.Tag, el []byte) []byte) []byte {
	t.Helper()
	algID := signer.pub.alg.algID()
	in := cryptobyte.String(der)
	var outer, tbs cryptobyte.String
	if !in.ReadASN1(&outer, cbasn1.SEQUENCE) || !outer.ReadASN1(&tbs, cbasn1.SEQUENCE) {
		t.Fatal("bad DER")
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		var el cryptobyte.String
		var tag cbasn1.Tag
		for i := 0; !tbs.Empty(); i++ {
			if !tbs.ReadAnyASN1Element(&el, &tag) {
				t.Fatal("bad TBS")
			}
			if n := edit(i, tag, el); n != nil {
				b.AddBytes(n)
			}
		}
	})
	newTBS, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(rand.Reader, newTBS, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := asn1.Marshal(struct {
		TBS asn1.RawValue
		Alg asn1.RawValue
		Sig asn1.BitString
	}{asn1.RawValue{FullBytes: newTBS}, asn1.RawValue{FullBytes: algID}, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestReview3CompositeV1IntermediateNotCA: on the composite path a v1
// certificate (no basicConstraints) cannot act as an intermediate CA, and
// a composite CRL signed by a non-CA does not verify.
func TestReview3CompositeV1IntermediateNotCA(t *testing.T) {
	rootKey, _ := generateComposite("ML-DSA-87-ES384")
	interKey, _ := generateComposite("ML-DSA-44-Ed25519")
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmp, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	versionTag := cbasn1.Tag(0).Constructed().ContextSpecific()
	extTag := cbasn1.Tag(3).Constructed().ContextSpecific()
	mk := func(tpl, parent *x509.Certificate, subjectSPKI []byte, signer *compositePrivateKey, pub any, v1 bool) *x509.Certificate {
		t.Helper()
		if parent == nil {
			parent = tpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, tmp)
		if err != nil {
			t.Fatal(err)
		}
		// version [0], serial, signature, issuer, validity, subject, spki, extensions [3]
		c, err := x509.ParseCertificate(resignTBS(t, der, signer, func(i int, tag cbasn1.Tag, el []byte) []byte {
			switch {
			case v1 && (tag == versionTag || tag == extTag):
				return nil
			case i == 2:
				return signer.pub.alg.algID()
			case i == 6 && subjectSPKI != nil:
				return subjectSPKI
			}
			return el
		}))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	root := mk(&x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "composite root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}, nil, rootKey.pub.spkiDER(), rootKey, &tmp.PublicKey, false)
	inter := mk(&x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "v1 intermediate"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)},
		root, interKey.pub.spkiDER(), rootKey, &tmp.PublicKey, true)
	if inter.Version != 1 || inter.BasicConstraintsValid {
		t.Fatalf("intermediate is v%d, basicConstraints %v", inter.Version, inter.BasicConstraintsValid)
	}
	leaf := mk(&x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "idp.example.com"}, DNSNames: []string{"idp.example.com"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		inter, nil, interKey, &leafKey.PublicKey, false)

	res := run(t, "pki.verify", M{"chain": pemOf(leaf, inter), "roots": pemOf(root), "hostname": "idp.example.com"}, nil)
	c := checkOf(res, "chain verifies against 1 supplied root(s)")
	if c == nil || c.Status != "fail" || !strings.Contains(c.Detail, "not authorized to sign") {
		t.Errorf("v1 intermediate accepted: %+v", c)
	}
	// A v1 root that the operator supplied is still a trust anchor.
	v1root := mk(&x509.Certificate{SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "v1 root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)},
		nil, rootKey.pub.spkiDER(), rootKey, &tmp.PublicKey, true)
	leaf2 := mk(&x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "idp.example.com"}, DNSNames: []string{"idp.example.com"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		v1root, nil, rootKey, &leafKey.PublicKey, false)
	res = run(t, "pki.verify", M{"chain": pemOf(leaf2), "roots": pemOf(v1root), "hostname": "idp.example.com"}, nil)
	if c := checkOf(res, "chain verifies against 1 supplied root(s)"); c == nil || c.Status != "pass" {
		t.Errorf("v1 supplied root: %+v", c)
	}

	// A composite CRL signed by a v3 end-entity certificate (no
	// basicConstraints, no keyUsage) with the right name and key.
	creator := &x509.Certificate{SerialNumber: big.NewInt(6), Subject: pkix.Name{CommonName: "not a CA"}, KeyUsage: x509.KeyUsageCRLSign, SubjectKeyId: []byte{1}}
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, creator, tmp)
	if err != nil {
		t.Fatal(err)
	}
	// version, signature, issuer, ...
	crl, err := x509.ParseRevocationList(resignTBS(t, crlDER, interKey, func(i int, _ cbasn1.Tag, el []byte) []byte {
		if i == 1 {
			return interKey.pub.alg.algID()
		}
		return el
	}))
	if err != nil {
		t.Fatal(err)
	}
	notCA := mk(&x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "not a CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature}, root, interKey.pub.spkiDER(), rootKey, &tmp.PublicKey, false)
	notCA.KeyUsage = 0
	if err := crlSignedBy(crl, notCA); err == nil {
		t.Error("a composite CRL signed by a non-CA verified")
	}
	ca := mk(&x509.Certificate{SerialNumber: big.NewInt(8), Subject: pkix.Name{CommonName: "not a CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCRLSign}, root, interKey.pub.spkiDER(), rootKey, &tmp.PublicKey, false)
	if err := crlSignedBy(crl, ca); err != nil {
		t.Errorf("composite CRL from a CA: %v", err)
	}
}

// TestReview3DecodeCRLCheckSerial: pki.decode verifies a CRL only against
// issuer_cert when it is given, and says "not revoked" only for a verified,
// current, complete CRL.
func TestReview3DecodeCRLCheckSerial(t *testing.T) {
	now := time.Now()
	key := func() *ecdsa.PrivateKey { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k }
	caKey, otherKey := key(), key()
	caCert := func(cn string, k *ecdsa.PrivateKey) *x509.Certificate {
		return mkCert(t, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte(cn)}, nil, &k.PublicKey, k)
	}
	ca, other := caCert("Real CA", caKey), caCert("Real CA", otherKey) // same name, another key
	renamed := caCert("Some Other CA", caKey)                          // same key, another name
	mkCRL := func(signer *x509.Certificate, k *ecdsa.PrivateKey, mod func(*x509.RevocationList)) string {
		tpl := &x509.RevocationList{Number: big.NewInt(3), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}
		if mod != nil {
			mod(tpl)
		}
		der, err := x509.CreateRevocationList(rand.Reader, tpl, signer, k)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
	}
	serial := func(r M) *Check { return checkOf(r, "serial 0a not revoked") }
	good := mkCRL(ca, caKey, nil)

	// Verified, current, complete: pass.
	r := run(t, "pki.decode", M{"input": good, "issuer_cert": pemOf(ca), "check_serial": "0a"}, nil)
	wantStatus(t, r, "CRL: signature", "pass")
	if c := serial(r); c == nil || c.Status != "pass" {
		t.Errorf("verified CRL: %+v", c)
	}

	// A. No issuer_cert: a certificate in the input only makes it self-consistent.
	forged := mkCRL(other, otherKey, nil)
	r = run(t, "pki.decode", M{"input": forged + pemOf(other), "check_serial": "0a"}, nil)
	wantStatus(t, r, "CRL: signature", "info")
	if c := serial(r); c == nil || c.Status != "warn" {
		t.Errorf("A self-consistent CRL vouched: %+v", c)
	}

	// B. issuer_cert given: a certificate from the input cannot stand in.
	r = run(t, "pki.decode", M{"input": forged + pemOf(other), "issuer_cert": pemOf(ca), "check_serial": "0a"}, nil)
	wantStatus(t, r, "CRL: signature", "fail")
	if c := serial(r); c == nil || c.Status != "warn" {
		t.Errorf("B input certificate vouched: %+v", c)
	}

	// C. A delta CRL is incomplete.
	v, _ := asn1.Marshal(big.NewInt(2))
	delta := mkCRL(ca, caKey, func(l *x509.RevocationList) {
		l.ExtraExtensions = []pkix.Extension{{Id: oidDeltaCRLIndicator, Critical: true, Value: v}}
	})
	r = run(t, "pki.decode", M{"input": delta, "issuer_cert": pemOf(ca), "check_serial": "0a"}, nil)
	if c := serial(r); c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "delta") {
		t.Errorf("C delta CRL vouched: %+v", c)
	}

	// D. Stale, IDP-narrowed, unknown critical extension.
	for name, crl := range map[string]string{
		"stale": mkCRL(ca, caKey, func(l *x509.RevocationList) {
			l.ThisUpdate, l.NextUpdate = now.Add(-72*time.Hour), now.Add(-48*time.Hour)
		}),
		"idp onlySomeReasons": mkCRL(ca, caKey, func(l *x509.RevocationList) {
			l.ExtraExtensions = []pkix.Extension{{Id: oidIssuingDistributionPoint, Critical: true, Value: idpDER("http://crl.example/1.crl", false, true)}}
		}),
		"unknown critical": mkCRL(ca, caKey, func(l *x509.RevocationList) {
			l.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}}
		}),
	} {
		r = run(t, "pki.decode", M{"input": crl, "issuer_cert": pemOf(ca), "check_serial": "0a"}, nil)
		wantStatus(t, r, "CRL: signature", "pass")
		if c := serial(r); c == nil || c.Status != "warn" {
			t.Errorf("%s CRL vouched: %+v", name, c)
		}
	}

	// E. The issuer_cert key signed it, but under another name.
	r = run(t, "pki.decode", M{"input": mkCRL(renamed, caKey, nil), "issuer_cert": pemOf(ca), "check_serial": "0a"}, nil)
	wantStatus(t, r, "CRL: signature", "fail")
	if c := serial(r); c == nil || c.Status != "warn" {
		t.Errorf("E name mismatch vouched: %+v", c)
	}
}

// TestReview3LDAPCRLBoundSearchShape: a search made with bind_dn may only
// read a CRL attribute of the named entry; the filter is fixed.
func TestReview3LDAPCRLBoundSearchShape(t *testing.T) {
	p := newCRLPKI(t)
	srvTLS, caPEM := testServerTLS(t)
	d := newMockDir(t, false, srvTLS)
	now := time.Now()
	d.mu.Lock()
	d.put(testCDPDN, map[string][]string{"objectClass": {"cRLDistributionPoint"}, "cn": {"Test CA"},
		"certificateRevocationList": {string(mkTestCRL(t, p, 12, 0, nil, ""))}})
	d.mu.Unlock()
	check := func(cdp string) *Check {
		t.Helper()
		leaf := mkCert(t, &x509.Certificate{SerialNumber: big.NewInt(0x7777), Subject: pkix.Name{CommonName: "ws1.example.com"}, NotBefore: now.Add(-time.Hour),
			NotAfter: now.Add(24 * time.Hour), CRLDistributionPoints: []string{cdp}}, p.ca, &p.leafKey.PublicKey, p.caKey)
		r := run(t, "pki.crl", M{"cert": pemOf(leaf, p.ca), "ldap_url": d.ldapsAddr, "ca_cert": caPEM, "allow_private_urls": true,
			"bind_dn": "cn=admin,dc=example,dc=com", "ldap_password": "adminpw"}, nil)
		return checkOf(r, "CRL download")
	}
	// The AD CS form, with its objectClass filter: read, bound.
	if c := check(testBaseCDP); c == nil || c.Status != "pass" {
		t.Errorf("AD CS CDP: %+v", c)
	}
	// Anything else is refused before the bind.
	for _, cdp := range []string{
		"ldap:///dc=example,dc=com?userPassword?sub?(uid=admin)",
		"ldap:///dc=example,dc=com?certificateRevocationList?sub?(objectClass=*)",
		"ldap:///uid=alice,ou=people,dc=example,dc=com?mail?base",
		"ldap:///" + testCDPDN + "?certificateRevocationList;lang-en?base",
	} {
		if c := check(cdp); c == nil || c.Status != "fail" || !strings.Contains(c.Detail, "base-scope read of a CRL attribute") {
			t.Errorf("%s: %+v", cdp, c)
		}
	}
	if !ldapCRLAttrRead(&ldapCRLURL{Attr: "authorityRevocationList;binary"}) {
		t.Error("authorityRevocationList;binary refused")
	}
}
