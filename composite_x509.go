package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// Composite ML-DSA in X.509 (RFC 10073 §5): Go's x509 parses such
// certificates but knows neither the key nor the signature algorithm, so
// the public key is nil and signatures don't check. These helpers fill in
// for it wherever a certificate's key or signature is used.

// compositeUnsupported is a composite key idpdbg can name but not use.
type compositeUnsupported struct{ alg *compositeAlg }

type spki struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// signedObject is a certificate, CSR or CRL: what is signed, how, and the
// signature.
type signedObject struct {
	TBS       asn1.RawValue
	Algorithm pkix.AlgorithmIdentifier
	Signature asn1.BitString
}

// compositeKeyOf reads a composite SubjectPublicKeyInfo. alg is nil when
// the key is not composite.
func compositeKeyOf(raw []byte) (alg *compositeAlg, key *compositePublicKey, err error) {
	var s spki
	if rest, err := asn1.Unmarshal(raw, &s); err != nil || len(rest) > 0 {
		return nil, nil, nil
	}
	alg = compositeByOID[s.Algorithm.Algorithm.String()]
	if alg == nil {
		return nil, nil, nil
	}
	if len(s.Algorithm.Parameters.FullBytes) > 0 {
		return alg, nil, fmt.Errorf("%s: the algorithm parameters must be absent (RFC 10073 §5.3)", alg.rfc)
	}
	key, err = alg.parsePublic(s.PublicKey.RightAlign())
	if key != nil {
		key.x509 = true
	}
	return alg, key, err
}

// certKey is the certificate's public key, the composite one included.
func certKey(c *x509.Certificate) any {
	if c.PublicKey != nil {
		return c.PublicKey
	}
	return spkiKey(c.RawSubjectPublicKeyInfo)
}

func spkiKey(raw []byte) any {
	alg, k, err := compositeKeyOf(raw)
	switch {
	case k != nil:
		return k
	case alg != nil && err != nil && alg.missing != "":
		return compositeUnsupported{alg}
	case alg != nil:
		return fmt.Errorf("unreadable composite key: %v", err)
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if rest, err := asn1.Unmarshal(raw, &spki); err != nil || len(rest) > 0 {
		return nil
	}
	if k, ok := otherKeyOIDs[spki.Algorithm.Algorithm.String()]; ok {
		return k
	}
	return otherKey{name: "unsupported key (" + spki.Algorithm.Algorithm.String() + ")"}
}

// otherKey is a key Go's x509 package does not parse, by name.
type otherKey struct {
	name      string
	classical bool
}

// otherKeyOIDs are the ones idpdbg can at least name (RFC 8410).
var otherKeyOIDs = map[string]otherKey{"1.3.101.110": {"X25519", true}, "1.3.101.111": {"X448", true}, "1.3.101.113": {"Ed448", true}}

// signatureOf splits a certificate, CSR or CRL; alg is nil when it is not
// signed with a composite algorithm.
func signatureOf(raw []byte) (alg *compositeAlg, tbs, sig []byte, err error) {
	var o signedObject
	if rest, err := asn1.Unmarshal(raw, &o); err != nil || len(rest) > 0 {
		return nil, nil, nil, nil
	}
	alg = compositeByOID[o.Algorithm.Algorithm.String()]
	if alg == nil {
		return nil, nil, nil, nil
	}
	if len(o.Algorithm.Parameters.FullBytes) > 0 {
		return alg, nil, nil, fmt.Errorf("%s: the signature algorithm parameters must be absent (RFC 10073 §5.3)", alg.rfc)
	}
	if o.Signature.BitLength%8 != 0 {
		return alg, nil, nil, errors.New("signature BIT STRING has unused bits")
	}
	return alg, o.TBS.FullBytes, o.Signature.Bytes, nil
}

// certSigAlg names the algorithm a certificate is signed with.
func certSigAlg(c *x509.Certificate) string {
	if c.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		if alg, _, _, _ := signatureOf(c.Raw); alg != nil {
			return alg.rfc
		}
		var o signedObject
		if _, err := asn1.Unmarshal(c.Raw, &o); err == nil {
			if oid := o.Algorithm.Algorithm.String(); oid == "1.3.101.113" {
				return "Ed448"
			} else if oid != "" {
				return "unknown (" + oid + ")"
			}
		}
	}
	return c.SignatureAlgorithm.String()
}

// verifyCompositeSigned checks a composite signature over raw with the
// signer's SubjectPublicKeyInfo. handled is false when raw is not signed
// with a composite algorithm.
func verifyCompositeSigned(raw, signerSPKI []byte) (handled bool, err error) {
	alg, tbs, sig, err := signatureOf(raw)
	if alg == nil {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	if alg.missing != "" {
		return true, fmt.Errorf("%s: cannot verify (%s)", alg.rfc, alg.missing)
	}
	kalg, key, err := compositeKeyOf(signerSPKI)
	switch {
	case kalg == nil:
		return true, fmt.Errorf("signed with %s, but the signer's key is not a composite key", alg.rfc)
	case err != nil:
		return true, err
	case kalg != alg:
		return true, fmt.Errorf("signed with %s, but the signer's key is %s", alg.rfc, kalg.rfc)
	}
	return true, key.verify(tbs, sig)
}

// certSignedBy is c.CheckSignatureFrom(parent) that knows composite
// signatures. As Go does, it requires a CA parent (basicConstraints, and
// keyCertSign when keyUsage is present).
func certSignedBy(c, parent *x509.Certificate) error {
	if err := certKeyOK(parent); err != nil {
		return err
	}
	handled, err := verifyCompositeSigned(c.Raw, parent.RawSubjectPublicKeyInfo)
	if !handled {
		return c.CheckSignatureFrom(parent)
	}
	if err != nil {
		return err
	}
	if parent.Version == 3 && !parent.BasicConstraintsValid || parent.BasicConstraintsValid && !parent.IsCA {
		return x509.ConstraintViolationError{}
	}
	if parent.KeyUsage != 0 && parent.KeyUsage&x509.KeyUsageCertSign == 0 {
		return x509.ConstraintViolationError{}
	}
	return nil
}

// crlSignedBy is l.CheckSignatureFrom(issuer) that knows composite
// signatures. As Go does, it requires a CA issuer (basicConstraints, and
// cRLSign when keyUsage is present).
func crlSignedBy(l *x509.RevocationList, issuer *x509.Certificate) error {
	if err := certKeyOK(issuer); err != nil {
		return err
	}
	handled, err := verifyCompositeSigned(l.Raw, issuer.RawSubjectPublicKeyInfo)
	if !handled {
		return l.CheckSignatureFrom(issuer)
	}
	if err != nil {
		return err
	}
	if issuer.Version == 3 && !issuer.BasicConstraintsValid || issuer.BasicConstraintsValid && !issuer.IsCA {
		return errors.New("the issuer is not a CA (basicConstraints)")
	}
	if issuer.KeyUsage != 0 && issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return errors.New("the issuer's keyUsage lacks cRLSign")
	}
	return nil
}

// csrSignature is r.CheckSignature() that knows composite signatures.
func csrSignature(r *x509.CertificateRequest) error {
	if err := rsaKeyOK(r.PublicKey); err != nil {
		return err
	}
	if handled, err := verifyCompositeSigned(r.Raw, r.RawSubjectPublicKeyInfo); handled {
		return err
	}
	return r.CheckSignature()
}

func csrSigAlg(r *x509.CertificateRequest) string {
	if r.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		if alg, _, _, _ := signatureOf(r.Raw); alg != nil {
			return alg.rfc
		}
	}
	return r.SignatureAlgorithm.String()
}

// chainUsesComposite reports whether Go's verifier would stumble over the
// chain's composite keys or signatures.
func chainUsesComposite(certs []*x509.Certificate) bool {
	for _, c := range certs {
		if alg, _, _ := compositeKeyOf(c.RawSubjectPublicKeyInfo); alg != nil {
			return true
		}
		if alg, _, _, _ := signatureOf(c.Raw); alg != nil {
			return true
		}
	}
	return false
}

// compositePath stands in for x509.Verify when a chain has composite keys
// or signatures, which Go's verifier rejects. It builds one path from the
// leaf through intermediates to a root and checks each signature, validity
// at the verification time, CA constraints, path length, the hostname, the
// extended key usage of every certificate and unhandled critical
// extensions. It does not evaluate name constraints, so a path with any
// fails, and not policies.
func compositePath(leaf *x509.Certificate, inter, roots []*x509.Certificate, opts x509.VerifyOptions) ([][]*x509.Certificate, error) {
	if len(roots) == 0 {
		return nil, errors.New("pass roots: the system trust store has no composite ML-DSA roots")
	}
	now := opts.CurrentTime
	if now.IsZero() {
		now = time.Now()
	}
	if opts.DNSName != "" {
		if err := leaf.VerifyHostname(opts.DNSName); err != nil {
			return nil, err
		}
	}
	if !ekuAllows(leaf, opts.KeyUsages) {
		return nil, x509.CertificateInvalidError{Cert: leaf, Reason: x509.IncompatibleUsage}
	}
	path := []*x509.Certificate{leaf}
	for cur := leaf; ; {
		if cur.NotBefore.After(now) || now.After(cur.NotAfter) {
			return nil, x509.CertificateInvalidError{Cert: cur, Reason: x509.Expired, Detail: "outside its validity at " + now.UTC().Format(time.RFC3339)}
		}
		if len(cur.UnhandledCriticalExtensions) > 0 {
			return nil, x509.UnhandledCriticalExtension{}
		}
		if hasNameConstraints(cur) {
			return nil, x509.CertificateInvalidError{Cert: cur, Reason: x509.CANotAuthorizedForThisName, Detail: "it has name constraints, which idpdbg's composite path check does not evaluate"}
		}
		if cur != leaf && !ekuAllows(cur, opts.KeyUsages) {
			return nil, x509.CertificateInvalidError{Cert: cur, Reason: x509.IncompatibleUsage, Detail: "a CA's extended key usage does not allow the leaf's"}
		}
		for _, r := range roots {
			if bytes.Equal(cur.Raw, r.Raw) {
				return [][]*x509.Certificate{path}, nil
			}
		}
		var next *x509.Certificate
		var lastErr error
		for _, cand := range append(append([]*x509.Certificate{}, roots...), inter...) {
			if cand == cur || !bytes.Equal(cand.RawSubject, cur.RawIssuer) || containsCert(path, cand) {
				continue
			}
			if err := certSignedBy(cur, cand); err != nil {
				lastErr = err
				continue
			}
			next = cand
			break
		}
		if next == nil {
			if lastErr != nil {
				return nil, fmt.Errorf("%s: %w", cur.Subject, lastErr)
			}
			return nil, x509.UnknownAuthorityError{Cert: cur}
		}
		// certSignedBy, like Go, lets a v1 parent through; as Go's verifier
		// does for intermediates, every issuer that is not a supplied root
		// must be a CA.
		if !containsCert(roots, next) && (!next.BasicConstraintsValid || !next.IsCA || next.KeyUsage != 0 && next.KeyUsage&x509.KeyUsageCertSign == 0) {
			return nil, x509.CertificateInvalidError{Cert: next, Reason: x509.NotAuthorizedToSign}
		}
		if next.BasicConstraintsValid && (next.MaxPathLen > 0 || next.MaxPathLenZero) && len(path)-1 > next.MaxPathLen {
			return nil, x509.CertificateInvalidError{Cert: next, Reason: x509.TooManyIntermediates}
		}
		path = append(path, next)
		if len(path) > 10 {
			return nil, errors.New("path longer than 10 certificates")
		}
		cur = next
	}
}

func hasNameConstraints(c *x509.Certificate) bool {
	return len(c.PermittedDNSDomains)+len(c.ExcludedDNSDomains)+len(c.PermittedIPRanges)+len(c.ExcludedIPRanges)+
		len(c.PermittedEmailAddresses)+len(c.ExcludedEmailAddresses)+len(c.PermittedURIDomains)+len(c.ExcludedURIDomains) > 0
}

func containsCert(list []*x509.Certificate, c *x509.Certificate) bool {
	for _, l := range list {
		if bytes.Equal(l.Raw, c.Raw) {
			return true
		}
	}
	return false
}

func ekuAllows(c *x509.Certificate, want []x509.ExtKeyUsage) bool {
	if len(c.ExtKeyUsage) == 0 {
		return true
	}
	for _, w := range want {
		if w == x509.ExtKeyUsageAny {
			return true
		}
		for _, e := range c.ExtKeyUsage {
			if e == w || e == x509.ExtKeyUsageAny {
				return true
			}
		}
	}
	return len(want) == 0
}

// ---- issuing ----

func (a *compositeAlg) oidValue() asn1.ObjectIdentifier {
	var oid asn1.ObjectIdentifier
	for _, p := range strings.Split(a.oid, ".") {
		n, _ := strconv.Atoi(p)
		oid = append(oid, n)
	}
	return oid
}

// algID is the AlgorithmIdentifier of a composite key or signature: the
// OID with the parameters absent.
func (a *compositeAlg) algID() []byte {
	b, _ := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: a.oidValue()})
	return b
}

func (k *compositePublicKey) spkiDER() []byte {
	pub := k.Bytes()
	b, _ := asn1.Marshal(spki{Algorithm: pkix.AlgorithmIdentifier{Algorithm: k.alg.oidValue()}, PublicKey: asn1.BitString{Bytes: pub, BitLength: 8 * len(pub)}})
	return b
}

// compositePKCS8 is OneAsymmetricKey (RFC 5958) as RFC 10073 §5.2 uses it.
type compositePKCS8 struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
	Attributes asn1.RawValue  `asn1:"optional,tag:0"`
	PublicKey  asn1.BitString `asn1:"optional,tag:1"`
}

func marshalCompositePKCS8(k *compositePrivateKey) []byte {
	b, _ := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: k.pub.alg.oidValue()}, k.Bytes()})
	return b
}

// parseCompositePKCS8 reads a composite private key; ok is false when der
// is not one.
func parseCompositePKCS8(der []byte) (k *compositePrivateKey, ok bool, err error) {
	var p compositePKCS8
	if rest, err := asn1.Unmarshal(der, &p); err != nil || len(rest) > 0 {
		return nil, false, nil
	}
	a := compositeByOID[p.Algorithm.Algorithm.String()]
	if a == nil {
		return nil, false, nil
	}
	if len(p.Algorithm.Parameters.FullBytes) > 0 {
		return nil, true, fmt.Errorf("%s: the algorithm parameters must be absent (RFC 10073 §5.3)", a.rfc)
	}
	if k, err = a.parsePrivate(p.PrivateKey); err != nil {
		return nil, true, err
	}
	k.pub.x509 = true
	if len(p.PublicKey.Bytes) > 0 && !bytes.Equal(p.PublicKey.RightAlign(), k.pub.Bytes()) {
		return nil, true, fmt.Errorf("%s: the private key's public key does not belong to it", a.rfc)
	}
	return k, true, nil
}

// createCertificate is x509.CreateCertificate that also takes composite
// keys, as the subject's key, the signer, or both. Go cannot encode either,
// so it builds the certificate with a stand-in ECDSA key, and idpdbg swaps
// in the composite key and algorithm and signs the result itself.
func createCertificate(tmpl, parent *x509.Certificate, pub any, signer crypto.Signer) ([]byte, error) {
	cpub, _ := pub.(*compositePublicKey)
	csigner, _ := signer.(*compositePrivateKey)
	if parent != tmpl && len(parent.Raw) > 0 && parent.PublicKey == nil {
		// Go checks the issuer's key against its certificate only when it
		// knows the key.
		pk, _ := spkiKey(parent.RawSubjectPublicKeyInfo).(*compositePublicKey)
		if pk == nil || csigner == nil || !bytes.Equal(pk.Bytes(), csigner.pub.Bytes()) || pk.alg != csigner.pub.alg {
			return nil, errors.New("the issuer's private key does not belong to its certificate")
		}
	}
	if cpub == nil && csigner == nil {
		return x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	}
	stand, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	t := *tmpl
	goPub, goSigner := pub, signer
	if cpub != nil {
		goPub = &stand.PublicKey
		if len(t.SubjectKeyId) == 0 {
			// RFC 5280 §4.2.1.2 method 1, over the real key; Go would
			// hash the stand-in.
			h := sha1.Sum(cpub.Bytes())
			t.SubjectKeyId = h[:]
		}
	}
	if csigner != nil {
		goSigner = stand
	}
	if parent == tmpl {
		parent = &t // self-signed: the issuer is the patched template
	}
	der, err := x509.CreateCertificate(rand.Reader, &t, parent, goPub, goSigner)
	if err != nil {
		return nil, err
	}
	in := cryptobyte.String(der)
	var cert, tbs, sigAlg cryptobyte.String
	if !in.ReadASN1(&cert, cbasn1.SEQUENCE) || !cert.ReadASN1(&tbs, cbasn1.SEQUENCE) || !cert.ReadASN1Element(&sigAlg, cbasn1.SEQUENCE) {
		return nil, errors.New("composite certificate: cannot re-read Go's certificate")
	}
	algID := []byte(sigAlg)
	if csigner != nil {
		algID = csigner.pub.alg.algID()
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		var el cryptobyte.String
		var tag cbasn1.Tag
		// version [0], serial, signature, issuer, validity, subject, spki, ...
		for i := 0; !tbs.Empty(); i++ {
			if !tbs.ReadAnyASN1Element(&el, &tag) {
				b.SetError(errors.New("composite certificate: bad TBSCertificate"))
				return
			}
			switch {
			case i == 2:
				b.AddBytes(algID)
			case i == 6 && cpub != nil:
				b.AddBytes(cpub.spkiDER())
			default:
				b.AddBytes(el)
			}
		}
	})
	newTBS, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	var sig []byte
	if csigner != nil {
		if sig, err = csigner.Sign(rand.Reader, newTBS, nil); err != nil {
			return nil, err
		}
	} else {
		// A classical issuer: sign as Go chose to, and check it.
		goCert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		if sig, err = signClassical(signer, goCert.SignatureAlgorithm, newTBS); err != nil {
			return nil, err
		}
		if err := certKeyOK(parent); err != nil {
			return nil, err
		}
		if err := parent.CheckSignature(goCert.SignatureAlgorithm, newTBS, sig); err != nil {
			return nil, fmt.Errorf("composite certificate: the issuer's signature does not check: %w", err)
		}
	}
	return asn1.Marshal(struct {
		TBS asn1.RawValue
		Alg asn1.RawValue
		Sig asn1.BitString
	}{asn1.RawValue{FullBytes: newTBS}, asn1.RawValue{FullBytes: algID}, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}})
}

// signClassical signs msg the way x509.CreateCertificate does for alg.
func signClassical(s crypto.Signer, alg x509.SignatureAlgorithm, msg []byte) ([]byte, error) {
	var h crypto.Hash
	switch alg {
	case x509.SHA256WithRSA, x509.SHA256WithRSAPSS, x509.ECDSAWithSHA256:
		h = crypto.SHA256
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		h = crypto.SHA384
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		h = crypto.SHA512
	case x509.PureEd25519, x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
	default:
		return nil, fmt.Errorf("composite certificate: cannot sign with %v", alg)
	}
	var opts crypto.SignerOpts = h
	switch alg {
	case x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h}
	}
	return crypto.SignMessage(s, rand.Reader, msg, opts)
}
