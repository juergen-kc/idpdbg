package main

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"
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
	return nil
}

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
// signatures.
func crlSignedBy(l *x509.RevocationList, issuer *x509.Certificate) error {
	handled, err := verifyCompositeSigned(l.Raw, issuer.RawSubjectPublicKeyInfo)
	if !handled {
		return l.CheckSignatureFrom(issuer)
	}
	if err != nil {
		return err
	}
	if issuer.KeyUsage != 0 && issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return errors.New("the issuer's keyUsage lacks cRLSign")
	}
	return nil
}

// csrSignature is r.CheckSignature() that knows composite signatures.
func csrSignature(r *x509.CertificateRequest) error {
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
// at the verification time, CA constraints, path length, the hostname and
// the extended key usage; not name constraints or policies.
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
