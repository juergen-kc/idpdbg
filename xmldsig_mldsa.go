package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	_ "unsafe" // go:linkname

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"
)

// ML-DSA in XML Signature (draft-eastlake-rfc9231bis-xmlsec-uris-09
// §3.3.15): pure ML-DSA over the canonical SignedInfo, with an empty
// context unless a dsig-more:SignatureContext says otherwise. The URIs are
// in that draft, not yet in IANA's registry.

const xmldsigMore2026 = "http://www.w3.org/2026/08/xmldsig-more#"

var xmlMLDSA = map[string]x509.SignatureAlgorithm{
	xmldsigMore2026 + "ml-dsa-44": x509.MLDSA44,
	xmldsigMore2026 + "ml-dsa-65": x509.MLDSA65,
	xmldsigMore2026 + "ml-dsa-87": x509.MLDSA87,
}

// goxmldsig verifies a signature with x509.Certificate.CheckSignature and
// the algorithm this map gives for the SignatureMethod URI; Go's x509
// verifies pure ML-DSA that way. Adding the ML-DSA URIs keeps goxmldsig's
// reference and wrapping checks for ML-DSA signatures too.
// TestXMLMLDSA fails if a goxmldsig update moves the map.
//
//go:linkname goxmldsigSigAlgs github.com/russellhaering/goxmldsig.x509SignatureAlgorithmByIdentifier
var goxmldsigSigAlgs map[string]x509.SignatureAlgorithm

func init() {
	for uri, alg := range xmlMLDSA {
		goxmldsigSigAlgs[uri] = alg
	}
}

func mldsaXMLURI(k *mldsa.PublicKey) string {
	return xmldsigMore2026 + map[string]string{"ML-DSA-44": "ml-dsa-44", "ML-DSA-65": "ml-dsa-65", "ML-DSA-87": "ml-dsa-87"}[k.Parameters().String()]
}

// xmlSignatureMethod is the SignatureMethod idpdbg signs with for a key.
func xmlSignatureMethod(s crypto.Signer) (string, error) {
	switch k := s.Public().(type) {
	case *mldsa.PublicKey:
		return mldsaXMLURI(k), nil
	case *rsa.PublicKey:
		return dsig.RSASHA256SignatureMethod, nil
	}
	// goxmldsig writes ECDSA signature values as DER, not the r || s of
	// XML Signature 1.1 §6.4.3, so idpdbg does not sign XML with ECDSA.
	return "", fmt.Errorf("sp_key: XML messages are signed with an RSA or ML-DSA key, not %s", keyDescription(s.Public()))
}

// signRedirect signs an HTTP-Redirect query (SAML Bindings §3.4.4.1) and
// returns the SigAlg and the signature.
func signRedirect(s crypto.Signer, query func(sigAlg string) string) (string, []byte, error) {
	alg, err := xmlSignatureMethod(s)
	if err != nil {
		return "", nil, err
	}
	msg := []byte(query(alg))
	if k, ok := s.(*mldsa.PrivateKey); ok {
		sig, err := k.Sign(rand.Reader, msg, &mldsa.Options{})
		return alg, sig, err
	}
	digest := sha256.Sum256(msg)
	sig, err := s.Sign(rand.Reader, digest[:], crypto.SHA256)
	return alg, sig, err
}

// signEnveloped signs el with an enveloped signature (exclusive C14N,
// SHA-256 digest) and the certificate in KeyInfo. goxmldsig signs RSA and
// ECDSA; for ML-DSA it builds the signature with a stand-in ECDSA key, and
// idpdbg names ML-DSA in SignedInfo and signs it again.
func signEnveloped(signer crypto.Signer, cert *x509.Certificate, el *etree.Element) (*etree.Element, error) {
	ml, isML := signer.(*mldsa.PrivateKey)
	goSigner := signer
	if isML {
		stand, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		goSigner = stand
	}
	sctx, err := dsig.NewSigningContext(goSigner, [][]byte{cert.Raw})
	if err != nil {
		return nil, err
	}
	sctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	method, err := xmlSignatureMethod(signer)
	if err != nil {
		return nil, err
	}
	if !isML {
		if err := sctx.SetSignatureMethod(method); err != nil {
			return nil, err
		}
		return sctx.SignEnveloped(el)
	}
	sig, err := sctx.ConstructSignature(el, true)
	if err != nil {
		return nil, err
	}
	si, sm, sv := sig.SelectElement("SignedInfo"), sig.FindElement("SignedInfo/SignatureMethod"), sig.SelectElement("SignatureValue")
	if si == nil || sm == nil || sv == nil {
		return nil, errors.New("signing: unexpected signature from goxmldsig")
	}
	sm.CreateAttr("Algorithm", method)
	// The canonical SignedInfo in the scope it will have, as goxmldsig
	// computes it for signing and for verifying.
	root, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, err
	}
	elCtx, err := root.SubContext(el)
	if err != nil {
		return nil, err
	}
	sigCtx, err := elCtx.SubContext(sig)
	if err != nil {
		return nil, err
	}
	detached, err := etreeutils.NSDetatch(sigCtx, si)
	if err != nil {
		return nil, err
	}
	canonical, err := sctx.Canonicalizer.Canonicalize(detached)
	if err != nil {
		return nil, err
	}
	value, err := ml.Sign(rand.Reader, canonical, &mldsa.Options{})
	if err != nil {
		return nil, err
	}
	sv.SetText(base64.StdEncoding.EncodeToString(value))
	ret := el.Copy()
	ret.Child = append(ret.Child, sig)
	return ret, nil
}

// signatureContext is the dsig-more:SignatureContext of an ML-DSA
// signature, if it has one.
func signatureContext(sig *etree.Element) (string, bool) {
	for _, obj := range sig.ChildElements() {
		if obj.Tag != "Object" {
			continue
		}
		for _, c := range obj.ChildElements() {
			if c.Tag == "SignatureContext" {
				return c.Text(), true
			}
		}
	}
	return "", false
}
