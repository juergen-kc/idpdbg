package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"fmt"
	"io"
	"strings"
)

// Composite ML-DSA (RFC 10073): an ML-DSA and a classical signature over
// the same message representative, both of which must verify. Keys and
// signatures are the ML-DSA part followed by the classical one; private
// keys the ML-DSA seed followed by the classical key. In JOSE
// (draft-ietf-jose-pq-composite-sigs-07) the keys are AKP JWKs; in X.509
// the serialized key and signature fill the BIT STRINGs as they are.

type compositeAlg struct {
	name     string // the JOSE alg, or RFC 10073's name without "id-"
	rfc      string // RFC 10073's name without "id-", for X.509
	jose     bool
	oid      string
	label    string
	ml       func() mldsa.Parameters
	kind     string         // ecdsa, ed25519, rsa-pss, rsa-pkcs1; empty when Go lacks it
	curve    elliptic.Curve // ECDSA
	tradHash crypto.Hash    // the ECDSA or RSA component's own hash
	salt     int            // RSASSA-PSS salt length
	ph       crypto.Hash    // pre-hash of the message
	missing  string         // why idpdbg cannot verify it
}

const compositePrefix = "CompositeAlgorithmSignatures2025"

// compositeTable lists RFC 10073 §6, with the JOSE names of
// draft-ietf-jose-pq-composite-sigs Table 4 where it has one.
var compositeTable = []*compositeAlg{
	{name: "MLDSA44-RSA2048-PSS-SHA256", oid: "1.3.6.1.5.5.7.6.37", ml: mldsa.MLDSA44, kind: "rsa-pss", tradHash: crypto.SHA256, salt: 32, ph: crypto.SHA256},
	{name: "MLDSA44-RSA2048-PKCS15-SHA256", oid: "1.3.6.1.5.5.7.6.38", ml: mldsa.MLDSA44, kind: "rsa-pkcs1", tradHash: crypto.SHA256, ph: crypto.SHA256},
	{name: "ML-DSA-44-Ed25519", rfc: "MLDSA44-Ed25519-SHA512", jose: true, oid: "1.3.6.1.5.5.7.6.39", label: "COMPSIG-MLDSA44-Ed25519-SHA512", ml: mldsa.MLDSA44, kind: "ed25519", ph: crypto.SHA512},
	{name: "ML-DSA-44-ES256", rfc: "MLDSA44-ECDSA-P256-SHA256", jose: true, oid: "1.3.6.1.5.5.7.6.40", label: "COMPSIG-MLDSA44-ECDSA-P256-SHA256", ml: mldsa.MLDSA44, kind: "ecdsa", curve: elliptic.P256(), tradHash: crypto.SHA256, ph: crypto.SHA256},
	{name: "MLDSA65-RSA3072-PSS-SHA512", oid: "1.3.6.1.5.5.7.6.41", ml: mldsa.MLDSA65, kind: "rsa-pss", tradHash: crypto.SHA256, salt: 32, ph: crypto.SHA512},
	{name: "MLDSA65-RSA3072-PKCS15-SHA512", oid: "1.3.6.1.5.5.7.6.42", ml: mldsa.MLDSA65, kind: "rsa-pkcs1", tradHash: crypto.SHA256, ph: crypto.SHA512},
	{name: "MLDSA65-RSA4096-PSS-SHA512", oid: "1.3.6.1.5.5.7.6.43", ml: mldsa.MLDSA65, kind: "rsa-pss", tradHash: crypto.SHA384, salt: 48, ph: crypto.SHA512},
	{name: "MLDSA65-RSA4096-PKCS15-SHA512", oid: "1.3.6.1.5.5.7.6.44", ml: mldsa.MLDSA65, kind: "rsa-pkcs1", tradHash: crypto.SHA384, ph: crypto.SHA512},
	{name: "ML-DSA-65-ES256", rfc: "MLDSA65-ECDSA-P256-SHA512", jose: true, oid: "1.3.6.1.5.5.7.6.45", label: "COMPSIG-MLDSA65-ECDSA-P256-SHA512", ml: mldsa.MLDSA65, kind: "ecdsa", curve: elliptic.P256(), tradHash: crypto.SHA256, ph: crypto.SHA512},
	{name: "ML-DSA-65-ES384", rfc: "MLDSA65-ECDSA-P384-SHA512", jose: true, oid: "1.3.6.1.5.5.7.6.46", label: "COMPSIG-MLDSA65-ECDSA-P384-SHA512", ml: mldsa.MLDSA65, kind: "ecdsa", curve: elliptic.P384(), tradHash: crypto.SHA384, ph: crypto.SHA512},
	{name: "MLDSA65-ECDSA-brainpoolP256r1-SHA512", oid: "1.3.6.1.5.5.7.6.47", label: "COMPSIG-MLDSA65-ECDSA-BP256-SHA512", ml: mldsa.MLDSA65, missing: "Go has no brainpool curves"},
	{name: "MLDSA65-Ed25519-SHA512", oid: "1.3.6.1.5.5.7.6.48", ml: mldsa.MLDSA65, kind: "ed25519", ph: crypto.SHA512},
	{name: "ML-DSA-87-ES384", rfc: "MLDSA87-ECDSA-P384-SHA512", jose: true, oid: "1.3.6.1.5.5.7.6.49", label: "COMPSIG-MLDSA87-ECDSA-P384-SHA512", ml: mldsa.MLDSA87, kind: "ecdsa", curve: elliptic.P384(), tradHash: crypto.SHA384, ph: crypto.SHA512},
	{name: "MLDSA87-ECDSA-brainpoolP384r1-SHA512", oid: "1.3.6.1.5.5.7.6.50", label: "COMPSIG-MLDSA87-ECDSA-BP384-SHA512", ml: mldsa.MLDSA87, missing: "Go has no brainpool curves"},
	{name: "MLDSA87-Ed448-SHAKE256", oid: "1.3.6.1.5.5.7.6.51", ml: mldsa.MLDSA87, missing: "Go has no Ed448"},
	{name: "MLDSA87-RSA3072-PSS-SHA512", oid: "1.3.6.1.5.5.7.6.52", ml: mldsa.MLDSA87, kind: "rsa-pss", tradHash: crypto.SHA256, salt: 32, ph: crypto.SHA512},
	{name: "MLDSA87-RSA4096-PSS-SHA512", oid: "1.3.6.1.5.5.7.6.53", ml: mldsa.MLDSA87, kind: "rsa-pss", tradHash: crypto.SHA384, salt: 48, ph: crypto.SHA512},
	{name: "MLDSA87-ECDSA-P521-SHA512", oid: "1.3.6.1.5.5.7.6.54", ml: mldsa.MLDSA87, kind: "ecdsa", curve: elliptic.P521(), tradHash: crypto.SHA512, ph: crypto.SHA512},
}

// compositeAlgs are the JOSE algorithms by alg, compositeByOID all of
// RFC 10073's by OID.
var compositeAlgs, compositeByOID = func() (map[string]*compositeAlg, map[string]*compositeAlg) {
	jose, byOID := map[string]*compositeAlg{}, map[string]*compositeAlg{}
	for _, a := range compositeTable {
		if a.rfc == "" {
			a.rfc = a.name
		}
		if a.label == "" {
			// The label is the name with the curve or RSA size spelled as
			// RFC 10073 does.
			a.label = "COMPSIG-" + a.name
		}
		if a.jose {
			jose[a.name] = a
		}
		byOID[a.oid] = a
	}
	return jose, byOID
}()

// ECPrivateKey (RFC 5915) with the curve OID and no public key: the only
// form the draft allows (§4.2.2, Table 3), d between fixed bytes.
var compositeECPriv = map[elliptic.Curve][2][]byte{
	elliptic.P256(): {{0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20}, {0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}},
	elliptic.P384(): {{0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30}, {0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22}},
	elliptic.P521(): {{0x30, 0x50, 0x02, 0x01, 0x01, 0x04, 0x42}, {0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23}},
}

func hashOf(h crypto.Hash, b []byte) []byte {
	switch h {
	case crypto.SHA256:
		s := sha256.Sum256(b)
		return s[:]
	case crypto.SHA384:
		s := sha512.Sum384(b)
		return s[:]
	}
	s := sha512.Sum512(b)
	return s[:]
}

// representative is M' = Prefix || Label || len(ctx) || ctx || PH(M), with
// the empty context JOSE and X.509 use.
func (a *compositeAlg) representative(msg []byte) []byte {
	m := append([]byte(compositePrefix), a.label...)
	m = append(m, 0)
	return append(m, hashOf(a.ph, msg)...)
}

type compositePublicKey struct {
	alg  *compositeAlg
	x509 bool // from a certificate: named as RFC 10073 does
	ml   *mldsa.PublicKey
	ec   *ecdsa.PublicKey
	ed   ed25519.PublicKey
	rsa  *rsa.PublicKey
}

type compositePrivateKey struct {
	pub *compositePublicKey
	ml  *mldsa.PrivateKey
	ec  *ecdsa.PrivateKey
	ed  ed25519.PrivateKey
	rsa *rsa.PrivateKey
}

func (k *compositePublicKey) Bytes() []byte {
	out := k.ml.Bytes()
	switch {
	case k.ec != nil:
		b, _ := k.ec.Bytes()
		return append(out, b...)
	case k.rsa != nil:
		return append(out, x509.MarshalPKCS1PublicKey(k.rsa)...)
	}
	return append(out, k.ed...)
}

// algName is the algorithm's name where the key came from.
func (k *compositePublicKey) algName() string {
	if k.x509 {
		return k.alg.rfc
	}
	return k.alg.name
}

// describe is the key for people: both components.
func (k *compositePublicKey) describe() string {
	trad := "Ed25519"
	switch {
	case k.ec != nil:
		trad = "ECDSA " + k.ec.Curve.Params().Name
	case k.rsa != nil:
		trad = fmt.Sprintf("RSA %d", k.rsa.N.BitLen())
	}
	return fmt.Sprintf("%s (composite: %s + %s)", k.algName(), k.alg.ml().String(), trad)
}

func (k *compositePrivateKey) Public() crypto.PublicKey { return k.pub }

// Bytes is the composite private key: the ML-DSA seed and the classical key.
func (k *compositePrivateKey) Bytes() []byte {
	out := k.ml.Bytes()
	switch {
	case k.ec != nil:
		d, _ := k.ec.Bytes()
		f := compositeECPriv[k.pub.alg.curve]
		return append(append(append(out, f[0]...), d...), f[1]...)
	case k.rsa != nil:
		return append(out, x509.MarshalPKCS1PrivateKey(k.rsa)...)
	}
	return append(out, k.ed.Seed()...)
}

// Sign signs msg (not a digest) with both components.
func (k *compositePrivateKey) Sign(r io.Reader, msg []byte, _ crypto.SignerOpts) ([]byte, error) {
	a := k.pub.alg
	m := a.representative(msg)
	sig, err := k.ml.Sign(r, m, &mldsa.Options{Context: a.label})
	if err != nil {
		return nil, fmt.Errorf("%s: ML-DSA component: %w", a.name, err)
	}
	var ts []byte
	switch a.kind {
	case "ecdsa":
		ts, err = ecdsa.SignASN1(r, k.ec, hashOf(a.tradHash, m))
	case "rsa-pss":
		ts, err = rsa.SignPSS(r, k.rsa, a.tradHash, hashOf(a.tradHash, m), &rsa.PSSOptions{SaltLength: a.salt, Hash: a.tradHash})
	case "rsa-pkcs1":
		ts, err = rsa.SignPKCS1v15(r, k.rsa, a.tradHash, hashOf(a.tradHash, m))
	default:
		ts = ed25519.Sign(k.ed, m)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: classical component: %w", a.name, err)
	}
	return append(sig, ts...), nil
}

// verify checks both component signatures; either failing fails it.
func (k *compositePublicKey) verify(msg, sig []byte) error {
	a := k.alg
	n := a.ml().SignatureSize()
	if len(sig) <= n {
		return fmt.Errorf("%s signature too short (%d bytes; the ML-DSA part alone is %d)", k.algName(), len(sig), n)
	}
	m := a.representative(msg)
	if mldsa.Verify(k.ml, m, sig[:n], &mldsa.Options{Context: a.label}) != nil {
		return fmt.Errorf("%s: the ML-DSA component does not verify", k.algName())
	}
	ts := sig[n:]
	if k.rsa != nil {
		if err := rsaKeyOK(k.rsa); err != nil {
			return fmt.Errorf("%s: %w", k.algName(), err)
		}
	}
	switch a.kind {
	case "ecdsa":
		if !ecdsa.VerifyASN1(k.ec, hashOf(a.tradHash, m), ts) {
			return fmt.Errorf("%s: the ECDSA component does not verify (or is not a DER Ecdsa-Sig-Value)", k.algName())
		}
	case "rsa-pss":
		if rsa.VerifyPSS(k.rsa, a.tradHash, hashOf(a.tradHash, m), ts, &rsa.PSSOptions{SaltLength: a.salt, Hash: a.tradHash}) != nil {
			return fmt.Errorf("%s: the RSASSA-PSS component does not verify", k.algName())
		}
	case "rsa-pkcs1":
		if rsa.VerifyPKCS1v15(k.rsa, a.tradHash, hashOf(a.tradHash, m), ts) != nil {
			return fmt.Errorf("%s: the RSASSA-PKCS1-v1_5 component does not verify", k.algName())
		}
	default:
		if len(ts) != ed25519.SignatureSize || !ed25519.Verify(k.ed, m, ts) {
			return fmt.Errorf("%s: the Ed25519 component does not verify", k.algName())
		}
	}
	return nil
}

func parseCompositePublic(alg string, b []byte) (*compositePublicKey, error) {
	a := compositeAlgs[alg]
	if a == nil {
		return nil, fmt.Errorf("unknown composite alg %q", alg)
	}
	return a.parsePublic(b)
}

func (a *compositeAlg) parsePublic(b []byte) (*compositePublicKey, error) {
	if a.missing != "" {
		return nil, fmt.Errorf("%s: not supported (%s)", a.name, a.missing)
	}
	n := a.ml().PublicKeySize()
	if len(b) <= n {
		return nil, fmt.Errorf("%s public key too short (%d bytes)", a.name, len(b))
	}
	ml, err := mldsa.NewPublicKey(a.ml(), b[:n])
	if err != nil {
		return nil, fmt.Errorf("%s: ML-DSA public key: %w", a.name, err)
	}
	k := &compositePublicKey{alg: a, ml: ml}
	trad := b[n:]
	switch a.kind {
	case "ecdsa":
		if k.ec, err = ecdsa.ParseUncompressedPublicKey(a.curve, trad); err != nil {
			return nil, fmt.Errorf("%s: ECDSA public key (uncompressed X9.62 point): %w", a.name, err)
		}
	case "rsa-pss", "rsa-pkcs1":
		if k.rsa, err = x509.ParsePKCS1PublicKey(trad); err != nil {
			return nil, fmt.Errorf("%s: RSA public key (RSAPublicKey): %w", a.name, err)
		}
		if n := k.rsa.N.BitLen(); n != a.rsaBits() {
			return nil, fmt.Errorf("%s: the RSA key has %d bits, not %d", a.name, n, a.rsaBits())
		}
	default:
		if len(trad) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%s: Ed25519 public key of %d bytes", a.name, len(trad))
		}
		k.ed = ed25519.PublicKey(trad)
	}
	return k, nil
}

func parseCompositePrivate(alg string, b []byte) (*compositePrivateKey, error) {
	a := compositeAlgs[alg]
	if a == nil {
		return nil, fmt.Errorf("unknown composite alg %q", alg)
	}
	return a.parsePrivate(b)
}

// rsaBits is the RSA size the name fixes (RSA2048, RSA3072, RSA4096).
func (a *compositeAlg) rsaBits() int {
	for _, n := range []int{2048, 3072, 4096} {
		if strings.Contains(a.name, fmt.Sprintf("RSA%d", n)) {
			return n
		}
	}
	return 0
}

// parsePrivate reads a serialized composite private key: the 32-byte
// ML-DSA seed, then an ECPrivateKey with the curve OID and no public key,
// an RSAPrivateKey, or a 32-byte Ed25519 seed (RFC 10073 §5.2, Table 3).
func (a *compositeAlg) parsePrivate(b []byte) (*compositePrivateKey, error) {
	if a.missing != "" {
		return nil, fmt.Errorf("%s: not supported (%s)", a.name, a.missing)
	}
	if len(b) <= 32 {
		return nil, fmt.Errorf("%s private key too short", a.name)
	}
	ml, err := mldsa.NewPrivateKey(a.ml(), b[:32])
	if err != nil {
		return nil, fmt.Errorf("%s: ML-DSA seed: %w", a.name, err)
	}
	k := &compositePrivateKey{ml: ml}
	pub := &compositePublicKey{alg: a, ml: ml.PublicKey()}
	trad := b[32:]
	switch a.kind {
	case "ecdsa":
		f := compositeECPriv[a.curve]
		size := (a.curve.Params().BitSize + 7) / 8
		if len(trad) != len(f[0])+size+len(f[1]) || !bytes.HasPrefix(trad, f[0]) || !bytes.HasSuffix(trad, f[1]) {
			return nil, fmt.Errorf("%s: the ECDSA private key must be an ECPrivateKey with the curve OID and no public key (RFC 10073 §5.2)", a.name)
		}
		if k.ec, err = ecdsa.ParseRawPrivateKey(a.curve, trad[len(f[0]):len(f[0])+size]); err != nil {
			return nil, fmt.Errorf("%s: ECDSA private key: %w", a.name, err)
		}
		pub.ec = &k.ec.PublicKey
	case "rsa-pss", "rsa-pkcs1":
		if k.rsa, err = x509.ParsePKCS1PrivateKey(trad); err != nil {
			return nil, fmt.Errorf("%s: RSA private key (RSAPrivateKey): %w", a.name, err)
		}
		if n := k.rsa.N.BitLen(); n != a.rsaBits() {
			return nil, fmt.Errorf("%s: the RSA key has %d bits, not %d", a.name, n, a.rsaBits())
		}
		pub.rsa = &k.rsa.PublicKey
	default:
		if len(trad) != ed25519.SeedSize {
			return nil, fmt.Errorf("%s: Ed25519 private key of %d bytes", a.name, len(trad))
		}
		k.ed = ed25519.NewKeyFromSeed(trad)
		pub.ed = k.ed.Public().(ed25519.PublicKey)
	}
	k.pub = pub
	return k, nil
}

func generateComposite(alg string) (*compositePrivateKey, error) {
	a := compositeAlgs[alg]
	if a == nil {
		return nil, fmt.Errorf("unknown composite alg %q", alg)
	}
	return a.generate()
}

func (a *compositeAlg) generate() (*compositePrivateKey, error) {
	if a.missing != "" {
		return nil, fmt.Errorf("%s: not supported (%s)", a.rfc, a.missing)
	}
	ml, err := mldsa.GenerateKey(a.ml())
	if err != nil {
		return nil, err
	}
	k := &compositePrivateKey{ml: ml, pub: &compositePublicKey{alg: a, ml: ml.PublicKey()}}
	switch a.kind {
	case "ecdsa":
		if k.ec, err = ecdsa.GenerateKey(a.curve, rand.Reader); err != nil {
			return nil, err
		}
		k.pub.ec = &k.ec.PublicKey
	case "rsa-pss", "rsa-pkcs1":
		if k.rsa, err = rsa.GenerateKey(rand.Reader, a.rsaBits()); err != nil {
			return nil, err
		}
		k.pub.rsa = &k.rsa.PublicKey
	default:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		k.ed, k.pub.ed = priv, pub
	}
	return k, nil
}

// jwtKeygenAlgs are the signing algorithms jwt.keygen makes keys for.
var jwtKeygenAlgs = []string{"ES256", "ES384", "ES512", "EdDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
	"ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384", "ML-DSA-44-Ed25519"}

func runJWTKeygen(c *Ctx) (M, error) {
	alg := c.Str("alg")
	var k crypto.Signer
	var err error
	switch {
	case compositeAlgs[alg] != nil:
		k, err = generateComposite(alg)
	case mldsaAlgs[alg] != nil:
		k, err = mldsa.GenerateKey(mldsaAlgs[alg]())
	case alg == "EdDSA":
		_, k, err = ed25519.GenerateKey(rand.Reader)
	case alg == "ES256", alg == "ES384", alg == "ES512":
		curve := map[string]elliptic.Curve{"ES256": elliptic.P256(), "ES384": elliptic.P384(), "ES512": elliptic.P521()}[alg]
		k, err = ecdsa.GenerateKey(curve, rand.Reader)
	default:
		return nil, fmt.Errorf("alg %q: one of %v", alg, jwtKeygenAlgs)
	}
	if err != nil {
		return nil, err
	}
	pub, err := publicJWK(k.Public())
	if err != nil {
		return nil, err
	}
	pub["alg"], pub["use"] = alg, "sig"
	kid := c.Str("kid")
	if kid == "" {
		kid = jwkThumbprint(pub)
	}
	pub["kid"] = kid
	priv := privateJWK(k)
	for f, v := range pub {
		priv[f] = v
	}
	_, q := jwkQuantum(pub)
	return M{"alg": alg, "quantum_safety": q, "public_jwk": pub, "private_jwk": priv}, nil
}

func init() {
	register(&Op{
		Name:    "jwt.keygen",
		Summary: "Generate a test signing key pair as JWKs: EC, Ed25519, ML-DSA (AKP, RFC 9964) or composite ML-DSA with ECDSA or Ed25519 (AKP, draft-ietf-jose-pq-composite-sigs). Returns the public JWK (for jwt verify) and the private JWK (for jwt sign). For testing only.",
		Params: []Param{
			{Name: "alg", Type: "string", Enum: jwtKeygenAlgs, Desc: "The JWS algorithm the key is for", Default: "ES256"},
			{Name: "kid", Type: "string", Desc: "kid; default the JWK thumbprint"}},
		Run: runJWTKeygen,
	})
}
