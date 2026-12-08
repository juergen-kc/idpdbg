package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"io"
)

// Composite ML-DSA (RFC 10073): an ML-DSA and a classical signature over
// the same message representative, both of which must verify. JOSE names
// and keys follow draft-ietf-jose-pq-composite-sigs-07: kty AKP, pub is
// the ML-DSA public key followed by the classical one, priv the ML-DSA
// seed followed by the classical private key, and the signature the
// ML-DSA signature followed by the classical one.

type compositeAlg struct {
	name, label string
	ml          func() mldsa.Parameters
	curve       elliptic.Curve // nil for Ed25519
	ecHash      crypto.Hash    // the ECDSA component's own hash
	ph          crypto.Hash    // pre-hash of the message
}

// compositeAlgs are the JWS algorithms of draft-ietf-jose-pq-composite-sigs
// (Table 4), with their RFC 10073 labels (Table 6).
var compositeAlgs = map[string]*compositeAlg{
	"ML-DSA-44-ES256":   {"ML-DSA-44-ES256", "COMPSIG-MLDSA44-ECDSA-P256-SHA256", mldsa.MLDSA44, elliptic.P256(), crypto.SHA256, crypto.SHA256},
	"ML-DSA-65-ES256":   {"ML-DSA-65-ES256", "COMPSIG-MLDSA65-ECDSA-P256-SHA512", mldsa.MLDSA65, elliptic.P256(), crypto.SHA256, crypto.SHA512},
	"ML-DSA-65-ES384":   {"ML-DSA-65-ES384", "COMPSIG-MLDSA65-ECDSA-P384-SHA512", mldsa.MLDSA65, elliptic.P384(), crypto.SHA384, crypto.SHA512},
	"ML-DSA-87-ES384":   {"ML-DSA-87-ES384", "COMPSIG-MLDSA87-ECDSA-P384-SHA512", mldsa.MLDSA87, elliptic.P384(), crypto.SHA384, crypto.SHA512},
	"ML-DSA-44-Ed25519": {"ML-DSA-44-Ed25519", "COMPSIG-MLDSA44-Ed25519-SHA512", mldsa.MLDSA44, nil, 0, crypto.SHA512},
}

const compositePrefix = "CompositeAlgorithmSignatures2025"

// ECPrivateKey (RFC 5915) with the curve OID and no public key: the only
// form the draft allows (§4.2.2, Table 3), d between fixed bytes.
var compositeECPriv = map[elliptic.Curve][2][]byte{
	elliptic.P256(): {{0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20}, {0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}},
	elliptic.P384(): {{0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30}, {0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22}},
}

// representative is M' = Prefix || Label || len(ctx) || ctx || PH(M), with
// the empty context JOSE requires.
func (a *compositeAlg) representative(msg []byte) []byte {
	var ph []byte
	if a.ph == crypto.SHA256 {
		s := sha256.Sum256(msg)
		ph = s[:]
	} else {
		s := sha512.Sum512(msg)
		ph = s[:]
	}
	m := append([]byte(compositePrefix), a.label...)
	m = append(m, 0)
	return append(m, ph...)
}

func (a *compositeAlg) ecDigest(m []byte) []byte {
	if a.ecHash == crypto.SHA256 {
		s := sha256.Sum256(m)
		return s[:]
	}
	s := sha512.Sum384(m)
	return s[:]
}

type compositePublicKey struct {
	alg *compositeAlg
	ml  *mldsa.PublicKey
	ec  *ecdsa.PublicKey
	ed  ed25519.PublicKey
}

type compositePrivateKey struct {
	pub *compositePublicKey
	ml  *mldsa.PrivateKey
	ec  *ecdsa.PrivateKey
	ed  ed25519.PrivateKey
}

func (k *compositePublicKey) Bytes() []byte {
	out := k.ml.Bytes()
	if k.ec != nil {
		b, _ := k.ec.Bytes()
		return append(out, b...)
	}
	return append(out, k.ed...)
}

func (k *compositePrivateKey) Public() crypto.PublicKey { return k.pub }

// Bytes is the composite private key: the ML-DSA seed and the classical key.
func (k *compositePrivateKey) Bytes() []byte {
	out := k.ml.Bytes()
	if k.ec != nil {
		d, _ := k.ec.Bytes()
		f := compositeECPriv[k.pub.alg.curve]
		return append(append(append(out, f[0]...), d...), f[1]...)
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
	if k.ec != nil {
		ts, err := ecdsa.SignASN1(r, k.ec, a.ecDigest(m))
		if err != nil {
			return nil, fmt.Errorf("%s: ECDSA component: %w", a.name, err)
		}
		return append(sig, ts...), nil
	}
	return append(sig, ed25519.Sign(k.ed, m)...), nil
}

// verify checks both component signatures; either failing fails it.
func (k *compositePublicKey) verify(msg, sig []byte) error {
	a := k.alg
	n := a.ml().SignatureSize()
	if len(sig) <= n {
		return fmt.Errorf("%s signature too short (%d bytes; the ML-DSA part alone is %d)", a.name, len(sig), n)
	}
	m := a.representative(msg)
	if mldsa.Verify(k.ml, m, sig[:n], &mldsa.Options{Context: a.label}) != nil {
		return fmt.Errorf("%s: the ML-DSA component does not verify", a.name)
	}
	if k.ec != nil {
		if !ecdsa.VerifyASN1(k.ec, a.ecDigest(m), sig[n:]) {
			return fmt.Errorf("%s: the ECDSA component does not verify (or is not a DER Ecdsa-Sig-Value)", a.name)
		}
		return nil
	}
	if len(sig[n:]) != ed25519.SignatureSize || !ed25519.Verify(k.ed, m, sig[n:]) {
		return fmt.Errorf("%s: the Ed25519 component does not verify", a.name)
	}
	return nil
}

func parseCompositePublic(alg string, b []byte) (*compositePublicKey, error) {
	a := compositeAlgs[alg]
	if a == nil {
		return nil, fmt.Errorf("unknown composite alg %q", alg)
	}
	n := a.ml().PublicKeySize()
	if len(b) <= n {
		return nil, fmt.Errorf("%s public key too short (%d bytes)", alg, len(b))
	}
	ml, err := mldsa.NewPublicKey(a.ml(), b[:n])
	if err != nil {
		return nil, fmt.Errorf("%s: ML-DSA public key: %w", alg, err)
	}
	k := &compositePublicKey{alg: a, ml: ml}
	if a.curve != nil {
		if k.ec, err = ecdsa.ParseUncompressedPublicKey(a.curve, b[n:]); err != nil {
			return nil, fmt.Errorf("%s: ECDSA public key (uncompressed X9.62 point): %w", alg, err)
		}
	} else if len(b[n:]) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%s: Ed25519 public key of %d bytes", alg, len(b[n:]))
	} else {
		k.ed = ed25519.PublicKey(b[n:])
	}
	return k, nil
}

func parseCompositePrivate(alg string, b []byte) (*compositePrivateKey, error) {
	a := compositeAlgs[alg]
	if a == nil {
		return nil, fmt.Errorf("unknown composite alg %q", alg)
	}
	if len(b) <= 32 {
		return nil, fmt.Errorf("%s private key too short", alg)
	}
	ml, err := mldsa.NewPrivateKey(a.ml(), b[:32])
	if err != nil {
		return nil, fmt.Errorf("%s: ML-DSA seed: %w", alg, err)
	}
	k := &compositePrivateKey{ml: ml}
	pub := &compositePublicKey{alg: a, ml: ml.PublicKey()}
	trad := b[32:]
	if a.curve != nil {
		f := compositeECPriv[a.curve]
		size := (a.curve.Params().BitSize + 7) / 8
		if len(trad) != len(f[0])+size+len(f[1]) || !bytes.HasPrefix(trad, f[0]) || !bytes.HasSuffix(trad, f[1]) {
			return nil, fmt.Errorf("%s: the ECDSA private key must be an ECPrivateKey with the curve OID and no public key (draft-ietf-jose-pq-composite-sigs §4.2.2)", alg)
		}
		if k.ec, err = ecdsa.ParseRawPrivateKey(a.curve, trad[len(f[0]):len(f[0])+size]); err != nil {
			return nil, fmt.Errorf("%s: ECDSA private key: %w", alg, err)
		}
		pub.ec = &k.ec.PublicKey
	} else {
		if len(trad) != ed25519.SeedSize {
			return nil, fmt.Errorf("%s: Ed25519 private key of %d bytes", alg, len(trad))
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
	ml, err := mldsa.GenerateKey(a.ml())
	if err != nil {
		return nil, err
	}
	k := &compositePrivateKey{ml: ml, pub: &compositePublicKey{alg: a, ml: ml.PublicKey()}}
	if a.curve != nil {
		if k.ec, err = ecdsa.GenerateKey(a.curve, rand.Reader); err != nil {
			return nil, err
		}
		k.pub.ec = &k.ec.PublicKey
	} else {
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
