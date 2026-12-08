package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// JWE with HPKE (draft-ietf-jose-hpke-encrypt-22), including the
// post-quantum suites with ML-KEM (draft-ietf-jose-hpke-pq-pqt-02).
//
// Integrated encryption (alg HPKE-n): HPKE encrypts the content itself; the
// JWE Encrypted Key is the encapsulated secret, there is no enc, and the IV
// and tag are empty. Key encryption (alg HPKE-n-KE): HPKE encrypts a CEK,
// the encapsulated secret goes in the ek header, and enc encrypts the
// content as in RFC 7516.

const (
	refHPKE   = "draft-ietf-jose-hpke-encrypt"
	refHPKEPQ = "draft-ietf-jose-hpke-pq-pqt"
)

type hpkeSuite struct {
	KEM, KDF, AEAD uint16
	Crv            string // the JWK curve of an EC or OKP key; "" for AKP (ML-KEM) keys
	KE             bool   // whether an HPKE-n-KE variant is registered
}

// hpkeSuites are the registered suites Go implements. HPKE-5 and HPKE-6 use
// X448, which Go does not; HPKE-4 has no key-encryption variant.
var hpkeSuites = map[string]hpkeSuite{
	"HPKE-0":  {0x0010, 0x0001, 0x0001, "P-256", true},
	"HPKE-1":  {0x0011, 0x0002, 0x0002, "P-384", true},
	"HPKE-2":  {0x0012, 0x0003, 0x0002, "P-521", true},
	"HPKE-3":  {0x0020, 0x0001, 0x0001, "X25519", true},
	"HPKE-4":  {0x0020, 0x0001, 0x0003, "X25519", false},
	"HPKE-7":  {0x0010, 0x0001, 0x0002, "P-256", true},
	"HPKE-8":  {0x0050, 0x0011, 0x0002, "", true},
	"HPKE-9":  {0x647a, 0x0011, 0x0002, "", true},
	"HPKE-10": {0x0051, 0x0011, 0x0002, "", true},
	"HPKE-12": {0x0041, 0x0011, 0x0002, "", true},
	"HPKE-13": {0x0042, 0x0011, 0x0002, "", true},
}

var hpkeKEMNames = map[uint16]string{
	0x0010: "DHKEM(P-256)", 0x0011: "DHKEM(P-384)", 0x0012: "DHKEM(P-521)", 0x0020: "DHKEM(X25519)",
	0x0050: "MLKEM768-P256", 0x647a: "MLKEM768-X25519", 0x0051: "MLKEM1024-P384",
	0x0041: "ML-KEM-768", 0x0042: "ML-KEM-1024",
}

// hpkeAlgs lists every supported alg value, in order.
func hpkeAlgs() []string {
	var out []string
	for _, n := range []int{0, 1, 2, 3, 4, 7, 8, 9, 10, 12, 13} {
		a := fmt.Sprintf("HPKE-%d", n)
		out = append(out, a)
		if hpkeSuites[a].KE {
			out = append(out, a+"-KE")
		}
	}
	return out
}

func isHPKEAlg(alg string) bool { return strings.HasPrefix(alg, "HPKE-") }

// hpkeAlg resolves HPKE-n or HPKE-n-KE.
func hpkeAlg(alg string) (s hpkeSuite, ke bool, err error) {
	base := strings.TrimSuffix(alg, "-KE")
	s, ok := hpkeSuites[base]
	ke = base != alg
	switch {
	case base == "HPKE-5" || base == "HPKE-6":
		return s, ke, fmt.Errorf("%s uses X448, which Go's crypto/hpke does not implement", alg)
	case !ok || ke && !s.KE:
		return s, ke, fmt.Errorf("unknown HPKE algorithm %q (supported: %s)", alg, strings.Join(hpkeAlgs(), ", "))
	}
	return s, ke, nil
}

func (s hpkeSuite) pq() bool { return s.Crv == "" }

func (s hpkeSuite) primitives() (hpke.KEM, hpke.KDF, hpke.AEAD) {
	kem, err1 := hpke.NewKEM(s.KEM)
	kdf, err2 := hpke.NewKDF(s.KDF)
	aead, err3 := hpke.NewAEAD(s.AEAD)
	if err := errors.Join(err1, err2, err3); err != nil {
		panic(err) // the table only names suites Go implements
	}
	return kem, kdf, aead
}

// hpkeRecipientInfo is the Recipient_structure, the HPKE info of key
// encryption: "JOSE-HPKE rcpt" 0xFF enc 0xFF recipient_extra_info (empty).
func hpkeRecipientInfo(enc string) []byte {
	return append(append([]byte("JOSE-HPKE rcpt\xff"), enc...), 0xff)
}

// hpkeKeyJWK parses src as a JWK when it is JSON and checks it is meant for
// alg; it returns nil for PEM.
func hpkeKeyJWK(src, alg string) (M, error) {
	if !looksLikeJSON(src) {
		return nil, nil
	}
	k, err := parseJWKJSON(src)
	if err != nil {
		return nil, err
	}
	if a := str(k["alg"]); a != "" && a != alg {
		return nil, fmt.Errorf("the key is for %s, not %s", a, alg)
	}
	if u := str(k["use"]); u != "" && u != "enc" {
		return nil, fmt.Errorf("the key's use is %q, not enc", u)
	}
	return k, nil
}

func hpkeCurveCheck(pub *ecdh.PublicKey, alg string, s hpkeSuite) error {
	if crv := str(ecdhJWK(pub)["crv"]); crv != s.Crv {
		return fmt.Errorf("%s needs a %s key, not %s", alg, s.Crv, crv)
	}
	return nil
}

func hpkeNeedsAKP(alg string) error {
	return fmt.Errorf("%s needs an AKP JWK (kty AKP, alg %s, pub and priv); jwe keygen makes one", alg, alg)
}

// hpkePrivateKey loads the recipient's key for alg: an AKP JWK for the
// ML-KEM suites, an EC or OKP JWK or a PEM key for the others.
func hpkePrivateKey(src, alg string, s hpkeSuite) (hpke.PrivateKey, error) {
	kem, _, _ := s.primitives()
	k, err := hpkeKeyJWK(src, alg)
	if err != nil {
		return nil, err
	}
	if s.pq() {
		if str(k["kty"]) != "AKP" {
			return nil, hpkeNeedsAKP(alg)
		}
		seed, _ := b64urlDecode(str(k["priv"]))
		if len(seed) == 0 {
			return nil, errors.New("the AKP JWK has no private part priv")
		}
		sk, err := kem.NewPrivateKey(seed)
		if err != nil {
			return nil, err
		}
		if pub, _ := b64urlDecode(str(k["pub"])); len(pub) > 0 && !bytes.Equal(pub, sk.PublicKey().Bytes()) {
			return nil, errors.New("the AKP JWK's pub does not belong to its priv")
		}
		return sk, nil
	}
	if str(k["kty"]) == "AKP" {
		return nil, fmt.Errorf("%s needs an EC or OKP key on %s, not AKP", alg, s.Crv)
	}
	key, err := loadPrivateKey(src)
	if err != nil {
		return nil, err
	}
	ek, err := toECDHPrivate(key)
	if err != nil {
		return nil, fmt.Errorf("%s needs an EC or X25519 private key, not %T", alg, key)
	}
	if err := hpkeCurveCheck(ek.PublicKey(), alg, s); err != nil {
		return nil, err
	}
	if k != nil && str(k["x"]) != "" {
		derived := ecdhJWK(ek.PublicKey())
		if str(derived["x"]) != str(k["x"]) || str(derived["y"]) != str(k["y"]) {
			return nil, errors.New("the JWK's public part does not belong to its d")
		}
	}
	return kem.NewPrivateKey(ek.Bytes())
}

// hpkePublicKey loads the recipient's public key for alg.
func hpkePublicKey(src, alg string, s hpkeSuite) (hpke.PublicKey, error) {
	kem, _, _ := s.primitives()
	k, err := hpkeKeyJWK(src, alg)
	if err != nil {
		return nil, err
	}
	if s.pq() {
		pub, _ := b64urlDecode(str(k["pub"]))
		if str(k["kty"]) != "AKP" || len(pub) == 0 {
			return nil, hpkeNeedsAKP(alg)
		}
		return kem.NewPublicKey(pub)
	}
	if str(k["kty"]) == "AKP" {
		return nil, fmt.Errorf("%s needs an EC or OKP key on %s, not AKP", alg, s.Crv)
	}
	key, err := loadPublicKeyAny(src)
	if err != nil {
		return nil, err
	}
	ep, err := toECDHPublic(key)
	if err != nil {
		return nil, fmt.Errorf("%s needs an EC or X25519 public key, not %T", alg, key)
	}
	if err := hpkeCurveCheck(ep, alg, s); err != nil {
		return nil, err
	}
	return kem.NewPublicKey(ep.Bytes())
}

func hpkeQuantumCheck(cs *Checks, alg string, s hpkeSuite) {
	kem := hpkeKEMNames[s.KEM]
	if s.pq() {
		cs.add("post-quantum key encapsulation", "pass", alg+" uses "+kem+": content recorded today stays confidential against a quantum computer", refHPKEPQ)
		return
	}
	cs.add("post-quantum key encapsulation", "info", alg+" uses "+kem+", which a quantum computer breaks; HPKE-8 to HPKE-13 use ML-KEM", refHPKEPQ)
}

// hpkeDecrypt decrypts an HPKE JWE, recording each step in cs. It returns
// nil plaintext (and no error) when a check failed, and an error when the
// key cannot be used at all.
func hpkeDecrypt(cs *Checks, p *jweParts, keySrc string) ([]byte, error) {
	alg, enc := str(p.Header["alg"]), str(p.Header["enc"])
	s, ke, err := hpkeAlg(alg)
	if err != nil {
		cs.add("key management algorithm", "fail", err.Error(), refHPKE)
		return nil, nil
	}
	hpkeQuantumCheck(cs, alg, s)
	if _, ok := p.Header["psk_id"]; ok {
		cs.add("psk_id", "fail", "HPKE with a pre-shared key is not supported (Go's crypto/hpke has no PSK mode)", refHPKE+" §5")
		return nil, nil
	}
	if keySrc == "" {
		return nil, errors.New("pass key (an AKP private JWK for HPKE-8 to HPKE-13, an EC or OKP private JWK or a PEM key for the others)")
	}
	sk, err := hpkePrivateKey(keySrc, alg, s)
	if err != nil {
		return nil, fmt.Errorf("key: %w", err)
	}
	_, kdf, aead := s.primitives()
	if !ke {
		_, hasEK := p.Header["ek"]
		if !cs.ok(enc == "" && !hasEK, "integrated encryption: no enc or ek", "integrated encryption must not have enc or ek (found enc "+enc+")", refHPKE+" §5") ||
			!cs.ok(len(p.IV) == 0 && len(p.Tag) == 0, "integrated encryption: empty IV and tag", "the IV and tag must be empty", refHPKE+" §5") {
			return nil, nil
		}
		r, err := hpke.NewRecipient(p.EncKey, sk, kdf, aead, nil)
		var plain []byte
		if err == nil {
			plain, err = r.Open(p.AAD, p.Ciphertext)
		}
		if !cs.ok(err == nil, "decrypted and authenticated ("+alg+")", detailOr(err, ""), refHPKE+" §7.2") {
			return nil, nil
		}
		return plain, nil
	}
	if _, ok := encKeyBits[enc]; !ok {
		cs.add("content encryption algorithm", "fail", "unsupported enc "+enc, "RFC 7518 §5.1")
		return nil, nil
	}
	ek, err := b64urlDecode(str(p.Header["ek"]))
	if !cs.ok(err == nil && len(ek) > 0, "key encryption: ek header", "the ek header (the encapsulated secret) is missing or not base64url", refHPKE+" §6") {
		return nil, nil
	}
	r, err := hpke.NewRecipient(ek, sk, kdf, aead, hpkeRecipientInfo(enc))
	var cek []byte
	if err == nil {
		cek, err = r.Open(nil, p.EncKey)
	}
	if err == nil && len(cek)*8 != encKeyBits[enc] {
		err = fmt.Errorf("the content key has %d bits; %s needs %d", len(cek)*8, enc, encKeyBits[enc])
	}
	if !cs.ok(err == nil, "content key recovered ("+alg+")", detailOr(err, ""), refHPKE+" §6") {
		return nil, nil
	}
	plain, err := contentDecrypt(enc, cek, p.IV, p.Ciphertext, p.Tag, p.AAD)
	if !cs.ok(err == nil, "decrypted and authenticated ("+enc+")", detailOr(err, ""), "RFC 7516 §5.2") {
		return nil, nil
	}
	return plain, nil
}

// hpkeEncrypt produces a compact HPKE JWE of payload for the key in src.
// header already holds alg and any kid or cty; enc is used by HPKE-n-KE only.
func hpkeEncrypt(header M, src, enc string, payload []byte) (string, error) {
	alg := str(header["alg"])
	s, ke, err := hpkeAlg(alg)
	if err != nil {
		return "", err
	}
	pk, err := hpkePublicKey(src, alg, s)
	if err != nil {
		return "", fmt.Errorf("key: %w", err)
	}
	_, kdf, aead := s.primitives()
	if !ke {
		hb, _ := json.Marshal(header)
		b64h := b64url(hb)
		encap, sender, err := hpke.NewSender(pk, kdf, aead, nil)
		if err != nil {
			return "", err
		}
		ct, err := sender.Seal([]byte(b64h), payload)
		if err != nil {
			return "", err
		}
		return b64h + "." + b64url(encap) + ".." + b64url(ct) + ".", nil
	}
	if _, ok := encKeyBits[enc]; !ok {
		return "", fmt.Errorf("unsupported enc %q", enc)
	}
	cek := make([]byte, encKeyBits[enc]/8)
	rand.Read(cek)
	encap, sender, err := hpke.NewSender(pk, kdf, aead, hpkeRecipientInfo(enc))
	if err != nil {
		return "", err
	}
	encKey, err := sender.Seal(nil, cek)
	if err != nil {
		return "", err
	}
	header["enc"], header["ek"] = enc, b64url(encap)
	hb, _ := json.Marshal(header)
	b64h := b64url(hb)
	iv, ct, tag, err := contentEncrypt(enc, cek, payload, []byte(b64h))
	if err != nil {
		return "", err
	}
	return strings.Join([]string{b64h, b64url(encKey), b64url(iv), b64url(ct), b64url(tag)}, "."), nil
}

// ---- keygen ----

func runJWEKeygen(c *Ctx) (M, error) {
	alg := c.Str("alg")
	s, _, err := hpkeAlg(alg)
	if err != nil {
		return nil, err
	}
	kem, _, _ := s.primitives()
	var priv, pub M
	if s.pq() {
		sk, err := kem.GenerateKey()
		if err != nil {
			return nil, err
		}
		seed, err := sk.Bytes()
		if err != nil {
			return nil, err
		}
		pub = M{"kty": "AKP", "alg": alg, "pub": b64url(sk.PublicKey().Bytes())}
		priv = M{"priv": b64url(seed)}
	} else {
		curve := map[string]ecdh.Curve{"P-256": ecdh.P256(), "P-384": ecdh.P384(), "P-521": ecdh.P521(), "X25519": ecdh.X25519()}[s.Crv]
		ek, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		pub = ecdhJWK(ek.PublicKey())
		pub["alg"] = alg
		priv = M{"d": b64url(ek.Bytes())}
	}
	pub["use"] = "enc"
	kid := c.Str("kid")
	if kid == "" {
		kid = jwkThumbprint(pub)
	}
	pub["kid"] = kid
	for k, v := range pub {
		priv[k] = v
	}
	return M{
		"alg":          alg,
		"kem":          hpkeKEMNames[s.KEM],
		"post_quantum": s.pq(),
		"public_jwk":   pub,
		"private_jwk":  priv,
	}, nil
}

func init() {
	algs := hpkeAlgs()
	register(&Op{
		Name:    "jwe.keygen",
		Summary: "Generate a test key pair as JWKs for a JWE HPKE algorithm: an AKP key with ML-KEM for HPKE-8 to HPKE-13 (draft-ietf-jose-hpke-pq-pqt), an EC or X25519 key for the others. Returns the public JWK (for the sender) and the private JWK (for jwe decrypt). For testing only.",
		Params: []Param{
			{Name: "alg", Type: "string", Enum: algs, Desc: "The algorithm the key is for (HPKE-n integrated, HPKE-n-KE key encryption)", Default: "HPKE-9"},
			{Name: "kid", Type: "string", Desc: "kid; default the JWK thumbprint"}},
		Run: runJWEKeygen,
	})
}
