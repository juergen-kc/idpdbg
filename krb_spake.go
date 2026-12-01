package main

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"math/big"

	"github.com/jcmturner/gokrb5/v8/types"
)

// SPAKE pre-authentication (RFC 9588): a password-authenticated key
// exchange in the AS exchange. The client proves it knows the initial reply
// key (from the password) without sending anything an eavesdropper could
// attack offline, and the reply key is replaced by one derived from the
// exchange. This file holds the group arithmetic, the messages and the key
// derivation; krb_spake_run.go holds the exchange.

const (
	paSPAKE        = 151
	usageSPAKE     = 65 // KEY_USAGE_SPAKE
	spakeSFNone    = 1  // SF-NONE: no second factor
	krbMorePreauth = 91 // KDC_ERR_MORE_PREAUTH_DATA_REQUIRED
)

// spakeGroup is one of the "Kerberos SPAKE Groups" (RFC 9588 §12.2).
type spakeGroup struct {
	id      int32
	name    string
	multLen int
	hash    func() hash.Hash
	m, n    []byte // the masking points, serialized
	ec      elliptic.Curve
}

func spakeHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

var spakeGroups = []*spakeGroup{
	{id: 1, name: "edwards25519", multLen: 32, hash: sha256.New,
		m: spakeHex("d048032c6ea0b6d697ddc2e86bda85a33adac920f1bf18e1b0c6d166a5cecdaf"),
		n: spakeHex("d3bfb518f44f3430f29d0c92af503865a1ed3281dc69b35dd868ba85f886c4ab")},
	{id: 2, name: "P-256", multLen: 32, hash: sha256.New, ec: elliptic.P256(),
		m: spakeHex("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"),
		n: spakeHex("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49")},
	{id: 3, name: "P-384", multLen: 48, hash: sha512.New384, ec: elliptic.P384(),
		m: spakeHex("030ff0895ae5ebf6187080a82d82b42e2765e3b2f8749c7e05eba366434b363d3dc36f15314739074d2eb8613fceec2853"),
		n: spakeHex("02c72cf2e390853a1c1c4ad816a62fd15824f56078918f43f922ca21518f9c543bb252c5490214cf9aa3f0baab4b665c10")},
	// RFC 9588 §12.2.2.4 says 48, but its P-521 test vectors (and MIT) use
	// 66 bytes, as the 521-bit group order needs.
	{id: 4, name: "P-521", multLen: 66, hash: sha512.New, ec: elliptic.P521(),
		m: spakeHex("02003f06f38131b2ba2600791e82488e8d20ab889af753a41806c5db18d37d85608cfae06b82e4a72cd744c719193562a653ea1f119eef9356907edc9b56979962d7aa"),
		n: spakeHex("0200c7924b9ec017f3094562894336a53c50167ba8c5963876880542bc669e494b2532d76c5b53dfb349fdf69154b9e0048c58a42e8ed04cef052a3bc349d95575cd25")},
}

func spakeGroupByID(id int32) *spakeGroup {
	for _, g := range spakeGroups {
		if g.id == id {
			return g
		}
	}
	return nil
}

func spakeGroupByName(name string) *spakeGroup {
	for _, g := range spakeGroups {
		if g.name == name {
			return g
		}
	}
	return nil
}

// ---- group arithmetic ----

// spakePoint is a group element: affine coordinates on edwards25519, or on
// a NIST curve.
type spakePoint struct{ x, y *big.Int }

// edwards25519 (RFC 8032 §5.1), affine coordinates with the complete
// twisted Edwards addition law (a = -1). Only public values and the
// client's per-run secret go through it; idpdbg is a test client, not a
// long-lived key holder, so constant time is not a goal here.
var (
	edP     = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	edL, _  = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	edD     = edMul(big.NewInt(-121665), edInv(big.NewInt(121666)))
	edSqrtM = new(big.Int).Exp(big.NewInt(2), new(big.Int).Div(new(big.Int).Sub(edP, big.NewInt(1)), big.NewInt(4)), edP)
	edBase  = spakePoint{
		x: bigDec("15112221349535400772501151409588531511454012693041857206046113283949847762202"),
		y: bigDec("46316835694926478169428394003475163141307993866256225615783033603165251855960"),
	}
)

func bigDec(s string) *big.Int  { v, _ := new(big.Int).SetString(s, 10); return v }
func edMod(v *big.Int) *big.Int { return v.Mod(v, edP) }
func edMul(a, b *big.Int) *big.Int {
	return edMod(new(big.Int).Mul(a, b))
}
func edInv(a *big.Int) *big.Int { return new(big.Int).ModInverse(edMod(new(big.Int).Set(a)), edP) }

func edAdd(p, q spakePoint) spakePoint {
	x1y2, y1x2 := edMul(p.x, q.y), edMul(p.y, q.x)
	x1x2, y1y2 := edMul(p.x, q.x), edMul(p.y, q.y)
	t := edMul(edD, edMul(x1x2, y1y2))
	x3 := edMul(edMod(new(big.Int).Add(x1y2, y1x2)), edInv(new(big.Int).Add(big.NewInt(1), t)))
	y3 := edMul(edMod(new(big.Int).Add(y1y2, x1x2)), edInv(new(big.Int).Sub(big.NewInt(1), t)))
	return spakePoint{x3, y3}
}

func edScalarMult(p spakePoint, k *big.Int) spakePoint {
	r := spakePoint{big.NewInt(0), big.NewInt(1)} // identity
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = edAdd(r, r)
		if k.Bit(i) == 1 {
			r = edAdd(r, p)
		}
	}
	return r
}

func edEncode(p spakePoint) []byte {
	b := make([]byte, 32)
	p.y.FillBytes(b)
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	if p.x.Bit(0) == 1 {
		b[31] |= 0x80
	}
	return b
}

func edDecode(b []byte) (spakePoint, error) {
	if len(b) != 32 {
		return spakePoint{}, fmt.Errorf("edwards25519 point of %d bytes", len(b))
	}
	le := append([]byte{}, b...)
	sign := le[31] >> 7
	le[31] &= 0x7f
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		le[i], le[j] = le[j], le[i]
	}
	y := new(big.Int).SetBytes(le)
	if y.Cmp(edP) >= 0 {
		return spakePoint{}, errors.New("edwards25519: y out of range")
	}
	y2 := edMul(y, y)
	u := edMod(new(big.Int).Sub(y2, big.NewInt(1)))
	v := edMod(new(big.Int).Add(edMul(edD, y2), big.NewInt(1)))
	x2 := edMul(u, edInv(v))
	x := new(big.Int).Exp(x2, new(big.Int).Div(new(big.Int).Add(edP, big.NewInt(3)), big.NewInt(8)), edP)
	if edMul(x, x).Cmp(x2) != 0 {
		x = edMul(x, edSqrtM)
	}
	if edMul(x, x).Cmp(x2) != 0 {
		return spakePoint{}, errors.New("edwards25519: not a point on the curve")
	}
	if x.Sign() == 0 && sign == 1 {
		return spakePoint{}, errors.New("edwards25519: bad sign of x")
	}
	if x.Bit(0) != uint(sign) {
		x = edMod(new(big.Int).Sub(edP, x))
	}
	return spakePoint{x, y}, nil
}

// order is the prime order of the group's subgroup, cofactor its cofactor.
func (g *spakeGroup) order() *big.Int {
	if g.ec == nil {
		return edL
	}
	return g.ec.Params().N
}

func (g *spakeGroup) cofactor() int64 {
	if g.ec == nil {
		return 8
	}
	return 1
}

func (g *spakeGroup) decode(b []byte) (spakePoint, error) {
	if g.ec == nil {
		return edDecode(b)
	}
	x, y := elliptic.UnmarshalCompressed(g.ec, b)
	if x == nil {
		return spakePoint{}, fmt.Errorf("%s: not a compressed point on the curve", g.name)
	}
	return spakePoint{x, y}, nil
}

func (g *spakeGroup) encode(p spakePoint) []byte {
	if g.ec == nil {
		return edEncode(p)
	}
	return elliptic.MarshalCompressed(g.ec, p.x, p.y)
}

func (g *spakeGroup) isIdentity(p spakePoint) bool {
	if g.ec == nil {
		return p.x.Sign() == 0 && p.y.Cmp(big.NewInt(1)) == 0
	}
	return p.x.Sign() == 0 && p.y.Sign() == 0
}

func (g *spakeGroup) base() spakePoint {
	if g.ec == nil {
		return edBase
	}
	return spakePoint{g.ec.Params().Gx, g.ec.Params().Gy}
}

func (g *spakeGroup) mult(p spakePoint, k *big.Int) spakePoint {
	if g.ec == nil {
		return edScalarMult(p, k)
	}
	x, y := g.ec.ScalarMult(p.x, p.y, k.Bytes()) //nolint:staticcheck // no public point arithmetic elsewhere in the standard library
	return spakePoint{x, y}
}

func (g *spakeGroup) add(p, q spakePoint) spakePoint {
	if g.ec == nil {
		return edAdd(p, q)
	}
	x, y := g.ec.Add(p.x, p.y, q.x, q.y) //nolint:staticcheck
	return spakePoint{x, y}
}

func (g *spakeGroup) neg(p spakePoint) spakePoint {
	if g.ec == nil {
		return spakePoint{edMod(new(big.Int).Neg(p.x)), p.y}
	}
	return spakePoint{p.x, new(big.Int).Sub(g.ec.Params().P, p.y)}
}

// multiplier turns the PRF+ output into the scalar w (RFC 9588 §5):
// little-endian for edwards25519 (RFC 8032 §3.1), big-endian for the NIST
// curves (SEC 1 §2.3.8), reduced modulo the group order.
func (g *spakeGroup) multiplier(b []byte) *big.Int {
	v := append([]byte{}, b...)
	if g.ec == nil {
		for i, j := 0, len(v)-1; i < j; i, j = i+1, j-1 {
			v[i], v[j] = v[j], v[i]
		}
	}
	return new(big.Int).Mod(new(big.Int).SetBytes(v), g.order())
}

// spakeW computes the PRF+ output and the multiplier w from the initial
// reply key (RFC 9588 §5).
func spakeW(g *spakeGroup, key types.EncryptionKey) (prf []byte, w *big.Int, err error) {
	pepper := binary.BigEndian.AppendUint32([]byte("SPAKEsecret"), uint32(g.id))
	if prf, err = prfPlus(key, pepper, g.multLen); err != nil {
		return nil, nil, err
	}
	return prf, g.multiplier(prf), nil
}

// spakePublic computes x*P + w*M (KDC) or y*P + w*N (client).
func spakePublic(g *spakeGroup, secret, w *big.Int, mask []byte) (spakePoint, error) {
	mp, err := g.decode(mask)
	if err != nil {
		return spakePoint{}, err
	}
	return g.add(g.mult(g.base(), secret), g.mult(mp, w)), nil
}

// spakeShared computes secret*(peer - w*mask): K for either side.
func spakeShared(g *spakeGroup, secret, w *big.Int, peer spakePoint, mask []byte) (spakePoint, error) {
	mp, err := g.decode(mask)
	if err != nil {
		return spakePoint{}, err
	}
	return g.mult(g.add(peer, g.neg(g.mult(mp, w))), secret), nil
}

// spakeSecret is a random scalar divisible by the cofactor, below h*p.
func spakeSecret(g *spakeGroup) (*big.Int, error) {
	k, err := rand.Int(rand.Reader, g.order())
	if err != nil {
		return nil, err
	}
	return k.Mul(k, big.NewInt(g.cofactor())), nil
}

// ---- transcript and keys ----

// spakeTranscript hashes the DER of the PA-SPAKE messages and the client's
// public key, starting from all zeros (RFC 9588 §6).
type spakeTranscript struct {
	g   *spakeGroup
	sum []byte
}

func newSPAKETranscript(g *spakeGroup) *spakeTranscript {
	return &spakeTranscript{g: g, sum: make([]byte, g.hash().Size())}
}

func (t *spakeTranscript) update(parts ...[]byte) {
	h := t.g.hash()
	h.Write(t.sum)
	for _, p := range parts {
		h.Write(p)
	}
	t.sum = h.Sum(nil)
}

// spakeKey derives K'[n] (RFC 9588 §7) from the initial reply key, the PRF+
// output behind w, the shared element K, the final transcript hash and the
// encoded KDC-REQ-BODY of the request.
func spakeKey(g *spakeGroup, initial types.EncryptionKey, prf, k, transcript, body []byte, n uint32) (types.EncryptionKey, error) {
	seedLen, err := krbKeyLen(initial.KeyType)
	if err != nil {
		return types.EncryptionKey{}, err
	}
	var seed []byte
	for block := byte(1); len(seed) < seedLen; block++ {
		h := g.hash()
		h.Write([]byte("SPAKEkey"))
		binary.Write(h, binary.BigEndian, g.id)
		binary.Write(h, binary.BigEndian, initial.KeyType)
		h.Write(prf)
		h.Write(k)
		h.Write(transcript)
		h.Write(body)
		binary.Write(h, binary.BigEndian, n)
		h.Write([]byte{block})
		seed = h.Sum(seed)
	}
	// random-to-key is the identity for the enctypes krbKeyLen supports.
	inter := types.EncryptionKey{KeyType: initial.KeyType, KeyValue: seed[:seedLen]}
	return krbCF2(initial, inter, "SPAKE", "keyderiv")
}

// ---- messages (RFC 9588 Appendix A) ----

type spakeFactor struct {
	Type int32  `asn1:"explicit,tag:0"`
	Data []byte `asn1:"explicit,optional,tag:1"`
}

type spakeChallenge struct {
	Group   int32         `asn1:"explicit,tag:0"`
	Pubkey  []byte        `asn1:"explicit,tag:1"`
	Factors []spakeFactor `asn1:"explicit,tag:2"`
}

type spakeSupport struct {
	Groups []int32 `asn1:"explicit,tag:0"`
}

type spakeResponse struct {
	Pubkey []byte              `asn1:"explicit,tag:0"`
	Factor types.EncryptedData `asn1:"explicit,tag:1"`
}

// spakeChoice wraps a PA-SPAKE alternative in its context tag.
func spakeChoice(tag int, v any) ([]byte, error) {
	inner, err := asn1.Marshal(v)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: inner})
}

// parsePASPAKE reads a PA-SPAKE value: the chosen alternative and its
// encoding inside the tag.
func parsePASPAKE(b []byte) (tag int, inner []byte, err error) {
	var rv asn1.RawValue
	rest, err := asn1.Unmarshal(b, &rv)
	if err != nil {
		return 0, nil, err
	}
	if len(rest) > 0 || rv.Class != asn1.ClassContextSpecific {
		return 0, nil, errors.New("not a PA-SPAKE")
	}
	return rv.Tag, rv.Bytes, nil
}
