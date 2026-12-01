package main

import (
	"bytes"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

func TestSPAKEVectors(t *testing.T) {
	h := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	for _, v := range spakeVectors {
		t.Run(v.name, func(t *testing.T) {
			g := spakeGroupByName(v.group)
			key := types.EncryptionKey{KeyType: v.etype, KeyValue: h(v.key)}
			prf, w, err := spakeW(g, key)
			if err != nil || !bytes.Equal(prf, h(v.prf)) {
				t.Fatalf("PRF+: %x %v", prf, err)
			}
			scalar := func(s string) *big.Int { // the group's own byte order
				b := h(s)
				if g.ec == nil {
					for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
						b[i], b[j] = b[j], b[i]
					}
				}
				return new(big.Int).SetBytes(b)
			}
			if w.Cmp(scalar(v.w)) != 0 {
				t.Fatalf("w: %x", w)
			}
			x, y := scalar(v.x), scalar(v.y)
			T, err := spakePublic(g, x, w, g.m)
			if err != nil || !bytes.Equal(g.encode(T), h(v.t)) {
				t.Fatalf("T: %x %v", g.encode(T), err)
			}
			S, err := spakePublic(g, y, w, g.n)
			if err != nil || !bytes.Equal(g.encode(S), h(v.s)) {
				t.Fatalf("S: %x %v", g.encode(S), err)
			}
			// Both sides reach K, the client from the KDC's T as it would decode it.
			Td, err := g.decode(h(v.t))
			if err != nil {
				t.Fatal(err)
			}
			kc, _ := spakeShared(g, y, w, Td, g.m)
			kk, _ := spakeShared(g, x, w, S, g.n)
			if !bytes.Equal(g.encode(kc), h(v.k)) || !bytes.Equal(g.encode(kk), h(v.k)) {
				t.Fatalf("K: client %x KDC %x", g.encode(kc), g.encode(kk))
			}
			sup, _ := spakeChoice(0, spakeSupport{Groups: []int32{g.id}})
			if !bytes.Equal(sup, h(v.support)) {
				t.Fatalf("support: %x", sup)
			}
			ch, _ := spakeChoice(1, spakeChallenge{Group: g.id, Pubkey: h(v.t), Factors: []spakeFactor{{Type: spakeSFNone}}})
			if !bytes.Equal(ch, h(v.challenge)) {
				t.Fatalf("challenge: %x", ch)
			}
			tr := newSPAKETranscript(g)
			tr.update(sup, ch)
			tr.update(h(v.s))
			if !bytes.Equal(tr.sum, h(v.transcript)) {
				t.Fatalf("transcript: %x", tr.sum)
			}
			for n, want := range []string{v.k0, v.k1, v.k2, v.k3} {
				k, err := spakeKey(g, key, prf, h(v.k), tr.sum, h(v.body), uint32(n))
				if err != nil || !bytes.Equal(k.KeyValue, h(want)) {
					t.Errorf("K'[%d]: %x %v", n, k.KeyValue, err)
				}
			}
		})
	}
}

// mockSPAKE is the KDC side of SPAKE for the mock KDC: one exchange at a
// time, with switches for the KDC behaviours idpdbg must notice.
type mockSPAKE struct {
	groups       []int32 // the KDC's groups, preferred first
	optimistic   int32   // send this group's challenge in PREAUTH_REQUIRED
	badPubkey    bool    // a public key that is not a group element
	noStrengthen bool    // encrypt the AS-REP in the long-term key
	g            *spakeGroup
	x            *big.Int
	tr           *spakeTranscript
	chDER        []byte
}

// kdcReqBody returns the encoded KDC-REQ-BODY of an AS-REQ, as received.
func kdcReqBody(b []byte) []byte {
	var app, seq asn1.RawValue
	if _, err := asn1.Unmarshal(b, &app); err != nil {
		return nil
	}
	if _, err := asn1.Unmarshal(app.Bytes, &seq); err != nil {
		return nil
	}
	rest := seq.Bytes
	for len(rest) > 0 {
		var f asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &f); err != nil {
			return nil
		}
		if f.Tag == 4 {
			return f.Bytes
		}
	}
	return nil
}

func (k *mockKDC) spakeChallenge(g *spakeGroup, key types.EncryptionKey) []byte {
	s := k.spake
	s.g = g
	_, w, _ := spakeW(g, key)
	s.x, _ = spakeSecret(g)
	T, _ := spakePublic(g, s.x, w, g.m)
	pub := g.encode(T)
	if s.badPubkey {
		pub = bytes.Repeat([]byte{0xff}, len(pub))
	}
	s.chDER, _ = spakeChoice(1, spakeChallenge{Group: g.id, Pubkey: pub, Factors: []spakeFactor{{Type: spakeSFNone}}})
	return s.chDER
}

// spakeAS answers an AS-REQ with SPAKE; a nil reply means the client
// proved its key and key is the reply key.
func (k *mockKDC) spakeAS(req messages.ASReq, raw []byte, long types.EncryptionKey, etypeInfo types.PAData, tgs types.PrincipalName) ([]byte, types.EncryptionKey) {
	s := k.spake
	var pa *types.PAData
	for i := range req.PAData {
		if req.PAData[i].PADataType == paSPAKE {
			pa = &req.PAData[i]
		}
	}
	errWith := func(code int32, pas ...types.PAData) []byte {
		ed, _ := asn1.Marshal(types.PADataSequence(append([]types.PAData{etypeInfo}, pas...)))
		return k.krbErr(tgs, code, ed)
	}
	if pa == nil {
		v := []byte{}
		if s.optimistic != 0 {
			g := spakeGroupByID(s.optimistic)
			v = k.spakeChallenge(g, long)
			s.tr = newSPAKETranscript(g)
			s.tr.update(v)
		}
		return errWith(errorcode.KDC_ERR_PREAUTH_REQUIRED, types.PAData{PADataType: paSPAKE, PADataValue: v}), long
	}
	tag, inner, err := parsePASPAKE(pa.PADataValue)
	if err != nil {
		return k.krbErr(tgs, errorcode.KDC_ERR_PREAUTH_FAILED, nil), long
	}
	switch tag {
	case 0:
		var sup spakeSupport
		asn1.Unmarshal(inner, &sup)
		for _, want := range s.groups {
			for _, id := range sup.Groups {
				if id == want {
					ch := k.spakeChallenge(spakeGroupByID(id), long)
					s.tr = newSPAKETranscript(s.g)
					s.tr.update(pa.PADataValue, ch)
					return errWith(krbMorePreauth, types.PAData{PADataType: paSPAKE, PADataValue: ch}), long
				}
			}
		}
		return k.krbErr(tgs, errorcode.KDC_ERR_PREAUTH_FAILED, nil), long
	case 2:
		var resp spakeResponse
		if _, err := asn1.Unmarshal(inner, &resp); err != nil || s.g == nil {
			return k.krbErr(tgs, errorcode.KDC_ERR_PREAUTH_FAILED, nil), long
		}
		g := s.g
		prf, w, _ := spakeW(g, long)
		S, err := g.decode(resp.Pubkey)
		if err != nil {
			return k.krbErr(tgs, errorcode.KDC_ERR_PREAUTH_FAILED, nil), long
		}
		K, _ := spakeShared(g, s.x, w, S, g.n)
		s.tr.update(resp.Pubkey)
		body := kdcReqBody(raw)
		k1, _ := spakeKey(g, long, prf, g.encode(K), s.tr.sum, body, 1)
		plain, err := crypto.DecryptEncPart(resp.Factor, k1, usageSPAKE)
		var fc spakeFactor
		if err != nil || func() error { _, e := asn1.Unmarshal(plain, &fc); return e }() != nil || fc.Type != spakeSFNone {
			return k.krbErr(tgs, errorcode.KDC_ERR_PREAUTH_FAILED, nil), long
		}
		if s.noStrengthen {
			return nil, long
		}
		k0, _ := spakeKey(g, long, prf, g.encode(K), s.tr.sum, body, 0)
		return nil, k0
	}
	return k.krbErr(tgs, errorcode.KDC_ERR_PREAUTH_FAILED, nil), long
}

func TestSPAKEExchange(t *testing.T) {
	kdc := newMockKDC(t, "SPAKE.TEST")
	kdc.users["alice"] = "s3cret"
	kdc.spake = &mockSPAKE{groups: []int32{1, 2, 3, 4}}
	args := func(extra M) M {
		m := M{"principal": "alice@SPAKE.TEST", "kdc": kdc.addr, "password": "s3cret"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	for _, g := range []string{"edwards25519", "P-256", "P-384", "P-521"} {
		res := run(t, "krb.spake", args(M{"groups": g}), nil)
		noFailures(t, res)
		wantStatus(t, res, "AS-REP decrypts with the SPAKE reply key K'[0] (reply key strengthened)", "pass")
		if res["spake"].(M)["group"] != g {
			t.Errorf("group %v", res["spake"])
		}
	}
	// The KDC prefers P-256 over the client's first choice.
	kdc.spake.groups = []int32{2, 1}
	if res := run(t, "krb.spake", args(nil), nil); res["spake"].(M)["group"] != "P-256" {
		t.Errorf("KDC's choice: %v", res["spake"])
	}
	kdc.spake.groups = []int32{1, 2, 3, 4}

	// An optimistic challenge in a group the client offers is answered
	// directly; one in another group falls back to the support message.
	kdc.spake.optimistic = 1
	res := run(t, "krb.spake", args(nil), nil)
	noFailures(t, res)
	if res["spake"].(M)["optimistic"] != true {
		t.Errorf("optimistic challenge not used: %v", res["spake"])
	}
	kdc.spake.optimistic = 4
	res = run(t, "krb.spake", args(M{"groups": "P-256"}), nil)
	noFailures(t, res)
	if res["spake"].(M)["optimistic"] != nil || res["spake"].(M)["group"] != "P-256" {
		t.Errorf("declined optimistic challenge: %v", res["spake"])
	}
	kdc.spake.optimistic = 0

	wantStatus(t, run(t, "krb.spake", args(M{"password": "wrong"}), nil), "SPAKE response accepted (TGT issued)", "fail")
	wantStatus(t, run(t, "krb.spake", args(M{"groups": "P-384", "kdc": kdc.addr}), nil), "KDC chose one of the offered groups", "pass")
	kdc.spake.groups = []int32{1}
	wantStatus(t, run(t, "krb.spake", args(M{"groups": "P-256"}), nil), "KDC challenges the client (MORE_PREAUTH_DATA_REQUIRED with a SPAKE challenge)", "fail")
	kdc.spake.groups = []int32{1, 2, 3, 4}

	kdc.spake.badPubkey = true
	wantStatus(t, run(t, "krb.spake", args(nil), nil), "KDC public key T is a valid group element", "fail")
	kdc.spake.badPubkey = false
	kdc.spake.noStrengthen = true
	res = run(t, "krb.spake", args(nil), nil)
	wantStatus(t, res, "AS-REP decrypts with the SPAKE reply key K'[0] (reply key strengthened)", "fail")
	wantStatus(t, res, "reply key", "fail")
	kdc.spake.noStrengthen = false

	// A KDC without SPAKE says so.
	plain := newMockKDC(t, "PLAIN.TEST")
	plain.users["alice"] = "s3cret"
	wantStatus(t, run(t, "krb.spake", M{"principal": "alice@PLAIN.TEST", "kdc": plain.addr, "password": "s3cret"}, nil), "KDC offers SPAKE (PA-SPAKE in the method data)", "fail")
	if _, err := tryOp(t, "krb.spake", args(M{"groups": "curve448"})); err == nil {
		t.Error("an unknown group was accepted")
	}
}
