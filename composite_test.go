package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type compositeVector struct {
	MLDSASeed string `json:"mldsa_seed"`
	ECDSAD    string `json:"ecdsa_d"`
	EdDSASeed string `json:"eddsa_seed"`
	JWK       M      `json:"jwk"`
	JWS       string `json:"jws"`
	TBS       string `json:"raw_to_be_signed"`
	Rep       string `json:"raw_message_representative"`
	Sig       string `json:"raw_composite_signature"`
	PublicKey string `json:"raw_composite_public_key"`
}

// TestCompositeVectors checks the JOSE examples of
// draft-ietf-jose-pq-composite-sigs-07 (testdata/composite): keys, the
// message representative, and the signatures, then that changing either
// component breaks the signature.
func TestCompositeVectors(t *testing.T) {
	files, _ := filepath.Glob("testdata/composite/*.jose.json")
	seen := map[string]bool{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var v compositeVector
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		alg := str(v.JWK["alg"])
		seen[alg] = true
		t.Run(alg, func(t *testing.T) {
			a := compositeAlgs[alg]
			if a == nil {
				t.Fatalf("unknown alg %s", alg)
			}
			// The private JWK is the seed and the classical key, in the
			// draft's encodings, and gives the published public key.
			jwkb, _ := json.Marshal(v.JWK)
			k, err := loadPrivateKey(string(jwkb))
			if err != nil {
				t.Fatal(err)
			}
			priv := k.(*compositePrivateKey)
			if !bytes.Equal(priv.pub.Bytes(), unhex(t, v.PublicKey)) {
				t.Error("public key differs from raw_composite_public_key")
			}
			if !bytes.Equal(priv.Bytes()[:32], unhex(t, v.MLDSASeed)) {
				t.Error("ML-DSA seed differs")
			}
			if v.ECDSAD != "" {
				d, _ := priv.ec.Bytes()
				if !bytes.Equal(d, unhex(t, v.ECDSAD)) {
					t.Error("ECDSA d differs")
				}
			} else if !bytes.Equal(priv.ed.Seed(), unhex(t, v.EdDSASeed)) {
				t.Error("Ed25519 seed differs")
			}
			if pb, _ := b64urlDecode(str(v.JWK["pub"])); !bytes.Equal(pb, unhex(t, v.PublicKey)) {
				t.Error("JWK pub differs from raw_composite_public_key")
			}

			parts := strings.Split(v.JWS, ".")
			tbs := unhex(t, v.TBS)
			if string(tbs) != parts[0]+"."+parts[1] {
				t.Error("raw_to_be_signed is not the JWS signing input")
			}
			if !bytes.Equal(a.representative(tbs), unhex(t, v.Rep)) {
				t.Error("message representative differs")
			}
			sig := unhex(t, v.Sig)
			if s, _ := b64urlDecode(parts[2]); !bytes.Equal(s, sig) {
				t.Error("JWS signature differs from raw_composite_signature")
			}
			if err := priv.pub.verify(tbs, sig); err != nil {
				t.Fatal(err)
			}
			pubJWK, _ := json.Marshal(M{"kty": "AKP", "alg": alg, "pub": v.JWK["pub"], "kid": v.JWK["kid"]})
			res := run(t, "jwt.verify", M{"token": v.JWS, "jwks": string(pubJWK)}, nil)
			wantStatus(t, res, "signature", "pass")

			// Each component is checked: a change to either fails.
			n := a.ml().SignatureSize()
			for _, c := range []struct {
				at   int
				want string
			}{{10, "the ML-DSA component"}, {len(sig) - 3, map[bool]string{true: "the ECDSA component", false: "the Ed25519 component"}[a.curve != nil]}} {
				bad := bytes.Clone(sig)
				bad[c.at] ^= 1
				if err := priv.pub.verify(tbs, bad); err == nil || !strings.Contains(err.Error(), c.want) {
					t.Errorf("signature changed at %d: %v", c.at, err)
				}
			}
			// The ML-DSA part alone fails.
			if priv.pub.verify(tbs, sig[:n]) == nil {
				t.Error("ML-DSA part alone verified")
			}
			// Signing again (ML-DSA and ECDSA are randomized) verifies too.
			again, err := priv.Sign(nil, tbs, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := priv.pub.verify(tbs, again); err != nil {
				t.Fatal(err)
			}
		})
	}
	for alg := range compositeAlgs {
		if !seen[alg] {
			t.Errorf("no published example checked for %s", alg)
		}
	}
}

func TestCompositeJWT(t *testing.T) {
	for _, alg := range jwtKeygenAlgs {
		t.Run(alg, func(t *testing.T) {
			kp := run(t, "jwt.keygen", M{"alg": alg}, nil)
			pub, _ := json.Marshal(kp["public_jwk"])
			priv, _ := json.Marshal(kp["private_jwk"])
			if strings.Contains(string(pub), `"priv"`) || strings.Contains(string(pub), `"d"`) {
				t.Fatalf("public JWK has a private part: %s", pub)
			}
			want := map[bool]string{true: "hybrid", false: "classical"}[compositeAlgs[alg] != nil]
			if mldsaAlgs[alg] != nil {
				want = "post-quantum"
			}
			if kp["quantum_safety"] != want {
				t.Errorf("quantum_safety %v, want %s", kp["quantum_safety"], want)
			}
			tok := run(t, "jwt.sign", M{"claims": map[string]any{"sub": "alice"}, "key": string(priv)}, nil)
			if tok["header"].(M)["alg"] != alg {
				t.Fatalf("header %v", tok["header"])
			}
			v := run(t, "jwt.verify", M{"token": tok["token"], "jwks": string(pub)}, nil)
			noFailures(t, v)
			wantStatus(t, v, "signature", "pass")
		})
	}

	t.Run("mismatches", func(t *testing.T) {
		kp := run(t, "jwt.keygen", M{"alg": "ML-DSA-65-ES256"}, nil)
		priv := kp["private_jwk"].(M)
		pb, _ := json.Marshal(priv)
		// Another composite alg's name on this key: its P-256 part does not
		// parse as the P-384 key ML-DSA-65-ES384 needs.
		other := M{}
		for k, v := range priv {
			other[k] = v
		}
		other["alg"] = "ML-DSA-65-ES384"
		ob, _ := json.Marshal(other)
		if _, err := runOpErr("jwt.sign", M{"claims": map[string]any{"sub": "a"}, "key": string(ob)}); err == nil {
			t.Error("a P-256 composite key signed as ML-DSA-65-ES384")
		}
		tok := str(run(t, "jwt.sign", M{"claims": map[string]any{"sub": "a"}, "key": string(pb)}, nil)["token"])
		// The ML-DSA part alone, as an ML-DSA-65 key, does not verify it.
		pubRaw, _ := b64urlDecode(str(priv["pub"]))
		ml, _ := json.Marshal(M{"kty": "AKP", "alg": "ML-DSA-65", "pub": b64url(pubRaw[:1952])})
		wantStatus(t, run(t, "jwt.verify", M{"token": tok, "jwks": string(ml)}, nil), "signature", "fail")
		// A private JWK whose pub belongs to another key is refused.
		mismatched := run(t, "jwt.keygen", M{"alg": "ML-DSA-65-ES256"}, nil)["private_jwk"].(M)
		mismatched["pub"] = priv["pub"]
		mb, _ := json.Marshal(mismatched)
		if _, err := runOpErr("jwt.sign", M{"claims": map[string]any{"sub": "a"}, "key": string(mb)}); err == nil || !strings.Contains(err.Error(), "does not belong") {
			t.Errorf("mismatched pub/priv: %v", err)
		}
	})

	t.Run("ECPrivateKey with the public key", func(t *testing.T) {
		k, err := generateComposite("ML-DSA-44-ES256")
		if err != nil {
			t.Fatal(err)
		}
		b := k.Bytes()
		// RFC 5915 allows publicKey [1]; the draft does not.
		withPub := append(bytes.Clone(b[:32]), 0x30, 0x77)
		withPub = append(withPub, b[34:]...)
		if _, err := parseCompositePrivate("ML-DSA-44-ES256", withPub); err == nil {
			t.Error("accepted another ECPrivateKey form")
		}
		if _, err := parseCompositePrivate("ML-DSA-44-ES256", b); err != nil {
			t.Error(err)
		}
	})

	t.Run("no at_hash defined", func(t *testing.T) {
		for alg := range compositeAlgs {
			if h, ok := tokenHash(alg, "x"); ok {
				t.Errorf("%s: token hash %s", alg, h)
			}
		}
		if _, ok := tokenHash("ML-DSA-65", "x"); !ok {
			t.Error("ML-DSA-65 lost its token hash")
		}
	})
}
