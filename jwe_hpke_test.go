package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type hpkeVector struct {
	Alg       string
	JWK       M
	Compact   string
	Flattened M
}

func loadHPKEVectors(t *testing.T, file string) []hpkeVector {
	t.Helper()
	b, err := os.ReadFile("testdata/hpke/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var vs []hpkeVector
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatal(err)
	}
	return vs
}

func runOpErr(name string, args M) (M, error) {
	return runOp(context.Background(), findOp(name), args, false, nil)
}

// TestJWEHPKEVectors decrypts the examples published with
// draft-ietf-jose-hpke-encrypt and draft-ietf-jose-hpke-pq-pqt, in the
// compact and the flattened JSON serialization (the latter with JWE AAD).
func TestJWEHPKEVectors(t *testing.T) {
	const fellowship = "The Fellowship of the Ring"
	seen := map[string]bool{}
	for _, file := range []string{"jose-vectors.json", "pq-vectors.json"} {
		for _, v := range loadHPKEVectors(t, file) {
			key, _ := json.Marshal(v.JWK)
			flat, _ := json.Marshal(v.Flattened)
			t.Run(v.Alg, func(t *testing.T) {
				// X448 (HPKE-5, HPKE-6) is not in Go; HPKE-4-KE is in the
				// vectors file but not registered by the draft.
				if strings.HasPrefix(v.Alg, "HPKE-5") || strings.HasPrefix(v.Alg, "HPKE-6") || v.Alg == "HPKE-4-KE" {
					wantStatus(t, run(t, "jwe.decrypt", M{"token": v.Compact, "key": string(key)}, nil), "key management algorithm", "fail")
					return
				}
				seen[v.Alg] = true
				for form, tok := range map[string]string{"compact": v.Compact, "flattened": string(flat)} {
					res := run(t, "jwe.decrypt", M{"token": tok, "key": string(key)}, nil)
					noFailures(t, res)
					text, _ := res["payload_text"].(string)
					if !strings.HasPrefix(text, "You can trust us to stick with you") || !strings.HasSuffix(text, "We are your friends, Frodo.") {
						t.Errorf("%s: plaintext %q", form, text)
					}
					pq := checkOf(res, "post-quantum key encapsulation")
					if want := map[bool]string{true: "pass", false: "info"}[file == "pq-vectors.json"]; pq == nil || pq.Status != want {
						t.Errorf("%s: post-quantum check %+v, want %s", form, pq, want)
					}
				}
				if aad, _ := b64urlDecode(str(v.Flattened["aad"])); string(aad) != fellowship {
					t.Errorf("vector aad %q", aad)
				}
				// The JWE AAD is authenticated: dropping it must fail.
				noAAD := M{}
				for k, x := range v.Flattened {
					if k != "aad" {
						noAAD[k] = x
					}
				}
				b, _ := json.Marshal(noAAD)
				wantStatus(t, run(t, "jwe.decrypt", M{"token": string(b), "key": string(key)}, nil), "decrypted and authenticated", "fail")
			})
		}
	}
	for _, alg := range hpkeAlgs() {
		if !seen[alg] {
			t.Errorf("no published vector checked for %s", alg)
		}
	}
}

func TestJWEHPKERoundTrips(t *testing.T) {
	for _, alg := range hpkeAlgs() {
		t.Run(alg, func(t *testing.T) {
			kp := run(t, "jwe.keygen", M{"alg": alg, "kid": "k1"}, nil)
			pub, _ := json.Marshal(kp["public_jwk"])
			priv, _ := json.Marshal(kp["private_jwk"])
			if strings.Contains(string(pub), `"d"`) || strings.Contains(string(pub), `"priv"`) {
				t.Fatalf("public JWK has a private part: %s", pub)
			}
			enc := run(t, "jwe.encrypt", M{"alg": alg, "enc": "A256GCM", "key": string(pub), "claims": map[string]any{"sub": "alice"}, "kid": "k1"}, nil)
			tok := str(enc["token"])
			parts := strings.Split(tok, ".")
			h := enc["header"].(M)
			if strings.HasSuffix(alg, "-KE") {
				if h["enc"] != "A256GCM" || h["ek"] == nil || parts[2] == "" {
					t.Errorf("key encryption header %v", h)
				}
			} else if h["enc"] != nil || h["ek"] != nil || parts[2] != "" || parts[4] != "" {
				t.Errorf("integrated: header %v, token %s", h, tok)
			}
			dec := run(t, "jwe.decrypt", M{"token": tok, "key": string(priv)}, nil)
			noFailures(t, dec)
			if dec["payload"].(map[string]any)["sub"] != "alice" {
				t.Errorf("payload: %v", dec["payload"])
			}

			// Another key of the same suite cannot decrypt.
			other := run(t, "jwe.keygen", M{"alg": alg}, nil)
			op, _ := json.Marshal(other["private_jwk"])
			name := "decrypted and authenticated"
			if strings.HasSuffix(alg, "-KE") {
				name = "content key recovered"
			}
			wantStatus(t, run(t, "jwe.decrypt", M{"token": tok, "key": string(op)}, nil), name, "fail")

			// A changed protected header breaks authentication.
			var hdr M
			hb, _ := b64urlDecode(parts[0])
			json.Unmarshal(hb, &hdr)
			hdr["kid"] = "k2"
			hb, _ = json.Marshal(hdr)
			parts[0] = b64url(hb)
			wantStatus(t, run(t, "jwe.decrypt", M{"token": strings.Join(parts, "."), "key": string(priv)}, nil), "decrypted and authenticated", "fail")
		})
	}
}

func TestJWEHPKEMisuse(t *testing.T) {
	kp := run(t, "jwe.keygen", M{"alg": "HPKE-9"}, nil)
	pub, _ := json.Marshal(kp["public_jwk"])
	priv, _ := json.Marshal(kp["private_jwk"])
	tok := str(run(t, "jwe.encrypt", M{"alg": "HPKE-9", "key": string(pub), "payload": "hi"}, nil)["token"])
	parts := strings.Split(tok, ".")
	reheader := func(change func(M)) string {
		var h M
		hb, _ := b64urlDecode(parts[0])
		json.Unmarshal(hb, &h)
		change(h)
		hb, _ = json.Marshal(h)
		return strings.Join(append([]string{b64url(hb)}, parts[1:]...), ".")
	}
	t.Run("integrated with enc", func(t *testing.T) {
		bad := reheader(func(h M) { h["enc"] = "A256GCM" })
		wantStatus(t, run(t, "jwe.decrypt", M{"token": bad, "key": string(priv)}, nil), "integrated encryption: no enc or ek", "fail")
	})
	t.Run("integrated with an IV", func(t *testing.T) {
		bad := strings.Join([]string{parts[0], parts[1], b64url([]byte("123456789012")), parts[3], parts[4]}, ".")
		wantStatus(t, run(t, "jwe.decrypt", M{"token": bad, "key": string(priv)}, nil), "empty IV and tag", "fail")
	})
	t.Run("key encryption without ek", func(t *testing.T) {
		kp := run(t, "jwe.keygen", M{"alg": "HPKE-9-KE"}, nil)
		pub, _ := json.Marshal(kp["public_jwk"])
		priv, _ := json.Marshal(kp["private_jwk"])
		ke := str(run(t, "jwe.encrypt", M{"alg": "HPKE-9-KE", "key": string(pub), "payload": "hi"}, nil)["token"])
		p := strings.Split(ke, ".")
		var h M
		hb, _ := b64urlDecode(p[0])
		json.Unmarshal(hb, &h)
		delete(h, "ek")
		hb, _ = json.Marshal(h)
		p[0] = b64url(hb)
		wantStatus(t, run(t, "jwe.decrypt", M{"token": strings.Join(p, "."), "key": string(priv)}, nil), "ek header", "fail")
	})
	t.Run("psk_id", func(t *testing.T) {
		bad := reheader(func(h M) { h["psk_id"] = "c2VjcmV0" })
		wantStatus(t, run(t, "jwe.decrypt", M{"token": bad, "key": string(priv)}, nil), "psk_id", "fail")
	})
	t.Run("X448 and unknown suites", func(t *testing.T) {
		for _, alg := range []string{"HPKE-5", "HPKE-4-KE", "HPKE-11"} {
			if _, err := runOpErr("jwe.encrypt", M{"alg": alg, "key": string(pub), "payload": "x"}); err == nil {
				t.Errorf("%s: encrypted", alg)
			}
		}
	})
	t.Run("wrong key types", func(t *testing.T) {
		ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		// An EC key for an ML-KEM suite, an AKP key for a classical one, a
		// P-256 key for P-384 and a key meant for another alg.
		for _, tc := range []struct{ alg, key string }{
			{"HPKE-9", publicKeyPEM(&ec.PublicKey)},
			{"HPKE-0", string(pub)},
			{"HPKE-1", publicKeyPEM(&ec.PublicKey)},
			{"HPKE-12", strings.Replace(string(pub), `"HPKE-9"`, `"HPKE-12"`, 1)},
		} {
			if _, err := runOpErr("jwe.encrypt", M{"alg": tc.alg, "key": tc.key, "payload": "x"}); err == nil {
				t.Errorf("%s accepted the wrong key", tc.alg)
			}
		}
		if _, err := runOpErr("jwe.decrypt", M{"token": tok, "key": strings.Replace(string(priv), `"HPKE-9"`, `"HPKE-9-KE"`, 1)}); err == nil {
			t.Error("decrypt accepted a key for another alg")
		}
		mismatched := run(t, "jwe.keygen", M{"alg": "HPKE-9"}, nil)["private_jwk"].(M)
		mismatched["pub"] = kp["public_jwk"].(M)["pub"]
		mb, _ := json.Marshal(mismatched)
		if _, err := runOpErr("jwe.decrypt", M{"token": tok, "key": string(mb)}); err == nil || !strings.Contains(err.Error(), "does not belong") {
			t.Errorf("mismatched pub/priv: %v", err)
		}
	})
	t.Run("JSON serialization", func(t *testing.T) {
		flat := M{"protected": parts[0], "encrypted_key": parts[1], "ciphertext": parts[3]}
		b, _ := json.Marshal(flat)
		noFailures(t, run(t, "jwe.decrypt", M{"token": string(b), "key": string(priv)}, nil))
		general := M{"protected": parts[0], "ciphertext": parts[3], "recipients": []M{{"encrypted_key": parts[1]}}}
		b, _ = json.Marshal(general)
		noFailures(t, run(t, "jwe.decrypt", M{"token": string(b), "key": string(priv)}, nil))
		two := M{"protected": parts[0], "ciphertext": parts[3], "recipients": []M{{"encrypted_key": parts[1]}, {"encrypted_key": parts[1]}}}
		b, _ = json.Marshal(two)
		if _, err := runOpErr("jwe.decrypt", M{"token": string(b), "key": string(priv)}); err == nil {
			t.Error("two recipients accepted")
		}
		dup := M{"protected": parts[0], "encrypted_key": parts[1], "ciphertext": parts[3], "unprotected": M{"alg": "HPKE-9"}}
		b, _ = json.Marshal(dup)
		if _, err := runOpErr("jwe.decrypt", M{"token": string(b), "key": string(priv)}); err == nil {
			t.Error("alg in two headers accepted")
		}
	})
}
