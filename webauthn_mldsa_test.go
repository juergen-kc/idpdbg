package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestWebAuthnMLDSA registers and signs in with ML-DSA passkeys from the
// software authenticator (draft-ietf-cose-dilithium: kty AKP, alg -48 to
// -50) and checks both with webauthn.decode.
func TestWebAuthnMLDSA(t *testing.T) {
	for alg, name := range map[int]string{-48: "ML-DSA-44", -49: "ML-DSA-65", -50: "ML-DSA-87"} {
		t.Run(name, func(t *testing.T) {
			challenge := b64url([]byte("0123456789abcdef0123456789abcdef"))
			opts, _ := json.Marshal(M{"challenge": challenge, "rp": M{"id": "example.com", "name": "Example"},
				"user":             M{"id": b64url([]byte("user-1")), "name": "alice", "displayName": "Alice"},
				"pubKeyCredParams": []M{{"type": "public-key", "alg": alg}, {"type": "public-key", "alg": -7}}})
			r := run(t, "webauthn.register", M{"options": string(opts), "origin": "https://example.com", "attestation_format": "packed"}, nil)
			noFailures(t, r)
			wantStatus(t, r, "options: post-quantum algorithms", "info")
			resp := r["credential_response"].(M)
			if a := resp["response"].(M)["publicKeyAlgorithm"]; a != alg {
				t.Fatalf("picked alg %v, want %d (the server's first)", a, alg)
			}
			b, _ := json.Marshal(resp)
			d := run(t, "webauthn.decode", M{"credential": string(b)}, nil)
			noFailures(t, d)
			wantStatus(t, d, "attestation signature (packed, self)", "pass")
			key := d["authenticator_data"].(M)["credential_public_key"].(M)
			if key["alg"] != name {
				t.Errorf("credential key alg %v", key["alg"])
			}
			jwk, _ := json.Marshal(key["jwk"])
			if !strings.Contains(string(jwk), `"kty":"AKP"`) {
				t.Errorf("credential key as JWK: %s", jwk)
			}

			// Sign in; the assertion verifies with the registered key, as
			// PEM and as JWK, and not once altered.
			credID := str(resp["id"])
			req, _ := json.Marshal(M{"challenge": challenge, "rpId": "example.com", "allowCredentials": []M{{"type": "public-key", "id": credID}}})
			l := run(t, "webauthn.login", M{"options": string(req), "origin": "https://example.com", "credential": r["credential"]}, nil)
			noFailures(t, l)
			ab, _ := json.Marshal(l["credential_response"])
			for _, pub := range []string{str(key["pem"]), string(jwk)} {
				v := run(t, "webauthn.decode", M{"credential": string(ab), "public_key": pub}, nil)
				noFailures(t, v)
				wantStatus(t, v, "assertion signature", "pass")
			}
			var bad M
			json.Unmarshal(ab, &bad)
			sig, _ := b64urlDecode(str(bad["response"].(map[string]any)["signature"]))
			sig[10] ^= 1
			bad["response"].(map[string]any)["signature"] = b64url(sig)
			bb, _ := json.Marshal(bad)
			wantStatus(t, run(t, "webauthn.decode", M{"credential": string(bb), "public_key": str(key["pem"])}, nil), "assertion signature", "fail")
		})
	}
	t.Run("no ML-DSA in formats real authenticators lack", func(t *testing.T) {
		opts := `{"challenge":"` + b64url(make([]byte, 32)) + `","rp":{"id":"example.com"},"user":{"id":"dQ","name":"u"},"pubKeyCredParams":[{"type":"public-key","alg":-49}]}`
		for _, f := range []string{"fido-u2f", "tpm", "android-key", "apple"} {
			if _, err := tryOp(t, "webauthn.register", M{"options": opts, "origin": "https://example.com", "attestation_format": f}); err == nil {
				t.Errorf("%s with ML-DSA accepted", f)
			}
		}
	})
}
