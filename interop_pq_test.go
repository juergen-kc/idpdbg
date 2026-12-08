//go:build interop

// Post-quantum interop tests against a Keycloak with ML-DSA keys. Locally:
//
//	scripts/keycloak-pq.sh
//	IDPDBG_KEYCLOAK_PQ_URL=http://localhost:8180 go test -tags interop -run PQKeycloak -v .
//
// The realm is testdata/keycloak-pq/idpdbg-pq-realm.json: ML-DSA-65 and
// ML-DSA-87 signing keys next to an RSA key, a client whose tokens are
// RS256, and clients whose tokens are ML-DSA-65 or ML-DSA-87. Keycloak's
// main branch publishes the keys but cannot sign with them yet; the
// ML-DSA token tests skip until the Keycloak under test can.
package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestPQKeycloak(t *testing.T) {
	base := strings.TrimRight(os.Getenv("IDPDBG_KEYCLOAK_PQ_URL"), "/")
	if base == "" {
		t.Skip("IDPDBG_KEYCLOAK_PQ_URL is not set (scripts/keycloak-pq.sh starts one)")
	}
	issuer := base + "/realms/idpdbg-pq"
	client := func(id string, extra M) M {
		a := M{"issuer": issuer, "client_id": id, "client_secret": kcSecret}
		for k, v := range extra {
			a[k] = v
		}
		return a
	}
	tokenAlg := func(t *testing.T, tok string) string {
		t.Helper()
		p, err := parseJWT(tok)
		if err != nil {
			t.Fatalf("not a JWT: %v", err)
		}
		return str(p.Header["alg"])
	}

	t.Run("JWKS with ML-DSA keys", func(t *testing.T) {
		res := kcRun(t, "jwks.fetch", M{"issuer": issuer}, nil)
		kcClean(t, res)
		algs := map[string]string{}
		b, _ := json.Marshal(res["keys"])
		var keys []M
		json.Unmarshal(b, &keys)
		for _, k := range keys {
			algs[str(k["alg"])] = str(k["kty"])
		}
		if algs["ML-DSA-65"] != "AKP" || algs["ML-DSA-87"] != "AKP" || algs["RS256"] != "RSA" {
			t.Errorf("keys: %v", algs)
		}
	})

	t.Run("RS256 tokens verified among ML-DSA keys", func(t *testing.T) {
		res := kcRun(t, "oidc.password", client("idpdbg-pq", M{"username": kcUser, "password": kcPass, "scope": "openid"}), nil)
		kcClean(t, res)
		kcWant(t, res, "id_token: signature", "pass")
		if alg := tokenAlg(t, str(find(res, "response", "id_token"))); alg != "RS256" {
			t.Errorf("id_token alg %s", alg)
		}
	})

	t.Run("pqc assess", func(t *testing.T) {
		res := kcRun(t, "pqc.assess", M{"issuer": issuer}, nil)
		kcWant(t, res, "JWKS AKP keys", "info")
		// Published keys count as post-quantum only once the metadata says
		// the server signs with them.
		c := checkOf(res, "JWKS signing keys")
		if c == nil {
			t.Fatal("no JWKS signing keys check")
		}
		meta := kcRun(t, "oidc.discover", M{"issuer": issuer}, nil)
		advertised := strings.Contains(strings.Join(strList(find(meta, "metadata", "id_token_signing_alg_values_supported")), " "), "ML-DSA")
		if want := map[bool]string{true: "pass", false: "info"}[advertised]; c.Status != want {
			t.Errorf("JWKS signing keys: %s (%s), want %s with ML-DSA advertised=%v", c.Status, c.Detail, want, advertised)
		}
	})

	// mldsa runs a grant for an ML-DSA client and skips when this Keycloak
	// cannot sign with ML-DSA (an internal error at the token endpoint).
	mldsa := func(t *testing.T, name string, args M) M {
		t.Helper()
		res := kcRun(t, name, args, nil)
		if c := checkOf(res, "token response"); c != nil && c.Status == "fail" && strings.Contains(c.Detail, "HTTP 500") {
			t.Skip("this Keycloak publishes ML-DSA keys but cannot sign with them yet (keycloak/keycloak#50358)")
		}
		return res
	}

	t.Run("ML-DSA-65 ID token", func(t *testing.T) {
		res := mldsa(t, "oidc.password", client("idpdbg-pq-mldsa", M{"username": kcUser, "password": kcPass, "scope": "openid"}))
		kcClean(t, res)
		kcWant(t, res, "id_token: signature", "pass")
		if alg := tokenAlg(t, str(find(res, "response", "id_token"))); alg != "ML-DSA-65" {
			t.Errorf("id_token alg %s", alg)
		}
		access := str(find(res, "response", "access_token"))
		if alg := tokenAlg(t, access); alg != "ML-DSA-65" {
			t.Errorf("access token alg %s", alg)
		}
		v := kcRun(t, "jwt.verify", M{"token": access, "jwks_uri": issuer + "/protocol/openid-connect/certs"}, nil)
		kcClean(t, v)
	})

	t.Run("ML-DSA-87 access token", func(t *testing.T) {
		res := mldsa(t, "oidc.client_credentials", client("idpdbg-pq-87", nil))
		kcClean(t, res)
		access := str(find(res, "response", "access_token"))
		if alg := tokenAlg(t, access); alg != "ML-DSA-87" {
			t.Errorf("access token alg %s", alg)
		}
		kcClean(t, kcRun(t, "jwt.verify", M{"token": access, "jwks_uri": issuer + "/protocol/openid-connect/certs"}, nil))
	})
}
