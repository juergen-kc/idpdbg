package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// pqcIdP is an OpenID provider over TLS whose discovery document and JWKS
// say what the test wants, served with the given key exchange groups and
// certificate (nil: httptest's RSA one).
func pqcIdP(t *testing.T, groups []tls.CurveID, cert *tls.Certificate, meta M, keys []M) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			m := M{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize", "token_endpoint": srv.URL + "/token", "jwks_uri": srv.URL + "/jwks"}
			for k, v := range meta {
				m[k] = v
			}
			json.NewEncoder(w).Encode(m)
		case "/jwks":
			json.NewEncoder(w).Encode(M{"keys": keys})
		default:
			http.NotFound(w, r)
		}
	}))
	srv.TLS = &tls.Config{CurvePreferences: groups}
	if cert != nil {
		srv.TLS.Certificates = []tls.Certificate{*cert}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func pqcRSAJWK(t *testing.T, use string) M {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	j, _ := publicJWK(&k.PublicKey)
	j["kid"], j["use"] = "rsa-"+use, use
	return j
}

func TestPQCAssess(t *testing.T) {
	mk, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	pqJWK, _ := publicJWK(mk.Public())
	pqJWK["kid"], pqJWK["use"] = "pq-1", "sig"

	t.Run("ML-DSA keys published but not used", func(t *testing.T) {
		// As in a Keycloak nightly: ML-DSA keys in the JWKS, while the
		// metadata lists only classical algorithms for what it signs.
		srv := pqcIdP(t, nil, nil, M{"id_token_signing_alg_values_supported": []string{"RS256"}, "token_endpoint_auth_signing_alg_values_supported": []string{"RS256", "ML-DSA-65"}},
			[]M{pqcRSAJWK(t, "sig"), pqJWK})
		res := run(t, "pqc.assess", M{"issuer": srv.URL, "insecure": true}, nil)
		wantStatus(t, res, "JWKS signing keys", "info")
		if c := checkOf(res, "JWKS signing keys"); !strings.Contains(c.Detail, "still signed classically") || !strings.Contains(c.Detail, "ML-DSA-65") {
			t.Errorf("detail: %s", c.Detail)
		}
		if v := str(res["summary"].(M)["verdict"]); !strings.HasPrefix(v, "partly ready") {
			t.Errorf("verdict: %s", v)
		}
	})

	t.Run("hybrid key exchange, ML-DSA offered next to RS256", func(t *testing.T) {
		srv := pqcIdP(t, nil, nil, M{"id_token_signing_alg_values_supported": []string{"RS256", "ML-DSA-65"}},
			[]M{pqcRSAJWK(t, "sig"), pqJWK})
		res := run(t, "pqc.assess", M{"issuer": srv.URL, "insecure": true, "cbom": true}, nil)
		noFailures(t, res)
		wantStatus(t, res, "TLS "+strings.TrimPrefix(srv.URL, "https://")+": key exchange", "pass")
		wantStatus(t, res, "id_token_signing_alg_values_supported", "pass")
		wantStatus(t, res, "JWKS signing keys", "pass")
		wantStatus(t, res, "TLS certificates", "info") // httptest's RSA certificate
		wantStatus(t, res, "PQC readiness", "info")
		if v := str(res["summary"].(M)["verdict"]); !strings.HasPrefix(v, "partly ready") {
			t.Errorf("verdict: %s", v)
		}
		// Every endpoint is on the one origin: one handshake set.
		if n := len(res["tls"].([]M)); n != 1 {
			t.Errorf("%d TLS entries, want 1: %v", n, res["tls"])
		}

		bom := res["cbom"].(M)
		if bom["bomFormat"] != "CycloneDX" || bom["specVersion"] != "1.7" || !strings.HasPrefix(str(bom["serialNumber"]), "urn:uuid:") {
			t.Fatalf("CBOM header: %v", bom)
		}
		var mlDSA, rs256, tlsProto M
		for _, comp := range bom["components"].([]M) {
			if comp["type"] != "cryptographic-asset" {
				t.Errorf("component type %v", comp["type"])
			}
			cp := comp["cryptoProperties"].(M)
			switch {
			case comp["name"] == "ML-DSA-65" && cp["assetType"] == "algorithm":
				mlDSA = cp["algorithmProperties"].(M)
			case comp["name"] == "RS256":
				rs256 = cp["algorithmProperties"].(M)
			case cp["assetType"] == "protocol":
				tlsProto = cp["protocolProperties"].(M)
			}
		}
		if mlDSA == nil || mlDSA["primitive"] != "signature" || mlDSA["nistQuantumSecurityLevel"] != 3 || mlDSA["parameterSetIdentifier"] != "65" {
			t.Errorf("ML-DSA-65 asset: %v", mlDSA)
		}
		if rs256 == nil || rs256["nistQuantumSecurityLevel"] != 0 {
			t.Errorf("RS256 asset: %v", rs256)
		}
		if tlsProto == nil || tlsProto["type"] != "tls" || tlsProto["version"] != "1.3" {
			t.Errorf("TLS asset: %v", tlsProto)
		}
		// The CBOM is valid JSON as a whole.
		if _, err := json.Marshal(bom); err != nil {
			t.Error(err)
		}
	})

	t.Run("classical only, with RSA encryption: exposed now", func(t *testing.T) {
		srv := pqcIdP(t, []tls.CurveID{tls.X25519}, nil, M{"id_token_signing_alg_values_supported": []string{"RS256", "ES256"},
			"id_token_encryption_alg_values_supported": []string{"RSA-OAEP-256", "ECDH-ES+A256KW"}}, []M{pqcRSAJWK(t, "sig"), pqcRSAJWK(t, "enc")})
		res := run(t, "pqc.assess", M{"issuer": srv.URL, "insecure": true}, nil)
		host := strings.TrimPrefix(srv.URL, "https://")
		wantStatus(t, res, "TLS "+host+": key exchange", "warn")
		if c := checkOf(res, "TLS "+host+": key exchange"); !strings.Contains(c.Detail, "no ML-KEM group") {
			t.Errorf("key exchange: %s", c.Detail)
		}
		wantStatus(t, res, "id_token_signing_alg_values_supported", "info")
		wantStatus(t, res, "id_token_encryption_alg_values_supported", "warn")
		wantStatus(t, res, "JWKS encryption keys", "warn")
		wantStatus(t, res, "PQC readiness", "warn")
		if res["tls"].([]M)[0]["post_quantum_key_exchange_supported"] != false {
			t.Errorf("tls: %v", res["tls"])
		}
	})

	t.Run("supports ML-KEM but prefers a classical group", func(t *testing.T) {
		// A server that picks X25519 whenever the client offers it.
		srv := pqcIdP(t, nil, nil, nil, []M{pqcRSAJWK(t, "sig")})
		base := srv.TLS.Clone()
		srv.TLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			cfg := base.Clone()
			if slices.Contains(hello.SupportedCurves, tls.X25519) {
				cfg.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			return cfg, nil
		}
		res := run(t, "pqc.assess", M{"issuer": srv.URL, "insecure": true}, nil)
		c := checkOf(res, ": key exchange")
		if c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "though it supports X25519MLKEM768") {
			t.Errorf("key exchange: %+v", c)
		}
	})

	t.Run("ML-DSA certificate chain", func(t *testing.T) {
		ca := run(t, "pki.ca", M{"levels": 2, "ca_key_type": "ml-dsa-87", "key_type": "ml-dsa-65", "dns_names": "localhost", "ip_addresses": "127.0.0.1"}, nil)
		leaf := ca["leaf"].(M)
		pair, err := tls.X509KeyPair([]byte(str(leaf["chain_pem"])), []byte(str(leaf["key_pem"])))
		if err != nil {
			t.Fatal(err)
		}
		srv := pqcIdP(t, nil, &pair, M{"id_token_signing_alg_values_supported": []string{"ML-DSA-65"}}, []M{pqJWK})
		res := run(t, "pqc.assess", M{"issuer": srv.URL, "insecure": true}, nil)
		noFailures(t, res)
		wantStatus(t, res, "TLS certificates", "pass")
		wantStatus(t, res, "id_token_signing_alg_values_supported", "pass")
		wantStatus(t, res, "PQC readiness", "pass")
	})

	t.Run("SAML metadata", func(t *testing.T) {
		_, cert, _, _ := selfSigned(t)
		b64 := base64.StdEncoding.EncodeToString(cert.Raw)
		srv := pqcIdP(t, nil, nil, nil, nil)
		meta := `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" entityID="https://idp.example">` +
			`<md:Extensions><alg:SigningMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/></md:Extensions>` +
			`<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
			`<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + b64 + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` +
			`<md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + b64 + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo>` +
			`<md:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#rsa-oaep"/></md:KeyDescriptor>` +
			`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://idp.example/sso"/>` +
			`<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="` + srv.URL + `/slo"/>` +
			`</md:IDPSSODescriptor></md:EntityDescriptor>`
		res := run(t, "pqc.assess", M{"metadata": meta, "cbom": true}, nil)
		wantStatus(t, res, "metadata signing keys", "info")
		wantStatus(t, res, "metadata encryption keys", "warn")
		wantStatus(t, res, "TLS idp.example: transport", "fail") // plain http
		// An endpoint from a document the caller passed inline may only
		// reach public addresses.
		host := strings.TrimPrefix(srv.URL, "https://")
		if c := checkOf(res, "TLS "+host+": handshake"); c == nil || !strings.Contains(c.Detail, "non-public address") {
			t.Errorf("loopback endpoint from inline metadata: %+v", c)
		}
		md := res["metadata"].(M)
		if md["entity_id"] != "https://idp.example" || len(md["signing_keys"].([]M)) != 1 || len(md["encryption_keys"].([]M)) != 1 {
			t.Errorf("metadata: %v", md)
		}
		found := map[string]bool{}
		for _, comp := range res["cbom"].(M)["components"].([]M) {
			found[str(comp["name"])] = true
		}
		for _, n := range []string{"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "http://www.w3.org/2009/xmlenc11#rsa-oaep"} {
			if !found[n] {
				t.Errorf("CBOM lacks %s: %v", n, found)
			}
		}
	})

	t.Run("hosts", func(t *testing.T) {
		srv := pqcIdP(t, nil, nil, nil, nil)
		res := run(t, "pqc.assess", M{"hosts": []string{strings.TrimPrefix(srv.URL, "https://")}}, nil)
		noFailures(t, res)
		wantStatus(t, res, ": key exchange", "pass")
	})

	t.Run("nothing to assess", func(t *testing.T) {
		if _, err := tryOp(t, "pqc.assess", M{}); err == nil {
			t.Error("ran without a target")
		}
	})
}

func TestPQCClassify(t *testing.T) {
	for alg, want := range map[string]string{"RS256": qsClassical, "PS384": qsClassical, "ES256": qsClassical, "EdDSA": qsClassical, "Ed25519": qsClassical,
		"HS256": qsSymmetric, "ML-DSA-44": qsPQ, "ML-DSA-87": qsPQ, "none": qsUnknown} {
		if got := joseSigAlg(alg); got != want {
			t.Errorf("JWS %s: %s, want %s", alg, got, want)
		}
	}
	for alg, want := range map[string]string{"RSA-OAEP-256": qsClassical, "RSA1_5": qsClassical, "ECDH-ES": qsClassical, "ECDH-ES+A128KW": qsClassical,
		"A256KW": qsSymmetric, "A128GCMKW": qsSymmetric, "dir": qsSymmetric, "PBES2-HS256+A128KW": qsSymmetric} {
		if got := joseKeyMgmt(alg); got != want {
			t.Errorf("JWE %s: %s, want %s", alg, got, want)
		}
	}
	for uri, want := range map[string]string{"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256": qsClassical, "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": qsClassical,
		"http://www.w3.org/2009/xmlenc11#rsa-oaep": qsClassical, "http://www.w3.org/2001/04/xmlenc#aes256-cbc": qsSymmetric, "http://www.w3.org/2001/04/xmlenc#sha256": qsSymmetric} {
		if got := xmlAlgQuantum(uri); got != want {
			t.Errorf("XML %s: %s, want %s", uri, got, want)
		}
	}
}

func TestPQCCNSA(t *testing.T) {
	jwk := func(pub any, kid string) M {
		j, err := publicJWK(pub)
		if err != nil {
			t.Fatal(err)
		}
		j["kid"], j["use"] = kid, "sig"
		return j
	}
	m87, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	m65, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r3072, _ := rsa.GenerateKey(rand.Reader, 3072)

	assess := func(t *testing.T, algs []string, keys ...M) Check {
		t.Helper()
		srv := pqcIdP(t, nil, nil, M{"id_token_signing_alg_values_supported": algs}, keys)
		res := run(t, "pqc.assess", M{"issuer": srv.URL, "insecure": true}, nil)
		c := checkOf(res, cnsaSigName)
		if c == nil {
			t.Fatalf("no %s check: %v", cnsaSigName, res["checks"])
		}
		return *c
	}

	t.Run("ML-DSA-87", func(t *testing.T) {
		c := assess(t, []string{"ES384", "ML-DSA-87"}, jwk(p384.Public(), "ec"), jwk(m87.Public(), "pq"))
		if c.Status != "pass" {
			t.Errorf("%+v", c)
		}
	})
	t.Run("an ML-DSA-87 key not advertised, ES384 used", func(t *testing.T) {
		c := assess(t, []string{"ES384"}, jwk(p384.Public(), "ec"), jwk(m87.Public(), "pq"))
		if c.Status != "info" || !strings.Contains(c.Detail, "lists no ML-DSA-87") || !strings.Contains(c.Detail, "ES384 with EC P-384") {
			t.Errorf("%+v", c)
		}
	})
	t.Run("CNSA 1.0: RS384 on RSA 3072", func(t *testing.T) {
		c := assess(t, []string{"RS384"}, jwk(r3072.Public(), "rsa"))
		if c.Status != "info" || !strings.Contains(c.Detail, "CNSA 1.0, allowed until then: RS384 with RSA 3072") {
			t.Errorf("%+v", c)
		}
	})
	t.Run("neither: ML-DSA-65, ES256, RS256 on RSA 2048", func(t *testing.T) {
		c := assess(t, []string{"ES256", "ML-DSA-65", "RS256"}, jwk(m65.Public(), "pq"), jwk(p256.Public(), "ec"), pqcRSAJWK(t, "sig"))
		if c.Status != "info" || !strings.Contains(c.Detail, "neither CNSA 2.0") || !strings.Contains(c.Detail, "algorithms ES256, ML-DSA-65, RS256") {
			t.Errorf("%+v", c)
		}
	})
	t.Run("RS256 on RSA 3072 is not CNSA 1.0: SHA-256", func(t *testing.T) {
		c := assess(t, []string{"RS256"}, jwk(r3072.Public(), "rsa"))
		if !strings.Contains(c.Detail, "neither CNSA 2.0") {
			t.Errorf("%+v", c)
		}
	})

	t.Run("a CNSA 1.0 key and a CNSA 1.0 algorithm that don't fit each other", func(t *testing.T) {
		// RSA 3072 next to ES384, whose only EC key is P-256: neither.
		c := assess(t, []string{"ES384", "RS256"}, jwk(r3072.Public(), "rsa"), jwk(p256.Public(), "ec"))
		if !strings.Contains(c.Detail, "neither CNSA 2.0") {
			t.Errorf("%+v", c)
		}
	})
	t.Run("an RSA encryption key without use is not a signing key", func(t *testing.T) {
		enc := jwk(r3072.Public(), "enc")
		delete(enc, "use")
		enc["alg"] = "RSA-OAEP-256"
		srv := pqcIdP(t, nil, nil, M{"id_token_signing_alg_values_supported": []string{"RS384", "ES256"}}, []M{enc, jwk(p256.Public(), "ec")})
		res := run(t, "pqc.assess", M{"issuer": srv.URL, "insecure": true}, nil)
		if c := checkOf(res, cnsaSigName); c == nil || !strings.Contains(c.Detail, "neither CNSA 2.0") || !strings.Contains(c.Detail, "keys EC P-256;") {
			t.Errorf("%+v", c)
		}
		wantStatus(t, res, "JWKS encryption keys", "warn")
	})

	t.Run("SAML SigningMethod", func(t *testing.T) {
		cert := matrixCert(t, r3072)
		b64 := base64.StdEncoding.EncodeToString(cert.Certificate[0])
		for uri, want := range map[string]string{"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256": "neither CNSA 2.0",
			"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384": "RS384 with RSA 3072"} {
			meta := `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" entityID="https://idp.example">` +
				`<md:Extensions><alg:SigningMethod Algorithm="` + uri + `"/></md:Extensions>` +
				`<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
				`<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + b64 + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` +
				`</md:IDPSSODescriptor></md:EntityDescriptor>`
			res := run(t, "pqc.assess", M{"metadata": meta}, nil)
			if c := checkOf(res, cnsaSigName); c == nil || !strings.Contains(c.Detail, want) {
				t.Errorf("%s: %+v", uri, c)
			}
		}
	})

	t.Run("SAML metadata", func(t *testing.T) {
		for _, tc := range []struct {
			key    crypto.Signer
			status string
		}{{m87, "pass"}, {p384, "info"}, {p256, "info"}} {
			cert := matrixCert(t, tc.key)
			b64 := base64.StdEncoding.EncodeToString(cert.Certificate[0])
			meta := `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example">` +
				`<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
				`<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + b64 + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` +
				`</md:IDPSSODescriptor></md:EntityDescriptor>`
			res := run(t, "pqc.assess", M{"metadata": meta}, nil)
			c := checkOf(res, cnsaSigName)
			if c == nil || c.Status != tc.status {
				t.Errorf("%T: %+v", tc.key, c)
			} else if tc.key == crypto.Signer(p256) && !strings.Contains(c.Detail, "keys ECDSA P-256") {
				t.Errorf("detail: %s", c.Detail)
			}
		}
	})

	t.Run("levels", func(t *testing.T) {
		p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		for _, tc := range []struct {
			k    M
			want string
		}{{jwk(m87.Public(), "a"), cnsa2}, {jwk(m65.Public(), "b"), ""}, {jwk(p521.Public(), "c"), cnsa1}, {jwk(p256.Public(), "d"), ""},
			{jwk(r3072.Public(), "e"), cnsa1}, {pqcRSAJWK(t, "sig"), ""}, {M{"kty": "oct", "k": "AAAA"}, ""}} {
			if got := cnsaJWK(tc.k); got != tc.want {
				t.Errorf("%v %v: %q, want %q", tc.k["kty"], tc.k["crv"], got, tc.want)
			}
		}
	})
}
