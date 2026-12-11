//go:build interop

// Interop tests of the TLS 1.3 support matrix against OpenSSL 3.5, run by
// the "interop" CI jobs. Locally:
//
//	scripts/openssl.sh
//	go test -tags interop -run OpenSSL -v .
//
// OpenSSL implements groups idpdbg cannot compute a key share for (X448,
// ML-KEM-512, finite-field), which the matrix finds through a
// HelloRetryRequest, and Ed448 certificates, which Go cannot parse.
package main

import (
	"slices"
	"strings"
	"testing"
)

var (
	opensslPQ        = smbEnv("IDPDBG_OPENSSL_PQ", "localhost:14433")
	opensslClassical = smbEnv("IDPDBG_OPENSSL_CLASSICAL", "localhost:14434")
	opensslCNSA      = smbEnv("IDPDBG_OPENSSL_CNSA", "localhost:14435")
	opensslAES128    = smbEnv("IDPDBG_OPENSSL_AES128", "localhost:14436")
)

func TestOpenSSLTLSMatrixInterop(t *testing.T) {
	support := func(res M) (groups, schemes []string, certs map[string]string) {
		sup := res["tls13_support"].(M)
		certs = map[string]string{}
		for _, e := range sup["signature_algorithms"].([]M) {
			if e["supported"] == true {
				c := e["certificate"].(M)
				certs[str(e["scheme"])] = str(c["key"]) + " / " + str(c["signature_algorithm"])
			}
		}
		return sup["supported_groups"].([]string), sup["supported_signature_algorithms"].([]string), certs
	}

	t.Run("ML-KEM groups and an ML-DSA certificate", func(t *testing.T) {
		res := run(t, "tls.probe", M{"host": opensslPQ, "matrix": true, "versions": false, "timeout": 10}, nil)
		groups, schemes, certs := support(res)
		if want := []string{"x448", "ffdhe2048", "MLKEM512", "MLKEM768", "SecP256r1MLKEM768", "X25519MLKEM768"}; !slices.Equal(groups, want) {
			t.Errorf("groups %v, want %v", groups, want)
		}
		if want := []string{"ecdsa_secp256r1_sha256", "mldsa65"}; !slices.Equal(schemes, want) {
			t.Errorf("schemes %v, want %v", schemes, want)
		}
		if certs["mldsa65"] != "ML-DSA-65 / ML-DSA-65" || certs["ecdsa_secp256r1_sha256"] != "ECDSA P-256 / ECDSA-SHA256" {
			t.Errorf("certificates %v", certs)
		}
		wantStatus(t, res, "TLS 1.3 key exchange groups", "pass")
		wantStatus(t, res, "TLS 1.3 signature algorithms", "pass")
		for _, e := range res["tls13_support"].(M)["groups"].([]M) {
			if e["group"] == "x25519" && e["refused_with"] != "handshake_failure" {
				t.Errorf("x25519: %v", e)
			}
		}
	})

	t.Run("classical certificates, Ed448 included", func(t *testing.T) {
		res := run(t, "tls.probe", M{"host": opensslClassical, "matrix": true, "versions": false, "timeout": 10}, nil)
		groups, schemes, certs := support(res)
		for _, g := range []string{"x25519", "secp256r1", "x448", "X25519MLKEM768"} {
			if !slices.Contains(groups, g) {
				t.Errorf("%s missing from %v", g, groups)
			}
		}
		if want := []string{"rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512", "ed448"}; !slices.Equal(schemes, want) {
			t.Errorf("schemes %v, want %v", schemes, want)
		}
		if certs["ed448"] != "Ed448 / Ed448" || !strings.HasPrefix(certs["rsa_pss_rsae_sha256"], "RSA 3072") {
			t.Errorf("certificates %v", certs)
		}
		wantStatus(t, res, "TLS 1.3 signature algorithms", "info")
	})

	t.Run("CNSA 2.0", func(t *testing.T) {
		res := run(t, "tls.probe", M{"host": opensslCNSA, "matrix": true, "versions": false, "timeout": 10}, nil)
		wantStatus(t, res, "CNSA 2.0 TLS", "pass")
		if c := res["tls13_support"].(M)["cnsa2"].(M); !slices.Equal(c["certificate_signatures"].([]string), []string{"ML-DSA-87"}) {
			t.Errorf("cnsa2: %v", c)
		}
		// ML-KEM-1024 and ML-DSA-87 work, but not with AES-256.
		res = run(t, "tls.probe", M{"host": opensslAES128, "matrix": true, "versions": false, "timeout": 10}, nil)
		wantStatus(t, res, "CNSA 2.0 TLS", "info")
		if c := checkOf(res, "CNSA 2.0 TLS"); !strings.Contains(c.Detail, "each work") || !strings.Contains(c.Detail, "handshake_failure") {
			t.Errorf("detail: %s", c.Detail)
		}
		// The ML-DSA-65 server: no ML-KEM-1024, no ML-DSA-87.
		res = run(t, "tls.probe", M{"host": opensslPQ, "matrix": true, "versions": false, "timeout": 10}, nil)
		if c := checkOf(res, "CNSA 2.0 TLS"); c == nil || c.Status != "info" || !strings.Contains(c.Detail, "ML-KEM-1024 key exchange; ML-DSA-87 handshake signature") {
			t.Errorf("check: %+v", c)
		}
	})

	t.Run("pqc.assess", func(t *testing.T) {
		res := run(t, "pqc.assess", M{"hosts": opensslPQ + "," + opensslClassical, "matrix": true, "cbom": true, "timeout": 10}, nil)
		noFailures(t, res)
		wantStatus(t, res, "TLS "+opensslPQ+": ML-DSA certificate", "pass")
		if c := checkOf(res, "TLS "+opensslClassical+": ML-DSA certificate"); c != nil {
			t.Errorf("ML-DSA certificate reported for the classical server: %v", c)
		}
		for _, ep := range res["tls"].([]M) {
			if ep["tls13_support"] == nil {
				t.Errorf("no matrix for %v: %v", ep["url"], ep["tls13_support_error"])
			}
		}
	})
}
