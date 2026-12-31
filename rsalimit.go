package main

import (
	"crypto/rsa"
	"crypto/x509"
	"fmt"
)

// maxRSABits bounds the RSA keys idpdbg verifies or encrypts with. The cost
// of a public-key operation grows with the square of the modulus, Go's
// crypto/rsa sets no upper bound, and the key often comes from the input (a
// token's JWK, a certificate, a COSE key), so one crafted key could hold a
// CPU core for minutes in a call that cannot be cancelled. crypto/tls
// refuses peer keys above 8192 bits; idpdbg allows twice that.
const maxRSABits = 16384

// rsaKeyOK refuses an RSA public key above maxRSABits; any other key passes.
func rsaKeyOK(pub any) error {
	if k, ok := pub.(*rsa.PublicKey); ok && (k == nil || k.N == nil || k.N.BitLen() > maxRSABits) {
		bits := 0
		if k != nil && k.N != nil {
			bits = k.N.BitLen()
		}
		return fmt.Errorf("RSA key of %d bits: more than the %d bits idpdbg verifies with", bits, maxRSABits)
	}
	return nil
}

// certKeyOK is rsaKeyOK for a certificate's key.
func certKeyOK(c *x509.Certificate) error {
	if c == nil {
		return nil
	}
	return rsaKeyOK(c.PublicKey)
}

// addCertBounded adds c to pool unless its RSA key is above maxRSABits.
// x509.Verify checks every candidate chain with the keys of the pool's
// certificates, so an oversized one (from the input, or a server) is left
// out: a chain through it then fails to verify instead of costing minutes.
func addCertBounded(pool *x509.CertPool, c *x509.Certificate) {
	if certKeyOK(c) == nil {
		pool.AddCert(c)
	}
}
