package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// TestCompositeHackathonCerts verifies the composite trust anchors of three
// implementations from the IETF PQC hackathon (testdata/composite/x509).
func TestCompositeHackathonCerts(t *testing.T) {
	files, _ := filepath.Glob("testdata/composite/x509/*/*.*[0-9].der")
	if len(files) != 54 {
		t.Fatalf("%d certificates, want 54", len(files))
	}
	for _, f := range files {
		provider := filepath.Base(filepath.Dir(f))
		oid := strings.TrimSuffix(filepath.Base(f), ".der")
		t.Run(provider+"/"+oid, func(t *testing.T) {
			der, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			c, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			alg := compositeByOID[oid]
			if alg == nil {
				t.Fatalf("unknown OID %s", oid)
			}
			if certSigAlg(c) != alg.rfc {
				t.Errorf("signature algorithm %q", certSigAlg(c))
			}
			handled, err := verifyCompositeSigned(c.Raw, c.RawSubjectPublicKeyInfo)
			if !handled {
				t.Fatal("not recognised as composite")
			}
			if alg.missing != "" {
				if err == nil || !strings.Contains(err.Error(), alg.missing) {
					t.Errorf("unsupported %s: %v", alg.name, err)
				}
				if _, ok := certKey(c).(compositeUnsupported); !ok {
					t.Errorf("key %T", certKey(c))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			k, ok := certKey(c).(*compositePublicKey)
			if !ok || k.alg != alg {
				t.Fatalf("key %v", certKey(c))
			}
			if q := certQuantum(c); q != qsHybrid {
				t.Errorf("key quantum safety %s", q)
			}
			if q := certSigQuantum(c); q != qsHybrid {
				t.Errorf("signature quantum safety %s", q)
			}

			res := run(t, "pki.decode", M{"input": base64.StdEncoding.EncodeToString(der)}, nil)
			for _, ch := range res["checks"].(Checks) {
				// The reference implementation's anchors have no
				// basicConstraints, so they read as TLS leaves without names.
				if ch.Status == "fail" && !(provider == "composite-sigs-ref-impl" && strings.HasSuffix(ch.Name, "subjectAltName present")) {
					t.Errorf("check failed: %s: %s", ch.Name, ch.Detail)
				}
			}
			cert := res["certificates"].([]M)[0]
			if want := c.BasicConstraintsValid && c.IsCA; cert["self_signed"] != want {
				t.Errorf("self_signed %v, want %v", cert["self_signed"], want)
			}
			if !strings.Contains(str(cert["key"]), "composite: "+alg.ml().String()) {
				t.Errorf("key %v", cert["key"])
			}
			wantStatus(t, res, "post-quantum signature", "info")

			// Either half of the signature changed: it no longer verifies.
			for _, at := range []int{len(der) - 5, len(der) - len(c.Signature) + 20} {
				bad := bytes.Clone(der)
				bad[at] ^= 1
				bc, err := x509.ParseCertificate(bad)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := verifyCompositeSigned(bc.Raw, c.RawSubjectPublicKeyInfo); err == nil {
					t.Errorf("signature changed at %d still verifies", at)
				}
			}
		})
	}
}

// resign replaces a certificate's subject key and signature algorithm with
// composite ones and signs it with signer. Unlike createCertificate it
// signs with any key, so the tests can forge.
func resign(t *testing.T, der []byte, subjectSPKI []byte, signer *compositePrivateKey) []byte {
	t.Helper()
	algID := signer.pub.alg.algID()
	in := cryptobyte.String(der)
	var cert, tbs cryptobyte.String
	if !in.ReadASN1(&cert, cbasn1.SEQUENCE) || !cert.ReadASN1(&tbs, cbasn1.SEQUENCE) {
		t.Fatal("bad certificate")
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		var el cryptobyte.String
		var tag cbasn1.Tag
		for i := 0; !tbs.Empty(); i++ {
			if !tbs.ReadAnyASN1Element(&el, &tag) {
				t.Fatal("bad TBS")
			}
			// version [0], serial, signature, issuer, validity, subject, spki
			switch {
			case i == 2:
				b.AddBytes(algID)
			case i == 6 && subjectSPKI != nil:
				b.AddBytes(subjectSPKI)
			default:
				b.AddBytes(el)
			}
		}
	})
	newTBS, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(rand.Reader, newTBS, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := asn1.Marshal(struct {
		TBS asn1.RawValue
		Alg asn1.RawValue
		Sig asn1.BitString
	}{asn1.RawValue{FullBytes: newTBS}, asn1.RawValue{FullBytes: algID}, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestCompositeChain verifies a chain of a composite root, a composite
// intermediate and a leaf with a classical key, and its failures.
func TestCompositeChain(t *testing.T) {
	rootKey, _ := generateComposite("ML-DSA-87-ES384")
	interKey, _ := generateComposite("ML-DSA-44-Ed25519")
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmp, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	mk := func(tpl *x509.Certificate, parent *x509.Certificate, subjectSPKI []byte, signer *compositePrivateKey, pub any) *x509.Certificate {
		t.Helper()
		if parent == nil {
			parent = tpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, tmp)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(resign(t, der, subjectSPKI, signer))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	ca := func(cn string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	}
	root := mk(ca("composite root"), nil, rootKey.pub.spkiDER(), rootKey, &tmp.PublicKey)
	inter := mk(ca("composite intermediate"), root, interKey.pub.spkiDER(), rootKey, &tmp.PublicKey)
	leafTpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "idp.example.com"}, DNSNames: []string{"idp.example.com"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leaf := mk(leafTpl, inter, nil, interKey, &leafKey.PublicKey)

	pemOf := func(cs ...*x509.Certificate) string {
		var b strings.Builder
		for _, c := range cs {
			pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
		}
		return b.String()
	}
	t.Run("verifies", func(t *testing.T) {
		res := run(t, "pki.verify", M{"chain": pemOf(leaf, inter), "roots": pemOf(root), "hostname": "idp.example.com", "usage": "server"}, nil)
		noFailures(t, res)
		c := checkOf(res, "chain verifies against 1 supplied root(s)")
		if c == nil || c.Status != "pass" || !strings.Contains(c.Detail, "own path check") {
			t.Fatalf("chain check %+v", c)
		}
		if p := res["paths"].([][]string); len(p) != 1 || len(p[0]) != 3 {
			t.Errorf("paths %v", p)
		}
		dec := run(t, "pki.decode", M{"input": pemOf(leaf, inter, root)}, nil)
		noFailures(t, dec)
		wantStatus(t, dec, "chain: certificate 1 is signed by certificate 2", "pass")
		wantStatus(t, dec, "chain: certificate 2 is signed by certificate 3", "pass")
	})
	fails := func(t *testing.T, args M, want string) {
		t.Helper()
		res := run(t, "pki.verify", args, nil)
		c := checkOf(res, "chain verifies against "+map[bool]string{true: "1 supplied root(s)", false: "the system trust store"}[args["roots"] != nil])
		if c == nil || c.Status != "fail" || !strings.Contains(c.Detail, want) {
			t.Errorf("chain check %+v, want a failure with %q", c, want)
		}
	}
	t.Run("wrong hostname", func(t *testing.T) {
		fails(t, M{"chain": pemOf(leaf, inter), "roots": pemOf(root), "hostname": "evil.example.com"}, "evil.example.com")
	})
	t.Run("client usage", func(t *testing.T) {
		fails(t, M{"chain": pemOf(leaf, inter), "roots": pemOf(root), "usage": "client"}, "incompatible key usage")
	})
	t.Run("expired at the given time", func(t *testing.T) {
		fails(t, M{"chain": pemOf(leaf, inter), "roots": pemOf(root), "at_time": now.Add(2 * time.Hour).UTC().Format(time.RFC3339)}, "validity")
	})
	t.Run("another root", func(t *testing.T) {
		other, _ := generateComposite("ML-DSA-87-ES384")
		otherRoot := mk(ca("composite root"), nil, other.pub.spkiDER(), other, &tmp.PublicKey)
		fails(t, M{"chain": pemOf(leaf, inter), "roots": pemOf(otherRoot)}, "does not verify")
	})
	t.Run("no roots", func(t *testing.T) {
		fails(t, M{"chain": pemOf(leaf, inter)}, "pass roots")
	})
	t.Run("intermediate signed by itself", func(t *testing.T) {
		// Signed with the intermediate's own key, not the root's.
		forged := mk(ca("composite intermediate"), root, interKey.pub.spkiDER(), interKey, &tmp.PublicKey)
		fails(t, M{"chain": pemOf(leaf, forged), "roots": pemOf(root)}, "signed with MLDSA44-Ed25519-SHA512, but the signer's key is MLDSA87-ECDSA-P384-SHA512")
	})
	t.Run("leaf as a CA", func(t *testing.T) {
		// A leaf (no CA) cannot issue, even with the right key.
		notCA := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "composite intermediate"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true}
		inter2 := mk(notCA, root, interKey.pub.spkiDER(), rootKey, &tmp.PublicKey)
		fails(t, M{"chain": pemOf(leaf, inter2), "roots": pemOf(root)}, "cannot sign")
	})
	t.Run("key usage", func(t *testing.T) {
		enc := ca("composite encryption CA")
		enc.KeyUsage |= x509.KeyUsageKeyEncipherment
		c := mk(enc, root, interKey.pub.spkiDER(), rootKey, &tmp.PublicKey)
		res := run(t, "pki.decode", M{"input": pemOf(c)}, nil)
		wantStatus(t, res, "ca composite encryption CA: composite ML-DSA key usage only signs", "fail")
	})
}

// TestCompositeHackathonKeys reads the hackathon implementations' composite
// private keys: each must belong to its trust anchor, write back byte for
// byte, sign what the anchor's key verifies, and issue certificates under
// that anchor.
func TestCompositeHackathonKeys(t *testing.T) {
	files, _ := filepath.Glob("testdata/composite/x509/*/*_priv.der")
	if len(files) != 45 {
		t.Fatalf("%d keys, want 45", len(files))
	}
	for _, f := range files {
		provider := filepath.Base(filepath.Dir(f))
		oid := strings.TrimSuffix(filepath.Base(f), "_priv.der")
		t.Run(provider+"/"+oid, func(t *testing.T) {
			der, _ := os.ReadFile(f)
			certDER, _ := os.ReadFile(filepath.Join(filepath.Dir(f), oid+".der"))
			c, err := x509.ParseCertificate(certDER)
			if err != nil {
				t.Fatal(err)
			}
			k, ok, err := parseCompositePKCS8(der)
			if !ok || err != nil {
				t.Fatalf("ok %v, %v", ok, err)
			}
			if k.pub.alg != compositeByOID[oid] {
				t.Fatalf("alg %s", k.pub.alg.rfc)
			}
			if got := marshalCompositePKCS8(k); !bytes.Equal(got, der) {
				t.Error("the key does not write back as it was read")
			}
			pub := certKey(c).(*compositePublicKey)
			if !bytes.Equal(pub.Bytes(), k.pub.Bytes()) {
				t.Fatal("the private key does not belong to the trust anchor")
			}
			sig, err := k.Sign(rand.Reader, []byte("idpdbg"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := pub.verify([]byte("idpdbg"), sig); err != nil {
				t.Fatal(err)
			}
			keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
			if s, err := loadSigner(keyPEM); err != nil || s.(*compositePrivateKey).pub.alg != k.pub.alg {
				t.Fatalf("loadSigner: %v", err)
			}
			if !c.IsCA {
				return // the reference implementation's anchors cannot issue
			}
			certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
			leaf := run(t, "pki.issue", M{"issuer_cert": certPEM, "issuer_key": keyPEM, "cn": "idp.example.com", "dns_names": "idp.example.com", "usage": "server", "validity_days": 1}, nil)
			if time.Now().After(c.NotAfter) {
				t.Logf("trust anchor expired on %s: not verifying the leaf", c.NotAfter)
				return
			}
			res := run(t, "pki.verify", M{"chain": leaf["cert_pem"], "roots": certPEM, "hostname": "idp.example.com", "usage": "server"}, nil)
			noFailures(t, res)
			wantStatus(t, res, "chain verifies against 1 supplied root(s)", "pass")
		})
	}
}

// TestCompositeIssue makes test PKIs with composite keys for the CAs, the
// leaf, or both, and checks them with idpdbg's own verifier.
func TestCompositeIssue(t *testing.T) {
	types := []string{}
	for _, kt := range keyTypes {
		if compositeKeyTypes[kt] != nil {
			types = append(types, kt)
		}
	}
	if len(types) != 15 {
		t.Fatalf("%d composite key types, want 15", len(types))
	}
	for i, kt := range types {
		// Each composite CA issues a leaf with the next composite key
		// type, and the last one with a classical key.
		leafType := "ecdsa-p256"
		if i+1 < len(types) {
			leafType = types[i+1]
		}
		t.Run(kt, func(t *testing.T) {
			res := run(t, "pki.ca", M{"levels": 2, "ca_key_type": kt, "key_type": leafType, "cn": "idp.example.com", "dns_names": "idp.example.com", "usage": "server"}, nil)
			noFailures(t, res)
			wantStatus(t, res, "leaf verifies up to the new root", "pass")
			root, issuing, leaf := res["root"].(M), res["issuing"].(M), res["leaf"].(M)
			if s := str(root["certificate"].(M)["signature_algorithm"]); s != compositeKeyTypes[kt].rfc {
				t.Errorf("root signature algorithm %q", s)
			}
			ver := run(t, "pki.verify", M{"chain": leaf["chain_pem"], "roots": root["cert_pem"], "hostname": "idp.example.com", "usage": "server"}, nil)
			noFailures(t, ver)
			dec := run(t, "pki.decode", M{"input": str(leaf["chain_pem"]) + str(root["cert_pem"])}, nil)
			noFailures(t, dec)
			wantStatus(t, dec, "chain: certificate 2 is signed by certificate 3", "pass")
			// The issuing CA's key, as pki.ca wrote it, issues again.
			again := run(t, "pki.issue", M{"issuer_cert": issuing["cert_pem"], "issuer_key": issuing["key_pem"], "cn": "sp.example.com", "key_type": "ed25519"}, nil)
			ver = run(t, "pki.verify", M{"chain": again["chain_pem"], "roots": root["cert_pem"]}, nil)
			noFailures(t, ver)
		})
	}
	for _, ca := range []string{"ecdsa-p384", "rsa-2048", "ed25519", "ml-dsa-65"} {
		t.Run(ca+" CA, composite leaf", func(t *testing.T) {
			res := run(t, "pki.ca", M{"levels": 1, "ca_key_type": ca, "key_type": "mldsa44-ed25519-sha512", "cn": "idp.example.com"}, nil)
			noFailures(t, res)
			wantStatus(t, res, "leaf verifies up to the new root", "pass")
		})
	}
	t.Run("issuer key of another CA", func(t *testing.T) {
		a := run(t, "pki.ca", M{"levels": 1, "ca_key_type": "mldsa65-ecdsa-p384-sha512"}, nil)["root"].(M)
		b := run(t, "pki.ca", M{"levels": 1, "ca_key_type": "mldsa65-ecdsa-p384-sha512"}, nil)["root"].(M)
		ecCA := run(t, "pki.ca", M{"levels": 1}, nil)["root"].(M)
		for name, key := range map[string]any{"composite": b["key_pem"], "classical": ecCA["key_pem"]} {
			_, err := runOp(context.Background(), findOp("pki.issue"), M{"issuer_cert": a["cert_pem"], "issuer_key": key, "cn": "x"}, false, nil)
			if err == nil || !strings.Contains(err.Error(), "does not belong") {
				t.Errorf("%s key: %v", name, err)
			}
		}
	})
}

// TestCompositePKIKeyJWT signs a JWT with a key pki.ca made, where the
// algorithm has a JOSE name, and refuses one where it has none.
func TestCompositePKIKeyJWT(t *testing.T) {
	root := run(t, "pki.ca", M{"levels": 1, "ca_key_type": "mldsa65-ecdsa-p384-sha512"}, nil)["root"].(M)
	res := run(t, "jwt.sign", M{"key": root["key_pem"], "claims": `{"sub":"alice"}`}, nil)
	tok := str(res["token"])
	if dec := run(t, "jwt.decode", M{"token": tok}, nil); str(dec["header"].(M)["alg"]) != "ML-DSA-65-ES384" {
		t.Errorf("header %v", dec["header"])
	}
	rsaRoot := run(t, "pki.ca", M{"levels": 1, "ca_key_type": "mldsa44-rsa2048-pss-sha256"}, nil)["root"].(M)
	if _, err := runOp(context.Background(), findOp("jwt.sign"), M{"key": rsaRoot["key_pem"], "claims": `{}`}, false, nil); err == nil || !strings.Contains(err.Error(), "no JOSE algorithm") {
		t.Errorf("err %v", err)
	}
}
