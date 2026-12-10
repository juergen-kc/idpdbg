package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// A CycloneDX 1.7 cryptographic bill of materials (CBOM) of what
// pqc.assess found: algorithms, certificates, keys and TLS connections,
// each a "cryptographic-asset" component. Enumerated values come from
// CycloneDX's bom-1.7 and cryptography-defs schemas.

type pqcAsset struct {
	Ref  string // bom-ref, stable for one asset
	Comp M
}

// pqcAlgProps describes a JOSE, XML or X.509 algorithm for the CBOM:
// primitive, family, parameter set and NIST quantum security level (0 for
// algorithms Shor's algorithm breaks).
func pqcAlgProps(name, use, q string) (M, string) {
	p := M{"primitive": "other", "nistQuantumSecurityLevel": 0}
	oid := ""
	l := strings.ToLower(name)
	level := func(set string, lv int) { p["parameterSetIdentifier"], p["nistQuantumSecurityLevel"] = set, lv }
	switch {
	case q == qsHybrid && use == "signature":
		// CycloneDX 1.7 has no family for composites.
		p["primitive"] = "signature"
		p["nistQuantumSecurityLevel"] = map[bool]int{true: 2, false: 3}[strings.Contains(l, "44")]
	case strings.Contains(l, "ml-dsa"), strings.Contains(l, "mldsa"):
		p["primitive"], p["algorithmFamily"] = "signature", "ML-DSA"
		switch {
		case strings.Contains(l, "44"):
			level("44", 2)
			oid = "2.16.840.1.101.3.4.3.17"
		case strings.Contains(l, "65"):
			level("65", 3)
			oid = "2.16.840.1.101.3.4.3.18"
		case strings.Contains(l, "87"):
			level("87", 5)
			oid = "2.16.840.1.101.3.4.3.19"
		}
	case strings.Contains(l, "slh-dsa"):
		p["primitive"], p["algorithmFamily"] = "signature", "SLH-DSA"
		p["nistQuantumSecurityLevel"] = 1
		for s, lv := range map[string]int{"192": 3, "256": 5} {
			if strings.Contains(l, s) {
				p["nistQuantumSecurityLevel"] = lv
			}
		}
	case strings.HasPrefix(l, "hpke-"):
		// CycloneDX 1.7 has no HPKE family: name the KEM's.
		p["primitive"] = "kem"
		n := strings.TrimSuffix(strings.TrimPrefix(l, "hpke-"), "-ke")
		p["nistQuantumSecurityLevel"] = map[string]int{"8": 3, "9": 3, "10": 5, "12": 3, "13": 5}[n]
		p["algorithmFamily"] = map[bool]string{true: "ML-KEM", false: "ECDH"}[q == qsPQ || q == qsHybrid]
	case strings.Contains(l, "ml-kem"), strings.Contains(l, "mlkem"), strings.Contains(l, "x-wing"):
		p["primitive"], p["algorithmFamily"] = "kem", "ML-KEM"
		switch {
		case strings.Contains(l, "512"):
			level("512", 1)
		case strings.Contains(l, "1024"):
			level("1024", 5)
		default:
			level("768", 3)
		}
	case use == "signature" && q == qsSymmetric:
		p["primitive"] = "mac"
		p["algorithmFamily"] = "HMAC"
		p["nistQuantumSecurityLevel"] = 1
	case use == "signature":
		p["primitive"] = "signature"
		switch {
		case strings.HasPrefix(l, "rs"), strings.Contains(l, "rsa-sha"), strings.Contains(l, "sha256-rsa"), strings.Contains(l, "sha384-rsa"), strings.Contains(l, "sha512-rsa"), strings.Contains(l, "sha1-rsa"):
			p["algorithmFamily"], p["padding"] = "RSASSA-PKCS1", "pkcs1v15"
		case strings.HasPrefix(l, "ps"), strings.Contains(l, "rsapss"), strings.Contains(l, "rsa-pss"):
			p["algorithmFamily"] = "RSASSA-PSS"
		case strings.HasPrefix(l, "es"), strings.Contains(l, "ecdsa"):
			p["algorithmFamily"] = "ECDSA"
		case strings.Contains(l, "eddsa"), strings.HasPrefix(l, "ed25519"), strings.HasPrefix(l, "ed448"):
			p["algorithmFamily"] = "EdDSA"
		}
	case strings.HasPrefix(l, "rsa"), strings.Contains(l, "rsa-oaep"), strings.Contains(l, "rsa-1_5"):
		p["primitive"] = "pke"
		p["padding"] = map[bool]string{true: "pkcs1v15", false: "oaep"}[strings.Contains(l, "1_5")]
		p["algorithmFamily"] = map[bool]string{true: "RSAES-PKCS1", false: "RSAES-OAEP"}[strings.Contains(l, "1_5")]
	case strings.Contains(l, "ecdh"), strings.Contains(l, "x25519"):
		p["primitive"], p["algorithmFamily"] = "key-agree", "ECDH"
	case q == qsSymmetric && l == "dir":
		p["primitive"] = "other"
		p["nistQuantumSecurityLevel"] = 1
	case q == qsSymmetric:
		p["primitive"] = "key-wrap"
		p["algorithmFamily"] = "AES"
		if strings.HasPrefix(l, "pbes2") {
			p["algorithmFamily"] = "PBES2"
		}
		p["nistQuantumSecurityLevel"] = 1
		if strings.Contains(l, "256") {
			p["nistQuantumSecurityLevel"] = 5
		} else if strings.Contains(l, "192") {
			p["nistQuantumSecurityLevel"] = 3
		}
	}
	switch p["primitive"] {
	case "signature":
		p["cryptoFunctions"] = []string{"sign", "verify"}
	case "kem":
		p["cryptoFunctions"] = []string{"keygen", "encapsulate", "decapsulate"}
	case "pke", "key-wrap":
		p["cryptoFunctions"] = []string{"encrypt", "decrypt"}
	case "key-agree":
		p["cryptoFunctions"] = []string{"keygen", "keyderive"}
	case "mac":
		p["cryptoFunctions"] = []string{"tag", "verify"}
	}
	return p, oid
}

func pqcRef(kind, id string) string {
	h := sha256.Sum256([]byte(kind + "\x00" + id))
	return kind + ":" + hex.EncodeToString(h[:6])
}

func pqcProps(kv ...string) []M {
	var out []M
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			out = append(out, M{"name": "idpdbg:" + kv[i], "value": kv[i+1]})
		}
	}
	return out
}

func pqcAlgAsset(name, use, q, where string) pqcAsset {
	ref := pqcRef("algorithm", name)
	props, oid := pqcAlgProps(name, use, q)
	cp := M{"assetType": "algorithm", "algorithmProperties": props}
	if oid != "" {
		cp["oid"] = oid
	}
	return pqcAsset{Ref: ref, Comp: M{"type": "cryptographic-asset", "bom-ref": ref, "name": name, "cryptoProperties": cp,
		"properties": pqcProps("found_in", where, "quantum_safety", q)}}
}

func pqcKeyAsset(kid, desc, use, q, where string) pqcAsset {
	ref := pqcRef("key", where+"\x00"+kid+"\x00"+desc)
	name := desc
	if kid != "" {
		name = desc + " (kid " + kid + ")"
	}
	rcm := M{"type": "public-key"}
	if kid != "" {
		rcm["id"] = kid
	}
	return pqcAsset{Ref: ref, Comp: M{"type": "cryptographic-asset", "bom-ref": ref, "name": name,
		"cryptoProperties": M{"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rcm},
		"properties":       pqcProps("found_in", where, "use", use, "quantum_safety", q)}}
}

// pqcCertAssets is a certificate and the algorithm that signed it.
func pqcCertAssets(c *x509.Certificate, where string) []pqcAsset {
	fp := fingerprint(c)
	ref := pqcRef("certificate", fp)
	sigName := certSigAlg(c)
	sig := pqcAlgAsset(sigName, "signature", certSigQuantum(c), "X.509 certificate signature")
	cert := pqcAsset{Ref: ref, Comp: M{"type": "cryptographic-asset", "bom-ref": ref, "name": c.Subject.String(),
		"cryptoProperties": M{"assetType": "certificate", "certificateProperties": M{
			"serialNumber": hex.EncodeToString(c.SerialNumber.Bytes()), "subjectName": c.Subject.String(), "issuerName": c.Issuer.String(),
			"notValidBefore": c.NotBefore.UTC().Format(time.RFC3339), "notValidAfter": c.NotAfter.UTC().Format(time.RFC3339),
			"certificateFormat": "X.509", "fingerprint": M{"alg": "SHA-256", "content": fp},
			"relatedCryptographicAssets": []M{{"type": "signature", "ref": sig.Ref}},
		}},
		"properties": pqcProps("found_in", where, "key", keyDescription(certKey(c)), "quantum_safety", certQuantum(c))}}
	return []pqcAsset{cert, sig}
}

// pqcTLSAssets is a TLS connection, its leaf certificate and that
// certificate's signature algorithm.
func pqcTLSAssets(host string, r pqcTLSResult) []pqcAsset {
	ref := pqcRef("protocol", host)
	v := strings.TrimPrefix(str(r.Out["version"]), "TLS ")
	props := M{"type": "tls", "version": v}
	if cs := str(r.Out["cipher_suite"]); cs != "" {
		suite := M{"name": cs}
		switch {
		case len(r.MatrixGroups) > 0:
			suite["tlsGroups"] = r.MatrixGroups
		case r.Group != "":
			suite["tlsGroups"] = []string{r.Group}
		}
		if len(r.MatrixSchemes) > 0 {
			suite["tlsSignatureSchemes"] = r.MatrixSchemes
		}
		props["cipherSuites"] = []M{suite}
	}
	out := []pqcAsset{{Ref: ref}}
	if len(r.Chain) > 0 {
		certs := pqcCertAssets(r.Chain[0], "TLS "+host)
		props["cryptoRefArray"] = []string{certs[0].Ref}
		out = append(out, certs...)
	}
	out[0].Comp = M{"type": "cryptographic-asset", "bom-ref": ref, "name": "TLS " + host,
		"cryptoProperties": M{"assetType": "protocol", "protocolProperties": props},
		"properties":       pqcProps("url", str(r.Out["url"]), "key_exchange", r.Group, "quantum_safety", r.KX)}
	return out
}

// pqcCBOM assembles the assets, one component per bom-ref.
func pqcCBOM(assets []pqcAsset, subjects ...string) M {
	byRef := map[string]M{}
	for _, a := range assets {
		if prev, ok := byRef[a.Ref]; ok {
			// The same asset found in several places: keep every place.
			for _, p := range a.Comp["properties"].([]M) {
				if p["name"] == "idpdbg:found_in" && !pqcHasProp(prev, p) {
					prev["properties"] = append(prev["properties"].([]M), p)
				}
			}
			continue
		}
		byRef[a.Ref] = a.Comp
	}
	refs := sortedKeys(byRef)
	comps := make([]M, 0, len(refs))
	for _, r := range refs {
		comps = append(comps, byRef[r])
	}
	var subj []string
	for _, s := range subjects {
		if s != "" && !strings.HasPrefix(strings.TrimSpace(s), "<") {
			subj = append(subj, s)
		}
	}
	md := M{"timestamp": time.Now().UTC().Format(time.RFC3339),
		"tools": M{"components": []M{{"type": "application", "name": "idpdbg", "version": version}}}}
	if len(subj) > 0 {
		md["component"] = M{"type": "application", "name": strings.Join(subj, ", ")}
	}
	return M{"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
		"serialNumber": fmt.Sprintf("urn:uuid:%s", uuid.New()), "metadata": md, "components": comps}
}

func pqcHasProp(comp, p M) bool {
	for _, q := range comp["properties"].([]M) {
		if q["name"] == p["name"] && q["value"] == p["value"] {
			return true
		}
	}
	return false
}
