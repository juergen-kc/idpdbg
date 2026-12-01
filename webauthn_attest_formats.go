package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"time"
)

// TPM (WebAuthn §8.3), Android Key (§8.4) and Apple anonymous (§8.8)
// attestation from the software authenticator, issued by the same CA as
// packed-x5c (attestation_ca, or a throwaway one). They show whether a
// relying party parses and verifies each format, and whether it trusts only
// the roots it should: Android Key and Apple attestation chain to Google's
// and Apple's roots, so a relying party that pins those must reject these.

var (
	oidTCGKpAIKCertificate = asn1.ObjectIdentifier{2, 23, 133, 8, 3}
	oidTCGTPMManufacturer  = asn1.ObjectIdentifier{2, 23, 133, 2, 1}
	oidTCGTPMModel         = asn1.ObjectIdentifier{2, 23, 133, 2, 2}
	oidTCGTPMVersion       = asn1.ObjectIdentifier{2, 23, 133, 2, 3}
	oidAndroidKeyDesc      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}
	oidAppleAnonymous      = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}
	oidExtKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 37}
)

// The TPM manufacturer ID FIDO reserves for conformance testing: honest
// for a software authenticator, and accepted by relying parties that check
// the TPM vendor list.
const tpmTestManufacturer = "id:FFFFF1D0"

// TPM 2.0 constants (TPM 2.0 Part 2).
const (
	tpmAlgRSA       = 0x0001
	tpmAlgSHA256    = 0x000B
	tpmAlgNull      = 0x0010
	tpmAlgECC       = 0x0023
	tpmECCNistP256  = 0x0003
	tpmGenerated    = 0xff544347
	tpmSTAttestCert = 0x8017
)

func tpm2B(b []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
}

// tpmPubArea encodes the credential public key as a TPMT_PUBLIC.
func tpmPubArea(pub crypto.PublicKey) ([]byte, error) {
	var b []byte
	attrs := uint32(0x00060472) // fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, noDA, sign: as Windows Hello makes them
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, errors.New("tpm attestation: only P-256 EC keys")
		}
		b = binary.BigEndian.AppendUint16(b, tpmAlgECC)
		b = binary.BigEndian.AppendUint16(b, tpmAlgSHA256)
		b = binary.BigEndian.AppendUint32(b, attrs)
		b = append(b, tpm2B(nil)...)                         // authPolicy
		b = binary.BigEndian.AppendUint16(b, tpmAlgNull)     // symmetric
		b = binary.BigEndian.AppendUint16(b, tpmAlgNull)     // scheme
		b = binary.BigEndian.AppendUint16(b, tpmECCNistP256) // curveID
		b = binary.BigEndian.AppendUint16(b, tpmAlgNull)     // kdf
		b = append(b, tpm2B(k.X.FillBytes(make([]byte, 32)))...)
		b = append(b, tpm2B(k.Y.FillBytes(make([]byte, 32)))...)
	case *rsa.PublicKey:
		b = binary.BigEndian.AppendUint16(b, tpmAlgRSA)
		b = binary.BigEndian.AppendUint16(b, tpmAlgSHA256)
		b = binary.BigEndian.AppendUint32(b, attrs)
		b = append(b, tpm2B(nil)...)
		b = binary.BigEndian.AppendUint16(b, tpmAlgNull) // symmetric
		b = binary.BigEndian.AppendUint16(b, tpmAlgNull) // scheme
		b = binary.BigEndian.AppendUint16(b, uint16(k.N.BitLen()))
		exp := uint32(k.E)
		if exp == 65537 {
			exp = 0 // the TPM's way of saying the default exponent
		}
		b = binary.BigEndian.AppendUint32(b, exp)
		b = append(b, tpm2B(k.N.Bytes())...)
	default:
		return nil, fmt.Errorf("tpm attestation: a TPM has no %T keys: use alg -7 (ES256) or -257 (RS256)", pub)
	}
	return b, nil
}

// tpmName is a TPM object's Name: its nameAlg followed by the digest of its
// public area.
func tpmName(pubArea []byte) []byte {
	h := sha256.Sum256(pubArea)
	return append(binary.BigEndian.AppendUint16(nil, tpmAlgSHA256), h[:]...)
}

// tpmCertInfo encodes the TPMS_ATTEST of a TPM2_Certify of the credential
// key, with extraData the hash of authenticatorData and clientDataHash.
func tpmCertInfo(extraData, name []byte) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint32(b, tpmGenerated)
	b = binary.BigEndian.AppendUint16(b, tpmSTAttestCert)
	signer := sha256.Sum256([]byte("idpdbg software TPM"))
	b = append(b, tpm2B(append(binary.BigEndian.AppendUint16(nil, tpmAlgSHA256), signer[:]...))...) // qualifiedSigner
	b = append(b, tpm2B(extraData)...)
	b = binary.BigEndian.AppendUint64(b, uint64(time.Now().UnixMilli())) // clockInfo.clock
	b = binary.BigEndian.AppendUint32(b, 1)                              // resetCount
	b = binary.BigEndian.AppendUint32(b, 1)                              // restartCount
	b = append(b, 1)                                                     // safe
	b = binary.BigEndian.AppendUint64(b, 0x0002000000000000)             // firmwareVersion
	b = append(b, tpm2B(name)...)                                        // attested.certify.name
	b = append(b, tpm2B(name)...)                                        // qualifiedName
	return b
}

// formatCert issues the attestation certificate for tpm, android-key or
// apple: for tpm a new attestation identity key (AIK) with an empty subject
// and the TPM device attributes, otherwise the credential key itself with
// the format's extension. Tampers break the chain or a format requirement.
func (ca *attestationCA) formatCert(format, tamper string, credPub crypto.PublicKey, ext pkix.Extension) (*x509.Certificate, crypto.Signer, error) {
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	notAfter := time.Now().Add(24 * time.Hour)
	if ca.cert.NotAfter.Before(notAfter) {
		notAfter = ca.cert.NotAfter
	}
	tpl := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, BasicConstraintsValid: true}
	var key crypto.Signer
	pub := credPub
	if format == "tpm" {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		key, pub = k, k.Public()
		// §8.3.1: version 3, empty subject, the TPM attributes in a critical
		// SAN, the AIK extended key usage, not a CA.
		attrs, _ := asn1.Marshal(pkix.RDNSequence{
			{{Type: oidTCGTPMManufacturer, Value: tpmTestManufacturer}},
			{{Type: oidTCGTPMModel, Value: "idpdbg software TPM"}},
			{{Type: oidTCGTPMVersion, Value: "id:00020000"}},
		})
		san, _ := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: attrs}})
		eku, _ := asn1.Marshal([]asn1.ObjectIdentifier{oidTCGKpAIKCertificate})
		aaguid, _ := asn1.Marshal(idpdbgAAGUID)
		tpl.ExtraExtensions = []pkix.Extension{{Id: oidSubjectAltName, Critical: true, Value: san}, {Id: oidExtKeyUsage, Value: eku}, {Id: oidFIDOGenCeAAGUID, Value: aaguid}}
		if tamper == "bad_attestation_certificate" {
			// A subject, and no AIK key usage.
			tpl.Subject = pkix.Name{CommonName: "idpdbg software TPM"}
			tpl.ExtraExtensions = tpl.ExtraExtensions[:1]
		}
	} else {
		tpl.Subject = pkix.Name{Organization: []string{"idpdbg"}, CommonName: "idpdbg software authenticator (" + format + ")"}
		tpl.ExtraExtensions = []pkix.Extension{ext}
	}
	issuer, signer := ca.cert, ca.key
	if tamper == "broken_attestation_chain" {
		imp, err := newTestCA(ca.cert.Subject.CommonName)
		if err != nil {
			return nil, nil, err
		}
		issuer, signer = &x509.Certificate{RawSubject: ca.cert.RawSubject, Subject: ca.cert.Subject, PublicKey: imp.cert.PublicKey,
			SubjectKeyId: imp.cert.SubjectKeyId}, imp.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, issuer, pub, signer)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

// androidKeyDescription is the Android Keystore attestation extension
// (KeyDescription) of a software-backed key generated on the device for
// signing, bound to this registration's client data hash.
func androidKeyDescription(challenge []byte) ([]byte, error) {
	explicit := func(tag int, v any, set bool) asn1.RawValue {
		var inner []byte
		if set {
			inner, _ = asn1.MarshalWithParams(v, "set")
		} else {
			inner, _ = asn1.Marshal(v)
		}
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: inner}
	}
	software := []asn1.RawValue{
		explicit(1, []int{2}, true), // purpose: KM_PURPOSE_SIGN
		explicit(702, 0, false),     // origin: KM_ORIGIN_GENERATED
	}
	return asn1.Marshal(struct {
		AttestationVersion       int
		AttestationSecurityLevel asn1.Enumerated
		KeymasterVersion         int
		KeymasterSecurityLevel   asn1.Enumerated
		AttestationChallenge     []byte
		UniqueID                 []byte
		SoftwareEnforced         []asn1.RawValue
		TeeEnforced              []asn1.RawValue
	}{3, 0, 4, 0, challenge, []byte{}, software, []asn1.RawValue{}}) // security level 0: Software
}

// formatAttestation builds the attestation statement for tpm, android-key
// or apple over authData (whose AAGUID the caller set) and the client data
// hash.
func formatAttestation(c *Ctx, format, tamper string, alg int, authData, cdHash []byte, credKey crypto.Signer, out M) (map[any]any, error) {
	ca, err := loadAttestationCA(c)
	if err != nil {
		return nil, err
	}
	toBeSigned := append(append([]byte{}, authData...), cdHash...)
	var stmt map[any]any
	var cert *x509.Certificate
	switch format {
	case "tpm":
		pubArea, err := tpmPubArea(credKey.Public())
		if err != nil {
			return nil, err
		}
		var aik crypto.Signer
		if cert, aik, err = ca.formatCert(format, tamper, nil, pkix.Extension{}); err != nil {
			return nil, err
		}
		extra := sha256.Sum256(toBeSigned)
		certInfo := tpmCertInfo(extra[:], tpmName(pubArea))
		sig, err := webauthnSign(aik, -7, certInfo)
		if err != nil {
			return nil, err
		}
		if tamper == "bad_attestation_signature" {
			sig[len(sig)/2] ^= 0xFF
		}
		stmt = map[any]any{"ver": "2.0", "alg": -7, "x5c": []any{cert.Raw}, "sig": sig, "certInfo": certInfo, "pubArea": pubArea}
	case "android-key":
		challenge := cdHash
		if tamper == "bad_attestation_certificate" {
			challenge = make([]byte, len(cdHash)) // not this registration's client data
		}
		desc, err := androidKeyDescription(challenge)
		if err != nil {
			return nil, err
		}
		if cert, _, err = ca.formatCert(format, tamper, credKey.Public(), pkix.Extension{Id: oidAndroidKeyDesc, Value: desc}); err != nil {
			return nil, err
		}
		sig, err := webauthnSign(credKey, alg, toBeSigned)
		if err != nil {
			return nil, err
		}
		if tamper == "bad_attestation_signature" {
			sig[len(sig)/2] ^= 0xFF
		}
		stmt = map[any]any{"alg": alg, "sig": sig, "x5c": []any{cert.Raw}}
	case "apple":
		nonce := sha256.Sum256(toBeSigned)
		if tamper == "bad_attestation_signature" || tamper == "bad_attestation_certificate" {
			nonce[0] ^= 0xFF // Apple attestation has no signature: the nonce binds it
		}
		ext, _ := asn1.Marshal(struct {
			Nonce []byte `asn1:"tag:1,explicit"`
		}{nonce[:]})
		if cert, _, err = ca.formatCert(format, tamper, credKey.Public(), pkix.Extension{Id: oidAppleAnonymous, Value: ext}); err != nil {
			return nil, err
		}
		stmt = map[any]any{"x5c": []any{cert.Raw}}
	default:
		return nil, fmt.Errorf("attestation format %q", format)
	}
	info := M{"format": format, "certificate": certDetail(cert), "ca": ca.cert.Subject.String()}
	if ca.generated {
		info["root"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
		info["note"] = "a throwaway CA made for this run; pass attestation_ca (its certificate and key) to use one the relying party trusts"
	}
	switch format {
	case "tpm":
		info["aaguid"] = formatAAGUID(idpdbgAAGUID)
		info["tpm_manufacturer"] = tpmTestManufacturer + " (FIDO conformance testing)"
	case "android-key":
		info["trust"] = "a relying party that accepts only Google's hardware attestation roots must reject this; the key description says Software, not TEE or StrongBox"
	case "apple":
		info["trust"] = "a relying party that accepts only Apple's WebAuthn root must reject this"
	}
	out["attestation"] = info
	return stmt, nil
}

// verifyFormatAttestation checks a tpm, android-key or apple statement.
// bound reports whether x5c[0] is verifiably tied to this registration.
func verifyFormatAttestation(cs *Checks, fmtName string, stmt map[any]any, authBytes, clientHash []byte, ad *authData, certs []*x509.Certificate) (bound bool) {
	if clientHash == nil {
		cs.add("attestation ("+fmtName+")", "warn", "not verified: client_data_json is needed", "WebAuthn §8")
		return false
	}
	if len(certs) == 0 {
		cs.add("attestation certificate ("+fmtName+")", "fail", "x5c is missing or does not parse", "WebAuthn §8")
		return false
	}
	leaf := certs[0]
	toBeSigned := append(append([]byte{}, authBytes...), clientHash...)
	extension := func(oid asn1.ObjectIdentifier) []byte {
		for _, e := range leaf.Extensions {
			if e.Id.Equal(oid) {
				return e.Value
			}
		}
		return nil
	}
	switch fmtName {
	case "tpm":
		ref := "WebAuthn §8.3"
		ver, _ := stmt["ver"].(string)
		cs.ok(ver == "2.0", "TPM version is 2.0", "ver="+ver, ref)
		pubArea, _ := stmt["pubArea"].([]byte)
		certInfo, _ := stmt["certInfo"].([]byte)
		tpmKey, err := tpmPubAreaKey(pubArea)
		cs.ok(err == nil && publicKeysEqual(tpmKey, ad.CredKey), "pubArea is the credential public key", detailOr(err, ""), ref+" step 2")
		ok := len(certInfo) > 6 && binary.BigEndian.Uint32(certInfo) == tpmGenerated && binary.BigEndian.Uint16(certInfo[4:]) == tpmSTAttestCert
		cs.ok(ok, "certInfo is a TPM-generated certify statement", "magic TPM_GENERATED_VALUE, type TPM_ST_ATTEST_CERTIFY", ref+" step 4")
		extra, name := tpmAttestFields(certInfo)
		algID, _ := stmt["alg"].(int64)
		var digest []byte
		if hf := coseHash(algID); hf != nil {
			hh := hf()
			hh.Write(toBeSigned)
			digest = hh.Sum(nil)
		}
		cs.ok(digest != nil && bytes.Equal(extra, digest), "certInfo extraData is the hash of authenticatorData and clientDataHash", fmt.Sprintf("with the hash of alg %d", algID), ref+" step 4")
		wantName := tpmObjectName(pubArea)
		cs.ok(wantName != nil && bytes.Equal(name, wantName), "certInfo names the attested key (pubArea)", "", ref+" step 4")
		sig, _ := stmt["sig"].([]byte)
		err = webauthnVerify(coseAlgs[algID], leaf.PublicKey, certInfo, sig)
		sigOK := cs.ok(err == nil, "attestation signature (tpm, AIK over certInfo)", detailOr(err, "by the AIK certificate's key"), ref+" step 5")
		cs.ok(leaf.Version == 3 && len(leaf.Subject.Names) == 0 && !leaf.IsCA, "AIK certificate: version 3, empty subject, not a CA", leaf.Subject.String(), ref+".1")
		hasEKU := false
		for _, u := range leaf.UnknownExtKeyUsage {
			hasEKU = hasEKU || u.Equal(oidTCGKpAIKCertificate)
		}
		cs.ok(hasEKU, "AIK certificate has the tcg-kp-AIKCertificate key usage", "", ref+".1")
		cs.ok(tpmSANManufacturer(extension(oidSubjectAltName)) != "", "AIK certificate names the TPM (SAN with manufacturer, model, version)", tpmSANManufacturer(extension(oidSubjectAltName)), ref+".1")
		if v := extension(oidFIDOGenCeAAGUID); v != nil {
			var aaguid []byte
			_, err := asn1.Unmarshal(v, &aaguid)
			cs.ok(err == nil && bytes.Equal(aaguid, ad.AAGUID), "AIK certificate AAGUID matches the authenticator data", uuidString(aaguid), ref+".1")
		}
		return sigOK && ok && digest != nil && bytes.Equal(extra, digest) && wantName != nil && bytes.Equal(name, wantName)
	case "android-key":
		ref := "WebAuthn §8.4"
		algID, _ := stmt["alg"].(int64)
		sig, _ := stmt["sig"].([]byte)
		err := webauthnVerify(coseAlgs[algID], leaf.PublicKey, toBeSigned, sig)
		sigOK := cs.ok(err == nil, "attestation signature (android-key)", detailOr(err, "by the attested key"), ref)
		keyOK := cs.ok(publicKeysEqual(leaf.PublicKey, ad.CredKey), "attestation certificate key is the credential key", "", ref)
		desc := extension(oidAndroidKeyDesc)
		var kd struct {
			AttestationVersion       int
			AttestationSecurityLevel asn1.Enumerated
			KeymasterVersion         int
			KeymasterSecurityLevel   asn1.Enumerated
			AttestationChallenge     []byte
			UniqueID                 []byte
			SoftwareEnforced         asn1.RawValue
			TeeEnforced              asn1.RawValue
		}
		if _, err := asn1.Unmarshal(desc, &kd); desc == nil || err != nil {
			cs.add("Android key description", "fail", "the attestation certificate has no parsable 1.3.6.1.4.1.11129.2.1.17 extension", ref)
			return false
		}
		chOK := cs.ok(bytes.Equal(kd.AttestationChallenge, clientHash), "attestationChallenge is the client data hash", "", ref)
		level := map[asn1.Enumerated]string{0: "Software", 1: "TrustedEnvironment", 2: "StrongBox"}[kd.AttestationSecurityLevel]
		cs.add("key security level", map[bool]string{true: "warn", false: "info"}[kd.AttestationSecurityLevel == 0], level+": a relying party that wants hardware-backed keys checks teeEnforced only", ref)
		sw, tee := androidAuthList(kd.SoftwareEnforced.Bytes), androidAuthList(kd.TeeEnforced.Bytes)
		_, allSW := sw[600]
		_, allTEE := tee[600]
		cs.ok(!allSW && !allTEE, "key is scoped to this RP (no allApplications)", "", ref)
		origin, purpose := tee[702], tee[1]
		if origin == nil {
			origin = sw[702]
		}
		if purpose == nil {
			purpose = sw[1]
		}
		var o int
		_, oerr := asn1.Unmarshal(origin, &o)
		cs.ok(origin != nil && oerr == nil && o == 0, "key was generated on the device (origin KM_ORIGIN_GENERATED)", "", ref)
		var ps []int
		_, perr := asn1.UnmarshalWithParams(purpose, &ps, "set")
		signs := false
		for _, p := range ps {
			signs = signs || p == 2
		}
		cs.ok(purpose != nil && perr == nil && signs, "key purpose includes signing (KM_PURPOSE_SIGN)", "", ref)
		return sigOK && keyOK && chOK
	case "apple":
		ref := "WebAuthn §8.8"
		var ext struct {
			Nonce []byte `asn1:"tag:1,explicit"`
		}
		raw := extension(oidAppleAnonymous)
		_, err := asn1.Unmarshal(raw, &ext)
		nonce := sha256.Sum256(toBeSigned)
		nOK := cs.ok(raw != nil && err == nil && bytes.Equal(ext.Nonce, nonce[:]), "certificate nonce is the hash of authenticatorData and clientDataHash", "", ref+" step 4")
		keyOK := cs.ok(publicKeysEqual(leaf.PublicKey, ad.CredKey), "attestation certificate key is the credential key", "", ref+" step 5")
		return nOK && keyOK
	}
	return false
}

// coseHash is the hash a COSE signature algorithm uses.
func coseHash(alg int64) func() hash.Hash {
	switch alg {
	case -7, -37, -257:
		return sha256.New
	case -35, -38, -258:
		return sha512.New384
	case -36, -39, -259:
		return sha512.New
	case -65535:
		return sha1.New
	}
	return nil
}

// tpmObjectName is the Name of the object a TPMT_PUBLIC describes, hashed
// with the nameAlg it states.
func tpmObjectName(pubArea []byte) []byte {
	if len(pubArea) < 4 {
		return nil
	}
	alg := binary.BigEndian.Uint16(pubArea[2:])
	var h hash.Hash
	switch alg {
	case 0x0004:
		h = sha1.New()
	case tpmAlgSHA256:
		h = sha256.New()
	case 0x000C:
		h = sha512.New384()
	case 0x000D:
		h = sha512.New()
	default:
		return nil
	}
	h.Write(pubArea)
	return h.Sum(binary.BigEndian.AppendUint16(nil, alg))
}

// tpmPubAreaKey reads the public key from a TPMT_PUBLIC, whatever its
// attributes, policy and schemes.
func tpmPubAreaKey(b []byte) (crypto.PublicKey, error) {
	bad := errors.New("pubArea is not a TPMT_PUBLIC")
	u16 := func() (uint16, bool) {
		if len(b) < 2 {
			return 0, false
		}
		v := binary.BigEndian.Uint16(b)
		b = b[2:]
		return v, true
	}
	t2b := func() ([]byte, bool) {
		n, ok := u16()
		if !ok || len(b) < int(n) {
			return nil, false
		}
		v := b[:n]
		b = b[n:]
		return v, true
	}
	typ, ok := u16()
	if !ok || len(b) < 6 {
		return nil, bad
	}
	b = b[6:]                // nameAlg, objectAttributes
	if _, ok := t2b(); !ok { // authPolicy
		return nil, bad
	}
	// symmetric: an algorithm, then key bits and mode unless TPM_ALG_NULL.
	if sym, ok := u16(); !ok {
		return nil, bad
	} else if sym != tpmAlgNull && len(b) >= 4 {
		b = b[4:]
	}
	// scheme: an algorithm, then a hash unless TPM_ALG_NULL.
	if sch, ok := u16(); !ok {
		return nil, bad
	} else if sch != tpmAlgNull && len(b) >= 2 {
		b = b[2:]
	}
	switch typ {
	case tpmAlgRSA:
		if len(b) < 6 {
			return nil, bad
		}
		e := binary.BigEndian.Uint32(b[2:])
		b = b[6:]
		if e == 0 {
			e = 65537
		}
		n, ok := t2b()
		if !ok || len(n) == 0 {
			return nil, bad
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(e)}, nil
	case tpmAlgECC:
		curve, ok := u16()
		if !ok {
			return nil, bad
		}
		if kdf, ok := u16(); !ok {
			return nil, bad
		} else if kdf != tpmAlgNull && len(b) >= 2 {
			b = b[2:]
		}
		x, ok1 := t2b()
		y, ok2 := t2b()
		if !ok1 || !ok2 {
			return nil, bad
		}
		c := map[uint16]elliptic.Curve{0x0003: elliptic.P256(), 0x0004: elliptic.P384(), 0x0005: elliptic.P521()}[curve]
		if c == nil {
			return nil, fmt.Errorf("pubArea: TPM curve %#04x", curve)
		}
		return &ecdsa.PublicKey{Curve: c, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
	}
	return nil, fmt.Errorf("pubArea: TPM key type %#04x", typ)
}

// tpmAttestFields reads extraData and the certified Name from a TPMS_ATTEST.
func tpmAttestFields(b []byte) (extraData, name []byte) {
	next := func() []byte {
		if len(b) < 2 {
			b = nil
			return nil
		}
		n := int(binary.BigEndian.Uint16(b))
		if len(b) < 2+n {
			b = nil
			return nil
		}
		v := b[2 : 2+n]
		b = b[2+n:]
		return v
	}
	if len(b) < 6 {
		return nil, nil
	}
	b = b[6:]
	next() // qualifiedSigner
	extraData = next()
	if len(b) < 17+8 {
		return extraData, nil
	}
	b = b[17+8:] // clockInfo, firmwareVersion
	return extraData, next()
}

// tpmSANManufacturer returns the TPM manufacturer named in an AIK
// certificate's SAN, or "".
func tpmSANManufacturer(san []byte) string {
	var names []asn1.RawValue
	if _, err := asn1.Unmarshal(san, &names); err != nil {
		return ""
	}
	for _, n := range names {
		if n.Class != asn1.ClassContextSpecific || n.Tag != 4 {
			continue
		}
		var rdns pkix.RDNSequence
		if _, err := asn1.Unmarshal(n.Bytes, &rdns); err != nil {
			continue
		}
		var mf, model, ver string
		for _, rdn := range rdns {
			for _, atv := range rdn {
				s, _ := atv.Value.(string)
				switch {
				case atv.Type.Equal(oidTCGTPMManufacturer):
					mf = s
				case atv.Type.Equal(oidTCGTPMModel):
					model = s
				case atv.Type.Equal(oidTCGTPMVersion):
					ver = s
				}
			}
		}
		if mf != "" && model != "" && ver != "" {
			return mf + ", " + model + ", " + ver
		}
	}
	return ""
}

// androidAuthList maps an AuthorizationList's tags to their inner encoding.
func androidAuthList(b []byte) map[int][]byte {
	out := map[int][]byte{}
	for len(b) > 0 {
		var v asn1.RawValue
		rest, err := asn1.Unmarshal(b, &v)
		if err != nil {
			break
		}
		if v.Class == asn1.ClassContextSpecific {
			out[v.Tag] = v.Bytes
		}
		b = rest
	}
	return out
}
