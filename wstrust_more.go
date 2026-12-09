package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // WS-Trust's PSHA1 computed key is defined with SHA-1
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/beevik/etree"
)

// WS-Trust beyond bearer tokens: proof-of-possession keys (holder-of-key
// tokens, WS-Trust 1.3 §4.4.3-4.4.4, §9.1), and renewing and cancelling
// tokens (§5, §6).

const (
	trustRef = "WS-Trust 1.3"
	nsDS     = "http://www.w3.org/2000/09/xmldsig#"
)

// pSHA1 is P_SHA-1 (RFC 2246 §5), which WS-Trust's PSHA1 computed key
// uses with the requestor's entropy as secret and the issuer's as seed.
func pSHA1(secret, seed []byte, n int) []byte {
	var out []byte
	a := seed
	for len(out) < n {
		m := hmac.New(sha1.New, secret)
		m.Write(a)
		a = m.Sum(nil)
		m = hmac.New(sha1.New, secret)
		m.Write(a)
		m.Write(seed)
		out = append(out, m.Sum(nil)...)
	}
	return out[:n]
}

func b64Text(el *etree.Element) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text(el)), ""))
}

func keyFingerprint(b []byte) string {
	h := sha256.Sum256(b)
	return fmt.Sprintf("SHA-256 %X…", h[:8])
}

// addPoPRequest adds the key elements of a holder-of-key RST and returns
// what the requestor keeps: its entropy, or its RSA key.
func addPoPRequest(c *Ctx, v trustVersion, rst *etree.Element, keyType string, out M) ([]byte, *rsa.PrivateKey, error) {
	switch keyType {
	case "symmetric":
		rst.CreateElement("trust:KeyType").SetText(v.NS + "/SymmetricKey")
		entropy := make([]byte, 32)
		rand.Read(entropy)
		bs := rst.CreateElement("trust:Entropy").CreateElement("trust:BinarySecret")
		bs.CreateAttr("Type", v.NS+"/Nonce")
		bs.SetText(base64.StdEncoding.EncodeToString(entropy))
		rst.CreateElement("trust:KeySize").SetText("256")
		out["proof_request"] = M{"key_type": "symmetric", "requestor_entropy": keyFingerprint(entropy), "key_size": 256}
		return entropy, nil, nil
	case "asymmetric":
		rst.CreateElement("trust:KeyType").SetText(v.NS + "/PublicKey")
		var key *rsa.PrivateKey
		if s := c.Str("proof_key"); s != "" {
			k, err := loadRSAKey(s)
			if err != nil {
				return nil, nil, fmt.Errorf("proof_key: %w", err)
			}
			key = k
		} else {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				return nil, nil, err
			}
			key = k
		}
		kv := rst.CreateElement("trust:UseKey").CreateElement("ds:KeyInfo")
		kv.CreateAttr("xmlns:ds", nsDS)
		rk := kv.CreateElement("ds:KeyValue").CreateElement("ds:RSAKeyValue")
		rk.CreateElement("ds:Modulus").SetText(base64.StdEncoding.EncodeToString(key.N.Bytes()))
		rk.CreateElement("ds:Exponent").SetText(base64.StdEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()))
		der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
		out["proof_request"] = M{"key_type": "asymmetric", "public_key": keyFingerprint(der), "key_size": key.N.BitLen()}
		return nil, key, nil
	}
	rst.CreateElement("trust:KeyType").SetText(v.Bearer)
	return nil, nil, nil
}

// tokenElement returns the token from an RSTR, decrypted with rp_key when
// the STS encrypted it to the relying party.
func tokenElement(root *etree.Element, ex *samlExpect) *etree.Element {
	var rsts []*etree.Element
	findAll(root, "RequestedSecurityToken", &rsts)
	if len(rsts) == 0 || len(rsts[0].ChildElements()) == 0 {
		return nil
	}
	tok := rsts[0].ChildElements()[0]
	if (tok.Tag == "EncryptedData" || tok.Tag == "EncryptedAssertion") && ex.SPKey != nil {
		if a, err := decryptAssertion(tok, ex.SPKey); err == nil {
			return a
		}
		return nil
	}
	return tok
}

// holderOfKey finds the token's holder-of-key confirmation: its method and
// the KeyInfo naming the key (SAML 2.0 SubjectConfirmation/
// SubjectConfirmationData, SAML 1.1 SubjectConfirmation).
func holderOfKey(tok *etree.Element) (methods []string, keyInfo *etree.Element) {
	var scs []*etree.Element
	findAll(tok, "SubjectConfirmation", &scs)
	for _, sc := range scs {
		m := sc.SelectAttrValue("Method", "")
		if m == "" {
			m = text(kid(sc, "ConfirmationMethod"))
		}
		methods = append(methods, m)
		if strings.HasSuffix(m, ":cm:holder-of-key") && keyInfo == nil {
			var kis []*etree.Element
			findAll(sc, "KeyInfo", &kis)
			if len(kis) > 0 {
				keyInfo = kis[0]
			}
		}
	}
	return methods, keyInfo
}

// checkPoP checks the proof-of-possession part of an RSTR and the token's
// holder-of-key confirmation against what was asked for.
func checkPoP(cs *Checks, v trustVersion, root *etree.Element, ex *samlExpect, keyType string, entropy []byte, key *rsa.PrivateKey, out M) {
	var rstrs []*etree.Element
	findAll(root, "RequestSecurityTokenResponse", &rstrs)
	if root.Tag == "RequestSecurityTokenResponse" {
		rstrs = append([]*etree.Element{root}, rstrs...)
	}
	if len(rstrs) == 0 {
		return
	}
	r := rstrs[0]
	gotType := text(kid(r, "KeyType"))
	if gotType != "" {
		cs.ok(strings.HasSuffix(gotType, map[string]string{"symmetric": "/SymmetricKey", "asymmetric": "/PublicKey"}[keyType]), "RSTR key type is the requested one", gotType, trustRef+" §4.4.3")
	}
	proof := M{"key_type": keyType}
	out["proof_key"] = proof
	var proofKey []byte
	if keyType == "symmetric" {
		pt := kid(r, "RequestedProofToken")
		if !cs.ok(pt != nil, "RSTR carries a proof token (RequestedProofToken)", "", trustRef+" §4.4.4") {
			return
		}
		size := 256
		if s, err := strconv.Atoi(text(kid(r, "KeySize"))); err == nil && s > 0 {
			size = s
		}
		switch {
		case kid(pt, "ComputedKey") != nil:
			alg := text(kid(pt, "ComputedKey"))
			cs.ok(alg == v.NS+"/CK/PSHA1", "computed key algorithm is PSHA1", alg, trustRef+" §4.4.4")
			srv, err := b64Text(kid(r, "Entropy", "BinarySecret"))
			if !cs.ok(err == nil && len(srv) > 0, "issuer entropy present for the computed key", detailOr(err, fmt.Sprintf("%d bytes", len(srv))), trustRef+" §4.4.4") {
				return
			}
			proofKey = pSHA1(entropy, srv, size/8)
			proof["source"] = "computed: P_SHA-1(requestor entropy, issuer entropy)"
		case kid(pt, "BinarySecret") != nil:
			var err error
			if proofKey, err = b64Text(kid(pt, "BinarySecret")); err != nil {
				cs.add("proof token", "fail", err.Error(), trustRef+" §4.4.4")
				return
			}
			proof["source"] = "issued by the STS (BinarySecret)"
			cs.add("requestor entropy used", "info", "the STS chose the key itself instead of combining its entropy with the requestor's", trustRef+" §4.4.4")
		case kid(pt, "EncryptedKey") != nil:
			proof["source"] = "encrypted to the requestor (EncryptedKey)"
			cs.add("proof token", "info", "encrypted to the requestor's key, which idpdbg does not hold here", trustRef+" §4.4.4")
		default:
			cs.add("proof token", "fail", "RequestedProofToken has neither ComputedKey, BinarySecret nor EncryptedKey", trustRef+" §4.4.4")
			return
		}
		if proofKey != nil {
			proof["size"], proof["fingerprint"] = len(proofKey)*8, keyFingerprint(proofKey)
			cs.warn(len(proofKey)*8 >= 128, "proof key is at least 128 bits", fmt.Sprintf("%d bits", len(proofKey)*8), trustRef+" §4.4.4")
		}
	} else if kid(r, "RequestedProofToken") != nil {
		cs.add("proof token", "info", "an asymmetric key needs no proof token: the requestor holds the private key", trustRef+" §4.4.3")
	}

	// A holder-of-key token has no bearer confirmation, as requested.
	for i, ck := range *cs {
		if ck.Name == "assertion: bearer SubjectConfirmation present" {
			(*cs)[i].Status, (*cs)[i].Detail = "info", "a holder-of-key token, as requested, has no bearer confirmation"
		}
	}
	tok := tokenElement(root, ex)
	if tok == nil {
		cs.add("token: holder-of-key confirmation", "warn", "the token could not be read (pass rp_key if it is encrypted to the relying party)", trustRef+" §9.1")
		return
	}
	methods, ki := holderOfKey(tok)
	if !cs.ok(ki != nil, "token: holder-of-key confirmation with a key", "confirmation methods: "+strings.Join(methods, ", "), "SAML 2.0 Profiles §3.1; SAML 1.1 Core §2.4.2.3") {
		return
	}
	if keyType == "asymmetric" {
		match, how := false, ""
		var mods []*etree.Element
		findAll(ki, "Modulus", &mods)
		for _, m := range mods {
			if b, err := b64Text(m); err == nil && new(big.Int).SetBytes(b).Cmp(key.N) == 0 {
				match, how = true, "RSAKeyValue"
			}
		}
		var certs []*etree.Element
		findAll(ki, "X509Certificate", &certs)
		for _, ce := range certs {
			if der, err := b64Text(ce); err == nil {
				if cert, err := x509.ParseCertificate(der); err == nil && publicKeysEqual(cert.PublicKey, &key.PublicKey) {
					match, how = true, "X509Certificate"
				}
			}
		}
		cs.ok(match, "token: confirmation key is the requestor's public key", how, trustRef+" §4.4.3")
		return
	}
	// Symmetric: the token carries the proof key encrypted to the relying
	// party, which only the relying party's key can open.
	var eks []*etree.Element
	findAll(ki, "EncryptedKey", &eks)
	switch {
	case len(eks) == 0:
		if bs := kid(ki, "BinarySecret"); bs != nil {
			cs.add("token: confirmation key", "warn", "the proof key is in the token in the clear (BinarySecret)", trustRef+" §9.1")
		} else {
			cs.add("token: confirmation key", "info", "the KeyInfo names no encrypted key", trustRef+" §9.1")
		}
	case ex.SPKey == nil:
		cs.add("token: confirmation key is the proof key", "info", "not checked: the key is encrypted to the relying party; pass rp_key to compare it with the proof key", trustRef+" §9.1")
	default:
		cipherValue := func(el *etree.Element) ([]byte, error) { return b64Text(kid(el, "CipherData", "CipherValue")) }
		k, err := unwrapEncryptedKey(eks[0], ex.SPKey, cipherValue)
		if err != nil {
			cs.add("token: confirmation key is the proof key", "fail", "the relying party's key does not unwrap it: "+err.Error(), trustRef+" §9.1")
		} else if proofKey != nil {
			cs.ok(hmac.Equal(k, proofKey), "token: confirmation key is the proof key", "the relying party and the requestor hold the same key", trustRef+" §9.1")
		}
	}
}

// ---- renew and cancel ----

func tokenTypeOf(tok *etree.Element) string {
	if tok.Tag == "Assertion" && tok.NamespaceURI() == nsSAML11 {
		return tokenSAML11
	}
	return tokenSAML2
}

// tokenExpiry reads a SAML token's Conditions NotOnOrAfter.
func tokenExpiry(tok *etree.Element) (time.Time, bool) {
	if cond := kid(tok, "Conditions"); cond != nil {
		return samlTime(cond.SelectAttrValue("NotOnOrAfter", ""))
	}
	return time.Time{}, false
}

func tokenID(tok *etree.Element) string {
	if id := tok.SelectAttrValue("ID", ""); id != "" {
		return id
	}
	return tok.SelectAttrValue("AssertionID", "")
}

func readToken(s string) (*etree.Element, error) {
	tok := etree.NewDocument()
	if err := tok.ReadFromString(s); err != nil || tok.Root() == nil {
		return nil, errors.New("token must be the token XML (e.g. a SAML assertion, as wstrust issue returns it in decrypted_token_xml or the RSTR)")
	}
	return tok.Root(), nil
}

func trustSOAP(c *Ctx, cs *Checks, out M, v trustVersion, action string, rst *etree.Element, ref string) *etree.Element {
	root, status, err := soapCall(c, c.Str("endpoint"), v.NS+"/RST/"+action, rst)
	out["status"] = status
	if err != nil {
		cs.add("STS response", "fail", err.Error(), ref)
		return nil
	}
	if f := soapFault(root); f != "" {
		cs.add("STS response", "fail", "SOAP fault: "+f+unsupportedHint(f, action), trustRef+" §11")
		return nil
	}
	cs.ok(status == 200, "STS response", fmt.Sprintf("HTTP %d", status), ref)
	return root
}

func runWSTrustRenew(c *Ctx) (M, error) {
	v := trustVersions[c.Str("version")]
	old, err := readToken(c.Str("token"))
	if err != nil {
		return nil, err
	}
	_, trusted, err := wsfedTrust(c)
	if err != nil {
		return nil, err
	}
	var cs Checks
	out := M{"endpoint": c.Str("endpoint")}
	defer func() { out["checks"] = cs }()
	rst := trustRST(v, "Renew")
	rst.CreateElement("trust:TokenType").SetText(tokenTypeOf(old))
	rst.CreateElement("trust:RenewTarget").AddChild(old.Copy())
	root := trustSOAP(c, &cs, out, v, "Renew", rst, trustRef+" §5")
	if root == nil {
		return out, nil
	}
	ex, err := wsExpect(c, trusted, c.Str("applies_to"))
	if err != nil {
		return nil, err
	}
	r, err := analyzeRSTR(&cs, root, ex, trustRef+" §5")
	for k, val := range r {
		out[k] = val
	}
	if err != nil {
		cs.add("STS renewed the token", "fail", err.Error(), trustRef+" §5")
		return out, nil
	}
	nt := tokenElement(root, ex)
	if nt == nil {
		return out, nil
	}
	cs.add("STS renewed the token", "pass", "", trustRef+" §5")
	cs.warn(tokenID(nt) != tokenID(old), "renewed token is a new token (new ID)", tokenID(old)+" -> "+tokenID(nt), trustRef+" §5")
	oe, ok1 := tokenExpiry(old)
	ne, ok2 := tokenExpiry(nt)
	if ok1 && ok2 {
		cs.ok(ne.After(oe), "renewed token lasts longer", "was "+oe.UTC().Format(time.RFC3339)+", now "+ne.UTC().Format(time.RFC3339), trustRef+" §5")
	}
	return out, nil
}

func runWSTrustCancel(c *Ctx) (M, error) {
	v := trustVersions[c.Str("version")]
	tok, err := readToken(c.Str("token"))
	if err != nil {
		return nil, err
	}
	var cs Checks
	out := M{"endpoint": c.Str("endpoint")}
	defer func() { out["checks"] = cs }()
	rst := trustRST(v, "Cancel")
	rst.CreateElement("trust:CancelTarget").AddChild(tok.Copy())
	root := trustSOAP(c, &cs, out, v, "Cancel", rst, trustRef+" §6")
	if root == nil {
		return out, nil
	}
	var done []*etree.Element
	findAll(root, "RequestedTokenCancelled", &done)
	if !cs.ok(len(done) > 0, "STS cancelled the token (RequestedTokenCancelled)", "", trustRef+" §6") {
		return out, nil
	}
	if c.Bool("validate_after") {
		vres, err := runWSTrustValidate(c)
		if err != nil {
			return out, err
		}
		out["validate_after"] = M{"status_code": vres["status_code"], "reason": vres["reason"]}
		cs.ok(!strings.HasSuffix(str(vres["status_code"]), "/status/valid"), "a cancelled token no longer validates", str(vres["status_code"])+" "+str(vres["reason"]), trustRef+" §6")
	}
	return out, nil
}

// unsupportedHint explains a fault to Validate, Renew or Cancel: STSs
// built on Windows Identity Foundation, AD FS among them, support only
// Issue and answer the others with InvalidRequest (ID3141 in AD FS's log).
func unsupportedHint(fault, action string) string {
	if strings.Contains(fault, "ActionNotSupported") || strings.Contains(fault, "InvalidRequest") {
		return " (the STS may not support " + action + "; AD FS supports only Issue)"
	}
	return ""
}

// popFaultHint explains a fault to a holder-of-key Issue request with what
// AD FS requires, since its faults are generic (ID3035, ID3037) and the
// reason is only in its event log.
func popFaultHint(fault, keyType string) string {
	switch {
	case keyType == "symmetric" && strings.Contains(fault, "RequestFailed"):
		return " (AD FS issues symmetric proof keys only for relying parties with an encryption certificate: ID4007 in its log)"
	case keyType == "asymmetric" && strings.Contains(fault, "InvalidRequest"):
		return " (the STS may require proof of possession of the key, a request signed with it, which idpdbg does not send: AD FS logs ID3092)"
	}
	return ""
}
