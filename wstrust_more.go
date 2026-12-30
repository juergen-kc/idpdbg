package main

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // WS-Trust's PSHA1 computed key is defined with SHA-1
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/beevik/etree"
	"github.com/google/uuid"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"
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
func addPoPRequest(c *Ctx, v trustVersion, rst *etree.Element, keyType string, out M) ([]byte, *proofSigner, error) {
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
		ps, err := newProofSigner(c, key)
		if err != nil {
			return nil, nil, err
		}
		// UseKey carries the certificate whose key signs the request (the
		// same certificate is in the security header): proof of possession,
		// which WIF-based STSs such as AD FS require. AD FS reads UseKey
		// with its token handlers and matches the token against the ones
		// that signed the message: an RSAKeyValue matches none (ID3092), and
		// it cannot read a SecurityTokenReference (ID3165, ID4065).
		bst := rst.CreateElement("trust:UseKey").CreateElement("o:BinarySecurityToken")
		bst.CreateAttr("xmlns:o", nsWSSE)
		bst.CreateAttr("ValueType", wsseX509v3)
		bst.CreateAttr("EncodingType", wsseBase64)
		bst.SetText(base64.StdEncoding.EncodeToString(ps.cert))
		der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
		out["proof_request"] = M{"key_type": "asymmetric", "public_key": keyFingerprint(der), "key_size": key.N.BitLen(),
			"proof_of_possession": "the request is signed with the key (" + ps.certSource + ", " + map[bool]string{false: "rsa-sha256", true: "rsa-sha1"}[ps.sha1] + ")"}
		return nil, ps, nil
	}
	rst.CreateElement("trust:KeyType").SetText(v.Bearer)
	return nil, nil, nil
}

// tokenElement returns the token from an RSTR, decrypted with rp_key when
// the STS encrypted it to the relying party. It is the token analyzeRSTR
// checked: the first RSTR's own RequestedSecurityToken, not the first one
// anywhere in the message (a SOAP header could carry a decoy).
func tokenElement(root *etree.Element, ex *samlExpect) *etree.Element {
	var rstrs []*etree.Element
	if root.Tag == "RequestSecurityTokenResponse" {
		rstrs = []*etree.Element{root}
	}
	findAll(root, "RequestSecurityTokenResponse", &rstrs)
	if len(rstrs) == 0 {
		return nil
	}
	rst := kid(rstrs[0], "RequestedSecurityToken")
	if rst == nil || len(rst.ChildElements()) == 0 {
		return nil
	}
	tok := rst.ChildElements()[0]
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
	// Only the token's own subject: Assertion/Subject in SAML 2.0, the
	// statements' Subject in SAML 1.1. A confirmation nested elsewhere (an
	// Advice assertion, say) is not this token's.
	subjects := kids(tok, "Subject")
	for _, st := range tok.ChildElements() {
		if st.Tag != "Advice" {
			subjects = append(subjects, kids(st, "Subject")...)
		}
	}
	var scs []*etree.Element
	for _, s := range subjects {
		scs = append(scs, kids(s, "SubjectConfirmation")...)
	}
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
		// idpdbg asked for 256 bits. The STS may answer with another size,
		// but P_SHA-1 output (and its CPU) grows with it, so a size outside
		// what any symmetric proof key uses is refused rather than computed.
		size := 256
		if ks := text(kid(r, "KeySize")); ks != "" {
			s, err := strconv.Atoi(ks)
			if !cs.ok(err == nil && s >= 64 && s <= 4096 && s%8 == 0, "RSTR KeySize is a usable proof key size", "KeySize "+ks+" (idpdbg requested 256; it accepts 64 to 4096 bits, a multiple of 8)", trustRef+" §4.4.4") {
				return
			}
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
	if r := firstRSTR(root); r != nil {
		if e := kid(r, "RequestedTokenCancelled"); e != nil {
			done = append(done, e)
		}
	}
	if !cs.ok(len(done) > 0, "STS cancelled the token (RequestedTokenCancelled)", "in the RequestSecurityTokenResponse", trustRef+" §6") {
		return out, nil
	}
	if c.Bool("validate_after") {
		vres, err := runWSTrustValidate(c)
		if err != nil {
			return out, err
		}
		out["validate_after"] = M{"status_code": vres["status_code"], "reason": vres["reason"]}
		// Only an explicit status other than valid shows the token is gone;
		// a fault or an answer without a status shows nothing.
		code := str(vres["status_code"])
		cs.ok(code != "" && !strings.HasSuffix(code, "/status/valid"), "a cancelled token no longer validates",
			map[bool]string{true: code + " " + str(vres["reason"]), false: "the STS returned no validation status, so this could not be determined"}[code != ""], trustRef+" §6")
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
	case keyType == "asymmetric" && strings.Contains(fault, "FailedAuthentication"):
		return " (at certificatemixed the proof certificate is the credential: AD FS must trust its chain and map it to a user, so pass proof_key and proof_cert; a self-signed one fails with ID4070)"
	case keyType == "asymmetric" && strings.Contains(fault, "InvalidSecurity"):
		return " (AD FS takes a proof key only at certificatemixed, from a certificate it maps to a user (proof_key and proof_cert), signed with rsa-sha1 (algorithm suite Basic256: signature_algorithm rsa-sha1); usernamemixed accepts no certificate)"
	}
	return ""
}

const (
	wsseX509v3      = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3"
	wsseBase64      = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary"
	xmlExcC14N      = "http://www.w3.org/2001/10/xml-exc-c14n#"
	xmlRSASHA256    = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	xmlDigestSHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
	xmlRSASHA1      = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
	xmlDigestSHA1   = "http://www.w3.org/2000/09/xmldsig#sha1"
)

// proofSigner signs a WS-Trust request with the asymmetric proof key: the
// key's certificate goes in the security header as a BinarySecurityToken,
// and a signature with the key over the Timestamp makes it an endorsing
// token (WS-SecurityPolicy 1.2 §8.4), which UseKey refers to.
type proofSigner struct {
	key        *rsa.PrivateKey
	cert       []byte
	id         string
	certSource string
	sha1       bool // algorithm suite Basic256, which AD FS's certificatemixed requires
}

func newProofSigner(c *Ctx, key *rsa.PrivateKey) (*proofSigner, error) {
	ps := &proofSigner{key: key, id: "uuid-" + uuid.NewString() + "-1", sha1: c.Str("signature_algorithm") == "rsa-sha1"}
	if s := c.Str("proof_cert"); s != "" {
		certs, err := loadCerts(s)
		if err != nil || len(certs) == 0 {
			return nil, fmt.Errorf("proof_cert: %v", err)
		}
		pub, ok := certs[0].PublicKey.(*rsa.PublicKey)
		if !ok || !pub.Equal(&key.PublicKey) {
			return nil, errors.New("proof_cert does not belong to proof_key")
		}
		ps.cert, ps.certSource = certs[0].Raw, "certificate from proof_cert"
		return ps, nil
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "idpdbg WS-Trust proof key"},
		NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	ps.cert, ps.certSource = der, "self-signed certificate"
	return ps, nil
}

// sign adds the BinarySecurityToken and a signature over the Timestamp ts
// and the WS-Addressing To header to the security header sec. WCF
// requires both to be signed when a message credential endorses a
// transport-secured message.
func (ps *proofSigner) sign(sec, ts, to *etree.Element) error {
	bst := etree.NewElement("o:BinarySecurityToken")
	bst.CreateAttr("u:Id", ps.id)
	bst.CreateAttr("ValueType", wsseX509v3)
	bst.CreateAttr("EncodingType", wsseBase64)
	bst.SetText(base64.StdEncoding.EncodeToString(ps.cert))
	sec.InsertChildAt(ts.Index()+1, bst)
	to.CreateAttr("u:Id", "_1")

	hash, sigAlg, digAlg := crypto.SHA256, xmlRSASHA256, xmlDigestSHA256
	if ps.sha1 {
		hash, sigAlg, digAlg = crypto.SHA1, xmlRSASHA1, xmlDigestSHA1
	}
	sum := func(b []byte) []byte { h := hash.New(); h.Write(b); return h.Sum(nil) }
	canon := dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	sig := sec.CreateElement("ds:Signature")
	sig.CreateAttr("xmlns:ds", nsDS)
	si := sig.CreateElement("ds:SignedInfo")
	si.CreateElement("ds:CanonicalizationMethod").CreateAttr("Algorithm", xmlExcC14N)
	si.CreateElement("ds:SignatureMethod").CreateAttr("Algorithm", sigAlg)
	for _, el := range []*etree.Element{ts, to} {
		c14n, err := canonicalInContext(canon, el)
		if err != nil {
			return err
		}
		ref := si.CreateElement("ds:Reference")
		ref.CreateAttr("URI", "#"+el.SelectAttrValue("u:Id", ""))
		ref.CreateElement("ds:Transforms").CreateElement("ds:Transform").CreateAttr("Algorithm", xmlExcC14N)
		ref.CreateElement("ds:DigestMethod").CreateAttr("Algorithm", digAlg)
		ref.CreateElement("ds:DigestValue").SetText(base64.StdEncoding.EncodeToString(sum(c14n)))
	}
	sv := sig.CreateElement("ds:SignatureValue")
	str := sig.CreateElement("ds:KeyInfo").CreateElement("o:SecurityTokenReference")
	r := str.CreateElement("o:Reference")
	r.CreateAttr("URI", "#"+ps.id)
	r.CreateAttr("ValueType", wsseX509v3)
	siC, err := canonicalInContext(canon, si)
	if err != nil {
		return err
	}
	value, err := rsa.SignPKCS1v15(rand.Reader, ps.key, hash, sum(siC))
	if err != nil {
		return err
	}
	sv.SetText(base64.StdEncoding.EncodeToString(value))
	return nil
}

// canonicalInContext canonicalizes el with the namespaces in scope where it
// sits in its document, as a verifier sees it.
func canonicalInContext(canon dsig.Canonicalizer, el *etree.Element) ([]byte, error) {
	ctx, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, err
	}
	detached, err := etreeutils.NSDetatch(ctx, el)
	if err != nil {
		return nil, err
	}
	return canon.Canonicalize(detached)
}
