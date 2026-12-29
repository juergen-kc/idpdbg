package main

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/beevik/etree"
)

// pqc.assess: how ready an identity system is for a quantum computer that
// breaks RSA and elliptic curves. It looks at everything idpdbg can reach
// without credentials (TLS on every published endpoint, the algorithms a
// provider advertises and the keys it publishes, SAML and WS-Federation
// metadata) and sorts the findings by urgency:
//
//   - Key exchange and encryption: data recorded today can be decrypted
//     once such a computer exists ("harvest now, decrypt later"), so these
//     are exposed now (warn).
//   - Signatures: a forged signature needs the computer at the time of the
//     forgery, so these have until the migration deadlines (info).
//   - Post-quantum algorithms already in use (pass).

// quantum safety of an algorithm or key.
const (
	qsPQ        = "post-quantum"
	qsHybrid    = "hybrid"    // classical and post-quantum together: safe while either holds
	qsSymmetric = "symmetric" // not broken by Shor's algorithm; Grover only halves the key length
	qsClassical = "classical" // RSA, finite-field or elliptic-curve: broken by Shor's algorithm
	qsUnknown   = "unknown"
)

func qsSafe(q string) bool { return q == qsPQ || q == qsHybrid || q == qsSymmetric }

// pqcRefs are the dated migration deadlines findings point at.
const (
	refNIST8547 = "NIST IR 8547"
	refHNDL     = "NIST IR 8547 (harvest now, decrypt later)"
)

// joseSigAlgs classifies JWS "alg" values.
func joseSigAlg(alg string) string {
	switch {
	case alg == "none":
		return qsUnknown
	case strings.HasPrefix(alg, "HS"):
		return qsSymmetric
	case compositeAlgs[alg] != nil:
		return qsHybrid
	case strings.HasPrefix(alg, "ML-DSA-"), strings.HasPrefix(alg, "SLH-DSA-"):
		return qsPQ
	case strings.HasPrefix(alg, "RS"), strings.HasPrefix(alg, "PS"), strings.HasPrefix(alg, "ES"),
		alg == "EdDSA", alg == "Ed25519", alg == "Ed448":
		return qsClassical
	}
	return qsUnknown
}

// joseKeyMgmt classifies JWE "alg" (key management) values.
func joseKeyMgmt(alg string) string {
	switch {
	case alg == "dir", strings.HasPrefix(alg, "A") && (strings.HasSuffix(alg, "KW") || strings.HasSuffix(alg, "GCMKW")),
		strings.HasPrefix(alg, "PBES2-"):
		return qsSymmetric
	case strings.HasPrefix(alg, "ML-KEM-"): // direct ML-KEM, draft-ietf-cose-pqc-kem
		return qsPQ
	case strings.HasPrefix(alg, "HPKE-"):
		return hpkeQuantum[strings.TrimSuffix(strings.TrimPrefix(alg, "HPKE-"), "-KE")]
	case strings.HasPrefix(alg, "RSA"), strings.HasPrefix(alg, "ECDH-ES"):
		return qsClassical
	}
	return qsUnknown
}

// hpkeQuantum classifies the JWE HPKE suites by number: 0 to 7 use DHKEM
// (RFC-ietf-jose-hpke-encrypt), 8 to 10 a hybrid ML-KEM KEM and 12 and 13
// ML-KEM alone (draft-ietf-jose-hpke-pq-pqt-02). Each comes as integrated
// encryption (HPKE-n) and as key encryption (HPKE-n-KE).
var hpkeQuantum = map[string]string{"0": qsClassical, "1": qsClassical, "2": qsClassical, "3": qsClassical, "4": qsClassical, "5": qsClassical,
	"6": qsClassical, "7": qsClassical, "8": qsHybrid, "9": qsHybrid, "10": qsHybrid, "12": qsPQ, "13": qsPQ}

// joseContentEnc classifies JWE "enc" values: all registered ones are
// symmetric.
func joseContentEnc(enc string) string {
	if strings.HasPrefix(enc, "A") && (strings.HasSuffix(enc, "GCM") || strings.Contains(enc, "CBC-HS")) {
		return qsSymmetric
	}
	return qsUnknown
}

// jwkQuantum classifies a published JWK.
func jwkQuantum(k M) (desc, q string) {
	switch kty := str(k["kty"]); kty {
	case "RSA":
		if pub, err := jwkPublicKey(k); err == nil {
			if r, ok := pub.(*rsa.PublicKey); ok {
				return fmt.Sprintf("RSA %d", r.N.BitLen()), qsClassical
			}
		}
		return "RSA", qsClassical
	case "EC":
		return "EC " + str(k["crv"]), qsClassical
	case "OKP":
		return str(k["crv"]), qsClassical
	case "AKP":
		// Grade the key it carries, not the alg it claims: an entry whose
		// pub does not parse as that algorithm's key is not a PQ key.
		alg := str(k["alg"])
		if _, err := jwkPublicKey(k); err != nil {
			return alg + " (unusable key: " + err.Error() + ")", qsUnknown
		}
		return alg, joseSigAlg(alg)
	case "oct":
		return "symmetric", qsSymmetric
	default:
		return kty, qsUnknown
	}
}

// CNSA levels of a signing algorithm or key: CNSA 2.0 allows ML-DSA-87
// alone (CNSSP 15; composites are not on its list); CNSA 1.0, until the
// CNSA 2.0 dates, ECDSA P-384 and RSA 3072 or more with SHA-384 (P-521
// too, per NSA's December 2026 advisory).
const (
	cnsa2       = "CNSA 2.0"
	cnsa1       = "CNSA 1.0"
	refCNSA     = "CNSA 2.0 (CNSSP 15)"
	cnsaSigName = "CNSA 2.0 signing"
)

// cnsaJOSEAlg is the CNSA level of a JWS alg; RSA ones also need a key of
// 3072 bits or more.
func cnsaJOSEAlg(alg string) string {
	switch alg {
	case "ML-DSA-87":
		return cnsa2
	case "ES384", "ES512", "RS384", "RS512", "PS384", "PS512":
		return cnsa1
	}
	return ""
}

// cnsaKey is the CNSA level of a public key.
func cnsaKey(pub any) string {
	switch k := pub.(type) {
	case *mldsa.PublicKey:
		if k.Parameters().String() == "ML-DSA-87" {
			return cnsa2
		}
	case *ecdsa.PublicKey:
		if n := k.Curve.Params().Name; n == "P-384" || n == "P-521" {
			return cnsa1
		}
	case *rsa.PublicKey:
		if k.N.BitLen() >= 3072 {
			return cnsa1
		}
	}
	return ""
}

// jwkForEncryption reports whether a published JWK (or its entry in the
// output, which keeps use and alg) is for encryption: use "enc", or no
// use and a JWE key-management alg.
func jwkForEncryption(k M) bool {
	use := str(k["use"])
	return use == "enc" || use == "" && joseKeyMgmt(str(k["alg"])) != qsUnknown
}

// cnsaJWK is the CNSA level of a published JWK.
func cnsaJWK(k M) string {
	switch str(k["kty"]) {
	case "AKP":
		if _, err := jwkPublicKey(k); err != nil {
			return ""
		}
		return cnsaJOSEAlg(str(k["alg"])) // only ML-DSA-87 qualifies
	case "EC":
		if c := str(k["crv"]); c == "P-384" || c == "P-521" {
			return cnsa1
		}
	case "RSA":
		if pub, err := jwkPublicKey(k); err == nil {
			return cnsaKey(pub)
		}
	}
	return ""
}

// cnsaAlgFits reports whether a JWS alg can be used with a key, by the
// key's description ("RSA 3072", "EC P-384" or "ECDSA P-384", "ML-DSA-87").
func cnsaAlgFits(alg, key string) bool {
	switch {
	case alg == "ML-DSA-87":
		return key == "ML-DSA-87"
	case alg == "ES384":
		return strings.HasSuffix(key, " P-384")
	case alg == "ES512":
		return strings.HasSuffix(key, " P-521")
	case strings.HasPrefix(alg, "RS"), strings.HasPrefix(alg, "PS"):
		return strings.HasPrefix(key, "RSA")
	}
	return false
}

// cnsaXMLSigAlg names an XML Signature algorithm URI by its JWS
// equivalent where it has a CNSA level; other URIs come back unchanged.
func cnsaXMLSigAlg(uri string) string {
	u := strings.ToLower(uri)
	for suffix, alg := range map[string]string{"#ml-dsa-87": "ML-DSA-87", "#rsa-sha384": "RS384", "#rsa-sha512": "RS512", "#ecdsa-sha384": "ES384",
		"#ecdsa-sha512": "ES512", "#sha384-rsa-mgf1": "PS384", "#sha512-rsa-mgf1": "PS512"} {
		if strings.HasSuffix(u, suffix) {
			return alg
		}
	}
	return uri
}

// cnsaSigningCheck reports which CNSA level a server's signing keys reach.
// algs, when not nil, are the algorithms the server says it signs with: a
// level then needs a key of that level and an algorithm of that level
// that fits it (ES384 on a P-384 key, not on an RSA one). info, not warn,
// when short of CNSA 2.0: it binds US national security systems only.
func cnsaSigningCheck(cs *Checks, keys []M, algs []string) {
	uniq := func(s []string) []string { slices.Sort(s); return slices.Compact(s) }
	// level lists what reaches want: "alg with key" pairs, or keys alone
	// when algs is nil.
	level := func(want string) []string {
		var out []string
		for _, k := range keys {
			if k["cnsa"] != want {
				continue
			}
			key := str(k["key"])
			if algs == nil {
				out = append(out, key)
			}
			for _, a := range algs {
				if cnsaJOSEAlg(a) == want && cnsaAlgFits(a, key) {
					out = append(out, a+" with "+key)
				}
			}
		}
		return uniq(out)
	}
	keyLevel := func(want string) bool {
		for _, k := range keys {
			if k["cnsa"] == want {
				return true
			}
		}
		return false
	}
	var all []string
	for _, k := range keys {
		all = append(all, str(k["key"]))
	}
	all = uniq(all)
	l2, l1 := level(cnsa2), level(cnsa1)
	switch {
	case len(keys) == 0:
	case len(l2) > 0:
		cs.add(cnsaSigName, "pass", "signs with ML-DSA-87, as CNSA 2.0 requires of US national security systems", refCNSA)
	case len(l1) > 0:
		d := "no ML-DSA-87 signing, which CNSA 2.0 requires of US national security systems (new acquisitions from 2027, everything by the end of 2031); "
		if keyLevel(cnsa2) {
			d = "an ML-DSA-87 key is published, but the server lists no ML-DSA-87 signing algorithm; "
		}
		cs.add(cnsaSigName, "info", d+"CNSA 1.0, allowed until then: "+strings.Join(l1, ", "), refCNSA)
	default:
		d := "neither CNSA 2.0 (ML-DSA-87) nor CNSA 1.0 (ECDSA P-384, RSA 3072 or more with SHA-384), which US national security systems need: keys " + strings.Join(all, ", ")
		if algs != nil {
			d += "; algorithms " + strings.Join(algs, ", ")
		}
		cs.add(cnsaSigName, "info", d, refCNSA)
	}
}

// certQuantum classifies a certificate's public key.
func certQuantum(c *x509.Certificate) string {
	switch certKey(c).(type) {
	case *mldsa.PublicKey:
		return qsPQ
	case *compositePublicKey, compositeUnsupported:
		return qsHybrid
	case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey:
		return qsClassical
	case otherKey:
		if k := certKey(c).(otherKey); k.classical {
			return qsClassical
		}
	}
	return qsUnknown
}

// certSigQuantum classifies the algorithm a certificate is signed with.
func certSigQuantum(c *x509.Certificate) string {
	if alg, _, _, _ := signatureOf(c.Raw); alg != nil {
		return qsHybrid
	}
	return sigAlgQuantum(c.SignatureAlgorithm)
}

func sigAlgQuantum(a x509.SignatureAlgorithm) string {
	switch a {
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		return qsPQ
	case x509.UnknownSignatureAlgorithm:
		return qsUnknown
	}
	return qsClassical
}

// xmlAlgQuantum classifies XML Signature and Encryption algorithm URIs. No
// post-quantum URI is in IANA's registry yet; draft-eastlake-rfc9231bis-
// xmlsec-uris defines ml-dsa-*, slh-dsa-*, ml-kem-* and x-wing under
// http://www.w3.org/2026/08/xmldsig-more#.
func xmlAlgQuantum(uri string) string {
	u := strings.ToLower(uri)
	switch {
	case strings.Contains(u, "x-wing"):
		return qsHybrid
	case strings.Contains(u, "ml-dsa"), strings.Contains(u, "mldsa"), strings.Contains(u, "slh-dsa"), strings.Contains(u, "ml-kem"), strings.Contains(u, "mlkem"):
		return qsPQ
	case strings.Contains(u, "rsa"), strings.Contains(u, "ecdsa"), strings.Contains(u, "eddsa"), strings.Contains(u, "ecdh"), strings.Contains(u, "dsa-sha"),
		strings.Contains(u, "x25519"), strings.Contains(u, "x448"), strings.Contains(u, "dh-es"):
		return qsClassical
	case strings.Contains(u, "aes"), strings.Contains(u, "hmac"), strings.Contains(u, "sha"), strings.Contains(u, "kw-"), strings.Contains(u, "chacha"):
		return qsSymmetric
	}
	return qsUnknown
}

// ---- TLS ----

type pqcEndpoint struct {
	URL    string
	Source string // where it was found: "issuer", "token_endpoint", "SAML SingleSignOnService", "hosts"
	caller bool   // named by the caller rather than taken from a server's document
}

// pqcTLSResult is what one endpoint's handshakes showed.
type pqcTLSResult struct {
	Out        M
	KX, Certs  string // quantum safety of the negotiated key exchange and of the certificate chain
	NoTLS, Err bool
	Leaf       string // the leaf's key and signature, for the summary check
	Group      string
	Chain      []*x509.Certificate
	// What the TLS 1.3 support matrix found accepted (matrix=true).
	MatrixGroups, MatrixSchemes []string
}

// pqcGroupsAll is what the first handshake offers: the hybrids first, as
// browsers do, then the classical groups.
var pqcGroupsAll = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519, tls.CurveP256, tls.CurveP384}

// pqcGroupsPQ is what the second handshake offers when the server picked a
// classical group: does it support post-quantum key exchange at all?
var pqcGroupsPQ = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}

// pqcHandshake completes one TLS handshake with the endpoint. A server's
// endpoint is dialed only at public addresses, as idpdbg's HTTP requests to
// it would be; StartTLS is for endpoints the caller named.
func pqcHandshake(c *Ctx, ep pqcEndpoint, u *url.URL, groups []tls.CurveID) (tls.ConnectionState, error) {
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "ldaps": "636", "ldap": "389"}[u.Scheme]
	}
	// Not verified: the handshake is only inspected and nothing is sent
	// over it. Whether the chain verifies is tls.probe's question.
	cfg := &tls.Config{InsecureSkipVerify: true, CurvePreferences: groups, MinVersion: tls.VersionTLS12}
	if net.ParseIP(host) == nil {
		cfg.ServerName = host
	}
	if u.Scheme == "ldap" {
		st, closeFn, err := handshake(c, &probeTarget{Host: host, Port: port, StartTLS: "ldap"}, cfg)
		if closeFn != nil {
			closeFn()
		}
		return st, err
	}
	timeout := time.Duration(c.Int("timeout")) * time.Second
	ctx, cancel := context.WithTimeout(c, timeout)
	defer cancel()
	addrs, err := pqcAddrs(ctx, c, ep, u, port)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	for _, addr := range addrs {
		var raw net.Conn
		if raw, err = (&net.Dialer{}).DialContext(ctx, "tcp", addr); err != nil {
			continue
		}
		conn := tls.Client(raw, cfg)
		err = conn.HandshakeContext(ctx)
		st := conn.ConnectionState()
		conn.Close()
		if err == nil {
			return st, nil
		}
	}
	return tls.ConnectionState{}, err
}

// pqcAddrs is where an endpoint may be dialed: a server's endpoint only at
// public addresses, as idpdbg's HTTP requests to it would be.
func pqcAddrs(ctx context.Context, c *Ctx, ep pqcEndpoint, u *url.URL, port string) ([]string, error) {
	addrs := []string{net.JoinHostPort(u.Hostname(), port)}
	if !ep.caller && !c.Bool("allow_private_urls") && c.Rec != nil && c.Rec.serverNamed != nil && c.Rec.serverNamed(u) {
		ips, err := publicIPs(ctx, u.Hostname())
		if err != nil {
			return nil, err
		}
		addrs = addrs[:0]
		for _, ip := range ips {
			addrs = append(addrs, net.JoinHostPort(ip.String(), port))
		}
	}
	return addrs, nil
}

// pqcMatrix lists what the endpoint accepts in TLS 1.3 (matrix=true).
func pqcMatrix(c *Ctx, cs *Checks, ep pqcEndpoint, u *url.URL, name string, r *pqcTLSResult) {
	if u.Scheme == "ldap" {
		r.Out["tls13_support_error"] = "not probed over StartTLS: pass the ldaps:// URL"
		return
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "ldaps": "636"}[u.Scheme]
	}
	sni := ""
	if net.ParseIP(u.Hostname()) == nil {
		sni = u.Hostname()
	}
	dial := func(ctx context.Context) (net.Conn, error) {
		addrs, err := pqcAddrs(ctx, c, ep, u, port)
		if err != nil {
			return nil, err
		}
		for _, addr := range addrs {
			var conn net.Conn
			if conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", addr); err == nil {
				return conn, nil
			}
		}
		return nil, err
	}
	m, err := runTLSMatrix(c, dial, sni, time.Duration(c.Int("timeout"))*time.Second)
	if err != nil {
		r.Out["tls13_support_error"] = err.Error()
		return
	}
	r.Out["tls13_support"] = m.Out
	r.MatrixGroups, r.MatrixSchemes = m.Groups, m.Schemes
	// What the matrix adds to the handshake above: an ML-DSA certificate
	// served only to clients that ask for it, and which ML-KEM groups.
	if len(m.PQSigs) > 0 && r.Certs != qsPQ {
		var certs []string
		for _, s := range m.PQSigs {
			certs = append(certs, s+" ("+keyDescription(certKey(m.Certs[s]))+" key)")
		}
		cs.add(name+": ML-DSA certificate", "pass", "also signs with "+strings.Join(certs, ", ")+" for clients that offer ML-DSA", "draft-ietf-tls-mldsa")
	}
	if len(m.PQGroups) > 0 {
		r.Out["post_quantum_groups"] = m.PQGroups
	}
	cnsaTLSCheck(cs, name+": CNSA 2.0", m.CNSA)
}

func pqcTLS(c *Ctx, cs *Checks, ep pqcEndpoint) pqcTLSResult {
	r := pqcTLSResult{Out: M{"url": ep.URL, "found_in": ep.Source}}
	u, err := url.Parse(ep.URL)
	if err != nil || u.Host == "" {
		r.Err = true
		r.Out["error"] = "not a URL"
		return r
	}
	name := "TLS " + u.Host
	switch u.Scheme {
	case "http":
		r.NoTLS = true
		cs.add(name+": transport", "fail", ep.Source+" is plain http: everything sent to it can be read now, quantum computer or not", "RFC 9325 §3.2")
		return r
	case "https":
	case "ldaps", "ldap":
		if !ep.caller {
			// StartTLS dials without the public-address check: only for
			// endpoints the caller named.
			r.Err = true
			r.Out["error"] = "an " + u.Scheme + " URL from a server's document is not probed; pass it in hosts"
			return r
		}
	default:
		r.Err = true
		r.Out["error"] = "scheme " + u.Scheme + " is not probed"
		return r
	}
	st, err := pqcHandshake(c, ep, u, pqcGroupsAll)
	if err != nil {
		r.Err = true
		r.Out["error"] = err.Error()
		cs.add(name+": handshake", "warn", ep.Source+": "+err.Error(), "")
		if c.Bool("matrix") {
			pqcMatrix(c, cs, ep, u, name, &r)
		}
		return r
	}
	r.Out["version"] = tls.VersionName(st.Version)
	r.Out["key_exchange"] = st.CurveID.String()
	r.Out["cipher_suite"] = tls.CipherSuiteName(st.CipherSuite)
	switch {
	case pqKeyExchange[st.CurveID]:
		r.KX = qsHybrid
		if st.CurveID == tls.MLKEM1024 {
			r.KX = qsPQ
		}
		cs.add(name+": key exchange", "pass", st.CurveID.String()+": traffic recorded today stays confidential", "RFC 10024")
	case st.Version < tls.VersionTLS13:
		r.KX = qsClassical
		cs.add(name+": key exchange", "warn", tls.VersionName(st.Version)+" with "+st.CurveID.String()+": post-quantum key exchange needs TLS 1.3, so traffic recorded today can be decrypted later", refHNDL)
	default:
		r.KX = qsClassical
		// The server chose a classical group although hybrids came first:
		// does it support one at all?
		pst, perr := pqcHandshake(c, ep, u, pqcGroupsPQ)
		if perr == nil && pqKeyExchange[pst.CurveID] {
			r.Out["post_quantum_key_exchange_supported"] = pst.CurveID.String()
			cs.add(name+": key exchange", "warn", "chose "+st.CurveID.String()+" over the hybrid groups offered first, though it supports "+pst.CurveID.String()+": clients that offer both get traffic that can be decrypted later", refHNDL)
		} else {
			r.Out["post_quantum_key_exchange_supported"] = false
			cs.add(name+": key exchange", "warn", st.CurveID.String()+" only: no ML-KEM group is supported, so traffic recorded today can be decrypted later", refHNDL)
		}
	}
	r.Out["handshake_hello_retry"] = st.HelloRetryRequest
	r.Group = st.CurveID.String()
	// The chain: what authenticates the server.
	var chain []M
	r.Certs = qsPQ
	for i, pc := range st.PeerCertificates {
		if i > 0 && selfSignedCert(pc) {
			continue // a sent root is ignored by clients
		}
		kq, sq := certQuantum(pc), certSigQuantum(pc)
		chain = append(chain, M{"subject": pc.Subject.String(), "key": keyDescription(certKey(pc)), "signature_algorithm": certSigAlg(pc), "key_quantum_safety": kq, "signature_quantum_safety": sq})
		if !qsSafe(kq) || !qsSafe(sq) {
			r.Certs = qsClassical
		}
	}
	r.Out["chain"] = chain
	r.Chain = st.PeerCertificates
	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		r.Leaf = keyDescription(certKey(leaf)) + " key, " + certSigAlg(leaf) + " signature"
	}
	if c.Bool("matrix") && st.Version >= tls.VersionTLS13 {
		pqcMatrix(c, cs, ep, u, name, &r)
	}
	return r
}

// ---- OAuth / OpenID Connect ----

var pqcSigMetaKeys = []string{"id_token_signing_alg_values_supported", "userinfo_signing_alg_values_supported", "request_object_signing_alg_values_supported",
	"token_endpoint_auth_signing_alg_values_supported", "introspection_signing_alg_values_supported", "authorization_signing_alg_values_supported",
	"dpop_signing_alg_values_supported", "revocation_endpoint_auth_signing_alg_values_supported", "backchannel_authentication_request_signing_alg_values_supported"}

var pqcEncMetaKeys = []string{"id_token_encryption_alg_values_supported", "userinfo_encryption_alg_values_supported", "request_object_encryption_alg_values_supported",
	"introspection_encryption_alg_values_supported", "authorization_encryption_alg_values_supported"}

var pqcEndpointKeys = []string{"authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri", "introspection_endpoint", "revocation_endpoint",
	"end_session_endpoint", "registration_endpoint", "device_authorization_endpoint", "pushed_authorization_request_endpoint",
	"backchannel_authentication_endpoint", "credential_endpoint"}

func pqcAlgList(cs *Checks, key string, algs []string, classify func(string) string, encryption bool) M {
	byQ := map[string][]string{}
	for _, a := range algs {
		q := classify(a)
		byQ[q] = append(byQ[q], a)
	}
	pq := append(append([]string{}, byQ[qsPQ]...), byQ[qsHybrid]...)
	switch {
	case encryption && len(byQ[qsClassical]) > 0 && len(pq) == 0:
		cs.add(key, "warn", "offers "+strings.Join(byQ[qsClassical], ", ")+" and no ML-KEM: tokens encrypted this way can be recorded now and decrypted later", refHNDL)
	case encryption && len(byQ[qsClassical]) > 0:
		cs.add(key, "info", "offers post-quantum "+strings.Join(pq, ", ")+" next to classical "+strings.Join(byQ[qsClassical], ", ")+": the client chooses", "draft-ietf-jose-hpke-pq-pqt")
	case encryption && len(pq) > 0:
		cs.add(key, "pass", "post-quantum only: "+strings.Join(pq, ", "), "draft-ietf-jose-hpke-pq-pqt")
	case encryption:
		// Symmetric key management (dir, AES key wrap) only.
	case len(pq) > 0 && len(byQ[qsClassical]) == 0:
		cs.add(key, "pass", "post-quantum only: "+strings.Join(pq, ", "), "RFC 9964")
	case len(pq) > 0:
		cs.add(key, "pass", "offers post-quantum "+strings.Join(pq, ", ")+" next to classical "+strings.Join(byQ[qsClassical], ", "), "RFC 9964")
	case len(byQ[qsClassical]) > 0:
		cs.add(key, "info", "classical only ("+strings.Join(byQ[qsClassical], ", ")+"): no ML-DSA yet; signatures need to move before the deadlines", refNIST8547)
	}
	out := M{}
	for q, as := range byQ {
		out[q] = as
	}
	return out
}

// pqcAlgLists grades the metadata's algorithm lists. Fields that list the
// same algorithms (a provider usually offers one set everywhere) share one
// check, named after the first and counting the rest.
func pqcAlgLists(cs *Checks, meta M, keys []string, classify func(string) string, encryption bool, out M, assets *[]pqcAsset) {
	use := map[bool]string{false: "signature", true: "key-encapsulation"}[encryption]
	var order []string
	same := map[string][]string{}
	algsOf := map[string][]string{}
	for _, k := range keys {
		algs := strList(meta[k])
		if len(algs) == 0 {
			continue
		}
		sorted := append([]string{}, algs...)
		sort.Strings(sorted)
		id := strings.Join(sorted, ",")
		if _, ok := same[id]; !ok {
			order = append(order, id)
			algsOf[id] = algs
		}
		same[id] = append(same[id], k)
		for _, a := range algs {
			*assets = append(*assets, pqcAlgAsset(a, use, classify(a), "JOSE "+k))
		}
	}
	for _, id := range order {
		fields := same[id]
		name := fields[0]
		if len(fields) > 1 {
			name = fmt.Sprintf("%s (and %d more: %s)", fields[0], len(fields)-1, strings.Join(fields[1:], ", "))
		}
		graded := pqcAlgList(cs, name, algsOf[id], classify, encryption)
		for _, f := range fields {
			out[f] = graded
		}
	}
}

func pqcOIDC(c *Ctx, cs *Checks, issuer string, eps *[]pqcEndpoint) (M, []pqcAsset) {
	out := M{"issuer": issuer}
	var assets []pqcAsset
	meta, err := issuerMeta(c, issuer)
	if err != nil {
		cs.add("OAuth metadata", "fail", err.Error(), "RFC 8414 §3")
		out["error"] = err.Error()
		return out, nil
	}
	*eps = append(*eps, pqcEndpoint{URL: issuer, Source: "issuer", caller: true})
	for _, k := range pqcEndpointKeys {
		if s := str(meta[k]); s != "" {
			*eps = append(*eps, pqcEndpoint{URL: s, Source: k})
		}
	}
	sig, enc := M{}, M{}
	pqcAlgLists(cs, meta, pqcSigMetaKeys, joseSigAlg, false, sig, &assets)
	pqcAlgLists(cs, meta, pqcEncMetaKeys, joseKeyMgmt, true, enc, &assets)
	out["signing"] = sig
	if len(enc) > 0 {
		out["encryption"] = enc
	}
	if ju := str(meta["jwks_uri"]); ju != "" {
		issued := pqcIssuedSigAlgs(meta)
		keys, kassets := pqcJWKS(c, cs, ju, issued)
		out["jwks"] = keys
		assets = append(assets, kassets...)
		var sigKeys []M
		for _, k := range keys {
			if !jwkForEncryption(k) && k["kty"] != "oct" {
				sigKeys = append(sigKeys, k)
			}
		}
		var algs []string
		if len(issued) > 0 {
			algs = slices.Sorted(maps.Keys(issued))
		}
		cnsaSigningCheck(cs, sigKeys, algs)
	}
	return out, assets
}

// pqcIssuedSigAlgs is what the server says it signs its own tokens and
// responses with (not what it accepts from clients).
func pqcIssuedSigAlgs(meta M) map[string]bool {
	algs := map[string]bool{}
	for _, k := range []string{"id_token_signing_alg_values_supported", "userinfo_signing_alg_values_supported", "introspection_signing_alg_values_supported", "authorization_signing_alg_values_supported"} {
		for _, a := range strList(meta[k]) {
			algs[a] = true
		}
	}
	return algs
}

// pqcJWKS checks the keys at u. issued, when not nil, holds the algorithms
// the metadata says the server signs with: a post-quantum key whose
// algorithm is not among them is published but, as far as the server
// says, not used.
func pqcJWKS(c *Ctx, cs *Checks, u string, issued map[string]bool) ([]M, []pqcAsset) {
	res, err := c.do("GET", u, map[string]string{"Accept": "application/json"}, nil)
	if err != nil || res.Status != 200 {
		cs.add("JWKS", "warn", detailOr(err, fmt.Sprintf("%s returned HTTP %d", u, res.Status)), "RFC 7517 §5")
		return nil, nil
	}
	var keys []M
	var assets []pqcAsset
	sigQ := map[string]int{}
	encClassical := []string{}
	akp, pqUnused := 0, []string{}
	for _, k := range jwksKeys(res.JSON) {
		desc, q := jwkQuantum(k)
		enc := jwkForEncryption(k)
		if (q == qsPQ || q == qsHybrid) && !enc && issued != nil && !pqcAdvertised(str(k["alg"]), issued) {
			pqUnused = append(pqUnused, cmp.Or(str(k["alg"]), desc))
		}
		if str(k["kty"]) == "AKP" {
			akp++
		}
		e := M{"kid": str(k["kid"]), "kty": str(k["kty"]), "key": desc, "quantum_safety": q}
		if l := cnsaJWK(k); l != "" && !enc {
			e["cnsa"] = l
		}
		for _, f := range []string{"alg", "use"} {
			if s := str(k[f]); s != "" {
				e[f] = s
			}
		}
		keys = append(keys, e)
		prim := "signature"
		if enc {
			prim = "key-encapsulation"
			if q == qsClassical {
				encClassical = append(encClassical, desc+" "+str(k["kid"]))
			}
		} else {
			sigQ[q]++
		}
		assets = append(assets, pqcKeyAsset(str(k["kid"]), desc, prim, q, "JWKS "+u))
	}
	if len(encClassical) > 0 {
		cs.add("JWKS encryption keys", "warn", "clients encrypt to "+strings.Join(encClassical, ", ")+": what they encrypt can be recorded now and decrypted later", refHNDL)
	}
	if akp > 0 {
		cs.add("JWKS AKP keys", "info", "the set has ML-DSA (kty AKP) keys: relying parties whose JWT library rejects a whole JWKS with an unknown kty fail to load the classical keys too; they must skip keys they don't know", "RFC 7517 §5, RFC 9964")
	}
	switch {
	case sigQ[qsPQ]+sigQ[qsHybrid] > 0 && len(pqUnused) == sigQ[qsPQ]+sigQ[qsHybrid]:
		cs.add("JWKS signing keys", "info", fmt.Sprintf("%d post-quantum key(s) published (%s), but the metadata lists no post-quantum algorithm the server signs with (id_token_signing_alg_values_supported and the like): tokens are still signed classically", len(pqUnused), strings.Join(pqUnused, ", ")), refNIST8547)
	case sigQ[qsPQ]+sigQ[qsHybrid] > 0:
		cs.add("JWKS signing keys", "pass", fmt.Sprintf("%d post-quantum key(s) published next to %d classical", sigQ[qsPQ]+sigQ[qsHybrid], sigQ[qsClassical]), "RFC 9964")
	case sigQ[qsClassical] > 0:
		cs.add("JWKS signing keys", "info", fmt.Sprintf("%d classical key(s), no ML-DSA key: tokens are signed classically", sigQ[qsClassical]), refNIST8547)
	}
	return keys, assets
}

// pqcAdvertised reports whether a key for alg (empty: any ML-DSA) can sign
// what the metadata lists.
func pqcAdvertised(alg string, issued map[string]bool) bool {
	if alg != "" {
		return issued[alg]
	}
	for a := range issued {
		if q := joseSigAlg(a); q == qsPQ || q == qsHybrid {
			return true
		}
	}
	return false
}

// ---- SAML and WS-Federation metadata ----

const nsFedMeta = "http://docs.oasis-open.org/wsfed/federation/200706"

func pqcMetadata(c *Ctx, cs *Checks, src string, eps *[]pqcEndpoint) (M, []pqcAsset, error) {
	var b []byte
	if strings.HasPrefix(src, "https://") || strings.HasPrefix(src, "http://") {
		res, err := c.do("GET", src, map[string]string{"Accept": "application/samlmetadata+xml, application/xml, text/xml"}, nil)
		if err != nil {
			return nil, nil, err
		}
		if res.Status != 200 {
			return nil, nil, fmt.Errorf("metadata %s returned HTTP %d", src, res.Status)
		}
		b = res.Body
		*eps = append(*eps, pqcEndpoint{URL: src, Source: "metadata", caller: true})
	} else {
		var err error
		if b, err = inlineContent(src, isXML); err != nil {
			return nil, nil, fmt.Errorf("metadata: %w", err)
		}
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(b); err != nil || doc.Root() == nil {
		return nil, nil, fmt.Errorf("metadata is not XML: %v", err)
	}
	var eds []*etree.Element
	if doc.Root().Tag == "EntityDescriptor" {
		eds = []*etree.Element{doc.Root()}
	}
	findAll(doc.Root(), "EntityDescriptor", &eds)
	if len(eds) == 0 {
		return nil, nil, errors.New("metadata: no EntityDescriptor")
	}
	if len(eds) > 1 {
		cs.add("metadata", "info", fmt.Sprintf("%d entities; only the first is assessed", len(eds)), "")
	}
	ed := eds[0]
	out := M{"entity_id": ed.SelectAttrValue("entityID", "")}
	var assets []pqcAsset
	var signing, encrypting []M
	seen := map[string]bool{}
	sigClassical, encClassical, sigPQ := 0, 0, 0
	for _, role := range ed.ChildElements() {
		if !strings.HasSuffix(role.Tag, "Descriptor") || role.Tag == "Extensions" {
			continue
		}
		for _, svc := range role.ChildElements() {
			if loc := svc.SelectAttrValue("Location", ""); loc != "" {
				*eps = append(*eps, pqcEndpoint{URL: loc, Source: role.Tag + " " + svc.Tag})
			}
			if svc.Tag == "PassiveRequestorEndpoint" || svc.Tag == "SecurityTokenServiceEndpoint" {
				var addrs []*etree.Element
				findAll(svc, "Address", &addrs)
				for _, a := range addrs {
					*eps = append(*eps, pqcEndpoint{URL: text(a), Source: role.Tag + " " + svc.Tag})
				}
			}
		}
		for _, kd := range kids(role, "KeyDescriptor") {
			use := kd.SelectAttrValue("use", "")
			var ces []*etree.Element
			findAll(kd, "X509Certificate", &ces)
			for _, ce := range ces {
				cert, err := parseCertB64(text(ce))
				if err != nil {
					continue
				}
				fp := fingerprint(cert)
				q := certQuantum(cert)
				e := M{"role": role.Tag, "subject": cert.Subject.String(), "key": keyDescription(certKey(cert)), "quantum_safety": q, "sha256_fingerprint": fp}
				if use != "encryption" && !seen["s"+fp] {
					if l := cnsaKey(certKey(cert)); l != "" {
						e["cnsa"] = l
					}
					seen["s"+fp] = true
					signing = append(signing, e)
					assets = append(assets, pqcCertAssets(cert, "SAML signing ("+role.Tag+")")...)
					if qsSafe(q) {
						sigPQ++
					} else {
						sigClassical++
					}
				}
				// A key without use serves both, but partners encrypt only
				// to keys declared for it in practice: only those count.
				if use == "encryption" && !seen["e"+fp] {
					seen["e"+fp] = true
					encrypting = append(encrypting, e)
					assets = append(assets, pqcCertAssets(cert, "SAML encryption ("+role.Tag+")")...)
					if !qsSafe(q) {
						encClassical++
					}
				}
			}
			for _, em := range kids(kd, "EncryptionMethod") {
				a := em.SelectAttrValue("Algorithm", "")
				assets = append(assets, pqcAlgAsset(a, "key-encapsulation", xmlAlgQuantum(a), "XML Encryption, "+role.Tag))
			}
		}
	}
	// Algorithm support (SAML metadata algsupport extension) anywhere in
	// the entity.
	var sms, dms []*etree.Element
	findAll(ed, "SigningMethod", &sms)
	findAll(ed, "DigestMethod", &dms)
	var smAlgs []string
	for _, sm := range sms {
		a := sm.SelectAttrValue("Algorithm", "")
		smAlgs = append(smAlgs, a)
		assets = append(assets, pqcAlgAsset(a, "signature", xmlAlgQuantum(a), "XML Signature (algsupport)"))
	}
	if len(smAlgs) > 0 {
		out["signing_methods"] = smAlgs
	}
	out["signing_keys"] = signing
	if len(encrypting) > 0 {
		out["encryption_keys"] = encrypting
	}
	switch {
	case sigPQ > 0:
		cs.add("metadata signing keys", "pass", fmt.Sprintf("%d post-quantum signing key(s)", sigPQ), "RFC 9881")
	case sigClassical > 0:
		cs.add("metadata signing keys", "info", fmt.Sprintf("%d classical signing key(s): assertions are signed classically; XML Signature has no registered ML-DSA algorithm yet (draft-eastlake-rfc9231bis-xmlsec-uris proposes one)", sigClassical), refNIST8547)
	}
	var cnsaAlgs []string // nil: no SigningMethod, keys alone
	for _, a := range smAlgs {
		cnsaAlgs = append(cnsaAlgs, cnsaXMLSigAlg(a))
	}
	cnsaSigningCheck(cs, signing, cnsaAlgs)
	if encClassical > 0 {
		cs.add("metadata encryption keys", "warn", fmt.Sprintf("%d classical encryption key(s): what partners encrypt to them can be recorded now and decrypted later", encClassical), refHNDL)
	}
	return out, assets, nil
}

// ---- the operation ----

// pqcEndpointLimit bounds the handshakes one run makes.
const pqcEndpointLimit = 24

func runPQCAssess(c *Ctx) (M, error) {
	issuer, metaSrc, hosts := strings.TrimSpace(c.Str("issuer")), strings.TrimSpace(c.Str("metadata")), c.List("hosts")
	if issuer == "" && metaSrc == "" && len(hosts) == 0 {
		return nil, errors.New("pass issuer, metadata or hosts")
	}
	var cs Checks
	out := M{}
	var eps []pqcEndpoint
	var assets []pqcAsset
	if issuer != "" {
		o, a := pqcOIDC(c, &cs, issuer, &eps)
		out["oauth"] = o
		assets = append(assets, a...)
	}
	if metaSrc != "" {
		o, a, err := pqcMetadata(c, &cs, metaSrc, &eps)
		if err != nil {
			cs.add("metadata", "fail", err.Error(), "SAML Metadata §2")
		} else {
			out["metadata"] = o
			assets = append(assets, a...)
		}
	}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if !strings.Contains(h, "://") {
			h = "https://" + h
		}
		eps = append(eps, pqcEndpoint{URL: h, Source: "hosts", caller: true})
	}

	// One TLS assessment per origin.
	seen := map[string]bool{}
	var tlsOut []M
	kx, certs := map[string]int{}, map[string]int{}
	skipped := 0
	var certPQ, certClassical []string
	for _, ep := range eps {
		u, err := url.Parse(ep.URL)
		if err != nil || u.Host == "" {
			continue
		}
		key := u.Scheme + "://" + strings.ToLower(u.Host)
		if seen[key] {
			continue
		}
		seen[key] = true
		if len(tlsOut) >= pqcEndpointLimit {
			skipped++
			continue
		}
		c.Log("TLS: %s (%s)", key, ep.Source)
		r := pqcTLS(c, &cs, ep)
		tlsOut = append(tlsOut, r.Out)
		if r.NoTLS {
			kx["none"]++
		}
		if r.KX != "" {
			kx[r.KX]++
			certs[r.Certs]++
			assets = append(assets, pqcTLSAssets(u.Host, r)...)
			if r.Certs == qsPQ {
				certPQ = append(certPQ, u.Host)
			} else if r.Leaf != "" {
				certClassical = append(certClassical, u.Host+": "+r.Leaf)
			}
		}
	}
	if len(certPQ) > 0 {
		cs.add("TLS certificates", "pass", "signed and keyed with ML-DSA: "+strings.Join(certPQ, ", "), "RFC 9881")
	}
	if len(certClassical) > 0 {
		cs.add("TLS certificates", "info", "authentication is classical ("+strings.Join(certClassical, "; ")+"): replace before the deadlines (deprecated after 2030, disallowed after 2035)", refNIST8547)
	}
	if skipped > 0 {
		cs.add("endpoints", "info", fmt.Sprintf("%d more origin(s) not probed (limit %d)", skipped, pqcEndpointLimit), "")
	}
	out["tls"] = tlsOut

	out["summary"] = pqcSummary(&cs, kx, certs)
	out["deadlines"] = pqcDeadlines
	if c.Bool("cbom") {
		out["cbom"] = pqcCBOM(assets, issuer, metaSrc)
	}
	out["checks"] = cs
	return out, nil
}

// pqcSummary condenses the checks into the three questions people ask.
func pqcSummary(cs *Checks, kx, certs map[string]int) M {
	exposed, sigs, ready := 0, 0, 0
	for _, ch := range *cs {
		switch ch.Status {
		case "warn":
			exposed++
		case "info":
			// Classical signatures and certificates are the info checks
			// that cite the deadlines.
			if ch.Ref == refNIST8547 {
				sigs++
			}
		case "pass":
			ready++
		}
	}
	verdict := "ready: post-quantum key exchange and signatures throughout"
	switch {
	case kx["none"] > 0:
		verdict = "not ready: some endpoints are not even encrypted"
	case exposed > 0:
		verdict = "not ready: data exchanged today can be recorded and decrypted later"
	case sigs > 0:
		verdict = "partly ready: confidentiality is post-quantum; authentication (certificates, token and assertion signatures) is still classical"
	}
	status := map[bool]string{true: "pass", false: "info"}[exposed == 0 && sigs == 0 && kx["none"] == 0]
	if exposed > 0 || kx["none"] > 0 {
		status = "warn"
	}
	cs.add("PQC readiness", status, verdict, refNIST8547)
	return M{"verdict": verdict, "exposed_now": exposed, "signatures_to_migrate": sigs, "post_quantum": ready,
		"tls_key_exchange": kx, "tls_certificates": certs}
}

// pqcDeadlines are the dates findings are measured against.
var pqcDeadlines = []M{
	{"source": "NIST IR 8547 (final, October 2026)", "what": "quantum-vulnerable signatures (RSA, ECDSA, EdDSA) and key establishment (RSA, DH, ECDH)", "deprecated_after": "2030", "disallowed_after": "2035"},
	{"source": "CNSA 2.0 (NSA CNSA 2.0 FAQ v2.2, October 2026, from CNSSP 15)", "what": "US national security systems; NSA's advisory of December 2026 asks for the transition to be accelerated immediately, without new dates",
		"new_acquisitions_by": "2027-01-01", "phase_out_unsupported_by": "2030-12-31", "mandatory_by": "2031-12-31"},
	{"source": "EU coordinated implementation roadmap for the transition to PQC", "what": "start the transition; high-risk use cases migrated; as many systems as feasible", "start_by": "end of 2026", "high_risk_by": "end of 2030", "rest_by": "2035"},
}

func init() {
	register(&Op{
		Name:    "pqc.assess",
		Summary: "Assess how ready an identity system is for post-quantum cryptography: TLS key exchange and certificates on every endpoint its metadata names, the signing and encryption algorithms it advertises, the keys in its JWKS and its SAML or WS-Federation metadata, and which level of NSA's CNSA suite its signing keys reach. Findings exposed today (key exchange and encryption that can be recorded now and decrypted later) are warnings; classical signatures are listed with the migration deadlines. matrix=true lists every TLS 1.3 group and signature algorithm each endpoint accepts. cbom=true adds a CycloneDX cryptographic bill of materials.",
		Params: []Param{
			{Name: "issuer", Type: "string", Desc: "OAuth 2.0 / OpenID Connect issuer (or its metadata URL)"},
			{Name: "metadata", Type: "string", Path: true, Desc: "SAML or WS-Federation metadata: a URL, inline XML, or a path from the CLI or a profile"},
			{Name: "hosts", Type: "list", Desc: "More endpoints to probe: https://, ldaps:// or ldap:// (StartTLS) URLs, or host[:port] for HTTPS"},
			{Name: "cbom", Type: "bool", Desc: "Include a CycloneDX 1.7 cryptographic bill of materials (CBOM) of what was found"},
			{Name: "matrix", Type: "bool", Desc: "On each TLS 1.3 endpoint, also list every key exchange group and handshake signature algorithm it accepts, and whether a handshake with only the CNSA 2.0 algorithms works: about 28 handshakes per endpoint (https and ldaps)"},
		},
		Run: runPQCAssess,
	})
}
