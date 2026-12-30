package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// OpenID4VP over the Digital Credentials API (OpenID4VP 1.0 Appendix A):
// the page calls navigator.credentials.get({digital: {requests: [...]}}),
// the browser hands the request and the page's origin to the wallet, and
// the response comes back to the page. There is no response_uri: the
// presentation is bound to the origin ("origin:<origin>" as audience, the
// OpenID4VPDCAPIHandover in an mdoc's SessionTranscript).

const dcRef = vpRef + " Appendix A"

// dcapiSessionTranscript is the mdoc SessionTranscript for the DC API
// (OpenID4VP 1.0 Appendix B.2.6.2): [null, null, ["OpenID4VPDCAPIHandover",
// SHA-256 of [origin, nonce, jwkThumbprint or null]]].
func dcapiSessionTranscript(origin, nonce string, encKeyThumb []byte) []byte {
	var thumb any
	if encKeyThumb != nil {
		thumb = encKeyThumb
	}
	info := sha256.Sum256(cborEncode([]any{origin, nonce, thumb}))
	return cborEncode([]any{nil, nil, []any{"OpenID4VPDCAPIHandover", info[:]}})
}

// checkOrigin holds an origin to the shape a browser sends: scheme, host
// and port, https except for localhost.
func checkOrigin(o string) error {
	u, err := url.Parse(o)
	if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("origin %q: write scheme://host[:port], as a browser sends it", o)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")) {
		return fmt.Errorf("origin %q: the Digital Credentials API needs a secure context (https, or http://localhost)", o)
	}
	return nil
}

// dcRequests finds the OpenID4VP requests in what a page passes to
// navigator.credentials.get: {digital: {requests}}, {requests}, one
// {protocol, data}, or a bare request.
func dcRequests(v map[string]any) []map[string]any {
	if d, ok := v["digital"].(map[string]any); ok {
		v = d
	}
	if rs, ok := v["requests"].([]any); ok {
		var out []map[string]any
		for _, x := range rs {
			if m, ok := x.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	if _, ok := v["protocol"]; ok {
		return []map[string]any{v}
	}
	return []map[string]any{{"protocol": "", "data": v}}
}

// dcRequestCore reads an OpenID4VP request for the DC API as a wallet does,
// with the origin the browser would pass along.
func dcRequestCore(c *Ctx, cs *Checks, in string) (*vpRequest, error) {
	var v map[string]any
	if err := json.Unmarshal([]byte(in), &v); err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	origin := c.Str("origin")
	if origin == "" {
		return nil, errors.New("a Digital Credentials API request needs origin: the web origin the browser passes to the wallet, e.g. https://verifier.example")
	}
	if err := checkOrigin(origin); err != nil {
		return nil, err
	}
	origin = strings.TrimSuffix(origin, "/")
	var req map[string]any
	var protos []string
	for _, r := range dcRequests(v) {
		p := str(r["protocol"])
		protos = append(protos, p)
		if req == nil && (strings.HasPrefix(p, "openid4vp-v1-") || p == "") {
			req = r
		}
	}
	if req == nil {
		return nil, fmt.Errorf("no OpenID4VP request among the protocols %s", strings.Join(protos, ", "))
	}
	data, _ := req["data"].(map[string]any)
	if data == nil {
		if s, ok := req["data"].(string); ok { // some pages pass data as a JSON string
			json.Unmarshal([]byte(s), &data)
		}
	}
	if data == nil {
		return nil, errors.New("the OpenID4VP request has no data object")
	}
	proto := str(req["protocol"])
	r := &vpRequest{Origin: origin, Audience: "origin:" + origin}
	signed := proto == "openid4vp-v1-signed" || (proto == "" && data["request"] != nil)
	switch proto {
	case "openid4vp-v1-unsigned", "openid4vp-v1-signed":
		cs.add("DC API protocol", "pass", proto, dcRef+".1")
	case "openid4vp-v1-multisigned":
		return nil, errors.New("openid4vp-v1-multisigned (JWS JSON serialization) is not supported: use a signed or unsigned request")
	case "":
		cs.add("DC API protocol", "warn", "no protocol given; read as "+map[bool]string{true: "openid4vp-v1-signed", false: "openid4vp-v1-unsigned"}[signed], dcRef+".1")
	default:
		cs.add("DC API protocol", "fail", proto+" is not an OpenID4VP 1.0 protocol (openid4vp-v1-unsigned, -signed or -multisigned)", dcRef+".1")
	}
	if signed {
		jwtStr := str(data["request"])
		if !cs.ok(looksLikeJWT(jwtStr), "signed request carries a request object (JWS compact)", "", dcRef+".3.2.1") {
			return nil, errors.New("signed request without a request object")
		}
		p, err := parseJWT(jwtStr)
		if err != nil {
			return nil, fmt.Errorf("request object: %w", err)
		}
		r.Claims, r.Raw = p.Claims, jwtStr
		cs.warn(str(p.Header["typ"]) == "oauth-authz-req+jwt", "request object typ", "typ="+str(p.Header["typ"]), "RFC 9101 §10.8")
		r.ClientID = str(p.Claims["client_id"])
		cs.ok(r.ClientID != "", "signed request names its client_id", r.ClientID, dcRef+".2")
		verifyVPRequestSignature(c, cs, p, r)
		eo, _ := coerce(Param{Name: "expected_origins", Type: "list"}, p.Claims["expected_origins"], false)
		list, _ := eo.([]string)
		if cs.ok(len(list) > 0, "expected_origins present", "", dcRef+".2") {
			found := false
			for _, o := range list {
				found = found || strings.TrimSuffix(o, "/") == origin
			}
			cs.ok(found, "the origin is in expected_origins (no replay from another site)", origin+" vs "+strings.Join(list, ", "), dcRef+".2")
		}
	} else {
		if data["request"] != nil {
			cs.add("unsigned request", "fail", "the protocol says unsigned, but data carries a request object", dcRef+".3.1")
		}
		r.Claims = data
		if c := str(data["client_id"]); c != "" {
			cs.add("client_id in an unsigned request", "warn", "wallets ignore it ("+c+"): the verifier is known only by its origin", dcRef+".2")
		}
		if data["expected_origins"] != nil {
			cs.add("expected_origins in an unsigned request", "info", "wallets ignore it: only signed requests can be protected against replay", dcRef+".2")
		}
		cs.add("verifier authentication", "info", "unsigned: the wallet knows the verifier only by the origin the browser reports ("+origin+")", dcRef+".3.1")
	}
	cl := r.Claims
	cs.ok(str(cl["response_type"]) == "vp_token", "response_type is vp_token", str(cl["response_type"]), vpRef+" §5.1")
	cs.ok(str(cl["nonce"]) != "", "nonce present", "", vpRef+" §5.2")
	mode := str(cl["response_mode"])
	cs.ok(mode == "dc_api" || mode == "dc_api.jwt", "response_mode is dc_api or dc_api.jwt", mode, dcRef+".2")
	if mode == "dc_api.jwt" {
		cs.ok(vpEncryptionKey(r) != nil, "verifier encryption key in client_metadata.jwks", "", vpRef+" §8.3")
	}
	for _, p := range []string{"response_uri", "redirect_uri", "state"} {
		if cl[p] != nil {
			cs.add(p+" in a DC API request", "info", "not used over the DC API: the response goes back to the page", dcRef+".2")
		}
	}
	cs.ok(cl["dcql_query"] != nil, "dcql_query present", "", vpRef+" §6")
	return r, nil
}

// ---- the verifier's side ----

// dcqlMeta keeps, per credential query id, what a presented credential
// must be: its format and the vct_values or doctype_value of its meta.
func dcqlMeta(q M) map[string]dcqlWant {
	out := map[string]dcqlWant{}
	qs, _ := q["credentials"].([]any)
	if qs == nil {
		if l, ok := q["credentials"].([]M); ok {
			for _, m := range l {
				qs = append(qs, map[string]any(m))
			}
		}
	}
	for _, x := range qs {
		m, ok := x.(map[string]any)
		if !ok {
			continue
		}
		w := dcqlWant{Format: str(m["format"])}
		meta, _ := m["meta"].(map[string]any)
		if mm, ok := m["meta"].(M); ok {
			meta = mm
		}
		if meta != nil {
			w.Doctype = str(meta["doctype_value"])
			switch v := meta["vct_values"].(type) {
			case []string:
				w.VCT = v
			case []any:
				for _, e := range v {
					w.VCT = append(w.VCT, str(e))
				}
			}
		}
		out[str(m["id"])] = w
	}
	return out
}

type dcqlWant struct {
	Format  string   `json:"format,omitempty"`
	VCT     []string `json:"vct_values,omitempty"`
	Doctype string   `json:"doctype_value,omitempty"`
}

// checkDCQLMeta holds a presented credential to its query's format and
// meta, so that a wallet cannot answer a query with another credential
// type from the same trusted issuer (OpenID4VP §6.1).
func checkDCQLMeta(cs *Checks, prefix string, w dcqlWant, res M) {
	format := str(res["format"])
	if w.Format != "" {
		cs.ok(w.Format == format, prefix+"format is the one the query asked for", format+" for "+w.Format, vpRef+" §6.1")
	}
	if format == "dc+sd-jwt" && len(w.VCT) > 0 {
		claims, _ := res["claims"].(M)
		got := str(claims["vct"])
		cs.ok(contains(w.VCT, got), prefix+"vct is one the query asked for", "vct="+got+"; asked for "+strings.Join(w.VCT, ", "), vpRef+" Appendix B.3.5")
	}
	if format == "mso_mdoc" && w.Doctype != "" {
		docs, _ := res["documents"].([]M)
		ok := len(docs) > 0
		var got []string
		for _, d := range docs {
			dt := str(d["doc_type"])
			got = append(got, dt)
			ok = ok && dt == w.Doctype
		}
		cs.ok(ok, prefix+"docType is the one the query asked for", strings.Join(got, ", ")+"; asked for "+w.Doctype, vpRef+" Appendix B.2.5")
	}
}

func dcqlFromParams(c *Ctx) (M, []string, error) {
	if s := c.Str("dcql_query"); s != "" {
		var q M
		if err := json.Unmarshal([]byte(s), &q); err != nil {
			return nil, nil, fmt.Errorf("dcql_query: %w", err)
		}
		var ids []string
		qs, _ := q["credentials"].([]any)
		for _, x := range qs {
			if m, ok := x.(map[string]any); ok {
				ids = append(ids, str(m["id"]))
			}
		}
		return q, ids, nil
	}
	var claims []any
	for _, cl := range c.List("claims") {
		var path []any
		if c.Str("doc_type") != "" {
			ns, el, ok := strings.Cut(cl, "/")
			if !ok {
				return nil, nil, fmt.Errorf("claim %q: write namespace/element for an mdoc, e.g. org.iso.18013.5.1/family_name", cl)
			}
			path = []any{ns, el}
		} else {
			for _, p := range strings.Split(cl, ".") {
				path = append(path, p)
			}
		}
		claims = append(claims, M{"path": path})
	}
	q := M{"id": "credential"}
	switch {
	case c.Str("doc_type") != "":
		q["format"], q["meta"] = "mso_mdoc", M{"doctype_value": c.Str("doc_type")}
	case len(c.List("vct")) > 0:
		q["format"], q["meta"] = "dc+sd-jwt", M{"vct_values": c.List("vct")}
	default:
		return nil, nil, errors.New("pass dcql_query, or vct (SD-JWT VC) or doc_type (mdoc) with claims")
	}
	if len(claims) > 0 {
		q["claims"] = claims
	}
	return M{"credentials": []any{q}}, []string{"credential"}, nil
}

func runVPDCRequest(c *Ctx) (M, error) {
	var cs Checks
	out := M{}
	defer func() { out["checks"] = cs }()
	origins := c.List("origin")
	if len(origins) == 0 {
		return nil, errors.New("pass origin: the origin(s) of the verifier's page")
	}
	for i, o := range origins {
		if err := checkOrigin(o); err != nil {
			return nil, err
		}
		origins[i] = strings.TrimSuffix(o, "/")
	}
	dcql, ids, err := dcqlFromParams(c)
	if err != nil {
		return nil, err
	}
	mode := c.Str("response_mode")
	nonce := randToken(24)
	data := M{"response_type": "vp_token", "response_mode": mode, "nonce": nonce, "dcql_query": dcql}
	state := M{"origins": origins, "nonce": nonce, "response_mode": mode, "credential_ids": ids, "credential_meta": dcqlMeta(dcql)}
	if mode == "dc_api.jwt" {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		pj, _ := publicJWK(k.Public())
		pj["use"], pj["alg"], pj["kid"] = "enc", "ECDH-ES", "dc-1"
		data["client_metadata"] = M{"jwks": M{"keys": []any{pj}}, "encrypted_response_enc_values_supported": []any{"A128GCM"}}
		pk := privateJWK(k)
		pk["kid"] = "dc-1"
		state["encryption_key"] = pk
		cs.add("response encryption", "info", "the wallet encrypts its answer to a P-256 key made for this request (ECDH-ES, A128GCM); the private key is in verifier_state", vpRef+" §8.3")
	}
	proto := "openid4vp-v1-unsigned"
	if c.Bool("signed") {
		proto = "openid4vp-v1-signed"
		key, err := loadSigner(c.Str("request_key"))
		if err != nil {
			return nil, fmt.Errorf("request_key: %w (a signed request needs the verifier's key)", err)
		}
		certs, err := loadCerts(c.Str("request_cert"))
		if err != nil || len(certs) == 0 {
			return nil, fmt.Errorf("request_cert: the verifier's certificate chain (PEM) (%v)", err)
		}
		if !publicKeysEqual(certs[0].PublicKey, key.Public()) {
			return nil, errors.New("request_key does not belong to the first certificate of request_cert")
		}
		clientID := c.Str("client_id")
		if clientID == "" {
			if len(certs[0].DNSNames) == 0 {
				return nil, errors.New("pass client_id: the certificate has no DNS name for x509_san_dns")
			}
			clientID = "x509_san_dns:" + certs[0].DNSNames[0]
		}
		prefix, rest, _ := strings.Cut(clientID, ":")
		switch prefix {
		case "x509_san_dns":
			cs.ok(contains(certs[0].DNSNames, rest), "certificate dNSName matches the client_id", "SANs: "+strings.Join(certs[0].DNSNames, ", "), vpRef+" §5.9.3")
		case "x509_hash":
			h := sha256.Sum256(certs[0].Raw)
			cs.ok(b64url(h[:]) == rest, "certificate hash matches the client_id", "", vpRef+" §5.9.3")
		default:
			cs.add("client identifier prefix", "info", prefix+": the wallet authenticates it by its own rules", vpRef+" §5.9")
		}
		claims := M{"client_id": clientID, "expected_origins": origins}
		for k, v := range data {
			claims[k] = v
		}
		var x5c []string
		for _, ce := range certs {
			x5c = append(x5c, base64.StdEncoding.EncodeToString(ce.Raw))
		}
		alg, err := signerAlg(key, "")
		if err != nil {
			return nil, err
		}
		jws, err := signJWS(key, alg, M{"typ": "oauth-authz-req+jwt", "x5c": x5c}, claims)
		if err != nil {
			return nil, err
		}
		data = M{"request": jws}
		state["client_id"] = clientID
		out["request_object"] = claims
		cs.add("signed request", "pass", clientID+", expected_origins "+strings.Join(origins, ", "), dcRef+".3.2.1")
	} else {
		cs.add("unsigned request", "info", "the wallet knows the verifier only by the origin the browser reports; sign the request (signed, request_key, request_cert) to identify it by certificate", dcRef+".3.1")
		if len(origins) > 1 {
			cs.add("origins", "info", "an unsigned request carries no expected_origins: the response is bound to whichever origin calls the API", dcRef+".2")
		}
	}
	request := M{"protocol": proto, "data": data}
	out["dc_request"] = request
	rb, _ := json.MarshalIndent(M{"digital": M{"requests": []any{request}}}, "  ", "  ")
	out["javascript"] = "const credential = await navigator.credentials.get({\n  mediation: \"required\",\n  ...(" + string(rb) + ")\n});\n" +
		"// Send credential.data to the server and check it there: idpdbg vp dc_response --response '<credential.data as JSON>' --verifier-state '<verifier_state>'"
	sb, _ := json.Marshal(state)
	out["verifier_state"] = string(sb)
	out["nonce"] = nonce
	return out, nil
}

func runVPDCResponse(c *Ctx) (M, error) {
	var cs Checks
	out := M{}
	defer func() { out["checks"] = cs }()
	var st struct {
		Origins        []string            `json:"origins"`
		Nonce          string              `json:"nonce"`
		ResponseMode   string              `json:"response_mode"`
		CredentialIDs  []string            `json:"credential_ids"`
		CredentialMeta map[string]dcqlWant `json:"credential_meta"`
		EncryptionKey  M                   `json:"encryption_key"`
	}
	if s := c.Str("verifier_state"); s != "" {
		if err := json.Unmarshal([]byte(s), &st); err != nil {
			return nil, fmt.Errorf("verifier_state: %w", err)
		}
	}
	origin := c.Str("origin")
	if origin == "" && len(st.Origins) == 1 {
		origin = st.Origins[0]
	}
	if origin == "" {
		return nil, errors.New("pass origin: the origin of the page that called the API (credential.data does not say)")
	}
	if err := checkOrigin(origin); err != nil {
		return nil, err
	}
	origin = strings.TrimSuffix(origin, "/")
	if len(st.Origins) > 0 && !contains(st.Origins, origin) {
		cs.add("origin is one the request was made for", "fail", origin+" vs "+strings.Join(st.Origins, ", "), dcRef+".2")
	}
	nonce := c.Str("nonce")
	if nonce == "" {
		nonce = st.Nonce
	}
	if nonce == "" {
		return nil, errors.New("pass nonce (or verifier_state from vp dc_request)")
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(c.Str("response")), &v); err != nil {
		return nil, fmt.Errorf("response: the data the page got back, as JSON: %w", err)
	}
	if d, ok := v["data"].(map[string]any); ok { // the whole DigitalCredential
		if p := str(v["protocol"]); p != "" {
			out["protocol"] = p
		}
		v = d
	}
	if e := str(v["error"]); e != "" {
		cs.add("wallet answered with a presentation", "fail", "error: "+e+" "+str(v["error_description"]), dcRef+".4")
		return out, nil
	}

	var thumb []byte
	if jw := str(v["response"]); jw != "" {
		key := st.EncryptionKey
		if k := c.Str("encryption_key"); k != "" {
			if err := json.Unmarshal([]byte(k), &key); err != nil {
				return nil, fmt.Errorf("encryption_key: a private JWK: %w", err)
			}
		}
		if key == nil {
			return nil, errors.New("the response is encrypted: pass encryption_key (or verifier_state from vp dc_request)")
		}
		kb, _ := json.Marshal(key)
		dec, err := runJWEDecrypt(c.sub(M{"token": jw, "key": string(kb)}))
		if err != nil {
			cs.add("response decrypts with the verifier's key", "fail", err.Error(), vpRef+" §8.3")
			return out, nil
		}
		h, _ := dec["header"].(M)
		cs.ok(str(h["alg"]) == "ECDH-ES", "response encrypted with ECDH-ES", "alg="+str(h["alg"])+", enc="+str(h["enc"]), vpRef+" §8.3")
		payload, ok := dec["payload"].(map[string]any)
		if !cs.ok(ok, "response decrypts with the verifier's key", "", vpRef+" §8.3") {
			return out, nil
		}
		pub := M{}
		for _, n := range []string{"kty", "crv", "x", "y", "n", "e"} {
			if key[n] != nil {
				pub[n] = key[n]
			}
		}
		thumb, _ = base64.RawURLEncoding.DecodeString(jwkThumbprint(pub))
		v = payload
	} else if st.ResponseMode == "dc_api.jwt" {
		cs.add("response is encrypted", "fail", "dc_api.jwt was requested, but the wallet answered in the clear", vpRef+" §8.3")
	}

	vt, ok := v["vp_token"].(map[string]any)
	if !cs.ok(ok && len(vt) > 0, "vp_token is an object keyed by credential query id", "", vpRef+" §8.1") {
		return out, nil
	}
	ids := make([]string, 0, len(vt))
	for id := range vt {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range st.CredentialIDs {
		list, _ := vt[id].([]any)
		cs.ok(len(list) > 0, "credential query "+id+" answered", "with a non-empty array of presentations", vpRef+" §8.1")
	}
	var presented []M
	verified, unanchored := 0, 0
	for _, id := range ids {
		if len(st.CredentialIDs) > 0 && !contains(st.CredentialIDs, id) {
			cs.add("credential query "+id, "fail", "not a query of the request", vpRef+" §8.1")
		}
		list, isList := vt[id].([]any)
		if !isList || len(list) == 0 {
			cs.add("credential query "+id+" presentations", "fail", "not a non-empty array of presentations", vpRef+" §8.1")
		}
		for i, x := range list {
			p := str(x)
			prefix := fmt.Sprintf("%s[%d]: ", id, i)
			before := len(cs)
			var res M
			var err error
			// An SD-JWT always has ~ separators; an mdoc DeviceResponse is CBOR.
			if !strings.Contains(p, "~") {
				transcript := dcapiSessionTranscript(origin, nonce, thumb)
				res, err = runMdocDecode(c.sub(M{"credential": p, "session_transcript": b64url(transcript), "trust_anchors": c.Str("trust_anchors"), "leeway": 60}))
				if err == nil {
					res["format"] = "mso_mdoc"
				}
			} else {
				res, err = runSDJWT(c.sub(M{"token": p, "expected_aud": "origin:" + origin, "expected_nonce": nonce, "issuer": c.Str("issuer"), "jwks": c.Str("jwks"), "pem": c.Str("pem"), "max_kb_age": 300, "leeway": 60}))
				if err == nil {
					res["format"] = "dc+sd-jwt"
				}
			}
			if err != nil {
				cs.add(prefix+"presentation", "fail", err.Error(), vpRef)
				continue
			}
			sub := res["checks"].(Checks)
			for _, ck := range sub {
				ck.Name = prefix + ck.Name
				cs = append(cs, ck)
			}
			if w, ok := st.CredentialMeta[id]; ok {
				checkDCQLMeta(&cs, prefix, w, res)
			}
			// Without proof of possession a presentation could be one copied
			// from elsewhere: here binding is required, not just checked.
			passed := func(suffix string) int {
				n := 0
				for _, ck := range sub {
					if strings.HasSuffix(ck.Name, suffix) && ck.Status == "pass" {
						n++
					}
				}
				return n
			}
			if res["format"] == "mso_mdoc" {
				docs, _ := res["documents"].([]M)
				n := len(docs)
				if n == 0 {
					n = 1
				}
				cs.ok(passed("device signature") >= n, prefix+"bound to this origin and nonce (device signature over the session)",
					fmt.Sprintf("%d of %d document(s) device-signed over this session; a device MAC cannot be checked over the DC API", passed("device signature"), n), vpRef+" Appendix B.2.6.2")
			} else {
				ok := passed("KB-JWT signed by the holder key in cnf.jwk") == 1 && passed("KB-JWT aud is the verifier") == 1 && passed("KB-JWT nonce matches") == 1 &&
					passed("KB-JWT sd_hash covers this presentation") == 1 && passed("KB-JWT iat is recent") == 1
				cs.ok(ok, prefix+"bound to this origin and nonce (KB-JWT by the holder key)", "a presentation without a valid, recent key binding JWT over these disclosures could have been copied from elsewhere", vpRef+" §14.1.1")
			}
			delete(res, "checks")
			res["credential_query"] = id
			presented = append(presented, res)
			// Verified: no check this presentation added (its own, its
			// binding and its DCQL meta) failed, it answers a query of the
			// request, and its issuer is established by trust material the
			// caller gave: the issuer signature with a trusted key (SD-JWT),
			// or every document signer chained to a trusted IACA (mdoc).
			ok := len(st.CredentialIDs) == 0 || contains(st.CredentialIDs, id)
			anchors, anchored := 0, true
			for _, ck := range cs[before:] {
				ok = ok && ck.Status != "fail"
				name := strings.TrimPrefix(ck.Name, prefix)
				if res["format"] == "mso_mdoc" && strings.HasSuffix(name, "document signer chains to a trusted IACA") ||
					res["format"] != "mso_mdoc" && name == "issuer signature" {
					anchors++
					anchored = anchored && ck.Status == "pass"
				}
			}
			switch {
			case ok && anchors > 0 && anchored:
				verified++
			case ok:
				unanchored++
			}
		}
	}
	out["presentations"] = presented
	switch d := fmt.Sprintf("%d of %d presentation(s) without a failed check and from a trusted issuer", verified, len(presented)); {
	case verified > 0:
		cs.add("at least one presentation verified", "pass", d, vpRef+" §8.1")
	case unanchored > 0:
		cs.add("at least one presentation verified", "warn", d+"; the issuer is not established: pass issuer, jwks or pem (SD-JWT) or trust_anchors (mdoc)", vpRef+" §8.1")
	default:
		cs.add("at least one presentation verified", "fail", d, vpRef+" §8.1")
	}
	cs.add("origin binding", "info", "presentations were checked against "+origin+" (KB-JWT aud origin:"+origin+", mdoc OpenID4VPDCAPIHandover)", dcRef+".4")
	return out, nil
}

// dcEncryptionThumb is the SHA-256 JWK thumbprint of the verifier's
// encryption key, for the mdoc handover with dc_api.jwt.
func dcEncryptionThumb(r *vpRequest) []byte {
	if str(r.Claims["response_mode"]) != "dc_api.jwt" {
		return nil
	}
	k := vpEncryptionKey(r)
	if k == nil {
		return nil
	}
	b, _ := base64.RawURLEncoding.DecodeString(jwkThumbprint(k))
	return b
}

func init() {
	register(
		&Op{
			Name: "vp.dc_request",
			Summary: "Build an OpenID4VP request for the browser's Digital Credentials API (OpenID4VP 1.0 Appendix A) as a verifier: unsigned, or signed with the verifier's certificate (x509_san_dns or x509_hash) and expected_origins; dc_api, or dc_api.jwt with a fresh encryption key. " +
				"Returns the request, the navigator.credentials.get call for the page, and verifier_state (nonce, origins, the decryption key) for checking the answer with vp dc_response.",
			Params: []Param{
				{Name: "origin", Type: "list", Required: true, Desc: "Origin(s) of the verifier's page, e.g. https://verifier.example; with signed they become expected_origins"},
				{Name: "dcql_query", Type: "string", File: true, Desc: "The DCQL query (JSON); or use vct or doc_type with claims"},
				{Name: "vct", Type: "list", Desc: "SD-JWT VC types to ask for, e.g. urn:eudi:pid:1"},
				{Name: "doc_type", Type: "string", Desc: "mdoc docType to ask for, e.g. org.iso.18013.5.1.mDL"},
				{Name: "claims", Type: "list", Desc: "Claims to ask for: paths like address.locality for an SD-JWT VC, namespace/element for an mdoc"},
				{Name: "response_mode", Type: "string", Default: "dc_api", Enum: []string{"dc_api", "dc_api.jwt"}, Desc: "dc_api.jwt has the wallet encrypt its answer"},
				{Name: "signed", Type: "bool", Desc: "Sign the request (openid4vp-v1-signed), so the wallet can authenticate the verifier beyond its origin"},
				{Name: "client_id", Type: "string", Desc: "With signed: the client identifier, e.g. x509_san_dns:verifier.example; default from request_cert's DNS name"},
				{Name: "request_key", Type: "string", Path: true, Explicit: true, Desc: "With signed: the verifier's private key (PEM)"},
				{Name: "request_cert", Type: "string", Path: true, Desc: "With signed: the verifier's certificate chain (PEM), sent as x5c"},
			},
			Run: runVPDCRequest,
		},
		&Op{
			Name:    "vp.dc_response",
			Summary: "Check a wallet's answer to a Digital Credentials API request as the verifier: decrypt a dc_api.jwt response, check the vp_token answers the request's credential queries, and verify each presentation bound to the page's origin and the nonce: an SD-JWT VC's KB-JWT (aud origin:<origin>), an mdoc's device signature over the OpenID4VPDCAPIHandover SessionTranscript, and the issuer's signature.",
			Params: []Param{
				{Name: "response", Type: "string", Required: true, File: true, Desc: "What navigator.credentials.get returned: credential.data (or the whole credential) as JSON"},
				{Name: "verifier_state", Type: "string", Secret: true, Explicit: true, File: true, Desc: "verifier_state from vp dc_request: nonce, origins, credential query ids and the decryption key"},
				{Name: "origin", Type: "string", Desc: "The page's origin, if not the one in verifier_state"},
				{Name: "nonce", Type: "string", Desc: "The request's nonce, if not from verifier_state"},
				{Name: "encryption_key", Type: "string", Path: true, Explicit: true, Desc: "For dc_api.jwt: the verifier's private JWK, if not from verifier_state"},
				{Name: "issuer", Type: "string", Desc: "SD-JWT VC: trusted issuer (keys from its metadata)"},
				{Name: "jwks", Type: "string", Path: true, Desc: "SD-JWT VC: issuer JWKS"},
				{Name: "pem", Type: "string", Path: true, Desc: "SD-JWT VC: issuer public key or certificate (PEM)"},
				{Name: "trust_anchors", Type: "string", Path: true, Desc: "mdoc: IACA certificates (PEM) the document signer must chain to"},
			},
			Run: runVPDCResponse,
		},
	)
}
