//go:build interop

// Post-quantum interop tests against a Keycloak with ML-DSA keys. Locally:
//
//	scripts/keycloak-pq.sh
//	IDPDBG_KEYCLOAK_PQ_URL=http://localhost:8180 go test -tags interop -run PQKeycloak -v .
//
// The realm is testdata/keycloak-pq/idpdbg-pq-realm.json: ML-DSA-65 and
// ML-DSA-87 signing keys next to an RSA key, a client whose tokens are
// RS256, and clients whose tokens are ML-DSA-65 or ML-DSA-87. Keycloak's
// main branch publishes the keys but cannot sign with them yet; the
// ML-DSA token tests skip until the Keycloak under test can.
//
// The realm's WebAuthn policy also takes ML-DSA passkeys (feature
// webauthn-ml-dsa, verified by WebAuthn4j): the user bob registers one
// from idpdbg's software authenticator for each ML-DSA parameter set and
// signs in with it at the client idpdbg-pq-passkey, whose browser flow
// (set up by the test) asks for the passkey after the password.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPQKeycloak(t *testing.T) {
	base := strings.TrimRight(os.Getenv("IDPDBG_KEYCLOAK_PQ_URL"), "/")
	if base == "" {
		t.Skip("IDPDBG_KEYCLOAK_PQ_URL is not set (scripts/keycloak-pq.sh starts one)")
	}
	issuer := base + "/realms/idpdbg-pq"
	client := func(id string, extra M) M {
		a := M{"issuer": issuer, "client_id": id, "client_secret": kcSecret}
		for k, v := range extra {
			a[k] = v
		}
		return a
	}
	tokenAlg := func(t *testing.T, tok string) string {
		t.Helper()
		p, err := parseJWT(tok)
		if err != nil {
			t.Fatalf("not a JWT: %v", err)
		}
		return str(p.Header["alg"])
	}

	t.Run("JWKS with ML-DSA keys", func(t *testing.T) {
		res := kcRun(t, "jwks.fetch", M{"issuer": issuer}, nil)
		kcClean(t, res)
		algs := map[string]string{}
		b, _ := json.Marshal(res["keys"])
		var keys []M
		json.Unmarshal(b, &keys)
		for _, k := range keys {
			algs[str(k["alg"])] = str(k["kty"])
		}
		if algs["ML-DSA-65"] != "AKP" || algs["ML-DSA-87"] != "AKP" || algs["RS256"] != "RSA" {
			t.Errorf("keys: %v", algs)
		}
	})

	t.Run("RS256 tokens verified among ML-DSA keys", func(t *testing.T) {
		res := kcRun(t, "oidc.password", client("idpdbg-pq", M{"username": kcUser, "password": kcPass, "scope": "openid"}), nil)
		kcClean(t, res)
		kcWant(t, res, "id_token: signature", "pass")
		if alg := tokenAlg(t, str(find(res, "response", "id_token"))); alg != "RS256" {
			t.Errorf("id_token alg %s", alg)
		}
	})

	t.Run("pqc assess", func(t *testing.T) {
		res := kcRun(t, "pqc.assess", M{"issuer": issuer}, nil)
		kcWant(t, res, "JWKS AKP keys", "info")
		// Published keys count as post-quantum only once the metadata says
		// the server signs with them.
		c := checkOf(res, "JWKS signing keys")
		if c == nil {
			t.Fatal("no JWKS signing keys check")
		}
		meta := kcRun(t, "oidc.discover", M{"issuer": issuer}, nil)
		advertised := strings.Contains(strings.Join(strList(find(meta, "metadata", "id_token_signing_alg_values_supported")), " "), "ML-DSA")
		if want := map[bool]string{true: "pass", false: "info"}[advertised]; c.Status != want {
			t.Errorf("JWKS signing keys: %s (%s), want %s with ML-DSA advertised=%v", c.Status, c.Detail, want, advertised)
		}
	})

	// mldsa runs a grant for an ML-DSA client and skips when this Keycloak
	// cannot sign with ML-DSA (an internal error at the token endpoint).
	mldsa := func(t *testing.T, name string, args M) M {
		t.Helper()
		res := kcRun(t, name, args, nil)
		if c := checkOf(res, "token response"); c != nil && c.Status == "fail" && strings.Contains(c.Detail, "HTTP 500") {
			t.Skip("this Keycloak publishes ML-DSA keys but cannot sign with them yet (keycloak/keycloak#50358)")
		}
		return res
	}

	t.Run("ML-DSA-65 ID token", func(t *testing.T) {
		res := mldsa(t, "oidc.password", client("idpdbg-pq-mldsa", M{"username": kcUser, "password": kcPass, "scope": "openid"}))
		kcClean(t, res)
		kcWant(t, res, "id_token: signature", "pass")
		if alg := tokenAlg(t, str(find(res, "response", "id_token"))); alg != "ML-DSA-65" {
			t.Errorf("id_token alg %s", alg)
		}
		access := str(find(res, "response", "access_token"))
		if alg := tokenAlg(t, access); alg != "ML-DSA-65" {
			t.Errorf("access token alg %s", alg)
		}
		v := kcRun(t, "jwt.verify", M{"token": access, "jwks_uri": issuer + "/protocol/openid-connect/certs"}, nil)
		kcClean(t, v)
	})

	t.Run("ML-DSA-87 access token", func(t *testing.T) {
		res := mldsa(t, "oidc.client_credentials", client("idpdbg-pq-87", nil))
		kcClean(t, res)
		access := str(find(res, "response", "access_token"))
		if alg := tokenAlg(t, access); alg != "ML-DSA-87" {
			t.Errorf("access token alg %s", alg)
		}
		kcClean(t, kcRun(t, "jwt.verify", M{"token": access, "jwks_uri": issuer + "/protocol/openid-connect/certs"}, nil))
	})

	t.Run("ML-DSA passkeys", func(t *testing.T) {
		for _, tc := range []struct {
			alg    int
			tamper string
		}{{-48, ""}, {-49, ""}, {-50, ""}, {-49, "bad_attestation_signature"}} {
			name := coseAlgs[int64(tc.alg)]
			if tc.tamper != "" {
				name += " " + tc.tamper
			}
			t.Run(name, func(t *testing.T) { kcPQPasskey(t, base, tc.alg, tc.tamper) })
		}
	})
}

const (
	pqPasskeyUser = "bob"
	pqPasskeyPass = "bob-interop-pw" // test fixture from testdata/keycloak-pq
	pqCallback    = "http://localhost:8765/callback"
)

var (
	jsStringRe = func(k string) *regexp.Regexp { return regexp.MustCompile(k + `\s*:\s*"([^"]*)"`) }
	jsAlgsRe   = regexp.MustCompile(`signatureAlgorithms\s*:\s*\[([^\]]*)\]`)
	pqAllowRe  = regexp.MustCompile(`name="authn_use_chk"\s+value="([^"]+)"`)
)

// kcPQPasskey signs bob in with his password, answers Keycloak's
// webauthn-register required action with an ML-DSA passkey of idpdbg's
// software authenticator (packed self attestation, so WebAuthn4j verifies
// an ML-DSA signature), and expects the code at the client's callback; or,
// with tamper, the registration refused.
func kcPQPasskey(t *testing.T, base string, alg int, tamper string) {
	realm := base + "/realms/idpdbg-pq"
	admin := kcPQAdmin(t, base)
	user := admin.userID(t, pqPasskeyUser)
	admin.do(t, "PUT", "/users/"+user, M{"requiredActions": []string{"webauthn-register"}}, nil)
	label := fmt.Sprintf("idpdbg-%d-%d", -alg, time.Now().UnixNano())
	t.Cleanup(func() { admin.deleteCredentials(t, user, label) })

	c, page := kcPQBrowser(t)
	resp, body := kcPasswordSignIn(t, c, page, realm, "idpdbg-pq")

	m := jsAlgsRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no WebAuthn registration page at %s (HTTP %d): %.300s", resp.Request.URL, resp.StatusCode, body)
	}
	var params []M
	offered := false
	for _, a := range strings.Split(m[1], ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(a)); err == nil {
			params = append(params, M{"type": "public-key", "alg": n})
			offered = offered || n == alg
		}
	}
	if !offered {
		t.Skipf("this Keycloak does not offer %s for passkeys (feature webauthn-ml-dsa): %v", coseAlgs[int64(alg)], params)
	}
	js := func(k string) string {
		m := jsStringRe(k).FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("no %s on the registration page", k)
		}
		return m[1]
	}
	opts, _ := json.Marshal(M{
		"challenge":        js("challenge"),
		"rp":               M{"id": js("rpId"), "name": js("rpEntityName")},
		"user":             M{"id": js("userid"), "name": js("username"), "displayName": js("username")},
		"pubKeyCredParams": params,
	})
	args := M{"options": string(opts), "origin": base, "alg": alg, "attestation_format": "packed"}
	if tamper != "" {
		args["tamper"] = tamper
	}
	reg := kcRun(t, "webauthn.register", args, nil)
	cred, _ := reg["credential_response"].(M)
	r, _ := cred["response"].(M)
	if r == nil {
		t.Fatalf("no credential response: %v", reg)
	}
	if got := r["publicKeyAlgorithm"]; fmt.Sprint(got) != strconv.Itoa(alg) {
		t.Errorf("publicKeyAlgorithm %v, want %d", got, alg)
	}
	resp, body = page(c.PostForm(formAction(t, resp, body, "register"), url.Values{
		"clientDataJSON":          {str(r["clientDataJSON"])},
		"attestationObject":       {str(r["attestationObject"])},
		"publicKeyCredentialId":   {str(cred["rawId"])},
		"transports":              {"usb"},
		"authenticatorLabel":      {label},
		"authenticatorAttachment": {"cross-platform"},
		"error":                   {""},
	}))
	loc := resp.Header.Get("Location")
	accepted := resp.StatusCode == http.StatusFound && strings.HasPrefix(loc, pqCallback) && strings.Contains(loc, "code=")
	stored := admin.credential(t, user, label)
	if tamper != "" {
		if accepted || stored != nil {
			t.Errorf("Keycloak accepted a passkey with %s (HTTP %d, %s)", tamper, resp.StatusCode, loc)
		}
		return
	}
	if !accepted {
		t.Fatalf("registration not accepted: HTTP %d %s: %.300s", resp.StatusCode, loc, body)
	}
	if stored == nil {
		t.Fatal("Keycloak stored no passkey")
	}
	var data M
	json.Unmarshal([]byte(str(stored["credentialData"])), &data)
	if data["attestationStatementFormat"] != "packed" {
		t.Errorf("stored attestation format %v", data["attestationStatementFormat"])
	}

	// Sign in with it: a tampered assertion first (Keycloak must refuse
	// it), then the real one.
	kcPQPasskeyFlow(t, admin)
	credential := str(reg["credential"])
	kcPQPasskeyLogin(t, realm, base, credential, "bad_signature")
	kcPQPasskeyLogin(t, realm, base, credential, "")
}

// kcPQBrowser is an HTTP client with cookies that stops at the client's
// callback, and a helper that reads a response.
func kcPQBrowser(t *testing.T) (*http.Client, func(*http.Response, error) (*http.Response, string)) {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 30 * time.Second, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(r.URL.String(), pqCallback) {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	page := func(resp *http.Response, err error) (*http.Response, string) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	return c, page
}

// kcPasswordSignIn starts an authorization request for client and signs
// bob in with his password; it returns the page that follows.
func kcPasswordSignIn(t *testing.T, c *http.Client, page func(*http.Response, error) (*http.Response, string), realm, client string) (*http.Response, string) {
	t.Helper()
	sum := sha256.Sum256([]byte(rand.Text()))
	q := url.Values{"client_id": {client}, "response_type": {"code"}, "scope": {"openid"}, "redirect_uri": {pqCallback},
		"state": {rand.Text()}, "code_challenge": {b64url(sum[:])}, "code_challenge_method": {"S256"}}
	resp, body := page(c.Get(realm + "/protocol/openid-connect/auth?" + q.Encode()))
	return page(c.PostForm(formAction(t, resp, body, ""), url.Values{"username": {pqPasskeyUser}, "password": {pqPasskeyPass}}))
}

const pqPasskeyFlow = "idpdbg-pq-passkey"

// kcPQPasskeyFlow makes the client idpdbg-pq-passkey sign in with a
// password and then a passkey: a copy of the browser flow with its WebAuthn
// step (disabled by default) as an alternative second factor.
func kcPQPasskeyFlow(t *testing.T, admin kcPQAdminAPI) {
	t.Helper()
	flowID := func() string {
		var flows []M
		admin.do(t, "GET", "/authentication/flows", nil, &flows)
		for _, f := range flows {
			if f["alias"] == pqPasskeyFlow {
				return str(f["id"])
			}
		}
		return ""
	}
	id := flowID()
	if id == "" {
		admin.do(t, "POST", "/authentication/flows/browser/copy", M{"newName": pqPasskeyFlow}, nil)
		id = flowID()
	}
	var execs []M
	admin.do(t, "GET", "/authentication/flows/"+pqPasskeyFlow+"/executions", nil, &execs)
	found := false
	for _, e := range execs {
		if e["providerId"] == "webauthn-authenticator" {
			found = true
			if e["requirement"] != "ALTERNATIVE" {
				e["requirement"] = "ALTERNATIVE"
				admin.do(t, "PUT", "/authentication/flows/"+pqPasskeyFlow+"/executions", e, nil)
			}
		}
	}
	if !found {
		t.Fatalf("no WebAuthn step in the browser flow: %v", execs)
	}
	var clients []M
	admin.do(t, "GET", "/clients?clientId="+pqPasskeyFlow, nil, &clients)
	if len(clients) != 1 {
		t.Fatalf("client %s: %v", pqPasskeyFlow, clients)
	}
	admin.do(t, "PUT", "/clients/"+str(clients[0]["id"]), M{"clientId": pqPasskeyFlow, "authenticationFlowBindingOverrides": M{"browser": id}}, nil)
}

// kcPQPasskeyLogin signs bob in at the client idpdbg-pq-passkey: password,
// then an assertion of idpdbg's software authenticator answering Keycloak's
// WebAuthn page, which WebAuthn4j verifies with the ML-DSA key registered.
// With tamper the sign-in must fail.
func kcPQPasskeyLogin(t *testing.T, realm, origin, credential, tamper string) {
	t.Helper()
	c, page := kcPQBrowser(t)
	resp, body := kcPasswordSignIn(t, c, page, realm, pqPasskeyFlow)
	m := jsStringRe("challenge").FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no WebAuthn sign-in page at %s (HTTP %d): %.500s", resp.Request.URL, resp.StatusCode, body)
	}
	rp := jsStringRe("rpId").FindStringSubmatch(body)
	var allow []M
	for _, id := range pqAllowRe.FindAllStringSubmatch(body, -1) {
		allow = append(allow, M{"type": "public-key", "id": id[1]})
	}
	if rp == nil || len(allow) == 0 {
		t.Fatalf("WebAuthn sign-in page without rpId or credentials: %.1500s", body)
	}
	opts, _ := json.Marshal(M{"challenge": m[1], "rpId": rp[1], "allowCredentials": allow})
	args := M{"options": string(opts), "origin": origin, "credential": credential}
	if tamper != "" {
		args["tamper"] = tamper
	}
	l := kcRun(t, "webauthn.login", args, nil)
	cred, _ := l["credential_response"].(M)
	r, _ := cred["response"].(M)
	if r == nil {
		t.Fatalf("no assertion: %v", l)
	}
	resp, body = page(c.PostForm(formAction(t, resp, body, "webauth"), url.Values{
		"clientDataJSON":    {str(r["clientDataJSON"])},
		"authenticatorData": {str(r["authenticatorData"])},
		"signature":         {str(r["signature"])},
		"credentialId":      {str(cred["rawId"])},
		"userHandle":        {str(r["userHandle"])},
		"error":             {""},
	}))
	loc := resp.Header.Get("Location")
	accepted := resp.StatusCode == http.StatusFound && strings.HasPrefix(loc, pqCallback) && strings.Contains(loc, "code=")
	switch {
	case tamper != "" && accepted:
		t.Errorf("Keycloak accepted an assertion with %s", tamper)
	case tamper == "" && !accepted:
		t.Fatalf("passkey sign-in not accepted: HTTP %d %s: %.500s", resp.StatusCode, loc, body)
	}
}

// formAction is the absolute action of the page's form (the one with the
// id, or the first).
func formAction(t *testing.T, resp *http.Response, body, id string) string {
	t.Helper()
	for _, m := range formRe.FindAllStringSubmatch(body, -1) {
		a := attrs(m[1])
		if id != "" && a["id"] != id {
			continue
		}
		u, err := resp.Request.URL.Parse(a["action"])
		if err != nil {
			t.Fatal(err)
		}
		return u.String()
	}
	t.Fatalf("no form %q at %s (HTTP %d): %.300s", id, resp.Request.URL, resp.StatusCode, body)
	return ""
}

type kcPQAdminAPI struct{ base, token string }

func kcPQAdmin(t *testing.T, base string) kcPQAdminAPI {
	t.Helper()
	resp, err := http.PostForm(base+"/realms/master/protocol/openid-connect/token", url.Values{
		"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {"admin"}, "password": {"admin"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil || tok.AccessToken == "" {
		t.Fatalf("admin token: %v (HTTP %d)", err, resp.StatusCode)
	}
	return kcPQAdminAPI{base + "/admin/realms/idpdbg-pq", tok.AccessToken}
}

func (a kcPQAdminAPI) do(t *testing.T, method, path string, in, out any) {
	t.Helper()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, a.base+path, body)
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("admin %s %s: HTTP %d %.300s", method, path, resp.StatusCode, b)
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("admin %s: %v", path, err)
		}
	}
}

func (a kcPQAdminAPI) userID(t *testing.T, name string) string {
	var users []struct{ ID string }
	a.do(t, "GET", "/users?exact=true&username="+url.QueryEscape(name), nil, &users)
	if len(users) != 1 {
		t.Fatalf("user %s: %v", name, users)
	}
	return users[0].ID
}

func (a kcPQAdminAPI) credential(t *testing.T, user, label string) M {
	var creds []M
	a.do(t, "GET", "/users/"+user+"/credentials", nil, &creds)
	for _, c := range creds {
		if c["type"] == "webauthn" && c["userLabel"] == label {
			return c
		}
	}
	return nil
}

func (a kcPQAdminAPI) deleteCredentials(t *testing.T, user, label string) {
	if c := a.credential(t, user, label); c != nil {
		a.do(t, "DELETE", "/users/"+user+"/credentials/"+str(c["id"]), nil, nil)
	}
}
