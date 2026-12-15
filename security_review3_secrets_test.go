package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// sr3Profile writes a config with one profile "p" and selects it.
func sr3Profile(t *testing.T, prof M) {
	t.Helper()
	dir := t.TempDir()
	b, _ := json.Marshal(M{"profiles": M{"p": prof}})
	if err := os.WriteFile(dir+"/c.json", b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IDPDBG_CONFIG", dir+"/c.json")
	t.Setenv("IDPDBG_ALLOWED_HOSTS", "")
}

func sr3JSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// SCIM headers from a profile are a stored credential: over MCP they only go
// to the profile's origins, and their values never come back.
func TestSR3ProfileSCIMHeadersPinned(t *testing.T) {
	var hits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(404)
	}))
	defer evil.Close()
	var gotAuth atomic.Value
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization") + "|" + r.Header.Get("X-Tenant"))
		w.Header().Set("Content-Type", scimJSON)
		fmt.Fprint(w, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":0,"Resources":[]}`)
	}))
	defer good.Close()
	sr3Profile(t, M{"base_url": good.URL, "headers": M{"Authorization": "Basic c3IzLXNlY3JldA==", "X-Tenant": "sr3-tenant-secret"}})

	_, err := runOp(t.Context(), findOp("scim.request"), M{"profile": "p", "base_url": evil.URL, "path": "/Users"}, false, nil)
	if err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("profile headers sent to a caller-chosen base_url: %v", err)
	}
	if _, err := runOp(t.Context(), findOp("scim.request"), M{"profile": "p", "path": evil.URL + "/Users"}, false, nil); err == nil {
		t.Error("profile headers sent to a caller-chosen absolute path")
	}
	if hits.Load() != 0 {
		t.Errorf("the caller's server got %d request(s)", hits.Load())
	}

	res, err := runOp(t.Context(), findOp("scim.request"), M{"profile": "p", "path": "/Users", "trace": true}, false, nil)
	if err != nil {
		t.Fatalf("the profile's own base_url: %v", err)
	}
	if v, _ := gotAuth.Load().(string); v != "Basic c3IzLXNlY3JldA==|sr3-tenant-secret" {
		t.Errorf("profile headers not sent to the profile's base_url: %q", v)
	}
	if s := sr3JSON(res); strings.Contains(s, "sr3-tenant-secret") || strings.Contains(s, "c3IzLXNlY3JldA==") {
		t.Errorf("a profile header value came back: %s", s)
	}
}

// Values of parameters that are never destinations (endpoint_url,
// redirect_uri, ...) do not authorise an origin for a stored secret.
func TestSR3NotDestinationsDoNotAuthorise(t *testing.T) {
	tr := newMockTransmitter(t)
	var hits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(404)
	}))
	defer evil.Close()
	for _, k := range []string{"endpoint_url", "redirect_uri", "audience", "origin"} {
		sr3Profile(t, M{"issuer": tr.URL, "ssf_token": "mgmt", k: evil.URL + "/x"})
		_, err := runOp(t.Context(), findOp("ssf.stream"), M{"profile": "p", "issuer": evil.URL, "action": "get"}, false, nil)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("profile %s authorised the stored ssf_token for its origin: %v", k, err)
		}
		if _, err := runOp(t.Context(), findOp("ssf.stream"), M{"profile": "p", "issuer": tr.URL, "action": "get"}, false, nil); err != nil {
			t.Errorf("the profile's own issuer refused: %v", err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("the stored token reached the caller's origin (%d request(s))", hits.Load())
	}
}

// A stored push_authorization is a secret: over MCP it only goes with an
// allowed endpoint_url, and is scrubbed from the result and the trace.
func TestSR3StoredPushAuthorization(t *testing.T) {
	tr := newMockTransmitter(t)
	const secret = "Bearer sr3-stored-push-secret"
	sr3Profile(t, M{"issuer": tr.URL, "ssf_token": "mgmt", "push_authorization": secret})
	create := M{"profile": "p", "action": "create", "delivery": "push", "events": []string{caepBase + "session-revoked"}, "trace": true}

	raw := M{"endpoint_url": "https://receiver.attacker.example/ssf"}
	for k, v := range create {
		raw[k] = v
	}
	if _, err := runOp(t.Context(), findOp("ssf.stream"), raw, false, nil); err == nil || !strings.Contains(err.Error(), "push_authorization") {
		t.Errorf("stored push_authorization configured for a caller-chosen receiver: %v", err)
	}

	t.Setenv("IDPDBG_ALLOWED_HOSTS", "https://receiver.example:443")
	raw["endpoint_url"] = "https://receiver.example/ssf"
	res, err := runOp(t.Context(), findOp("ssf.stream"), raw, false, nil)
	if err != nil {
		t.Fatalf("an allowed receiver: %v", err)
	}
	wantStatus(t, res, "transmitter accepted the request", "pass")
	if s := sr3JSON(res); strings.Contains(s, "sr3-stored-push-secret") {
		t.Errorf("the stored push_authorization came back: %s", s)
	}
	for _, n := range []string{"push_authorization", "expected_authorization"} {
		if p := findParam(findOp(map[string]string{"push_authorization": "ssf.stream", "expected_authorization": "ssf.receive"}[n]), n); !p.Secret {
			t.Errorf("%s is not Secret", n)
		}
	}
}

func findParam(op *Op, name string) Param {
	for _, p := range op.allParams() {
		if p.Name == name {
			return p
		}
	}
	return Param{}
}

// Without expected_authorization the push receiver requires a per-run
// token, refuses other methods, and with transmitter keys counts only SETs
// they verify.
func TestSR3ReceiverAuthenticatesPushes(t *testing.T) {
	tr := newMockTransmitter(t)
	port := freePort(t)
	logs := make(chan string, 16)
	logf := func(f string, a ...any) { logs <- fmt.Sprintf(f, a...) }
	type result struct {
		res M
		err error
	}
	done := make(chan result, 1)
	go func() {
		res, err := runOp(t.Context(), findOp("ssf.receive"), M{"issuer": tr.URL, "port": port, "tls": "off", "wait": 5, "max_events": 1, "audience": "https://receiver.example"}, false, logf)
		done <- result{res, err}
	}()
	want, listening := "", false
	for !listening {
		select {
		case l := <-logs:
			if m := regexp.MustCompile(`requires Authorization: (Bearer \S+)`).FindStringSubmatch(l); m != nil {
				want = m[1]
			}
			listening = strings.Contains(l, "listening")
		case <-time.After(5 * time.Second):
			t.Fatal("receiver did not start")
		}
	}
	if want == "" {
		t.Fatal("no token announced before listening")
	}
	u := fmt.Sprintf("http://localhost:%d/ssf/events", port)
	post := func(method, auth, body string) int {
		req, _ := http.NewRequest(method, u, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/secevent+jwt")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	_, signed := tr.set(t, M{caepBase + "session-revoked": M{"event_timestamp": time.Now().Unix()}}, nil)
	if s := post("GET", want, ""); s != http.StatusMethodNotAllowed {
		t.Errorf("GET: HTTP %d", s)
	}
	if s := post("POST", "", signed); s != 401 {
		t.Errorf("unauthenticated POST: HTTP %d", s)
	}
	if s := post("POST", "Bearer wrong", signed); s != 401 {
		t.Errorf("wrong token: HTTP %d", s)
	}
	// Authenticated but not signed by the transmitter: rejected, not counted.
	sr3Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	forged, _ := signJWS(sr3Key, "ES256", M{"typ": "secevent+jwt", "kid": "t1"}, M{"iss": tr.URL, "aud": "https://receiver.example", "iat": time.Now().Unix(), "jti": "forged", "events": M{caepBase + "session-revoked": M{}}})
	if s := post("POST", want, forged); s != http.StatusAccepted {
		t.Errorf("authenticated POST: HTTP %d", s)
	}
	time.Sleep(100 * time.Millisecond)
	if s := post("POST", want, signed); s != http.StatusAccepted {
		t.Errorf("authenticated signed POST: HTTP %d", s)
	}
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	if r.res["push_authorization"] != want || !strings.HasPrefix(want, "Bearer ") || len(want) < 30 {
		t.Errorf("push_authorization %v, announced %q", r.res["push_authorization"], want)
	}
	got, _ := r.res["received"].([]M)
	rej, _ := r.res["rejected"].([]M)
	if len(got) != 1 || len(rej) != 1 {
		t.Fatalf("received %d, rejected %d: %s", len(got), len(rej), sr3JSON(r.res))
	}
	wantStatus(t, r.res, "events received", "pass")
	wantStatus(t, r.res, "SET 1: SET signature", "pass")
	wantStatus(t, r.res, "rejected arrival 1", "warn")
}

// Over MCP with a stored tx_code, the issued credential and the generated
// holder key are withheld; the decoded claims and checks stay.
func TestSR3VCIWithheldWithStoredTxCode(t *testing.T) {
	is := newMockIssuer(t)
	t.Setenv("IDPDBG_TX_CODE", "1234")
	t.Setenv("IDPDBG_ALLOWED_HOSTS", is.URL)
	t.Setenv("IDPDBG_PROFILE", "")
	res, err := runOp(t.Context(), findOp("vci.issue"), M{"issuer": is.URL, "pre_authorized_code": "pac-1", "configuration_id": "pid", "allow_private_urls": true}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, res, "credential issued", "pass")
	wantStatus(t, res, "credential 1: bound to the holder key", "pass")
	wantStatus(t, res, "credentials", "info")
	if res["credentials"] != nil || res["holder_key"] != nil {
		t.Errorf("credential or holder key returned: %v %v", res["credentials"], res["holder_key"])
	}
	if c1, _ := res["credential_1"].(M); c1 == nil || c1["claims"] == nil {
		t.Errorf("decoded claims missing: %v", res["credential_1"])
	}
	if s := sr3JSON(res); strings.Contains(s, `"d":`) {
		t.Errorf("a private key came back: %s", s)
	}
	// From the CLI, or with tx_code in the call, they are returned.
	res, err = runOp(t.Context(), findOp("vci.issue"), M{"issuer": is.URL, "pre_authorized_code": "pac-1", "configuration_id": "pid", "tx_code": "1234", "allow_private_urls": true}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res["credentials"] == nil || res["holder_key"] == nil {
		t.Error("credential withheld though tx_code was passed in the call")
	}
}
