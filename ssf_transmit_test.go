package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// testReceiver plays an SSF receiver against ssf.transmit, judging SETs with
// idpdbg's own checks. careless makes it a receiver that gets things wrong.
type testReceiver struct {
	t        *testing.T
	issuer   string
	token    string
	client   *http.Client
	keys     []M
	aud      string
	careless bool
}

func (r *testReceiver) call(method, u string, body any, query bool) (int, M) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	if query {
		u += map[bool]string{true: "&", false: "?"}[strings.Contains(u, "?")] + "access_token=" + r.token
	}
	req, _ := http.NewRequest(method, u, rd)
	if !query {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		r.t.Fatalf("%s %s: %v", method, u, err)
	}
	defer resp.Body.Close()
	var out M
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// judge is what a careful receiver does with a SET: "" to accept it, else
// the RFC 8935 error code.
func (r *testReceiver) judge(tok string) string {
	if r.careless {
		return ""
	}
	var cs Checks
	checkSET(&cs, tok, r.keys, nil, r.issuer, r.aud)
	for _, c := range cs {
		if c.Status != "fail" {
			continue
		}
		switch {
		case strings.Contains(c.Name, "signature"):
			return "invalid_key"
		case strings.Contains(c.Name, "iss"):
			return "invalid_issuer"
		case strings.Contains(c.Name, "aud"):
			return "invalid_audience"
		}
		return "invalid_request"
	}
	return ""
}

func (r *testReceiver) discover() {
	resp, err := r.client.Get(r.issuer + "/.well-known/ssf-configuration")
	if err != nil {
		r.t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = r.client.Get(r.issuer + "/jwks.json")
	if err != nil {
		r.t.Fatal(err)
	}
	var set struct{ Keys []M }
	json.NewDecoder(resp.Body).Decode(&set)
	resp.Body.Close()
	r.keys = set.Keys
}

// startTransmit runs ssf.transmit in the background and returns its issuer
// and a way to collect the result.
func startTransmit(t *testing.T, args M) (string, func() M) {
	t.Helper()
	port := freePort(t)
	args["port"], args["receiver_token"] = port, "test-token"
	done := make(chan M, 1)
	go func() {
		res, err := runOp(context.Background(), findOp("ssf.transmit"), args, false, nil)
		if err != nil {
			t.Errorf("ssf.transmit: %v", err)
		}
		done <- res
	}()
	issuer := fmt.Sprintf("https://localhost:%d", port)
	for i := 0; i < 50; i++ { // until it listens
		time.Sleep(50 * time.Millisecond)
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second); err == nil {
			c.Close()
			break
		}
	}
	return issuer, func() M {
		select {
		case res := <-done:
			return res
		case <-time.After(30 * time.Second):
			t.Fatal("ssf.transmit did not finish")
			return nil
		}
	}
}

func testCAPair(t *testing.T) (certPEM, keyPEM, caPEM string) {
	ca := run(t, "pki.ca", M{"levels": 1, "dns_names": "localhost", "ip_addresses": "127.0.0.1"}, nil)
	leaf := ca["leaf"].(M)
	return str(leaf["chain_pem"]), str(leaf["key_pem"]), str(ca["root"].(M)["cert_pem"])
}

func clientTrusting(caPEM string) *http.Client {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(caPEM))
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

var allTampers = "bad_signature,unknown_kid,wrong_issuer,wrong_audience"

func TestSSFTransmitPoll(t *testing.T) {
	cert, key, ca := testCAPair(t)
	issuer, result := startTransmit(t, M{"tls_cert": cert, "tls_key": key, "tamper": allTampers, "wait": 20})
	r := &testReceiver{t: t, issuer: issuer, token: "test-token", client: clientTrusting(ca), aud: ssfTxDefaultAud}
	r.discover()

	// The profile checks hold for idpdbg's own transmitter.
	disc := run(t, "ssf.discover", M{"issuer": issuer, "ca_cert": ca, "caep_interop": true}, nil)
	noFailures(t, disc)
	wantStatus(t, disc, "profile: spec_version is 1_0 or later", "pass")
	none := run(t, "ssf.stream", M{"issuer": issuer, "ca_cert": ca, "ssf_token": "test-token", "action": "get"}, nil)
	wantStatus(t, none, "without stream_id: a list of streams", "pass")

	st, cfg := r.call("POST", issuer+"/ssf/stream", M{"delivery": M{"method": ssfPoll}, "events_requested": []string{caepBase + "session-revoked", caepBase + "credential-change", caepBase + "device-compliance-change"}}, false)
	if st != 201 {
		t.Fatalf("create: %d %v", st, cfg)
	}
	sid := str(cfg["stream_id"])
	pollURL := str(cfg["delivery"].(map[string]any)["endpoint_url"])
	if st, _ := r.call("POST", issuer+"/ssf/verify", M{"stream_id": sid, "state": "s1"}, false); st != 204 {
		t.Fatalf("verify: %d", st)
	}
	var ack []string
	errs := M{}
	seenTypes := map[string]bool{}
	for i := 0; i < 6; i++ {
		_, res := r.call("POST", pollURL, M{"ack": ack, "setErrs": errs, "maxEvents": 3, "returnImmediately": true}, false)
		ack, errs = nil, M{}
		sets, _ := res["sets"].(map[string]any)
		if len(sets) == 0 && i > 0 {
			break
		}
		for jti, tok := range sets {
			var sc Checks
			d := checkSET(&sc, str(tok), r.keys, nil, "", "")
			for _, ty := range d["event_types"].([]string) {
				seenTypes[ty] = true
			}
			caepInteropSET(&sc, str(tok), r.keys)
			for _, c := range sc {
				if strings.HasPrefix(c.Name, "profile:") && c.Status == "fail" {
					t.Errorf("SET %s breaks the profile: %s %s", jti, c.Name, c.Detail)
				}
			}
			if code := r.judge(str(tok)); code != "" {
				errs[jti] = M{"err": code, "description": "rejected by the test receiver"}
			} else {
				ack = append(ack, jti)
			}
		}
	}
	r.call("GET", issuer+"/ssf/status?stream_id="+sid, nil, false)
	r.call("DELETE", issuer+"/ssf/stream?stream_id="+sid, nil, false)
	res := result()
	noFailures(t, res)
	for _, n := range []string{"receiver read the transmitter configuration", "receiver fetched the signing keys from jwks_uri", "receiver created a stream",
		"receiver requested stream verification", "bearer token only in the Authorization header",
		"receiver rejected the SET with bad signature", "receiver rejected the SET with unknown kid", "receiver rejected the SET with wrong issuer", "receiver rejected the SET with wrong audience"} {
		wantStatus(t, res, n, "pass")
	}
	if len(res["sets"].([]M)) != 8 || !seenTypes[ssfEvBase+"verification"] || !seenTypes[caepBase+"device-compliance-change"] {
		t.Errorf("sets: %v, types %v", res["sets"], seenTypes)
	}
}

func TestSSFTransmitPush(t *testing.T) {
	cert, key, ca := testCAPair(t)
	var keys []M
	var r *testReceiver
	got := make(chan string, 16)
	recv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Authorization") != "Bearer push-secret" {
			w.WriteHeader(401)
			return
		}
		b, _ := io.ReadAll(q.Body)
		r.keys = keys
		if code := r.judge(string(b)); code != "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			fmt.Fprintf(w, `{"err":%q,"description":"rejected by the test receiver"}`, code)
			return
		}
		w.WriteHeader(202)
		got <- string(b)
	}))
	defer recv.Close()
	recvCA := certPEM(recv.Certificate())
	issuer, result := startTransmit(t, M{"tls_cert": cert, "tls_key": key, "tamper": "bad_signature,wrong_audience", "events": "session-revoked", "wait": 20, "ca_cert": recvCA})
	r = &testReceiver{t: t, issuer: issuer, token: "test-token", client: clientTrusting(ca), aud: ssfTxDefaultAud}
	r.discover()
	keys = r.keys
	st, cfg := r.call("POST", issuer+"/ssf/stream", M{"delivery": M{"method": ssfPush, "endpoint_url": recv.URL + "/events", "authorization_header": "Bearer push-secret"},
		"events_requested": []string{caepBase + "session-revoked"}}, false)
	if st != 201 {
		t.Fatalf("create: %d %v", st, cfg)
	}
	r.call("POST", issuer+"/ssf/verify", M{"stream_id": cfg["stream_id"]}, false)
	res := result()
	noFailures(t, res)
	wantStatus(t, res, "receiver rejected the SET with bad signature", "pass")
	wantStatus(t, res, "receiver rejected the SET with wrong audience", "pass")
	if len(got) != 2 { // the verification event and session-revoked
		t.Errorf("%d SETs accepted by the receiver", len(got))
	}

	// http push endpoints are refused, as RFC 8935 requires TLS.
	issuer2, result2 := startTransmit(t, M{"tls_cert": cert, "tls_key": key, "wait": 3})
	r2 := &testReceiver{t: t, issuer: issuer2, token: "test-token", client: clientTrusting(ca)}
	if st, body := r2.call("POST", issuer2+"/ssf/stream", M{"delivery": M{"method": ssfPush, "endpoint_url": "http://localhost:1/events"}}, false); st != 400 {
		t.Errorf("http push endpoint accepted: %d %v", st, body)
	}
	if c := checkOf(result2(), "receiver mistake"); c == nil || !strings.Contains(c.Detail, "not https") {
		t.Errorf("http push endpoint not reported: %+v", c)
	}
}

func TestSSFTransmitCarelessReceiver(t *testing.T) {
	cert, key, ca := testCAPair(t)
	issuer, result := startTransmit(t, M{"tls_cert": cert, "tls_key": key, "tamper": "wrong_issuer", "events": "session-revoked", "wait": 8})
	r := &testReceiver{t: t, issuer: issuer, token: "test-token", client: clientTrusting(ca), careless: true}
	// No discovery, the token in the URL, no verification: it polls anyway.
	st, cfg := r.call("POST", issuer+"/ssf/stream", M{}, true)
	if st != 401 {
		t.Fatalf("a token in the URL was accepted: %d", st)
	}
	st, cfg = r.call("POST", issuer+"/ssf/stream", M{}, false)
	if st != 201 || str(cfg["delivery"].(map[string]any)["method"]) != ssfPoll {
		t.Fatalf("no delivery should mean poll: %d %v", st, cfg)
	}
	sid := str(cfg["stream_id"])
	pollURL := str(cfg["delivery"].(map[string]any)["endpoint_url"])
	r.call("POST", issuer+"/ssf/verify", M{"stream_id": sid}, false)
	_, res := r.call("POST", pollURL, M{"returnImmediately": true}, false)
	var all []string
	for j := range res["sets"].(map[string]any) {
		all = append(all, j)
	}
	r.call("POST", pollURL, M{"ack": append(all, "never-sent"), "returnImmediately": true}, false)
	out := result()
	wantStatus(t, out, "bearer token only in the Authorization header", "fail")
	wantStatus(t, out, "receiver read the transmitter configuration", "fail")
	wantStatus(t, out, "receiver rejected the SET with wrong issuer", "fail")
	if c := checkOf(out, "receiver mistake"); c == nil || !strings.Contains(c.Detail, "never sent") {
		t.Errorf("acknowledging an unknown jti not reported: %+v", c)
	}
}

func TestSSFCAEPInteropSET(t *testing.T) {
	_, ok := txEventBodies["session-revoked"]
	if !ok {
		t.Fatal("no session-revoked body")
	}
	tx := &ssfTransmitter{issuer: "https://tx.example"}
	tx.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	two := tx.sign(tx.key, "k1", M{"iss": "https://tx.example", "jti": "j", "iat": time.Now().Unix(), "sub_id": M{"format": "opaque", "id": "x"},
		"events": M{caepBase + "session-revoked": M{}, caepBase + "credential-change": M{"credential_type": "password", "change_type": "update"}}})
	var cs Checks
	caepInteropSET(&cs, two, nil)
	for _, n := range []string{"profile: exactly one event in the SET", "profile: session-revoked has a non-empty reason_admin",
		"profile: subject format is email or iss_sub (opaque only for verification and stream-updated)"} {
		if c := findCheck(cs, n); c == nil || c.Status != "fail" {
			t.Errorf("%s: %+v", n, c)
		}
	}
	// SSF requires the opaque stream subject on stream-updated (caep.dev).
	updated := tx.sign(tx.key, "k1", M{"iss": "https://tx.example", "jti": "u", "iat": time.Now().Unix(), "sub_id": M{"format": "opaque", "id": "s1"},
		"events": M{ssfEvBase + "stream-updated": M{"status": "paused"}}})
	cs = nil
	caepInteropSET(&cs, updated, nil)
	noFailures(t, M{"checks": cs})
	var meta Checks
	caepInteropMetadata(&meta, M{"spec_version": "1_0-ID2", "jwks_uri": "x", "delivery_methods_supported": []any{ssfPoll}, "configuration_endpoint": "x"}, nil)
	for _, n := range []string{"profile: spec_version is 1_0 or later", "profile: status_endpoint", "profile: verification_endpoint",
		"profile: authorization_schemes has OAuth 2.0 (urn:ietf:rfc:6749)", "profile: an RSA signing key of at least 2048 bits for RS256"} {
		if c := findCheck(meta, n); c == nil || c.Status != "fail" {
			t.Errorf("%s: %+v", n, c)
		}
	}
}

func findCheck(cs Checks, name string) *Check {
	for i := range cs {
		if cs[i].Name == name {
			return &cs[i]
		}
	}
	return nil
}
