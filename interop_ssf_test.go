//go:build interop

// Interop tests against a real Shared Signals transmitter, run by the
// "interop" CI jobs: SSFgo's conformance transmitter, an independent SSF 1.0
// and CAEP implementation that passes the OpenID Foundation's CAEP
// Interoperability Profile plans. Locally:
//
//	scripts/ssf.sh
//	go test -tags interop -run SSF -v .
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var ssfDir = smbEnv("IDPDBG_SSF_DIR", "testdata/ssf/run")

const (
	ssfIssuer   = "https://localhost:18443/ssfgo"
	ssfAudience = "ssf-test-client" // the audience SSFgo gives the streams of this client
)

func TestSSFInterop(t *testing.T) {
	ca, err := os.ReadFile(filepath.Join(ssfDir, "ca.pem"))
	if err != nil {
		t.Fatalf("%v (run scripts/ssf.sh)", err)
	}
	token, _ := os.ReadFile(filepath.Join(ssfDir, "token"))
	base := M{"issuer": ssfIssuer, "ca_cert": string(ca), "ssf_token": strings.TrimSpace(string(token))}
	interopEvents := []string{caepBase + "session-revoked", caepBase + "credential-change", caepBase + "device-compliance-change"}

	t.Run("ssf discover: an issuer with a path, SSF 1.0 final", func(t *testing.T) {
		res := kcRun(t, "ssf.discover", M{"issuer": base["issuer"], "ca_cert": base["ca_cert"], "caep_interop": true}, nil)
		kcClean(t, res)
		kcWant(t, res, "spec_version", "pass")
		kcWant(t, res, "profile: authorization_schemes has OAuth 2.0", "pass")
		if res["metadata_url"] != "https://localhost:18443/.well-known/ssf-configuration/ssfgo" {
			t.Errorf("metadata URL: %v", res["metadata_url"])
		}
	})

	t.Run("ssf poll stream: verification, three CAEP events, ack", func(t *testing.T) {
		created := kcRun(t, "ssf.stream", merge(base, M{"action": "create", "delivery": "poll", "events": interopEvents}), nil)
		kcClean(t, created)
		sid := str(created["response"].(map[string]any)["stream_id"])
		defer kcRun(t, "ssf.stream", merge(base, M{"action": "delete", "stream_id": sid}), nil)

		kcClean(t, kcRun(t, "ssf.stream", merge(base, M{"action": "verify", "stream_id": sid}), nil))
		var polled M
		for i := 0; i < 10; i++ { // the events follow two seconds after verification
			time.Sleep(time.Second)
			polled = kcRun(t, "ssf.poll", merge(base, M{"stream_id": sid, "audience": ssfAudience}), nil)
			if len(polled["jtis"].([]string)) >= 4 {
				break
			}
		}
		kcClean(t, polled)
		types := map[string]bool{}
		for _, s := range polled["sets"].([]M) {
			if d, ok := s["set"].(M); ok {
				for _, ty := range d["event_types"].([]string) {
					types[ty] = true
				}
			}
		}
		for _, want := range append(interopEvents, ssfEvBase+"verification") {
			if !types[want] {
				t.Errorf("no %s event among %v", want, types)
			}
		}
		after := kcRun(t, "ssf.poll", merge(base, M{"stream_id": sid, "audience": ssfAudience, "ack": polled["jtis"]}), nil)
		if again := kcRun(t, "ssf.poll", merge(base, M{"stream_id": sid, "audience": ssfAudience}), nil); len(again["jtis"].([]string)) != 0 {
			t.Errorf("acknowledged SETs delivered again: %v (ack answer %v)", again["jtis"], after["jtis"])
		}

		// A receiver with another audience rejects every SET.
		kcRun(t, "ssf.stream", merge(base, M{"action": "verify", "stream_id": sid}), nil)
		time.Sleep(3 * time.Second)
		other := kcRun(t, "ssf.poll", merge(base, M{"stream_id": sid, "audience": "https://not-this-receiver.example"}), nil)
		fails := 0
		for _, c := range other["checks"].(Checks) {
			if strings.HasSuffix(c.Name, "aud includes this receiver") && c.Status == "fail" {
				fails++
			}
		}
		if fails == 0 {
			t.Error("SETs for another audience were accepted")
		}
	})

	t.Run("ssf stream management", func(t *testing.T) {
		created := kcRun(t, "ssf.stream", merge(base, M{"action": "create", "delivery": "poll", "events": interopEvents}), nil)
		sid := str(created["response"].(map[string]any)["stream_id"])
		for _, a := range []M{
			{"action": "get"},
			{"action": "status"},
			{"action": "set_status", "status": "paused", "reason": "idpdbg interop"},
			{"action": "set_status", "status": "enabled"},
			{"action": "add_subject", "subject": map[string]any{"format": "email", "email": "alice@example.com"}},
			{"action": "remove_subject", "subject": map[string]any{"format": "email", "email": "alice@example.com"}},
		} {
			res := kcRun(t, "ssf.stream", merge(base, M{"stream_id": sid}, a), nil)
			kcClean(t, res)
		}
		kcWant(t, kcRun(t, "ssf.stream", merge(base, M{"stream_id": sid, "action": "get", "ssf_token": "wrong"}), nil), "transmitter accepted the request", "fail")
		kcClean(t, kcRun(t, "ssf.stream", merge(base, M{"stream_id": sid, "action": "delete"}), nil))
		kcWant(t, kcRun(t, "ssf.stream", merge(base, M{"stream_id": sid, "action": "get"}), nil), "transmitter accepted the request", "fail")
	})

	t.Run("ssf push over TLS, with the transmitter's own verification", func(t *testing.T) {
		port := freePort(t)
		created := kcRun(t, "ssf.stream", merge(base, M{"action": "create", "delivery": "push", "events": interopEvents,
			"endpoint_url": fmt.Sprintf("https://localhost:%d/ssf/events", port), "push_authorization": "Bearer idpdbg-push"}), nil)
		kcClean(t, created)
		kcWant(t, created, "push endpoint_url uses https", "pass")
		sid := str(created["response"].(map[string]any)["stream_id"])
		defer kcRun(t, "ssf.stream", merge(base, M{"action": "delete", "stream_id": sid}), nil)
		res := kcRun(t, "ssf.receive", merge(base, M{"stream_id": sid, "trigger_verification": true, "port": port,
			"expected_authorization": "Bearer idpdbg-push", "audience": ssfAudience, "max_events": 5, "wait": 20}), nil)
		kcClean(t, res)
		kcWant(t, res, "our verification event arrived", "pass")
		if n := len(res["received"].([]M)); n < 4 {
			t.Errorf("%d SETs pushed", n)
		}
	})
}

// SSFgo's receiver, held to the CAEP Interoperability Profile, against
// idpdbg's own transmitter: poll and push, with broken SETs it must refuse.
func TestSSFTransmitInterop(t *testing.T) {
	read := func(n string) string {
		b, err := os.ReadFile(filepath.Join(ssfDir, n))
		if err != nil {
			t.Fatalf("%v (run scripts/ssf.sh)", err)
		}
		return string(b)
	}
	cert, key, ca := read("tls.pem"), read("tls.key"), read("ca.pem")
	for _, mode := range []string{"poll", "push"} {
		t.Run(mode, func(t *testing.T) {
			tampers := map[string]string{"poll": "bad_signature,wrong_audience", "push": "unknown_kid,wrong_issuer"}[mode]
			issuer, result := startTransmit(t, M{"tls_cert": cert, "tls_key": key, "ca_cert": ca, "tamper": tampers, "wait": 40})
			args := []string{"-issuer", issuer, "-ca", filepath.Join(ssfDir, "ca.pem"), "-token", "test-token", "-audience", ssfTxDefaultAud, "-mode", mode, "-expect", "4"}
			if mode == "push" {
				args = append(args, "-push-cert", filepath.Join(ssfDir, "tls.pem"), "-push-key", filepath.Join(ssfDir, "tls.key"), "-push-addr", fmt.Sprintf("127.0.0.1:%d", freePort(t)))
			}
			outb, err := exec.Command(filepath.Join(ssfDir, "receiver"), args...).Output()
			if err != nil {
				t.Fatalf("receiver: %v", err)
			}
			var rx struct {
				Handled, Rejected []string
				Error             string
			}
			json.Unmarshal(outb, &rx)
			if rx.Error != "" || len(rx.Handled) != 4 || len(rx.Rejected) != 2 {
				t.Errorf("receiver: %s", outb)
			}
			res := result()
			kcClean(t, res)
			for _, s := range res["sets"].([]M) {
				want := "acknowledged"
				if s["tamper"] != nil {
					want = "rejected"
				}
				if s["verdict"] != want {
					t.Errorf("%v: %v, want %s", s["event"], s["verdict"], want)
				}
			}
		})
	}
}
