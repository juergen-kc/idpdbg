//go:build interop

// Interop tests against FreeRADIUS 3.2, run by the "interop" CI jobs.
// Locally:
//
//	scripts/freeradius.sh
//	go test -tags interop -run RADIUS -v .
//
// The users and clients are in testdata/freeradius/raddb; scripts/freeradius.sh
// writes the RadSec certificates to testdata/freeradius/run.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var (
	radiusUDP    = smbEnv("IDPDBG_RADIUS_SERVER", "radius://127.0.0.1:11812")
	radiusRadSec = smbEnv("IDPDBG_RADSEC_SERVER", "radsec://localhost:12083")
	radiusAcct   = smbEnv("IDPDBG_RADIUS_ACCT_SERVER", "radius://127.0.0.1:11813")
	radiusCoA    = smbEnv("IDPDBG_RADIUS_COA_SERVER", "radius://127.0.0.1:13799")
	radiusDir    = smbEnv("IDPDBG_RADIUS_DIR", "testdata/freeradius/run")
)

func radiusFile(t *testing.T, name string) string {
	b, err := os.ReadFile(filepath.Join(radiusDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRADIUSInterop(t *testing.T) {
	udp := func(extra ...M) M {
		return merge(M{"server": radiusUDP, "shared_secret": "testing123", "username": "alice", "password": "wonderland", "timeout": 5}, extra...)
	}
	for _, method := range []string{"pap", "chap", "mschapv2"} {
		t.Run(method, func(t *testing.T) {
			res := run(t, "radius.access", udp(M{"method": method}), nil)
			noFailures(t, res)
			for _, n := range []string{"access", "response authenticator", "response Message-Authenticator", "Message-Authenticator is the first"} {
				wantStatus(t, res, n, "pass")
			}
			attrs := fmt.Sprint(res["response"].(M)["attributes"])
			for _, w := range []string{"Tunnel-Type", "VLAN", "Tunnel-Private-Group-Id", "42", "Class", "idpdbg-interop", "Hello, alice"} {
				if !strings.Contains(attrs, w) {
					t.Errorf("%s missing from %s", w, attrs)
				}
			}
			if method == "mschapv2" {
				wantStatus(t, res, "MS-CHAPv2 authenticator response", "pass")
				if !strings.Contains(attrs, "MS-MPPE-Recv-Key") || !strings.Contains(attrs, "(hidden, 34 bytes)") {
					t.Errorf("MPPE keys not hidden: %s", attrs)
				}
			}
		})
	}
	t.Run("wrong password", func(t *testing.T) {
		res := run(t, "radius.access", udp(M{"method": "mschapv2", "password": "nope"}), nil)
		wantStatus(t, res, "access", "fail")
		if c := checkOf(res, "access"); !strings.Contains(c.Detail, "691 ERROR_AUTHENTICATION_FAILURE") {
			t.Errorf("MS-CHAP error: %s", c.Detail)
		}
	})
	t.Run("wrong shared secret", func(t *testing.T) {
		res := run(t, "radius.access", udp(M{"shared_secret": "other", "timeout": 3, "retries": 0}), nil)
		wantStatus(t, res, "server answered", "fail")
	})
	t.Run("BlastRADIUS fixes", func(t *testing.T) {
		// FreeRADIUS 3.2.5 and later require Message-Authenticator and put
		// it first in every response.
		res := run(t, "radius.access", udp(M{"probe_blastradius": true}), nil)
		wantStatus(t, res, "server requires Message-Authenticator in Access-Requests", "pass")
	})
	t.Run("status", func(t *testing.T) {
		res := run(t, "radius.status", M{"server": radiusUDP, "shared_secret": "testing123", "timeout": 5}, nil)
		noFailures(t, res)
		wantStatus(t, res, "Status-Server answered", "pass")
	})
	t.Run("RadSec", func(t *testing.T) {
		tlsArgs := M{"server": radiusRadSec, "ca_cert": radiusFile(t, "ca.pem"), "mtls_cert": radiusFile(t, "client.pem"), "mtls_key": radiusFile(t, "client.key"), "timeout": 5}
		for _, method := range []string{"pap", "mschapv2"} {
			res := run(t, "radius.access", merge(tlsArgs, M{"username": "alice", "password": "wonderland", "method": method}), nil)
			noFailures(t, res)
			wantStatus(t, res, "transport", "pass")
			wantStatus(t, res, "access", "pass")
		}
		noFailures(t, run(t, "radius.status", tlsArgs, nil))
		// Without a client certificate the server refuses the handshake.
		_, err := runOp(t.Context(), findOp("radius.status"), merge(tlsArgs, M{"mtls_cert": "", "mtls_key": ""}), false, nil)
		if err == nil {
			t.Error("RadSec without a client certificate succeeded")
		}
	})
}

func TestRADIUSEAPInterop(t *testing.T) {
	ca, cert, key := radiusFile(t, "ca.pem"), radiusFile(t, "client.pem"), radiusFile(t, "client.key")
	base := func(extra M) M {
		return merge(M{"server": radiusUDP, "shared_secret": "testing123", "username": "alice", "password": "wonderland",
			"ca_cert": ca, "server_name": "localhost", "timeout": 5}, extra)
	}
	for _, v := range []string{"1.2", "1.3"} {
		for _, c := range []M{{"method": "tls"}, {"method": "peap"}, {"method": "ttls", "inner": "pap"}, {"method": "ttls", "inner": "mschapv2"}, {"method": "teap"}} {
			name := fmt.Sprint(c["method"], " TLS ", v)
			if c["inner"] != nil {
				name = fmt.Sprint(c["method"], "-", c["inner"], " TLS ", v)
			}
			if c["method"] == "teap" && v == "1.3" {
				continue // FreeRADIUS 3.2 caps TEAP at TLS 1.2; see "TEAP over TLS 1.3" below
			}
			t.Run(name, func(t *testing.T) {
				args := base(merge(c, M{"tls_version": v}))
				if c["method"] == "tls" {
					args = merge(args, M{"eap_cert": cert, "eap_key": key})
					delete(args, "password")
				}
				res := run(t, "radius.eap", args, nil)
				noFailures(t, res)
				for _, n := range []string{"access", "MPPE keys match the MSK", "server certificate chains", "server certificate name", "TLS handshake"} {
					wantStatus(t, res, n, "pass")
				}
				// FreeRADIUS proposes MD5 first (default_eap_type).
				wantStatus(t, res, "EAP method negotiation", "info")
				if c["inner"] == "mschapv2" || c["method"] == "peap" || c["method"] == "teap" {
					wantStatus(t, res, "MS-CHAPv2 authenticator response", "pass")
				}
				if c["method"] == "teap" {
					wantStatus(t, res, "TEAP Crypto-Binding from the server", "pass")
					if res["teap_result"] != "success" || res["teap_authority_id"] != "idpdbg-interop" {
						t.Errorf("TEAP result %v, authority %v", res["teap_result"], res["teap_authority_id"])
					}
				}
				if c["method"] == "tls" && v == "1.3" {
					wantStatus(t, res, "TLS 1.3 commitment message", "pass")
				}
			})
		}
	}
	t.Run("wrong password", func(t *testing.T) {
		for _, m := range []string{"peap", "ttls", "teap"} {
			wantStatus(t, run(t, "radius.eap", base(M{"method": m, "password": "nope"}), nil), "access", "fail")
		}
	})
	t.Run("TEAP over TLS 1.3", func(t *testing.T) {
		// FreeRADIUS 3.2 forces TEAP to TLS 1.2; without tls_version idpdbg
		// follows it there.
		res := run(t, "radius.eap", base(M{"method": "teap"}), nil)
		noFailures(t, res)
		wantStatus(t, res, "MPPE keys match the MSK", "pass")
		res = run(t, "radius.eap", base(M{"method": "teap", "tls_version": "1.3"}), nil)
		if c := checkOf(res, "TLS handshake"); c == nil || c.Status != "fail" || !strings.Contains(c.Detail, "only over TLS 1.2") {
			t.Errorf("TLS handshake check: %+v", c)
		}
	})
	t.Run("TEAP inner EAP-TLS", func(t *testing.T) {
		// policy.d/teap_identity: teap-machine asks for a machine, which
		// machine_eap_type makes EAP-TLS.
		res := run(t, "radius.eap", base(M{"method": "teap", "inner": "tls", "anonymous_identity": "teap-machine", "eap_cert": cert, "eap_key": key, "password": ""}), nil)
		noFailures(t, res)
		for _, n := range []string{"access", "MPPE keys match the MSK", "inner EAP-TLS: TLS handshake", "inner EAP-TLS: server certificate chains to the supplicant's CA"} {
			wantStatus(t, res, n, "pass")
		}
		if c := checkOf(res, "TEAP Crypto-Binding from the server"); c == nil || c.Status != "pass" || !strings.Contains(c.Detail, "MSK and EMSK Compound MACs verify") {
			t.Errorf("Crypto-Binding check: %+v", c)
		}
		if res["inner"] != "EAP-TLS" {
			t.Errorf("inner %v", res["inner"])
		}
	})
	t.Run("TEAP machine EAP-TLS, then user EAP-MSCHAPv2", func(t *testing.T) {
		res := run(t, "radius.eap", base(M{"method": "teap", "inner": "tls+mschapv2", "anonymous_identity": "teap-chain", "eap_cert": cert, "eap_key": key}), nil)
		noFailures(t, res)
		for _, n := range []string{"access", "MPPE keys match the MSK", "inner EAP-TLS: TLS handshake", "MS-CHAPv2 authenticator response",
			"TEAP Crypto-Binding from the server", "TEAP Crypto-Binding from the server (inner method 2)"} {
			wantStatus(t, res, n, "pass")
		}
		if res["inner"] != "EAP-TLS, then EAP-MSCHAPv2" {
			t.Errorf("inner %v", res["inner"])
		}
	})
	t.Run("server name mismatch", func(t *testing.T) {
		res := run(t, "radius.eap", base(M{"server_name": "radius.example"}), nil)
		wantStatus(t, res, "server certificate name", "fail")
		if strings.Contains(fmt.Sprint(res["exchange"]), "inner") {
			t.Error("credentials sent to a server whose name did not match")
		}
	})
	t.Run("RadSec with small fragments", func(t *testing.T) {
		args := base(M{"server": radiusRadSec, "mtls_cert": cert, "mtls_key": key, "fragment_size": 200})
		delete(args, "shared_secret") // RadSec's "radsec"
		res := run(t, "radius.eap", args, nil)
		noFailures(t, res)
		wantStatus(t, res, "MPPE keys match the MSK", "pass")
	})
}

func TestRADIUSAccountingInterop(t *testing.T) {
	acct := func(extra M) M {
		return merge(M{"server": radiusAcct, "shared_secret": "testing123", "username": "alice", "timeout": 5}, extra)
	}
	start := run(t, "radius.accounting", acct(M{"attributes": `{"Calling-Station-Id":"00-11-22-33-44-55","Framed-IP-Address":"10.0.0.5"}`}), nil)
	noFailures(t, start)
	for _, n := range []string{"Accounting-Response", "response authenticator"} {
		wantStatus(t, start, n, "pass")
	}
	sid := str(start["session_id"])
	noFailures(t, run(t, "radius.accounting", acct(M{"status_type": "interim-update", "session_id": sid, "session_time": 60, "input_octets": 1000}), nil))
	noFailures(t, run(t, "radius.accounting", acct(M{"status_type": "stop", "session_id": sid, "session_time": 120, "input_octets": 5<<32 + 7, "output_octets": 99, "terminate_cause": "Session-Timeout"}), nil))
	noFailures(t, run(t, "radius.accounting", acct(M{"status_type": "interim-update", "session_id": sid, "message_authenticator": false}), nil))
	t.Run("wrong shared secret", func(t *testing.T) {
		wantStatus(t, run(t, "radius.accounting", acct(M{"shared_secret": "other", "timeout": 3, "retries": 0}), nil), "server answered", "fail")
	})
	t.Run("RadSec", func(t *testing.T) {
		res := run(t, "radius.accounting", acct(M{"server": radiusRadSec, "shared_secret": "", "ca_cert": radiusFile(t, "ca.pem"),
			"mtls_cert": radiusFile(t, "client.pem"), "mtls_key": radiusFile(t, "client.key")}), nil)
		noFailures(t, res)
		wantStatus(t, res, "transport", "pass")
	})
}

func TestRADIUSDynamicAuthorizationInterop(t *testing.T) {
	// testdata/freeradius/raddb/sites-enabled/coa: sessions of alice, or
	// with Acct-Session-Id S1, exist.
	for _, op := range []string{"radius.coa", "radius.disconnect"} {
		t.Run(op, func(t *testing.T) {
			args := func(extra M) M {
				return merge(M{"server": radiusCoA, "shared_secret": "testing123", "timeout": 5}, extra)
			}
			for _, ok := range []M{{"username": "alice", "attributes": `{"Session-Timeout":600}`}, {"session_id": "S1"}, {"username": "alice", "message_authenticator": false}} {
				res := run(t, op, args(ok), nil)
				noFailures(t, res)
				wantStatus(t, res, "result", "pass")
				wantStatus(t, res, "response authenticator", "pass")
			}
			nak := run(t, op, args(M{"username": "bob"}), nil)
			wantStatus(t, nak, "result", "fail")
			if c := checkOf(nak, "result"); !strings.Contains(c.Detail, "Session-Context-Not-Found (503)") {
				t.Errorf("NAK: %s", c.Detail)
			}
			wantStatus(t, run(t, op, args(M{"username": "alice", "shared_secret": "other", "timeout": 3, "retries": 0}), nil), "server answered", "fail")
		})
	}
}
