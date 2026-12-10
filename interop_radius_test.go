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
		for _, c := range []M{{"method": "tls"}, {"method": "peap"}, {"method": "ttls", "inner": "pap"}, {"method": "ttls", "inner": "mschapv2"}} {
			name := fmt.Sprint(c["method"], " TLS ", v)
			if c["inner"] != nil {
				name = fmt.Sprint(c["method"], "-", c["inner"], " TLS ", v)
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
				if c["inner"] == "mschapv2" || c["method"] == "peap" {
					wantStatus(t, res, "MS-CHAPv2 authenticator response", "pass")
				}
				if c["method"] == "tls" && v == "1.3" {
					wantStatus(t, res, "TLS 1.3 commitment message", "pass")
				}
			})
		}
	}
	t.Run("wrong password", func(t *testing.T) {
		for _, m := range []string{"peap", "ttls"} {
			wantStatus(t, run(t, "radius.eap", base(M{"method": m, "password": "nope"}), nil), "access", "fail")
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
