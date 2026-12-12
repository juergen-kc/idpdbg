package main

// Regression test for the second security review: RADIUS EAP. A loopback
// server with a dummy shared secret only.

import (
	"net"
	"testing"
)

// earlySuccessServer answers every Access-Request with a correctly
// authenticated Access-Accept carrying EAP-Success and MPPE keys, before any
// EAP method, TLS tunnel or inner authentication has run.
func earlySuccessServer(t *testing.T, secret []byte) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req, err := parseRadius(buf[:n])
			if err != nil {
				continue
			}
			e, _ := parseEAP(eapMessage(req))
			var id byte
			if e != nil {
				id = e.ID
			}
			key := make([]byte, 32)
			resp := &radPacket{Code: radAccessAccept, ID: req.ID, Auth: req.Auth}
			resp.Attrs = []radAttr{{Type: attrMessageAuthenticator, Value: make([]byte, 16)},
				{Type: attrEAPMessage, Value: (&eapPacket{Code: eapSuccess, ID: id}).encode()},
				{Type: msMPPERecvKey, Vendor: vendorMicrosoft, Value: mppeEncrypt(key, secret, req.Auth[:], []byte{0x80, 1})},
				{Type: msMPPESendKey, Vendor: vendorMicrosoft, Value: mppeEncrypt(key, secret, req.Auth[:], []byte{0x80, 2})}}
			out, _ := resp.encode()
			setMessageAuthenticator(out, secret, req.Auth[:])
			copy(out[4:20], responseAuthenticator(out, req.Auth[:], secret))
			pc.WriteTo(out, from)
		}
	}()
	return "radius://" + pc.LocalAddr().String()
}

// An Access-Accept with EAP-Success before the method ran is not access:
// a supplicant would not connect, and no server certificate was checked.
func TestRADIUSEarlyEAPSuccessFails(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir())
	url := earlySuccessServer(t, []byte("testing123"))
	pki := run(t, "pki.ca", M{"levels": 1, "dns_names": "localhost", "usage": "both"}, nil)
	cert, key, ca := str(pki["leaf"].(M)["chain_pem"]), str(pki["leaf"].(M)["key_pem"]), str(pki["root"].(M)["cert_pem"])
	for _, method := range []string{"tls", "peap", "ttls", "teap"} {
		args := M{"server": url, "shared_secret": "testing123", "username": "alice", "password": "wonderland", "ca_cert": ca,
			"server_name": "localhost", "eap_cert": cert, "eap_key": key, "timeout": 2, "retries": 0, "method": method}
		if method == "tls" {
			delete(args, "password")
		}
		res := run(t, "radius.eap", args, nil)
		if c := checkOf(res, "access"); c != nil && c.Status == "pass" {
			t.Errorf("%s: access passed on an EAP-Success sent before the method ran", method)
		}
		if !hasFail(res) {
			t.Errorf("%s: no check failed", method)
		}
	}
}
