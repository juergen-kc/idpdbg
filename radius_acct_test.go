package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRadiusAccounting(t *testing.T) {
	m := newMockRadius(t, "testing123", false)
	base := func(extra M) M {
		return merge(M{"server": m.url(), "shared_secret": "testing123", "username": "alice", "timeout": 2, "retries": 0}, extra)
	}
	start := run(t, "radius.accounting", base(M{"attributes": `{"Calling-Station-Id":"00-11-22-33-44-55"}`}), nil)
	noFailures(t, start)
	wantStatus(t, start, "Accounting-Response", "pass")
	wantStatus(t, start, "response authenticator", "pass")
	wantStatus(t, start, "response Message-Authenticator", "pass")
	sid := str(start["session_id"])
	req := m.last()
	if req.Code != radAccountingRequest || string(req.get(attrAcctSessionID)) != sid || !bytes.Equal(req.get(attrAcctStatusType), []byte{0, 0, 0, 1}) ||
		string(req.get(31)) != "00-11-22-33-44-55" || req.get(55) == nil {
		t.Errorf("start record: %+v", req.Attrs)
	}

	stop := run(t, "radius.accounting", base(M{"status_type": "stop", "session_id": sid, "session_time": 3600, "input_octets": 5 << 32, "output_octets": 1234, "terminate_cause": "Idle-Timeout"}), nil)
	noFailures(t, stop)
	req = m.last()
	for typ, want := range map[byte]uint32{40: 2, 46: 3600, 42: 0, 52: 5, 43: 1234, 49: 4} {
		if v := req.get(typ); len(v) != 4 || binary.BigEndian.Uint32(v) != want {
			t.Errorf("attribute %d: %x, want %d", typ, v, want)
		}
	}
	if req.get(53) != nil {
		t.Error("Acct-Output-Gigawords sent for a small count")
	}
	if !strings.Contains(fmt.Sprint(stop["request"]), "Idle-Timeout") {
		t.Errorf("terminate cause not named: %v", stop["request"])
	}

	// Without Message-Authenticator the request authenticator alone protects it.
	noFailures(t, run(t, "radius.accounting", base(M{"status_type": "interim-update", "session_id": sid, "message_authenticator": false}), nil))
	if m.last().get(attrMessageAuthenticator) != nil {
		t.Error("Message-Authenticator sent")
	}
	noFailures(t, run(t, "radius.accounting", base(M{"status_type": "accounting-on", "username": ""}), nil))

	for name, args := range map[string]M{
		"stop without a session":  base(M{"status_type": "stop"}),
		"start without a user":    base(M{"username": ""}),
		"own attribute":           base(M{"attributes": `{"Acct-Status-Type":"Stop"}`}),
		"unknown terminate cause": base(M{"status_type": "stop", "session_id": "x", "terminate_cause": "Bored"}),
	} {
		if _, err := runOp(t.Context(), findOp("radius.accounting"), args, false, nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	t.Run("wrong shared secret", func(t *testing.T) {
		res := run(t, "radius.accounting", base(M{"shared_secret": "other", "timeout": 1}), nil)
		wantStatus(t, res, "server answered", "fail")
		if c := checkOf(res, "server answered"); !strings.Contains(c.Detail, "1813") {
			t.Errorf("no accounting hint: %s", c.Detail)
		}
	})
	t.Run("a server without the BlastRADIUS fixes", func(t *testing.T) {
		old := newMockRadius(t, "testing123", true)
		res := run(t, "radius.accounting", base(M{"server": old.url()}), nil)
		noFailures(t, res)
		wantStatus(t, res, "response Message-Authenticator", "info")
	})
}

func TestRadiusDynamicAuthorization(t *testing.T) {
	m := newMockRadius(t, "testing123", false)
	base := func(extra M) M {
		return merge(M{"server": m.url(), "shared_secret": "testing123", "timeout": 2, "retries": 0}, extra)
	}
	for _, op := range []string{"radius.coa", "radius.disconnect"} {
		t.Run(op, func(t *testing.T) {
			res := run(t, op, base(M{"username": "alice", "attributes": `{"Session-Timeout":600,"Filter-Id":"guest"}`}), nil)
			noFailures(t, res)
			wantStatus(t, res, "result", "pass")
			wantStatus(t, res, "response authenticator", "pass")
			req := m.last()
			if want := map[string]byte{"radius.coa": radCoARequest, "radius.disconnect": radDisconnectRequest}[op]; req.Code != want {
				t.Errorf("code %d", req.Code)
			}
			if req.get(attrNASIdentifier) != nil {
				t.Error("a NAS-Identifier was sent by default")
			}
			noFailures(t, run(t, op, base(M{"session_id": "S1"}), nil))
			noFailures(t, run(t, op, base(M{"username": "bob", "session_id": "S1"}), nil))

			nak := run(t, op, base(M{"username": "bob"}), nil)
			wantStatus(t, nak, "result", "fail")
			if c := checkOf(nak, "result"); !strings.Contains(c.Detail, "Session-Context-Not-Found (503)") || !strings.Contains(c.Detail, "no session matches") {
				t.Errorf("NAK: %s", c.Detail)
			}
			// A session must be named.
			if _, err := runOp(t.Context(), findOp(op), base(M{"attributes": `{"Filter-Id":"guest"}`}), false, nil); err == nil || !strings.Contains(err.Error(), "name the session") {
				t.Errorf("no session: %v", err)
			}
			noFailures(t, run(t, op, base(M{"attributes": `{"Calling-Station-Id":"00-11-22-33-44-55"}`, "username": "alice"}), nil))
			wrong := run(t, op, base(M{"username": "alice", "shared_secret": "other", "timeout": 1}), nil)
			wantStatus(t, wrong, "server answered", "fail")
		})
	}
	if op := findOp("radius.coa"); !op.Mutating {
		t.Error("radius.coa should change data")
	}
	if op := findOp("radius.disconnect"); !op.SideEffects || op.Mutating {
		t.Error("radius.disconnect should have side effects")
	}
}

// Accounting-, CoA- and Disconnect-Requests carry an authenticator computed
// over the packet, and Message-Authenticator computed with it zeroed.
func TestRadiusSignedRequests(t *testing.T) {
	secret := []byte("testing123")
	for _, code := range []byte{radAccountingRequest, radCoARequest, radDisconnectRequest} {
		p := &radPacket{Code: code, ID: 9, Attrs: []radAttr{{Type: attrMessageAuthenticator, Value: make([]byte, 16)}, {Type: attrUserName, Value: []byte("alice")}}}
		pkt, err := signRequest(p, secret)
		if err != nil {
			t.Fatal(err)
		}
		if !verifyRequestAuthenticator(pkt, secret) || verifyRequestAuthenticator(pkt, []byte("other")) {
			t.Errorf("%d: request authenticator", code)
		}
		if _, ok := verifyMessageAuthenticator(pkt, secret, make([]byte, 16)); !ok {
			t.Errorf("%d: Message-Authenticator", code)
		}
		res := run(t, "radius.decode", M{"packet": hex.EncodeToString(pkt), "shared_secret": "testing123"}, nil)
		noFailures(t, res)
		wantStatus(t, res, "request authenticator", "pass")
		wantStatus(t, res, "Message-Authenticator", "pass")
		bad := run(t, "radius.decode", M{"packet": hex.EncodeToString(pkt), "shared_secret": "other"}, nil)
		wantStatus(t, bad, "request authenticator", "fail")

		// The answer, decoded against the request.
		resp := (&mockRadius{secret: secret}).handle(pkt)
		ok := run(t, "radius.decode", M{"packet": hex.EncodeToString(resp), "shared_secret": "testing123", "request_authenticator": hex.EncodeToString(p.Auth[:])}, nil)
		noFailures(t, ok)
		wantStatus(t, ok, "response authenticator", "pass")
	}
}

// A profile's bare RADIUS host covers its accounting and dynamic
// authorization ports, and nothing else.
func TestRadiusAccountingStoredSecretGuard(t *testing.T) {
	dir := filepath.ToSlash(t.TempDir())
	t.Setenv("IDPDBG_CONFIG", dir+"/config.json")
	t.Setenv("IDPDBG_ALLOWED_HOSTS", "")
	t.Setenv("IDPDBG_SHARED_SECRET", "")
	cfg := `{"profiles":{"rad":{"server":"127.0.0.1","shared_secret":"s","username":"alice"}}}`
	if err := os.WriteFile(dir+"/config.json", []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"radius.accounting", "radius.coa", "radius.disconnect"} {
		for _, srv := range []string{"evil.example", "127.0.0.1:1814", "radius://evil.example:1813"} {
			_, err := runOp(context.Background(), findOp(op), M{"profile": "rad", "server": srv, "timeout": 1, "retries": 0}, false, nil)
			if err == nil || !strings.Contains(err.Error(), "not named in the active profile") {
				t.Errorf("%s to %s: %v", op, srv, err)
			}
		}
		_, err := runOp(context.Background(), findOp(op), M{"profile": "rad", "timeout": 1, "retries": 0}, false, nil)
		if err != nil && strings.Contains(err.Error(), "refusing") || err != nil && strings.Contains(err.Error(), "not named") {
			t.Errorf("%s to the profile's server: %v", op, err)
		}
	}
}
