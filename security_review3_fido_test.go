package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

// sharedPINState is one physical key's PIN retry counter. Every hidOpen
// gets its own fakeKey (its own CTAPHID channel and replies), but they all
// read and write this counter, as channels on one authenticator do.
type sharedPINState struct {
	mu      sync.Mutex
	retries int
}

type sharedPINView struct {
	k *fakeKey
	s *sharedPINState
}

func (v *sharedPINView) Write(p []byte) error {
	v.s.mu.Lock()
	v.k.retries = v.s.retries
	err := v.k.Write(p)
	v.s.retries = v.k.retries
	v.s.mu.Unlock()
	// Leave room for other sessions to run in between, as a real key's
	// round trips do.
	time.Sleep(15 * time.Millisecond)
	return err
}

func (v *sharedPINView) Read(timeout time.Duration) ([]byte, error) { return v.k.Read(timeout) }
func (v *sharedPINView) Close() error                               { return v.k.Close() }

// Concurrent MCP calls with a wrong PIN must not get past the retry floor
// together: pinToken's check and the attempt are one step per key.
func TestSecurityReview3FIDOPINRetryFloorConcurrent(t *testing.T) {
	useFakeKey(t, newFakeKey(t, true))
	s := &sharedPINState{retries: pinMinRetries}
	hidOpen = func(string) (hidDevice, error) {
		k := newFakeKey(t, true)
		k.v21, k.cmV21 = true, true
		return &sharedPINView{k: k, s: s}, nil
	}
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runOp(context.Background(), findOp("fido.credentials"), M{"pin": "999999"}, false, nil)
		}()
	}
	wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retries < pinMinRetries-1 {
		t.Fatalf("PIN retries driven to %d, the floor allows no lower than %d", s.retries, pinMinRetries-1)
	}
}

// fido-u2f signs neither the AAGUID nor the flags: a rewritten AAGUID must
// fail, must not pick the metadata entry, and UV is not a pass.
func TestSecurityReview3FIDOU2FAAGUIDLookup(t *testing.T) {
	ca, err := newTestCA("Vendor U2F Root (test)")
	if err != nil {
		t.Fatal(err)
	}
	attCert, attKey, err := ca.attestationCert(false, "")
	if err != nil {
		t.Fatal(err)
	}
	rootB64 := base64.StdEncoding.EncodeToString(ca.cert.Raw)
	stmt := func(d string) map[string]any {
		return map[string]any{"description": d, "attestationRootCertificates": []any{rootB64}}
	}
	modelX := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	newTestMDS(t, []mdsEntry{
		{KeyIDs: []string{attestationKeyID(attCert)}, Statement: stmt("U2F key (keyID entry)"), StatusReports: []mdsStatusReport{{Status: "NOT_FIDO_CERTIFIED", EffectiveDate: "2024-01-01"}}},
		{AAGUID: modelX, Statement: stmt("Model X"), StatusReports: []mdsStatusReport{{Status: "FIDO_CERTIFIED_L3", EffectiveDate: "2024-01-01"}}},
	}, time.Now().AddDate(0, 1, 0).Format("2006-01-02"))

	credKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	credID := []byte("credential-id-0001")
	cd, _ := json.Marshal(M{"type": "webauthn.create", "challenge": "Y2hhbGxlbmdl", "origin": "https://example.test"})
	cdHash := sha256.Sum256(cd)
	rpHash := sha256.Sum256([]byte("example.test"))
	authData := func(aaguid []byte, flags byte) []byte {
		b := append(append([]byte{}, rpHash[:]...), flags)
		b = binary.BigEndian.AppendUint32(b, 0)
		b = append(b, aaguid...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(credID)))
		b = append(b, credID...)
		return append(b, cborEncode(coseOf(&credKey.PublicKey, -7))...)
	}
	pt := append([]byte{4}, append(credKey.X.FillBytes(make([]byte, 32)), credKey.Y.FillBytes(make([]byte, 32))...)...)
	data := append(append(append(append([]byte{0}, rpHash[:]...), cdHash[:]...), credID...), pt...)
	sig, err := webauthnSign(attKey, -7, data)
	if err != nil {
		t.Fatal(err)
	}
	decode := func(aaguid []byte, flags byte) M {
		att := cborEncode(map[any]any{"fmt": "fido-u2f", "authData": authData(aaguid, flags), "attStmt": map[any]any{"sig": sig, "x5c": []any{attCert.Raw}}})
		return run(t, "webauthn.decode", M{"attestation_object": b64url(att), "client_data_json": string(cd), "rp_id": "example.test", "metadata": true}, nil)
	}
	entryOf := func(res M) string {
		m, _ := res["metadata"].(M)
		e, _ := m["entry"].(M)
		return str(e["description"])
	}

	honest := decode(make([]byte, 16), 0x41)
	wantStatus(t, honest, "AAGUID is zero (fido-u2f)", "pass")
	wantStatus(t, honest, "attestation chains to the model's root in the FIDO metadata", "pass")
	if got := entryOf(honest); got != "U2F key (keyID entry)" {
		t.Errorf("honest U2F matched %q", got)
	}

	rewritten := decode(zzAAGUID(modelX), 0x45)
	wantStatus(t, rewritten, "AAGUID is zero (fido-u2f)", "fail")
	wantStatus(t, rewritten, "user verified (UV)", "info")
	if got := entryOf(rewritten); got == "Model X" {
		t.Errorf("unsigned AAGUID picked the metadata entry %q", got)
	}
	if c := checkOf(rewritten, "attestation chains to the model's root"); c != nil && c.Status == "pass" {
		t.Errorf("chain trust from an unsigned AAGUID: %+v", c)
	}
}

func zzAAGUID(u string) []byte {
	b, _ := hex.DecodeString(strings.ReplaceAll(u, "-", ""))
	return b
}

// Over MCP the Windows passkey list shows no accounts without confirm.
func TestSecurityReview3FIDOWindowsPasskeysWithheld(t *testing.T) {
	list := platformPasskeys
	t.Cleanup(func() { platformPasskeys = list })
	platformPasskeys = func(string) ([]M, error) {
		return []M{{"rp_id": "example.com", "user_name": "alice", "user_display_name": "Alice", "user_handle": "AQID", "credential_id": "AAEC"}}, nil
	}
	res := run(t, "fido.credentials", M{"device": "windows"}, nil)
	p := res["passkeys"].([]M)[0]
	for _, k := range []string{"user_name", "user_display_name", "user_handle", "credential_id"} {
		if _, ok := p[k]; ok {
			t.Errorf("%s returned over MCP without confirm: %v", k, p)
		}
	}
	if res["count"] != 1 || p["rp_id"] != "example.com" {
		t.Errorf("count or rp_id lost: %v", res)
	}
	wantStatus(t, res, "accounts", "info")

	res = run(t, "fido.credentials", M{"device": "windows", "confirm": true}, nil)
	if res["passkeys"].([]M)[0]["user_name"] != "alice" {
		t.Errorf("confirm: %v", res)
	}
	cli, err := runOp(context.Background(), findOp("fido.credentials"), M{"device": "windows"}, true, nil)
	if err != nil || cli["passkeys"].([]M)[0]["user_name"] != "alice" {
		t.Errorf("CLI: %v %v", cli, err)
	}
}

// Over MCP a security key is never asked for an assertion without a touch.
func TestSecurityReview3FIDONoUserPresentRefusedOverMCP(t *testing.T) {
	k := newFakeKey(t, false)
	useFakeKey(t, k)
	rp := newTestRP(t)
	reg := run(t, "webauthn.register", M{"server": rp.url, "username": "np", "authenticator": "usb"}, nil)
	before := len(k.requests)
	_, err := runOp(context.Background(), findOp("webauthn.login"), M{"server": rp.url, "username": "np", "credential": reg["credential"], "tamper": "no_user_present"}, false, nil)
	if err == nil || !strings.Contains(err.Error(), "only available from the CLI") {
		t.Fatalf("no_user_present over MCP: %v", err)
	}
	if bytes.Contains(k.requests[before:], []byte{ctapGetAssertion}) {
		t.Error("getAssertion sent before the refusal")
	}
}

// stickyPIV is a card whose PIN-verified state outlives the session, as
// with PC/SC's SCARD_LEAVE_CARD; VERIFY with P1 FF resets it.
type stickyPIV struct{ *fakePIV }

func (s *stickyPIV) Close() error { s.closed, s.authed = true, false; return nil }

func (s *stickyPIV) Transmit(cmd []byte) ([]byte, error) {
	if len(cmd) == 4 && cmd[1] == 0x20 && cmd[2] == 0xFF {
		s.verified = false
		return sw(nil, 0x9000), nil
	}
	return s.fakePIV.Transmit(cmd)
}

// Over MCP, piv_generate and piv_import need piv_pin in the call even when
// the card is still PIN-verified from an earlier session.
func TestSecurityReview3FIDOPIVPINRequiredInCall(t *testing.T) {
	mgmtKey := bytes.Repeat([]byte{0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78}, 3)
	card := &stickyPIV{newFakePIV(t, "246810", mgmtKey)}
	card.objects["5FFF00"] = enc(0x53, enc(0x80, enc(0x81, []byte{0x02}))) // PIN-protected management key
	card.objects["5FC109"] = enc(0x53, enc(0x88, enc(0x89, mgmtKey)))
	listReaders = func() ([]string, error) { return []string{"Emulated YubiKey CCID"}, nil }
	connectCard = func(reader string) (cardConn, cardInfo, error) { return card, cardInfo{Reader: reader}, nil }
	t.Cleanup(func() { listReaders, connectCard = nil, nil })

	// Someone verified the PIN in an earlier session.
	card.verified = true
	if _, err := tryOp(t, "card.piv_generate", M{"common_name": "mallory", "overwrite": true}); err == nil || card.generated != 0 {
		t.Fatalf("generated from the card's leftover PIN state: %v (generated %d)", err, card.generated)
	}
	if _, err := tryOp(t, "card.piv_import", M{"cert": "-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----"}); err == nil {
		t.Fatal("import without piv_pin")
	}
	// A wrong PIN in the call is really presented, and nothing changes.
	card.verified = true
	tries := card.pinTries
	if _, err := tryOp(t, "card.piv_generate", M{"common_name": "mallory", "overwrite": true, "piv_pin": "000000"}); err == nil || card.generated != 0 || card.pinTries != tries+1 {
		t.Fatalf("wrong PIN on a verified card: %v (generated %d, tries %d)", err, card.generated, card.pinTries-tries)
	}
	// The right PIN in the call works, presented once.
	card.verified = true
	tries = card.pinTries
	gen, err := tryOp(t, "card.piv_generate", M{"common_name": "bob", "piv_pin": "246810"})
	if err != nil || gen["csr"] == nil || card.generated != 1 || card.pinTries != tries+1 {
		t.Fatalf("right PIN: %v (generated %d, tries %d)", err, card.generated, card.pinTries-tries)
	}
	// From the CLI the card's state is still enough, as before.
	card.verified = true
	if _, err := runOp(context.Background(), findOp("card.piv_generate"), M{"common_name": "bob", "slot": "9c"}, true, nil); err != nil {
		t.Errorf("CLI with a verified card: %v", err)
	}
}
