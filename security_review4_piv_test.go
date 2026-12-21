package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// Over MCP, using a slot's private key (krb.pkinit with pkinit_piv_slot)
// presents the PIN in this session: a PIN-verified state the card kept from
// someone else's session is not enough, and a wrong PIN is really checked.
func TestSR4PIVKeyUseNeedsPIN(t *testing.T) {
	mgmtKey := bytes.Repeat([]byte{0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78}, 3)
	card := &stickyPIV{newFakePIV(t, "246810", mgmtKey)}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "alice"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	card.objects["5FC105"] = enc(0x53, append(enc(0x70, der), enc(0x71, []byte{0})...))
	listReaders = func() ([]string, error) { return []string{"Emulated YubiKey CCID"}, nil }
	connectCard = func(reader string) (cardConn, cardInfo, error) { return card, cardInfo{Reader: reader}, nil }
	t.Cleanup(func() { listReaders, connectCard = nil, nil })

	use := func(args M, cli bool) error {
		s, _, err := pivSignerFor(&Ctx{Args: args, Rec: &Recorder{}, CLI: cli}, "9a")
		if s != nil {
			s.card.Close()
		}
		return err
	}
	// Someone verified the PIN in an earlier session.
	card.verified = true
	if err := use(M{}, false); err == nil {
		t.Fatal("key unlocked from the card's leftover PIN state, with no PIN in the call")
	}
	card.verified = true
	tries := card.pinTries
	if err := use(M{"piv_pin": "000000"}, false); err == nil || card.pinTries != tries+1 {
		t.Fatalf("wrong PIN on a verified card: %v (tries %d)", err, card.pinTries-tries)
	}
	card.verified = true
	tries = card.pinTries
	if err := use(M{"piv_pin": "246810"}, false); err != nil || card.pinTries != tries+1 {
		t.Fatalf("right PIN: %v (tries %d)", err, card.pinTries-tries)
	}
	// From the CLI the card's state is still enough, as before.
	card.verified = true
	tries = card.pinTries
	if err := use(M{}, true); err != nil || card.pinTries != tries {
		t.Errorf("CLI with a verified card: %v (tries %d)", err, card.pinTries-tries)
	}
}
