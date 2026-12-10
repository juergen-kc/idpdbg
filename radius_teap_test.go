package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestTEAPKeys(t *testing.T) {
	// RFC 3079 §3.5.3: the server's send key comes first in the IMSK.
	nt, _ := hex.DecodeString("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")
	k := teapMSCHAPv2IMSK("clientPass", nt)
	if got := hex.EncodeToString(k[:16]); got != "8b7cdc149b993a1ba118cb153f56dccb" {
		t.Errorf("send start key %s", got)
	}
	// P_SHA256 of RFC 5246, checked against the TLS 1.2 PRF test vector
	// that circulated on the IETF TLS list.
	secret, _ := hex.DecodeString("9bbe436ba940f017b17652849a71db35")
	seed, _ := hex.DecodeString("a0ba9f936cda311827a6f796ffd5198c")
	want := "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff70187347b66"
	if got := hex.EncodeToString(teapPRF(sha256.New, secret, "test label", seed, 100)); got != want {
		t.Errorf("PRF %s", got)
	}
}

func TestTEAPCodec(t *testing.T) {
	b := append(teapEncode(teapIdentityType, true, []byte{0, 1}), teapEncode(teapAuthorityID, false, []byte("x"))...)
	tlvs, err := parseTEAPTLVs(b)
	if err != nil || len(tlvs) != 2 || !tlvs[0].Mandatory || tlvs[0].Type != teapIdentityType || tlvs[1].Mandatory || string(tlvs[1].Value) != "x" {
		t.Fatalf("%+v, %v", tlvs, err)
	}
	for _, bad := range [][]byte{{0, 1, 0}, {0, 1, 0, 5, 1}} {
		if _, err := parseTEAPTLVs(bad); err == nil {
			t.Errorf("parsed %x", bad)
		}
	}
	outer := teapEncode(teapAuthorityID, false, []byte("idp"))
	start := append([]byte{eapFlagStart | teapFlagOuter | 1, 0, 0, 0, byte(len(outer))}, outer...)
	if got, err := teapOuterTLVs(start); err != nil || !bytes.Equal(got, outer) {
		t.Errorf("outer TLVs %x, %v", got, err)
	}
	withLen := append([]byte{eapFlagStart | eapFlagLength | teapFlagOuter | 1, 0, 0, 0, 0}, start[1:]...)
	if got, err := teapOuterTLVs(withLen); err != nil || !bytes.Equal(got, outer) {
		t.Errorf("outer TLVs after L %x, %v", got, err)
	}
	if _, err := teapOuterTLVs([]byte{teapFlagOuter | 1, 0, 0, 1, 0}); err == nil {
		t.Error("an Outer TLV Length past the end")
	}
	if got, err := teapOuterTLVs([]byte{eapFlagStart | 1}); err != nil || got != nil {
		t.Errorf("no O flag: %x, %v", got, err)
	}
}
