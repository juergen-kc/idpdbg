package main

// A forged TLS 1.3 server that holds no ML-DSA-87 private key for the
// certificate it sends. Encrypted mode does the real key exchange and sends
// Certificate and a junk CertificateVerify under the handshake keys.
// Plaintext mode sends random bytes as its key share (no key exchange at
// all) and then plaintext handshake records.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

type forgeHello struct {
	msg    []byte
	sid    []byte
	groups []uint16
	sigs   []uint16
	share  []byte
	shareG uint16
}

func forgeReadHello(c net.Conn) (*forgeHello, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return nil, err
	}
	body := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, err
	}
	h := &forgeHello{msg: body}
	s := cryptobyte.String(body[4:])
	var v uint16
	var rnd []byte
	var sid, suites, comp, exts cryptobyte.String
	if !s.ReadUint16(&v) || !s.ReadBytes(&rnd, 32) || !s.ReadUint8LengthPrefixed(&sid) || !s.ReadUint16LengthPrefixed(&suites) ||
		!s.ReadUint8LengthPrefixed(&comp) || !s.ReadUint16LengthPrefixed(&exts) {
		return nil, io.ErrUnexpectedEOF
	}
	h.sid = sid
	list := func(b cryptobyte.String) (out []uint16) {
		var l cryptobyte.String
		b.ReadUint16LengthPrefixed(&l)
		for !l.Empty() {
			var x uint16
			l.ReadUint16(&x)
			out = append(out, x)
		}
		return
	}
	for !exts.Empty() {
		var id uint16
		var b cryptobyte.String
		if !exts.ReadUint16(&id) || !exts.ReadUint16LengthPrefixed(&b) {
			return nil, io.ErrUnexpectedEOF
		}
		switch id {
		case 10:
			h.groups = list(b)
		case 13:
			h.sigs = list(b)
		case 51:
			var l, sh cryptobyte.String
			if b.ReadUint16LengthPrefixed(&l) && !l.Empty() {
				l.ReadUint16(&h.shareG)
				l.ReadUint16LengthPrefixed(&sh)
				h.share = sh
			}
		}
	}
	return h, nil
}

func forgeMsg(typ byte, body []byte) []byte {
	return append([]byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

func forgeServe(t *testing.T, certDER []byte, plaintext bool) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	alert := []byte{21, 3, 3, 0, 2, 2, 40}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				h, err := forgeReadHello(c)
				if err != nil || len(h.groups) != 1 || h.share == nil {
					c.Write(alert)
					return
				}
				g := h.groups[0]
				if g != 0x001d && g != 0x0202 { // claim only x25519 and MLKEM1024
					c.Write(alert)
					return
				}
				var share, secret []byte
				switch {
				case plaintext && g == 0x0202:
					share = make([]byte, mlkem.CiphertextSize1024)
					rand.Read(share)
				case plaintext:
					share = make([]byte, 32)
					rand.Read(share)
				case g == 0x0202:
					ek, err := mlkem.NewEncapsulationKey1024(h.share)
					if err != nil {
						return
					}
					secret, share = ek.Encapsulate()
				default:
					k, _ := ecdh.X25519().GenerateKey(rand.Reader)
					p, err := ecdh.X25519().NewPublicKey(h.share)
					if err != nil {
						return
					}
					secret, _ = k.ECDH(p)
					share = k.PublicKey().Bytes()
				}
				var b cryptobyte.Builder
				b.AddUint16(0x0303)
				rnd := make([]byte, 32)
				rand.Read(rnd)
				b.AddBytes(rnd)
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(h.sid) })
				b.AddUint16(0x1302)
				b.AddUint8(0)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16(43)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(0x0304) })
					b.AddUint16(51)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint16(g)
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(share) })
					})
				})
				sh := forgeMsg(2, b.BytesOrPanic())
				c.Write(append([]byte{22, 3, 3, byte(len(sh) >> 8), byte(len(sh))}, sh...))
				if len(h.sigs) != 1 {
					return // group probe: the ServerHello is all that is read
				}
				if h.sigs[0] != 0x0906 { // claim only mldsa87
					return
				}
				var cb cryptobyte.Builder
				cb.AddUint8(0)
				cb.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(certDER) })
					b.AddUint16(0)
				})
				var vb cryptobyte.Builder
				vb.AddUint16(0x0906)
				vb.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(make([]byte, 64)) }) // junk: 64 zero bytes
				flight := append(forgeMsg(11, cb.BytesOrPanic()), forgeMsg(15, vb.BytesOrPanic())...)
				if plaintext {
					c.Write(append([]byte{22, 3, 3, byte(len(flight) >> 8), byte(len(flight))}, flight...))
					return
				}
				key, iv, _, err := tls13ServerHandshakeKeys(sha512.New384, secret, append(append([]byte{}, h.msg...), sh...), 32)
				if err != nil {
					return
				}
				blk, _ := aes.NewCipher(key)
				aead, _ := cipher.NewGCM(blk)
				inner := append(flight, 22)
				n := len(inner) + aead.Overhead()
				hdr := []byte{23, 3, 3, byte(n >> 8), byte(n)}
				c.Write(append(hdr, aead.Seal(nil, iv, inner, hdr)...)) // seq 0: nonce = iv
				io.Copy(io.Discard, c)
			}()
		}
	}()
	return l.Addr().String()
}

// A server that sends a copied ML-DSA-87 certificate but cannot sign with
// its key must not be graded as signing with ML-DSA-87 or as CNSA 2.0
// compliant, whether it hides the forgery under the handshake keys or sends
// it in plaintext after a fake key exchange.
func TestTLSMatrixForgedCertificateVerify(t *testing.T) {
	for _, plaintext := range []bool{false, true} {
		t.Setenv("IDPDBG_CONFIG", t.TempDir()+"/config.json")
		mk, _ := mldsa.GenerateKey(mldsa.MLDSA87())
		cert := matrixCert(t, mk)
		addr := forgeServe(t, cert.Certificate[0], plaintext)
		res := run(t, "tls.probe", M{"host": addr, "matrix": true, "versions": false, "timeout": 5}, nil)
		if c := checkOf(res, "TLS 1.3 signature algorithms"); c != nil && c.Status == "pass" && strings.Contains(c.Detail, "mldsa87") {
			t.Errorf("plaintext=%v: a forged CertificateVerify counted: %s", plaintext, c.Detail)
		}
		if c := checkOf(res, "CNSA 2.0 TLS"); c != nil && c.Status == "pass" {
			t.Errorf("plaintext=%v: CNSA 2.0 TLS passed for a server without the ML-DSA-87 key", plaintext)
		}
	}
}
