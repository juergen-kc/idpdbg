package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

// The TLS 1.3 support matrix: which key exchange groups and which
// signature algorithms a server accepts. Go's TLS client can't be asked
// that (it offers a fixed list, and only the groups it implements), so
// this is a minimal TLS 1.3 client of its own that asks one question per
// handshake:
//
//   - A group: the ClientHello offers only that group. For a group idpdbg
//     can compute it carries a key share and the ServerHello answers; for
//     the others (X448, ML-KEM-512, finite-field) the key share is empty and
//     a server that supports the group asks for it in a HelloRetryRequest
//     (RFC 8446 §4.1.4). Either way the server names the group before any
//     key is needed.
//   - A signature algorithm: signature_algorithms offers only that one
//     (signature_algorithms_cert all of them, so the chain doesn't matter),
//     and the handshake runs until the server's Certificate and
//     CertificateVerify, decrypted with the handshake keys. Nothing is
//     sent after the ClientHello, and the connection is then dropped.

type tlsMatrixEntry struct {
	ID   uint16
	Name string
	Q    string // quantum safety
}

// tlsMatrixGroups are the TLS 1.3 NamedGroups probed, by their IANA names.
var tlsMatrixGroups = []tlsMatrixEntry{
	{0x0017, "secp256r1", qsClassical}, {0x0018, "secp384r1", qsClassical}, {0x0019, "secp521r1", qsClassical},
	{0x001d, "x25519", qsClassical}, {0x001e, "x448", qsClassical},
	{0x0100, "ffdhe2048", qsClassical}, {0x0101, "ffdhe3072", qsClassical}, {0x0102, "ffdhe4096", qsClassical},
	{0x0200, "MLKEM512", qsPQ}, {0x0201, "MLKEM768", qsPQ}, {0x0202, "MLKEM1024", qsPQ},
	{0x11eb, "SecP256r1MLKEM768", qsHybrid}, {0x11ec, "X25519MLKEM768", qsHybrid}, {0x11ed, "SecP384r1MLKEM1024", qsHybrid},
}

// tlsMatrixSchemes are the TLS 1.3 SignatureSchemes probed for the
// handshake signature (CertificateVerify).
var tlsMatrixSchemes = []tlsMatrixEntry{
	{0x0804, "rsa_pss_rsae_sha256", qsClassical}, {0x0805, "rsa_pss_rsae_sha384", qsClassical}, {0x0806, "rsa_pss_rsae_sha512", qsClassical},
	{0x0809, "rsa_pss_pss_sha256", qsClassical}, {0x080a, "rsa_pss_pss_sha384", qsClassical}, {0x080b, "rsa_pss_pss_sha512", qsClassical},
	{0x0403, "ecdsa_secp256r1_sha256", qsClassical}, {0x0503, "ecdsa_secp384r1_sha384", qsClassical}, {0x0603, "ecdsa_secp521r1_sha512", qsClassical},
	{0x0807, "ed25519", qsClassical}, {0x0808, "ed448", qsClassical},
	{0x0904, "mldsa44", qsPQ}, {0x0905, "mldsa65", qsPQ}, {0x0906, "mldsa87", qsPQ},
}

// tlsCertSchemes go in signature_algorithms_cert: everything a chain may
// be signed with, the PKCS #1 v1.5 and SHA-1 ones included.
var tlsCertSchemes = func() []uint16 {
	out := []uint16{0x0401, 0x0501, 0x0601, 0x0201, 0x0203}
	for _, s := range tlsMatrixSchemes {
		out = append(out, s.ID)
	}
	return out
}()

var tlsAlertNames = map[byte]string{0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure", 42: "bad_certificate",
	47: "illegal_parameter", 50: "decode_error", 51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
	86: "inappropriate_fallback", 109: "missing_extension", 110: "unsupported_extension", 112: "unrecognized_name", 116: "certificate_required",
	120: "no_application_protocol"}

func tlsAlertName(d byte) string {
	if n, ok := tlsAlertNames[d]; ok {
		return n
	}
	return fmt.Sprintf("alert %d", d)
}

// hrrRandom marks a ServerHello as a HelloRetryRequest (RFC 8446 §4.1.3).
var hrrRandom = []byte{0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c}

var errNoTLS13 = errors.New("the server does not offer TLS 1.3")

// ---- key shares ----

type tlsKeyShare struct {
	share  []byte
	secret func(server []byte) ([]byte, error)
}

func ecdhShare(curve ecdh.Curve) (*ecdh.PrivateKey, error) { return curve.GenerateKey(rand.Reader) }

// newTLSKeyShare makes a key share for the groups idpdbg can compute
// (RFC 10024 for the hybrids, draft-ietf-tls-mlkem for
// ML-KEM alone); nil for the others.
func newTLSKeyShare(group uint16) (*tlsKeyShare, error) {
	curves := map[uint16]ecdh.Curve{0x0017: ecdh.P256(), 0x0018: ecdh.P384(), 0x0019: ecdh.P521(), 0x001d: ecdh.X25519()}
	if curve, ok := curves[group]; ok {
		k, err := ecdhShare(curve)
		if err != nil {
			return nil, err
		}
		return &tlsKeyShare{k.PublicKey().Bytes(), func(s []byte) ([]byte, error) {
			p, err := curve.NewPublicKey(s)
			if err != nil {
				return nil, err
			}
			return k.ECDH(p)
		}}, nil
	}
	switch group {
	case 0x0201, 0x0202:
		share, decap, ctLen, err := mlkemShare(group == 0x0202)
		if err != nil {
			return nil, err
		}
		return &tlsKeyShare{share, func(s []byte) ([]byte, error) {
			if len(s) != ctLen {
				return nil, fmt.Errorf("ML-KEM ciphertext is %d bytes, not %d", len(s), ctLen)
			}
			return decap(s)
		}}, nil
	case 0x11eb, 0x11ec, 0x11ed:
		// X25519MLKEM768 puts ML-KEM first; the NIST-curve hybrids put
		// the curve first. The shared secret follows the same order.
		curve, big := map[uint16]ecdh.Curve{0x11eb: ecdh.P256(), 0x11ec: ecdh.X25519(), 0x11ed: ecdh.P384()}[group], group == 0x11ed
		k, err := ecdhShare(curve)
		if err != nil {
			return nil, err
		}
		kem, decap, ctLen, err := mlkemShare(big)
		if err != nil {
			return nil, err
		}
		ec := k.PublicKey().Bytes()
		kemFirst := group == 0x11ec
		share := append(append([]byte{}, ec...), kem...)
		if kemFirst {
			share = append(append([]byte{}, kem...), ec...)
		}
		return &tlsKeyShare{share, func(s []byte) ([]byte, error) {
			if len(s) != ctLen+len(ec) {
				return nil, fmt.Errorf("hybrid key share is %d bytes, not %d", len(s), ctLen+len(ec))
			}
			ct, ecs := s[:ctLen], s[ctLen:]
			if !kemFirst {
				ecs, ct = s[:len(ec)], s[len(ec):]
			}
			p, err := curve.NewPublicKey(ecs)
			if err != nil {
				return nil, err
			}
			ecSecret, err := k.ECDH(p)
			if err != nil {
				return nil, err
			}
			kemSecret, err := decap(ct)
			if err != nil {
				return nil, err
			}
			if kemFirst {
				return append(kemSecret, ecSecret...), nil
			}
			return append(ecSecret, kemSecret...), nil
		}}, nil
	}
	return nil, nil
}

func mlkemShare(big bool) (share []byte, decap func([]byte) ([]byte, error), ctLen int, err error) {
	if big {
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, nil, 0, err
		}
		return dk.EncapsulationKey().Bytes(), dk.Decapsulate, mlkem.CiphertextSize1024, nil
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, 0, err
	}
	return dk.EncapsulationKey().Bytes(), dk.Decapsulate, mlkem.CiphertextSize768, nil
}

// ---- the ClientHello ----

type tlsHello struct {
	sni      string
	group    uint16
	share    []byte // nil: an empty key_share
	sigs     []uint16
	sigsCert []uint16
	suites   []uint16 // nil: TLS_AES_128_GCM_SHA256 and TLS_AES_256_GCM_SHA384
}

func u16List(b *cryptobyte.Builder, vs []uint16) {
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, v := range vs {
			b.AddUint16(v)
		}
	})
}

// marshal returns the handshake message (for the transcript) and the
// record carrying it.
func (h tlsHello) marshal() (msg, record []byte, err error) {
	random, sessionID := make([]byte, 32), make([]byte, 32)
	rand.Read(random)
	rand.Read(sessionID)
	var b cryptobyte.Builder
	b.AddUint8(1) // client_hello
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(0x0303)
		b.AddBytes(random)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sessionID) }) // middlebox compatibility mode
		suites := h.suites
		if suites == nil {
			suites = []uint16{0x1301, 0x1302} // TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384
		}
		u16List(b, suites)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			ext := func(id uint16, body func(*cryptobyte.Builder)) {
				b.AddUint16(id)
				b.AddUint16LengthPrefixed(body)
			}
			if h.sni != "" {
				ext(0, func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint8(0)
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(h.sni)) })
					})
				})
			}
			ext(10, func(b *cryptobyte.Builder) { u16List(b, []uint16{h.group}) })
			ext(13, func(b *cryptobyte.Builder) { u16List(b, h.sigs) })
			if h.sigsCert != nil {
				ext(50, func(b *cryptobyte.Builder) { u16List(b, h.sigsCert) })
			}
			ext(43, func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(0x0304) })
			})
			ext(45, func(b *cryptobyte.Builder) { b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(1) }) }) // psk_dhe_ke
			ext(51, func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					if h.share != nil {
						b.AddUint16(h.group)
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(h.share) })
					}
				})
			})
		})
	})
	msg, err = b.Bytes()
	if err != nil {
		return nil, nil, err
	}
	record = append([]byte{22, 3, 1, byte(len(msg) >> 8), byte(len(msg))}, msg...)
	return msg, record, nil
}

// ---- reading the server's flight ----

type tlsAlertError byte

func (a tlsAlertError) Error() string { return "the server refused: " + tlsAlertName(byte(a)) }

type tlsReader struct {
	conn    net.Conn
	hs      []byte // handshake bytes not yet consumed
	aead    cipher.AEAD
	iv      []byte
	seq     uint64
	records int
	inner   bool // the last record was decrypted
}

func (r *tlsReader) record() (typ byte, body []byte, err error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r.conn, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, errors.New("the server closed the connection without an alert")
		}
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[3:]))
	if n > 16384+256 {
		return 0, nil, fmt.Errorf("record of %d bytes", n)
	}
	if r.records++; r.records > 64 {
		return 0, nil, errors.New("too many records")
	}
	body = make([]byte, n)
	if _, err := io.ReadFull(r.conn, body); err != nil {
		return 0, nil, err
	}
	typ = hdr[0]
	r.inner = false
	if typ == 23 && r.aead != nil {
		r.inner = true
		nonce := append([]byte{}, r.iv...)
		var s [8]byte
		binary.BigEndian.PutUint64(s[:], r.seq)
		for i := range s {
			nonce[len(nonce)-8+i] ^= s[i]
		}
		r.seq++
		pt, err := r.aead.Open(nil, nonce, body, hdr[:])
		if err != nil {
			return 0, nil, errors.New("could not decrypt the server's handshake: " + err.Error())
		}
		pt = bytes.TrimRight(pt, "\x00")
		if len(pt) == 0 {
			return 0, nil, errors.New("empty inner record")
		}
		typ, body = pt[len(pt)-1], pt[:len(pt)-1]
	}
	if typ == 21 {
		if len(body) < 2 {
			return 0, nil, errors.New("malformed alert")
		}
		return 0, nil, tlsAlertError(body[1])
	}
	return typ, body, nil
}

// message returns the next handshake message, whole (header included).
func (r *tlsReader) message() ([]byte, error) {
	msgLen := func() int { return 4 + (int(r.hs[1])<<16 | int(r.hs[2])<<8 | int(r.hs[3])) }
	for len(r.hs) < 4 || len(r.hs) < msgLen() {
		typ, body, err := r.record()
		if err != nil {
			return nil, err
		}
		switch typ {
		case 20: // change_cipher_spec, for middlebox compatibility
		case 22:
			if r.aead != nil && !r.inner {
				return nil, errors.New("the server sent a handshake message in plaintext after the handshake keys were set")
			}
			if r.hs = append(r.hs, body...); len(r.hs) > 1<<20 {
				return nil, errors.New("handshake too long")
			}
		default:
			return nil, fmt.Errorf("unexpected record type %d", typ)
		}
	}
	n := msgLen()
	m := r.hs[:n]
	r.hs = r.hs[n:]
	return m, nil
}

type tlsServerHello struct {
	hrr                   bool
	suite, version, group uint16
	share                 []byte
}

func parseServerHello(m []byte) (*tlsServerHello, error) {
	if m[0] != 2 {
		return nil, fmt.Errorf("expected a ServerHello, got handshake message %d", m[0])
	}
	s := cryptobyte.String(m[4:])
	var random []byte
	var comp uint8
	var sid, exts cryptobyte.String
	sh := &tlsServerHello{}
	if !s.ReadUint16(&sh.version) || !s.ReadBytes(&random, 32) || !s.ReadUint8LengthPrefixed(&sid) || !s.ReadUint16(&sh.suite) || !s.ReadUint8(&comp) {
		return nil, errors.New("malformed ServerHello")
	}
	sh.hrr = bytes.Equal(random, hrrRandom)
	if s.Empty() {
		return sh, nil // TLS 1.2 or older: no extensions needed
	}
	if !s.ReadUint16LengthPrefixed(&exts) {
		return nil, errors.New("malformed ServerHello extensions")
	}
	for !exts.Empty() {
		var id uint16
		var body cryptobyte.String
		if !exts.ReadUint16(&id) || !exts.ReadUint16LengthPrefixed(&body) {
			return nil, errors.New("malformed ServerHello extension")
		}
		switch id {
		case 43:
			if !body.ReadUint16(&sh.version) {
				return nil, errors.New("malformed supported_versions")
			}
		case 51:
			if !body.ReadUint16(&sh.group) {
				return nil, errors.New("malformed key_share")
			}
			if !sh.hrr {
				var share cryptobyte.String
				if !body.ReadUint16LengthPrefixed(&share) {
					return nil, errors.New("malformed key_share")
				}
				sh.share = share
			}
		}
	}
	return sh, nil
}

// tlsMatrixDial opens one TCP connection to the server.
type tlsMatrixDial func(ctx context.Context) (net.Conn, error)

type tlsMatrixProbe struct {
	dial    tlsMatrixDial
	sni     string
	timeout time.Duration
}

// hello sends one ClientHello and reads the ServerHello.
func (p *tlsMatrixProbe) hello(ctx context.Context, h tlsHello) (*tlsReader, *tlsServerHello, []byte, error) {
	msg, record, err := h.marshal()
	if err != nil {
		return nil, nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	conn, err := p.dial(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	conn.SetDeadline(time.Now().Add(p.timeout))
	if _, err := conn.Write(record); err != nil {
		conn.Close()
		return nil, nil, nil, err
	}
	r := &tlsReader{conn: conn}
	m, err := r.message()
	if err != nil {
		conn.Close()
		if err == tlsAlertError(70) { // protocol_version: TLS 1.2 or older only
			err = errNoTLS13
		}
		return nil, nil, nil, err
	}
	sh, err := parseServerHello(m)
	if err != nil {
		conn.Close()
		return nil, nil, nil, err
	}
	if sh.version != 0x0304 {
		conn.Close()
		return nil, nil, nil, errNoTLS13
	}
	return r, sh, append(msg, m...), nil
}

// group asks whether the server accepts one key exchange group.
func (p *tlsMatrixProbe) group(ctx context.Context, g uint16) (bool, error) {
	ks, err := newTLSKeyShare(g)
	if err != nil {
		return false, err
	}
	h := tlsHello{sni: p.sni, group: g, sigs: tlsCertSchemes}
	if ks != nil {
		h.share = ks.share
	}
	r, sh, _, err := p.hello(ctx, h)
	if err != nil {
		return false, err
	}
	r.conn.Close()
	if sh.group != g {
		return false, fmt.Errorf("the server chose group 0x%04x, which was not offered", sh.group)
	}
	return true, nil
}

// signature asks whether the server can sign the handshake with one
// signature scheme, and returns the chain it sent.
func (p *tlsMatrixProbe) signature(ctx context.Context, g uint16, scheme uint16) ([]*x509.Certificate, error) {
	return p.handshake(ctx, tlsHello{sni: p.sni, group: g, sigs: []uint16{scheme}, sigsCert: tlsCertSchemes})
}

// handshake runs a handshake offering one group and one signature scheme
// (h.sigs[0]) up to the server's Finished, checking its CertificateVerify
// and Finished, and returns the chain. With a key idpdbg cannot verify a
// signature with, it returns the chain and errCVUnverified.
func (p *tlsMatrixProbe) handshake(ctx context.Context, h tlsHello) ([]*x509.Certificate, error) {
	g, scheme := h.group, h.sigs[0]
	ks, err := newTLSKeyShare(g)
	if err != nil || ks == nil {
		return nil, fmt.Errorf("no key share for group 0x%04x", g)
	}
	h.share = ks.share
	r, sh, transcript, err := p.hello(ctx, h)
	if err != nil {
		return nil, err
	}
	defer r.conn.Close()
	if sh.hrr || sh.group != g {
		return nil, errors.New("the server asked for a different key share")
	}
	if h.suites != nil && !slices.Contains(h.suites, sh.suite) {
		return nil, fmt.Errorf("the server chose cipher suite 0x%04x, which was not offered", sh.suite)
	}
	secret, err := ks.secret(sh.share)
	if err != nil {
		return nil, err
	}
	var newHash func() hash.Hash
	keyLen := 16
	switch sh.suite {
	case 0x1301:
		newHash = sha256.New
	case 0x1302:
		newHash, keyLen = sha512.New384, 32
	default:
		return nil, fmt.Errorf("the server chose cipher suite 0x%04x, which was not offered", sh.suite)
	}
	key, iv, trafficSecret, err := tls13ServerHandshakeKeys(newHash, secret, transcript, keyLen)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if r.aead, err = cipher.NewGCM(block); err != nil {
		return nil, err
	}
	r.iv = iv
	th := newHash()
	th.Write(transcript)
	var chain []*x509.Certificate
	var cvErr error
	verified := false
	for {
		m, err := r.message()
		if err != nil {
			return nil, err
		}
		switch m[0] {
		case 11: // Certificate
			// Exactly one, before CertificateVerify (RFC 8446 §4.4): a second
			// would let the reported chain differ from the key that signed.
			if chain != nil || verified {
				return nil, errors.New("the server sent a second or late Certificate message")
			}
			if chain, err = parseTLS13Certificate(m[4:]); err != nil {
				return nil, err
			}
		case 15: // CertificateVerify
			if verified {
				return nil, errors.New("the server sent a second CertificateVerify")
			}
			s := cryptobyte.String(m[4:])
			var got uint16
			var sig []byte
			var sigBytes cryptobyte.String
			if !s.ReadUint16(&got) || !s.ReadUint16LengthPrefixed(&sigBytes) || !s.Empty() {
				return nil, errors.New("malformed CertificateVerify")
			}
			sig = sigBytes
			if got != scheme {
				return nil, fmt.Errorf("the server signed with 0x%04x, which was not offered", got)
			}
			if len(chain) == 0 {
				return nil, errors.New("no certificate before CertificateVerify")
			}
			cvErr = verifyTLS13CertificateVerify(chain[0], scheme, th.Sum(nil), sig)
			if cvErr != nil && cvErr != errCVUnverified {
				return nil, cvErr
			}
			verified = true
		case 20: // Finished
			if !verified {
				return nil, errors.New("the server finished without a certificate")
			}
			// The Finished MAC proves the server derived the same handshake
			// secret, so the key exchange really happened (RFC 8446 §4.4.4).
			fk, err := tls13Expand(newHash, trafficSecret, "finished", nil, newHash().Size())
			if err != nil {
				return nil, err
			}
			mac := hmac.New(newHash, fk)
			mac.Write(th.Sum(nil))
			if !hmac.Equal(mac.Sum(nil), m[4:]) {
				return nil, errors.New("the server's Finished does not verify")
			}
			return chain, cvErr // errCVUnverified comes with the chain
		}
		th.Write(m)
	}
}

func parseTLS13Certificate(b []byte) ([]*x509.Certificate, error) {
	s := cryptobyte.String(b)
	var ctx, list cryptobyte.String
	if !s.ReadUint8LengthPrefixed(&ctx) || !s.ReadUint24LengthPrefixed(&list) {
		return nil, errors.New("malformed Certificate")
	}
	var chain []*x509.Certificate
	for !list.Empty() {
		var der, exts cryptobyte.String
		if !list.ReadUint24LengthPrefixed(&der) || !list.ReadUint16LengthPrefixed(&exts) {
			return nil, errors.New("malformed Certificate entry")
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", len(chain), err)
		}
		chain = append(chain, c)
	}
	return chain, nil
}

// tls13ServerHandshakeKeys derives server_handshake_traffic_secret's key
// and IV (RFC 8446 §7.1, §7.3).
func tls13ServerHandshakeKeys(newHash func() hash.Hash, shared, transcript []byte, keyLen int) (key, iv, shs []byte, err error) {
	hl := newHash().Size()
	sum := func(b []byte) []byte { h := newHash(); h.Write(b); return h.Sum(nil) }
	expand := func(secret []byte, label string, ctx []byte, n int) ([]byte, error) {
		var b cryptobyte.Builder
		b.AddUint16(uint16(n))
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte("tls13 " + label)) })
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(ctx) })
		info, err := b.Bytes()
		if err != nil {
			return nil, err
		}
		return hkdf.Expand(newHash, secret, string(info), n)
	}
	early, err := hkdf.Extract(newHash, make([]byte, hl), nil)
	if err != nil {
		return nil, nil, nil, err
	}
	derived, err := expand(early, "derived", sum(nil), hl)
	if err != nil {
		return nil, nil, nil, err
	}
	hs, err := hkdf.Extract(newHash, shared, derived)
	if err != nil {
		return nil, nil, nil, err
	}
	if shs, err = expand(hs, "s hs traffic", sum(transcript), hl); err != nil {
		return nil, nil, nil, err
	}
	if key, err = expand(shs, "key", nil, keyLen); err != nil {
		return nil, nil, nil, err
	}
	iv, err = expand(shs, "iv", nil, 12)
	return key, iv, shs, err
}

// tls13Expand is HKDF-Expand-Label (RFC 8446 §7.1).
func tls13Expand(newHash func() hash.Hash, secret []byte, label string, ctx []byte, n int) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint16(uint16(n))
	b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte("tls13 " + label)) })
	b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(ctx) })
	info, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	return hkdf.Expand(newHash, secret, string(info), n)
}

// errCVUnverified: the leaf's key is one Go cannot parse (Ed448, an
// RSASSA-PSS public key), so its CertificateVerify could not be checked.
var errCVUnverified = errors.New("the handshake signature was not verified: idpdbg cannot check a signature with this certificate's key")

// verifyTLS13CertificateVerify checks the server's handshake signature
// over the transcript hash with the leaf's public key (RFC 8446 §4.4.3):
// a server that sends someone else's certificate cannot make it.
func verifyTLS13CertificateVerify(leaf *x509.Certificate, scheme uint16, transcriptHash, sig []byte) error {
	msg := append(bytes.Repeat([]byte{0x20}, 64), "TLS 1.3, server CertificateVerify\x00"...)
	msg = append(msg, transcriptHash...)
	digest := func(h crypto.Hash) []byte { d := h.New(); d.Write(msg); return d.Sum(nil) }
	hashes := map[uint16]crypto.Hash{0x0804: crypto.SHA256, 0x0805: crypto.SHA384, 0x0806: crypto.SHA512,
		0x0809: crypto.SHA256, 0x080a: crypto.SHA384, 0x080b: crypto.SHA512,
		0x0403: crypto.SHA256, 0x0503: crypto.SHA384, 0x0603: crypto.SHA512}
	mldsaParams := map[uint16]mldsa.Parameters{0x0904: mldsa.MLDSA44(), 0x0905: mldsa.MLDSA65(), 0x0906: mldsa.MLDSA87()}
	bad := errors.New("the server's CertificateVerify signature does not verify with its certificate's key")
	switch pub := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		h, ok := hashes[scheme]
		if !ok || scheme>>8 != 0x08 {
			break
		}
		if err := rsaKeyOK(pub); err != nil {
			return err
		}
		if rsa.VerifyPSS(pub, h, digest(h), sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
			return bad
		}
		return nil
	case *ecdsa.PublicKey:
		h, ok := hashes[scheme]
		curves := map[uint16]string{0x0403: "P-256", 0x0503: "P-384", 0x0603: "P-521"}
		if !ok || curves[scheme] != pub.Curve.Params().Name {
			break
		}
		if !ecdsa.VerifyASN1(pub, digest(h), sig) {
			return bad
		}
		return nil
	case ed25519.PublicKey:
		if scheme != 0x0807 {
			break
		}
		if !ed25519.Verify(pub, msg, sig) {
			return bad
		}
		return nil
	case *mldsa.PublicKey:
		if p, ok := mldsaParams[scheme]; !ok || p != pub.Parameters() {
			break
		}
		if mldsa.Verify(pub, msg, sig, nil) != nil {
			return bad
		}
		return nil
	default:
		// Only schemes whose key type Go cannot parse (Ed448, RSASSA-PSS
		// keys) may go unverified. Go parses ML-DSA, Ed25519, ECDSA and RSA
		// keys, so an unparsed key under any other scheme is a mismatch.
		if leaf.PublicKey == nil && (scheme == 0x0808 || scheme >= 0x0809 && scheme <= 0x080b) {
			return errCVUnverified
		}
	}
	return fmt.Errorf("the server signed with 0x%04x, which does not fit its certificate's %s key", scheme, leaf.PublicKeyAlgorithm)
}

// ---- the matrix ----

// tlsMatrixParallel is how many handshakes run at once.
const tlsMatrixParallel = 4

type tlsMatrixResult struct {
	Out              M
	Groups, Schemes  []string // supported, by name
	PQGroups, PQSigs []string
	Certs            map[string]*x509.Certificate // leaf by scheme
	NoTLS13          bool
	CNSA             *cnsaTLSResult // nil: signatures not probed
}

// The only TLS 1.3 algorithms the CNSA 2.0 TLS profile allows.
const (
	cnsaGroup  = 0x0202 // MLKEM1024
	cnsaSuite  = 0x1302 // TLS_AES_256_GCM_SHA384
	cnsaScheme = 0x0906 // mldsa87
)

const refCNSATLS = "draft-becker-cnsa2-tls-profile"

type cnsaTLSResult struct {
	OK      bool
	Missing []string
	Err     string // the CNSA 2.0 handshake failed although its parts work
}

// cnsa tries a handshake offering only what the CNSA 2.0 TLS profile
// allows (ML-KEM-1024, TLS_AES_256_GCM_SHA384, ML-DSA-87, with every
// certificate sent signed with ML-DSA-87) when the matrix found the
// group and the signature scheme; otherwise it lists what is missing.
func (p *tlsMatrixProbe) cnsa(ctx context.Context, res *tlsMatrixResult) (*cnsaTLSResult, M) {
	c := &cnsaTLSResult{}
	kem, hybrid := slices.Contains(res.Groups, "MLKEM1024"), slices.Contains(res.Groups, "SecP384r1MLKEM1024")
	sig := slices.Contains(res.Schemes, "mldsa87")
	switch {
	case !kem && hybrid:
		c.Missing = append(c.Missing, "ML-KEM-1024 key exchange alone (the server accepts SecP384r1MLKEM1024, but the profile allows no hybrid)")
	case !kem:
		c.Missing = append(c.Missing, "ML-KEM-1024 key exchange")
	}
	if !sig {
		c.Missing = append(c.Missing, "ML-DSA-87 handshake signature")
	}
	var chainAlgs []string
	var chain []*x509.Certificate
	if kem && sig {
		var err error
		chain, err = p.handshake(ctx, tlsHello{sni: p.sni, group: cnsaGroup, sigs: []uint16{cnsaScheme}, sigsCert: []uint16{cnsaScheme}, suites: []uint16{cnsaSuite}})
		if err != nil {
			c.Err = err.Error()
		}
		for i, cert := range chain {
			alg := certSigAlg(cert)
			chainAlgs = append(chainAlgs, alg)
			if alg != "ML-DSA-87" {
				c.Missing = append(c.Missing, fmt.Sprintf("certificate %d (%s) signed with ML-DSA-87; it is signed with %s", i, cert.Subject, alg))
			}
		}
	}
	// No chain from that handshake (none tried, or it failed, perhaps
	// because no chain fits signature_algorithms_cert): grade the leaf
	// the matrix got for mldsa87.
	if leaf := res.Certs["mldsa87"]; chain == nil && leaf != nil {
		chainAlgs = []string{certSigAlg(leaf)}
		if chainAlgs[0] != "ML-DSA-87" {
			c.Missing = append(c.Missing, "certificate signed with ML-DSA-87; the ML-DSA-87 one is signed with "+chainAlgs[0])
		}
	}
	c.OK = len(c.Missing) == 0 && c.Err == ""
	out := M{"compliant": c.OK}
	if len(c.Missing) > 0 {
		out["missing"] = c.Missing
	}
	if c.Err != "" {
		out["error"] = c.Err
	}
	if chainAlgs != nil {
		out["certificate_signatures"] = chainAlgs
	}
	return c, out
}

// cnsaTLSCheck reports whether a server can do TLS 1.3 as the CNSA 2.0
// profile for US national security systems allows: info, not a warning,
// for everyone else, since CNSA 2.0 binds only those systems.
func cnsaTLSCheck(cs *Checks, name string, c *cnsaTLSResult) {
	switch {
	case c == nil:
	case c.OK:
		cs.add(name, "pass", "a handshake offering only ML-KEM-1024, TLS_AES_256_GCM_SHA384 and ML-DSA-87 completes, every certificate signed with ML-DSA-87", refCNSATLS)
	case c.Err != "" && len(c.Missing) == 0:
		cs.add(name, "info", "ML-KEM-1024 and ML-DSA-87 each work, but a handshake offering only them and TLS_AES_256_GCM_SHA384 failed: "+c.Err, refCNSATLS)
	default:
		d := "lacks what CNSA 2.0 requires of US national security systems: " + strings.Join(c.Missing, "; ")
		if c.Err != "" {
			d += " (the CNSA 2.0 handshake: " + c.Err + ")"
		}
		cs.add(name, "info", d, refCNSATLS)
	}
}

// runTLSMatrix probes every group, then every signature scheme over a
// group that worked. An error means the server could not be reached.
func runTLSMatrix(ctx context.Context, dial tlsMatrixDial, sni string, timeout time.Duration) (*tlsMatrixResult, error) {
	p := &tlsMatrixProbe{dial: dial, sni: sni, timeout: timeout}
	res := &tlsMatrixResult{Certs: map[string]*x509.Certificate{}}
	type answer struct {
		ok         bool
		chain      []*x509.Certificate
		err        error
		unverified bool // the handshake signature could not be checked
	}
	each := func(n int, f func(i int) answer) []answer {
		out := make([]answer, n)
		sem := make(chan struct{}, tlsMatrixParallel)
		var wg sync.WaitGroup
		for i := range n {
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer func() { <-sem; wg.Done() }()
				out[i] = f(i)
			}()
		}
		wg.Wait()
		return out
	}
	unreachable := func(err error) bool {
		var oe *net.OpError
		return errors.As(err, &oe) && oe.Op == "dial"
	}

	groupAns := each(len(tlsMatrixGroups), func(i int) answer {
		ok, err := p.group(ctx, tlsMatrixGroups[i].ID)
		return answer{ok: ok, err: err}
	})
	var groups []M
	allUnreachable, noTLS13 := true, true
	for i, g := range tlsMatrixGroups {
		a := groupAns[i]
		e := M{"group": g.Name, "codepoint": fmt.Sprintf("0x%04x", g.ID), "supported": a.ok, "quantum_safety": g.Q}
		if !unreachable(a.err) {
			allUnreachable = false
		}
		if !errors.Is(a.err, errNoTLS13) {
			noTLS13 = false
		}
		var alert tlsAlertError
		switch {
		case a.ok:
			res.Groups = append(res.Groups, g.Name)
			if g.Q != qsClassical {
				res.PQGroups = append(res.PQGroups, g.Name)
			}
		case errors.As(a.err, &alert):
			e["refused_with"] = tlsAlertName(byte(alert))
		case a.err != nil:
			e["error"] = a.err.Error()
		}
		groups = append(groups, e)
	}
	if allUnreachable {
		return nil, groupAns[0].err
	}
	if noTLS13 {
		res.NoTLS13 = true
		res.Out = M{"tls13": false}
		return res, nil
	}
	res.Out = M{"tls13": true, "groups": groups, "supported_groups": res.Groups}

	// Signatures, over the first supported group idpdbg can compute.
	var kx uint16
	for _, id := range []uint16{0x001d, 0x0017, 0x0018, 0x0019, 0x11ec, 0x11eb, 0x11ed, 0x0201, 0x0202} {
		for i, g := range tlsMatrixGroups {
			if g.ID == id && groupAns[i].ok && kx == 0 {
				kx = id
			}
		}
	}
	if kx == 0 {
		res.Out["signature_algorithms_error"] = "no supported group that idpdbg can compute a key share for"
		return res, nil
	}
	sigAns := each(len(tlsMatrixSchemes), func(i int) answer {
		chain, err := p.signature(ctx, kx, tlsMatrixSchemes[i].ID)
		if err == errCVUnverified {
			return answer{ok: true, chain: chain, unverified: true}
		}
		return answer{ok: err == nil, chain: chain, err: err}
	})
	var sigs []M
	for i, s := range tlsMatrixSchemes {
		a := sigAns[i]
		e := M{"scheme": s.Name, "codepoint": fmt.Sprintf("0x%04x", s.ID), "supported": a.ok, "quantum_safety": s.Q}
		var alert tlsAlertError
		switch {
		case a.ok:
			leaf := a.chain[0]
			e["certificate"] = M{"subject": leaf.Subject.String(), "key": keyDescription(certKey(leaf)), "signature_algorithm": certSigAlg(leaf)}
			if a.unverified {
				e["signature_verified"] = false
			}
			res.Schemes = append(res.Schemes, s.Name)
			res.Certs[s.Name] = leaf
			if s.Q != qsClassical && !a.unverified {
				res.PQSigs = append(res.PQSigs, s.Name)
			}
		case errors.As(a.err, &alert):
			e["refused_with"] = tlsAlertName(byte(alert))
		case a.err != nil:
			e["error"] = a.err.Error()
		}
		sigs = append(sigs, e)
	}
	res.Out["signature_algorithms"] = sigs
	res.Out["supported_signature_algorithms"] = res.Schemes
	res.Out["probed_over"] = tlsGroupName(kx)
	res.CNSA, res.Out["cnsa2"] = p.cnsa(ctx, res)
	return res, nil
}

func tlsGroupName(id uint16) string {
	for _, g := range tlsMatrixGroups {
		if g.ID == id {
			return g.Name
		}
	}
	return fmt.Sprintf("0x%04x", id)
}

// tlsMatrixChecks grades the matrix for tls.probe.
func tlsMatrixChecks(cs *Checks, m *tlsMatrixResult) {
	if m.NoTLS13 {
		cs.add("TLS 1.3 support matrix", "info", "not probed: the server does not offer TLS 1.3, which post-quantum key exchange and ML-DSA need", "RFC 8446")
		return
	}
	if len(m.PQGroups) > 0 {
		cs.add("TLS 1.3 key exchange groups", "pass", "accepts "+strings.Join(m.Groups, ", ")+"; post-quantum: "+strings.Join(m.PQGroups, ", "), "RFC 10024")
	} else {
		cs.add("TLS 1.3 key exchange groups", "warn", "accepts "+strings.Join(m.Groups, ", ")+" and no ML-KEM group: traffic recorded today can be decrypted later", refHNDL)
	}
	switch {
	case m.Out["signature_algorithms_error"] != nil:
		cs.add("TLS 1.3 signature algorithms", "info", "not probed: "+str(m.Out["signature_algorithms_error"]), "")
	case len(m.PQSigs) > 0:
		cs.add("TLS 1.3 signature algorithms", "pass", "signs with "+strings.Join(m.Schemes, ", ")+"; post-quantum: "+strings.Join(m.PQSigs, ", "), "draft-ietf-tls-mldsa")
	case len(m.Schemes) > 0:
		cs.add("TLS 1.3 signature algorithms", "info", "signs with "+strings.Join(m.Schemes, ", ")+" and no ML-DSA: authentication is classical", refNIST8547)
	default:
		cs.add("TLS 1.3 signature algorithms", "warn", "no handshake signature was accepted", "RFC 8446 §4.4.3")
	}
	cnsaTLSCheck(cs, "CNSA 2.0 TLS", m.CNSA)
}
