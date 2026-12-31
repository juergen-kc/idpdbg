package main

// EAP over RADIUS (RFC 3579) as a supplicant would run it through an
// access point: EAP-TLS (RFC 5216, RFC 9190), PEAPv0 with MS-CHAPv2
// ([MS-PEAP]) and EAP-TTLS with PAP or MS-CHAPv2 (RFC 5281). The TLS
// handshake runs in crypto/tls over a net.Conn whose records travel in EAP
// fragments.

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // MS-MPPE keys are protected with MD5 (RFC 2548)
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"
)

const (
	eapRequest  = 1
	eapResponse = 2
	eapSuccess  = 3
	eapFailure  = 4

	eapTypeIdentity     = 1
	eapTypeNotification = 2
	eapTypeNak          = 3
	eapTypeTLS          = 13
	eapTypeTTLS         = 21
	eapTypePEAP         = 25
	eapTypeMSCHAPv2     = 26
	eapTypeExtensions   = 33

	eapFlagLength = 0x80
	eapFlagMore   = 0x40
	eapFlagStart  = 0x20

	msMPPESendKey = 16
	msMPPERecvKey = 17

	eapRef      = "RFC 3748"
	eapRadRef   = "RFC 3579"
	eapTLSRef   = "RFC 5216"
	eapTLS13Ref = "RFC 9190"
	tlsEAP13Ref = "RFC 9427"
	peapRef     = "[MS-PEAP]"
	ttlsRef     = "RFC 5281"
	mppeRef     = "RFC 2548 §2.4"

	eapMaxRounds = 150
)

var eapTypeNames = map[byte]string{1: "Identity", 2: "Notification", 3: "Nak", 4: "MD5-Challenge", 5: "OTP", 6: "GTC",
	13: "TLS", 17: "LEAP", 18: "SIM", 21: "TTLS", 23: "AKA", 25: "PEAP", 26: "MSCHAPv2", 33: "Extensions", 43: "FAST",
	50: "AKA'", 52: "pwd", 55: "TEAP"}

var eapMethods = map[string]byte{"tls": eapTypeTLS, "peap": eapTypePEAP, "ttls": eapTypeTTLS, "teap": eapTypeTEAP}

func eapTypeName(t byte) string {
	if n, ok := eapTypeNames[t]; ok {
		return n
	}
	return fmt.Sprintf("type %d", t)
}

type eapPacket struct {
	Code, ID, Type byte
	Data           []byte
}

func parseEAP(b []byte) (*eapPacket, error) {
	if len(b) < 4 {
		return nil, errors.New("EAP packet shorter than 4 bytes")
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n < 4 || n > len(b) {
		return nil, fmt.Errorf("EAP length field %d, but %d bytes", n, len(b))
	}
	p := &eapPacket{Code: b[0], ID: b[1]}
	if p.Code == eapRequest || p.Code == eapResponse {
		if n < 5 {
			return nil, errors.New("EAP Request or Response without a type")
		}
		p.Type, p.Data = b[4], b[5:n]
	}
	return p, nil
}

func (p *eapPacket) encode() []byte {
	n := 4
	if p.Code == eapRequest || p.Code == eapResponse {
		n += 1 + len(p.Data)
	}
	b := make([]byte, 4, n)
	b[0], b[1] = p.Code, p.ID
	binary.BigEndian.PutUint16(b[2:], uint16(n))
	if n > 4 {
		b = append(b, p.Type)
		b = append(b, p.Data...)
	}
	return b
}

func (p *eapPacket) String() string {
	s := map[byte]string{1: "Request", 2: "Response", 3: "Success", 4: "Failure"}[p.Code]
	if s == "" {
		s = fmt.Sprintf("code %d", p.Code)
	}
	if p.Code == eapRequest || p.Code == eapResponse {
		s += "/" + eapTypeName(p.Type)
	}
	return s
}

// eapMessage joins a packet's EAP-Message attributes (RFC 3579 §3.1).
func eapMessage(p *radPacket) []byte {
	var b []byte
	for _, a := range p.Attrs {
		if a.Type == attrEAPMessage && a.Vendor == 0 {
			b = append(b, a.Value...)
		}
	}
	return b
}

// eapSession is one EAP conversation: each EAP response goes out in an
// Access-Request with the State of the last Access-Challenge.
type eapSession struct {
	c        *Ctx
	rc       *radiusConn
	srv      radiusServer
	secret   []byte
	cs       *Checks
	identity string // the outer identity, in User-Name and EAP-Response/Identity
	state    []byte
	rounds   int
	exchange []string
	lastID   byte
	last     *radPacket // the latest RADIUS response
	lastReq  *radPacket // and the request it answers
	respCs   Checks     // the checks of the latest response
	final    *eapPacket // EAP-Success or EAP-Failure
	eapType  byte
	version  byte // PEAP, TTLS and TEAP version bits
	frag     int
}

// errEAPStopped ends the run with the checks recorded so far.
var errEAPStopped = errors.New("stopped")

func (s *eapSession) respond(t byte, data []byte, note string) (*eapPacket, error) {
	return s.send(&eapPacket{Code: eapResponse, ID: s.lastID, Type: t, Data: data}, note)
}

// send sends one EAP packet and returns the EAP packet in the answer, or
// nil when the answer carries none.
func (s *eapSession) send(e *eapPacket, note string) (*eapPacket, error) {
	if s.c.Context != nil {
		if err := s.c.Err(); err != nil {
			return nil, err
		}
	}
	s.rounds++
	if s.rounds > eapMaxRounds {
		return nil, fmt.Errorf("no result after %d round trips", eapMaxRounds)
	}
	req, err := requestBase(s.c, radAccessRequest, true)
	if err != nil {
		return nil, err
	}
	req.Attrs = append(req.Attrs, radAttr{Type: attrUserName, Value: []byte(s.identity)})
	for msg := e.encode(); len(msg) > 0; {
		n := min(253, len(msg))
		req.Attrs = append(req.Attrs, radAttr{Type: attrEAPMessage, Value: msg[:n]})
		msg = msg[n:]
	}
	if s.state != nil {
		req.Attrs = append(req.Attrs, radAttr{Type: attrState, Value: s.state})
	}
	if err := addAttributes(s.c, req); err != nil {
		return nil, err
	}
	pkt, err := finishRequest(req, s.secret)
	if err != nil {
		return nil, err
	}
	s.exchange = append(s.exchange, "→ "+e.String()+note)
	raw, took, err := s.rc.exchange(pkt, s.c.Int("retries")+1)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		s.cs.add("server answered", "fail", fmt.Sprintf("round %d, after %s: %s", s.rounds, took.Round(time.Millisecond), noAnswerHint(s.srv)), radiusRef+" §2")
		return nil, errEAPStopped
	}
	var rcs Checks
	p, good := responseChecks(&rcs, raw, req, s.secret, s.srv)
	s.respCs, s.lastReq = rcs, req
	if !good {
		*s.cs = append(*s.cs, rcs...)
		return nil, errEAPStopped
	}
	s.last = p
	s.state = p.get(attrState)
	em := eapMessage(p)
	if em == nil {
		s.exchange = append(s.exchange, "← "+radCodeName(p.Code)+" without EAP-Message")
		return nil, nil
	}
	ep, err := parseEAP(em)
	if err != nil {
		return nil, fmt.Errorf("EAP-Message in the %s: %w", radCodeName(p.Code), err)
	}
	s.exchange = append(s.exchange, "← "+radCodeName(p.Code)+": "+ep.String()+eapNote(ep))
	if ep.Code == eapRequest {
		s.lastID = ep.ID
	}
	// RFC 3579 §2.6.4: Success in an Accept, Failure in a Reject, Requests in a Challenge.
	want := map[byte]byte{eapRequest: radAccessChallenge, eapSuccess: radAccessAccept, eapFailure: radAccessReject}[ep.Code]
	if want != 0 && want != p.Code {
		s.cs.add("EAP in the right RADIUS packet", "fail", fmt.Sprintf("EAP %s in an %s", ep, radCodeName(p.Code)), eapRadRef+" §2.6.4")
	}
	if ep.Code == eapSuccess || ep.Code == eapFailure {
		s.final = ep
	}
	return ep, nil
}

func eapNote(e *eapPacket) string {
	if (e.Type != eapTypeTLS && e.Type != eapTypePEAP && e.Type != eapTypeTTLS && e.Type != eapTypeTEAP) || len(e.Data) == 0 {
		return ""
	}
	f, n := e.Data[0], len(e.Data)-1
	if f&eapFlagLength != 0 {
		n -= 4
	}
	switch {
	case f&eapFlagStart != 0:
		return " (start)"
	case n <= 0:
		return " (ACK)"
	case f&eapFlagMore != 0:
		return fmt.Sprintf(" (%d bytes of TLS, more to come)", n)
	}
	return fmt.Sprintf(" (%d bytes of TLS)", n)
}

// eapTLSConn carries TLS records in EAP-TLS, PEAP or TTLS packets. Write
// collects what crypto/tls sends; Read sends it when TLS waits for the
// server, then returns the server's reassembled answer.
type eapTLSConn struct {
	s       *eapSession
	in, out bytes.Buffer
	done    bool
}

func (c *eapTLSConn) Read(b []byte) (int, error) {
	for c.in.Len() == 0 {
		if c.done {
			return 0, io.EOF
		}
		if err := c.s.tlsRoundTrip(c); err != nil {
			return 0, err
		}
	}
	return c.in.Read(b)
}

func (c *eapTLSConn) Write(b []byte) (int, error)        { return c.out.Write(b) }
func (c *eapTLSConn) Close() error                       { return nil }
func (c *eapTLSConn) LocalAddr() net.Addr                { return eapAddr{} }
func (c *eapTLSConn) RemoteAddr() net.Addr               { return eapAddr{} }
func (c *eapTLSConn) SetDeadline(t time.Time) error      { return nil }
func (c *eapTLSConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *eapTLSConn) SetWriteDeadline(t time.Time) error { return nil }

type eapAddr struct{}

func (eapAddr) Network() string { return "eap" }
func (eapAddr) String() string  { return "eap" }

// tlsRoundTrip sends what TLS wrote, in fragments, and collects the
// server's answer, acknowledging its fragments (RFC 5216 §2.1.5).
func (s *eapSession) tlsRoundTrip(c *eapTLSConn) error {
	data := append([]byte(nil), c.out.Bytes()...)
	c.out.Reset()
	total, first := len(data), true
	var e *eapPacket
	for {
		n := min(s.frag, len(data))
		more := n < len(data)
		flags := s.version
		if more {
			flags |= eapFlagMore
			if first {
				flags |= eapFlagLength
			}
		}
		payload := []byte{flags}
		if flags&eapFlagLength != 0 {
			payload = binary.BigEndian.AppendUint32(payload, uint32(total))
		}
		payload = append(payload, data[:n]...)
		var err error
		if e, err = s.respond(s.eapType, payload, eapNote(&eapPacket{Type: s.eapType, Data: payload})); err != nil {
			return err
		}
		data, first = data[n:], false
		if !more {
			break
		}
		if e == nil || e.Code != eapRequest || e.Type != s.eapType || len(e.Data) != 1 {
			return fmt.Errorf("the server did not acknowledge a fragment: %v", e)
		}
	}
	for {
		if e == nil || e.Code == eapSuccess || e.Code == eapFailure {
			c.done = true
			return nil
		}
		if e.Code != eapRequest || e.Type != s.eapType {
			return fmt.Errorf("unexpected %s inside the %s exchange", e, eapTypeName(s.eapType))
		}
		if len(e.Data) == 0 {
			return fmt.Errorf("an EAP-%s packet without flags", eapTypeName(s.eapType))
		}
		flags, d := e.Data[0], e.Data[1:]
		if flags&eapFlagLength != 0 {
			if len(d) < 4 {
				return errors.New("an EAP-TLS packet with the L flag but no length")
			}
			d = d[4:]
		}
		c.in.Write(d)
		if flags&eapFlagMore == 0 {
			return nil
		}
		var err error
		if e, err = s.respond(s.eapType, []byte{s.version}, " (ACK)"); err != nil {
			return err
		}
	}
}

// eapMSK derives the Master Session Key the server hands the access point
// in MS-MPPE-Recv-Key and MS-MPPE-Send-Key.
func eapMSK(st tls.ConnectionState, t byte) ([]byte, string, error) {
	msk, _, ref, err := eapKeys(st, t)
	return msk, ref, err
}

// eapKeys derives the MSK and, where the method defines one, the EMSK: the
// first and second 64 bytes of the keying material (RFC 5216 §2.3,
// RFC 9190 §2.3).
func eapKeys(st tls.ConnectionState, t byte) (msk, emsk []byte, ref string, err error) {
	if st.Version >= tls.VersionTLS13 {
		k, err := st.ExportKeyingMaterial("EXPORTER_EAP_TLS_Key_Material", []byte{t}, 128)
		if err != nil {
			return nil, nil, "", err
		}
		ref := tlsEAP13Ref + " §2.1"
		if t == eapTypeTLS {
			ref = eapTLS13Ref + " §2.3"
		}
		return k[:64], k[64:], ref, nil
	}
	label, n, ref := "client EAP encryption", 128, eapTLSRef+" §2.3"
	if t == eapTypeTTLS {
		label, n, ref = "ttls keying material", 64, ttlsRef+" §8"
	}
	k, err := st.ExportKeyingMaterial(label, nil, n)
	if err != nil {
		return nil, nil, "", err
	}
	if n == 128 {
		emsk = k[64:]
	}
	return k[:64], emsk, ref, nil
}

// mppeKey decrypts an MS-MPPE-Send-Key or -Recv-Key (RFC 2548 §2.4.2).
func mppeKey(v, secret, reqAuth []byte) ([]byte, error) {
	if len(v) < 18 || (len(v)-2)%16 != 0 {
		return nil, fmt.Errorf("an MPPE key attribute of %d bytes", len(v))
	}
	salt, c := v[:2], v[2:]
	prev := append(append([]byte(nil), reqAuth...), salt...)
	var p []byte
	for i := 0; i < len(c); i += 16 {
		h := md5.Sum(append(append([]byte(nil), secret...), prev...)) //nolint:gosec // RFC 2548
		for j := range 16 {
			p = append(p, c[i+j]^h[j])
		}
		prev = c[i : i+16]
	}
	if int(p[0]) > len(p)-1 {
		return nil, errors.New("the MPPE key does not decrypt (another shared secret?)")
	}
	return p[1 : 1+int(p[0])], nil
}

// mppeEncrypt is mppeKey's inverse, for tests.
func mppeEncrypt(key, secret, reqAuth, salt []byte) []byte {
	p := append([]byte{byte(len(key))}, key...)
	for len(p)%16 != 0 {
		p = append(p, 0)
	}
	out := append([]byte(nil), salt...)
	prev := append(append([]byte(nil), reqAuth...), salt...)
	for i := 0; i < len(p); i += 16 {
		h := md5.Sum(append(append([]byte(nil), secret...), prev...)) //nolint:gosec // RFC 2548
		blk := make([]byte, 16)
		for j := range 16 {
			blk[j] = p[i+j] ^ h[j]
		}
		out = append(out, blk...)
		prev = blk
	}
	return out
}

// ttlsAVP encodes a Diameter AVP for EAP-TTLS (RFC 5281 §10.1), with the
// mandatory flag.
func ttlsAVP(code, vendor uint32, data []byte) []byte {
	flags, n := byte(0x40), 8+len(data)
	if vendor != 0 {
		flags, n = 0xc0, 12+len(data)
	}
	b := binary.BigEndian.AppendUint32(nil, code)
	b = append(b, flags, byte(n>>16), byte(n>>8), byte(n))
	if vendor != 0 {
		b = binary.BigEndian.AppendUint32(b, vendor)
	}
	b = append(b, data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

type ttlsAttr struct {
	Code, Vendor uint32
	Data         []byte
}

func parseAVPs(b []byte) ([]ttlsAttr, error) {
	var out []ttlsAttr
	for len(b) > 0 {
		if len(b) < 8 {
			return nil, errors.New("a truncated AVP")
		}
		a := ttlsAttr{Code: binary.BigEndian.Uint32(b)}
		flags, n, hdr := b[4], int(b[5])<<16|int(b[6])<<8|int(b[7]), 8
		if flags&0x80 != 0 {
			if len(b) < 12 {
				return nil, errors.New("a truncated vendor AVP")
			}
			a.Vendor, hdr = binary.BigEndian.Uint32(b[8:]), 12
		}
		if n < hdr || n > len(b) {
			return nil, fmt.Errorf("an AVP length of %d", n)
		}
		a.Data = b[hdr:n]
		out = append(out, a)
		b = b[min(len(b), (n+3)&^3):]
	}
	return out, nil
}

// eapRun holds what the methods need besides the session.
type eapRun struct {
	*eapSession
	out          M
	user, pw     string
	inner        string
	mschapAuth   string // the authenticator response MS-CHAPv2 expects
	mschapOK     *bool
	committed    bool // the TLS 1.3 commitment message arrived inside the tunnel
	innerResult  string
	innerFailure string
	msk          []byte
	mskRef       string
	mschapNT     []byte   // the NT-Response MS-CHAPv2 sent, for its keys
	teap         *teapRun // TEAP only
}

// verifyServer checks the server's certificate as a supplicant does: it
// must chain to the configured CA and, with server_name, carry that name.
// On failure the handshake stops, before any credential is sent.
func (r *eapRun) verifyServer(st tls.ConnectionState) error {
	if len(st.PeerCertificates) == 0 {
		r.cs.add("server certificate", "fail", "the server sent none", eapTLSRef+" §5.3")
		return errors.New("no server certificate")
	}
	leaf := st.PeerCertificates[0]
	r.out["server_certificate"] = M{"subject": leaf.Subject.String(), "issuer": leaf.Issuer.String(), "dns_names": leaf.DNSNames,
		"not_after": leaf.NotAfter.UTC().Format(time.RFC3339)}
	if r.c.Bool("insecure") {
		r.cs.add("server certificate", "warn", "not verified (insecure): a supplicant set up like this sends its credentials to any server, such as an evil twin access point", eapTLSRef+" §5.3")
		return nil
	}
	var roots *x509.CertPool
	if ca := r.c.Str("ca_cert"); strings.TrimSpace(ca) != "" {
		o, err := parsePKI(ca)
		if err != nil || len(o.Certs) == 0 {
			return fmt.Errorf("ca_cert: no certificate found (%v)", err)
		}
		roots = x509.NewCertPool()
		for _, c := range o.Certs {
			addCertBounded(roots, c)
		}
	} else {
		r.cs.add("supplicant's CA", "warn", "no ca_cert: checked against the system's public CAs. Supplicants should trust only the CA that issued the RADIUS server's certificate (Android 11 and later insist on a CA and a domain)", eapTLSRef+" §5.3")
	}
	inter := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		addCertBounded(inter, c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if !r.cs.ok(err == nil, "server certificate chains to the supplicant's CA", map[bool]string{true: leaf.Subject.String() + ", with the serverAuth extended key usage (Windows requires it)",
		false: errString(err) + "; a supplicant refuses it, and idpdbg stops before sending credentials"}[err == nil], eapTLSRef+" §5.3") {
		return err
	}
	name := r.c.Str("server_name")
	if name == "" && r.storedCredential() {
		r.cs.add("server certificate name", "fail", "not checked, and a stored credential is in use: idpdbg only sends a password or uses a key from a profile with a server whose certificate name it checks; set server_name in the profile", eapTLSRef+" §5.2")
		return errors.New("server_name is required with a stored credential")
	}
	if name == "" {
		r.cs.add("server certificate name", "warn", "not checked: without server_name (Windows' \"Connect to these servers\", Android's domain), any certificate from the CA is accepted", eapTLSRef+" §5.2")
		return nil
	}
	err = leaf.VerifyHostname(name)
	if !r.cs.ok(err == nil, "server certificate name", map[bool]string{true: "matches " + name, false: errString(err)}[err == nil], eapTLSRef+" §5.2") {
		return err
	}
	return nil
}

// storedCredential reports whether the password or EAP-TLS key came from a
// profile (or, over MCP, the environment) and is held to its servers.
func (r *eapRun) storedCredential() bool {
	g := r.c.guard
	return g != nil && g.active && (!r.c.fromCall("password") || !r.c.fromCall("eap_key"))
}

func (r *eapRun) tlsConfig() (*tls.Config, error) {
	cfg := &tls.Config{
		InsecureSkipVerify: true, // verified in VerifyConnection, as a supplicant does, without needing a host name
		MinVersion:         tls.VersionTLS12,
		ServerName:         r.c.Str("server_name"),
		VerifyConnection:   r.verifyServer,
	}
	switch r.c.Str("tls_version") {
	case "1.2":
		cfg.MaxVersion = tls.VersionTLS12
	case "1.3":
		cfg.MinVersion = tls.VersionTLS13
	}
	if r.eapType == eapTypeTLS || r.teapInnerTLS() {
		crt := r.c.Str("eap_cert")
		if crt == "" {
			return nil, errors.New("EAP-TLS needs the client certificate: eap_cert and eap_key")
		}
		if r.c.Str("eap_key") == "" {
			return nil, errors.New("eap_cert needs eap_key")
		}
		pair, err := tls.X509KeyPair([]byte(crt), []byte(r.c.Str("eap_key")))
		if err != nil {
			return nil, fmt.Errorf("eap_cert, eap_key: %w", err)
		}
		if r.eapType == eapTypeTLS {
			cfg.Certificates = []tls.Certificate{pair}
		} else {
			// The certificate is for the inner EAP-TLS; the TEAP tunnel
			// itself authenticates only the server.
			r.teap.cert = &pair
		}
	}
	return cfg, nil
}

// peapInner answers one tunnelled packet. PEAPv0 inner EAP travels without
// its header, except Extensions ([MS-PEAP] 3.1.5.6); servers may send
// requests with one anyway (FreeRADIUS does for Identity), but like Windows
// idpdbg answers without one.
func (r *eapRun) peapInner(b []byte) ([]byte, error) {
	full := len(b) >= 4 && b[0] >= eapRequest && b[0] <= eapFailure && int(binary.BigEndian.Uint16(b[2:])) == len(b)
	var e *eapPacket
	if full {
		var err error
		if e, err = parseEAP(b); err != nil {
			return nil, err
		}
	} else {
		if len(b) == 0 {
			return nil, errors.New("an empty packet in the PEAP tunnel")
		}
		e = &eapPacket{Code: eapRequest, Type: b[0], Data: b[1:]}
	}
	r.exchange = append(r.exchange, "   ⇐ inner "+e.String())
	reply := func(t byte, data []byte) []byte {
		p := &eapPacket{Code: eapResponse, ID: e.ID, Type: t, Data: data}
		r.exchange = append(r.exchange, "   ⇒ inner "+p.String())
		if t == eapTypeExtensions {
			return p.encode()
		}
		return append([]byte{t}, data...)
	}
	switch {
	case e.Code == eapSuccess || e.Code == eapFailure:
		r.innerResult = map[byte]string{eapSuccess: "success", eapFailure: "failure"}[e.Code]
		return nil, nil
	case e.Code != eapRequest:
		return nil, fmt.Errorf("unexpected inner %s", e)
	case e.Type == eapTypeIdentity:
		return reply(eapTypeIdentity, []byte(r.user)), nil
	case e.Type == eapTypeMSCHAPv2:
		return r.mschapInner(e, reply)
	case e.Type == eapTypeExtensions:
		return r.peapExtensions(e, reply)
	}
	return reply(eapTypeNak, []byte{eapTypeMSCHAPv2}), nil
}

// mschapInner runs EAP-MSCHAPv2 (draft-kamath-pppext-eap-mschapv2).
func (r *eapRun) mschapInner(e *eapPacket, reply func(byte, []byte) []byte) ([]byte, error) {
	if len(e.Data) < 4 {
		return nil, errors.New("a truncated EAP-MSCHAPv2 packet")
	}
	op, msID := e.Data[0], e.Data[1]
	switch op {
	case 1: // Challenge
		if len(e.Data) < 5+16 || e.Data[4] != 16 {
			return nil, errors.New("an EAP-MSCHAPv2 Challenge without a 16-byte challenge")
		}
		authCh, peerCh := e.Data[5:21], randomBytes(16)
		ntResp, authResp := msCHAPv2(r.user, r.pw, authCh, peerCh)
		r.mschapAuth, r.mschapNT = authResp, ntResp
		d := []byte{2, msID, 0, 0, 49}
		d = append(d, peerCh...)
		d = append(d, make([]byte, 8)...)
		d = append(d, ntResp...)
		d = append(d, 0)
		d = append(d, r.user...)
		binary.BigEndian.PutUint16(d[2:], uint16(len(d)))
		return reply(eapTypeMSCHAPv2, d), nil
	case 3: // Success
		msg := string(e.Data[4:])
		got := strings.SplitN(msg, " ", 2)[0]
		ok := r.mschapAuth != "" && strings.EqualFold(got, r.mschapAuth)
		r.mschapOK = &ok
		return reply(eapTypeMSCHAPv2, []byte{3}), nil
	case 4: // Failure
		r.innerFailure = "MS-CHAP-Error " + describeMSCHAPError(string(e.Data[4:]))
		return reply(eapTypeMSCHAPv2, []byte{4}), nil
	}
	return nil, fmt.Errorf("an EAP-MSCHAPv2 packet with OpCode %d", op)
}

// peapExtensions answers the Result TLV ([MS-PEAP] 2.2.8.1) with the same
// result.
func (r *eapRun) peapExtensions(e *eapPacket, reply func(byte, []byte) []byte) ([]byte, error) {
	d := e.Data
	for len(d) >= 4 {
		t, n := binary.BigEndian.Uint16(d)&0x3fff, int(binary.BigEndian.Uint16(d[2:]))
		if 4+n > len(d) {
			break
		}
		if t == 3 && n == 2 {
			v := binary.BigEndian.Uint16(d[4:])
			r.innerResult = map[uint16]string{1: "success", 2: "failure"}[v]
			return reply(eapTypeExtensions, []byte{0x80, 0x03, 0x00, 0x02, byte(v >> 8), byte(v)}), nil
		}
		if t == 12 {
			r.cs.add("PEAP Crypto-Binding", "info", "the server sent a Crypto-Binding TLV; idpdbg does not answer it, so a server that requires it rejects the exchange", peapRef+" 2.2.8.4")
		}
		d = d[4+n:]
	}
	return nil, errors.New("PEAP Extensions without a Result TLV")
}

// ttlsInner sends the inner credentials as AVPs.
func (r *eapRun) ttlsInner(tc *tls.Conn) error {
	avps := ttlsAVP(attrUserName, 0, []byte(r.user))
	switch r.inner {
	case "pap":
		avps = append(avps, ttlsAVP(attrUserPassword, 0, []byte(r.pw))...)
		r.exchange = append(r.exchange, "   ⇒ inner User-Name, User-Password")
	case "mschapv2":
		st := tc.ConnectionState()
		ch, err := st.ExportKeyingMaterial("ttls challenge", nil, 17)
		if err != nil {
			return fmt.Errorf("deriving the MS-CHAPv2 challenge from TLS: %w", err)
		}
		peerCh := randomBytes(16)
		ntResp, authResp := msCHAPv2(r.user, r.pw, ch[:16], peerCh)
		r.mschapAuth = authResp
		resp := []byte{ch[16], 0}
		resp = append(resp, peerCh...)
		resp = append(resp, make([]byte, 8)...)
		resp = append(resp, ntResp...)
		avps = append(avps, ttlsAVP(msCHAPChallenge, vendorMicrosoft, ch[:16])...)
		avps = append(avps, ttlsAVP(msCHAP2Response, vendorMicrosoft, resp)...)
		r.exchange = append(r.exchange, "   ⇒ inner User-Name, MS-CHAP-Challenge, MS-CHAP2-Response")
	}
	_, err := tc.Write(avps)
	return err
}

func (r *eapRun) ttlsReply(b []byte) error {
	avps, err := parseAVPs(b)
	if err != nil {
		return fmt.Errorf("AVPs in the TTLS tunnel: %w", err)
	}
	var names []string
	for _, a := range avps {
		name := fmt.Sprintf("AVP %d", a.Code)
		if a.Code < 256 {
			n, _ := radAttrInfo(radAttr{Type: byte(a.Code), Vendor: a.Vendor})
			name = n
		}
		names = append(names, name)
		if a.Vendor == vendorMicrosoft && a.Code == msCHAP2Success && len(a.Data) > 1 {
			got := strings.SplitN(string(a.Data[1:]), " ", 2)[0]
			ok := r.mschapAuth != "" && strings.EqualFold(got, r.mschapAuth)
			r.mschapOK = &ok
		}
		if a.Vendor == vendorMicrosoft && a.Code == msCHAPError && len(a.Data) > 1 {
			r.innerFailure = "MS-CHAP-Error " + describeMSCHAPError(string(a.Data[1:]))
		}
		if a.Vendor == 0 && a.Code == attrReplyMessage {
			r.innerFailure = string(a.Data)
		}
	}
	r.exchange = append(r.exchange, "   ⇐ inner "+strings.Join(names, ", "))
	return nil
}

func runRadiusEAP(c *Ctx) (M, error) {
	srv, err := parseRadiusServer(c.Str("server"))
	if err != nil {
		return nil, err
	}
	var cs Checks
	out := M{"server": srv.addr}
	defer func() { out["checks"] = cs }()
	secret, err := radiusSecret(c, srv, &cs)
	if err != nil {
		return out, err
	}
	method := c.Str("method")
	t, ok := eapMethods[method]
	if !ok {
		return out, fmt.Errorf("unknown method %q", method)
	}
	r := &eapRun{eapSession: &eapSession{c: c, srv: srv, secret: secret, cs: &cs, eapType: t, frag: c.Int("fragment_size")},
		out: out, user: c.Str("username"), pw: c.Str("password"), inner: c.Str("inner")}
	if r.user == "" {
		return out, errors.New("username is required")
	}
	if r.frag < 64 || r.frag > 1400 {
		return out, errors.New("fragment_size: between 64 and 1400")
	}
	switch {
	case t == eapTypeTLS && r.inner != "":
		return out, errors.New("inner is for peap, ttls and teap; EAP-TLS authenticates with the client certificate")
	case t == eapTypePEAP && r.inner == "":
		r.inner = "mschapv2"
	case t == eapTypePEAP && r.inner != "mschapv2":
		return out, errors.New("inner: PEAP supports mschapv2")
	case t == eapTypeTTLS && r.inner == "":
		r.inner = "pap"
	case t == eapTypeTTLS && r.inner != "pap" && r.inner != "mschapv2":
		return out, errors.New("inner: TTLS supports pap and mschapv2")
	case t == eapTypeTEAP && r.inner == "":
		r.inner = "mschapv2"
	case t == eapTypeTEAP && !slices.Contains(teapInners, r.inner):
		return out, errors.New("inner: TEAP supports " + strings.Join(teapInners, ", "))
	}
	if t == eapTypeTEAP {
		r.teap = &teapRun{}
	}
	if t != eapTypeTLS && r.pw == "" && r.inner != "tls" {
		return out, errors.New("password is required (env IDPDBG_PASSWORD or a profile)")
	}
	r.identity = c.Str("anonymous_identity")
	if r.identity == "" {
		r.identity = r.user
		if t != eapTypeTLS {
			r.identity = "anonymous"
			if i := strings.LastIndex(r.user, "@"); i >= 0 {
				r.identity += r.user[i:]
			}
		}
	}
	out["method"], out["outer_identity"] = "EAP-"+eapTypeName(t), r.identity
	if r.inner != "" {
		out["inner"] = r.inner
	}
	if t != eapTypeTLS && r.identity == r.user {
		cs.add("outer identity", "info", "the real user name travels in the clear in the outer identity; set anonymous_identity (e.g. anonymous@realm) to keep it inside the tunnel", ttlsRef+" §7.1")
	}
	cfg, err := r.tlsConfig()
	if err != nil {
		return out, err
	}
	rc, tlsInfo, err := dialRadius(c, srv)
	if err != nil {
		return out, err
	}
	defer rc.Close()
	rc.secret = r.secret
	r.rc = rc
	if tlsInfo != nil {
		out["radsec"] = tlsInfo
	}
	transportChecks(&cs, srv, tlsInfo)
	defer func() { out["exchange"], out["round_trips"] = r.exchange, r.rounds }()

	err = r.run(cfg)
	if errors.Is(err, errEAPStopped) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	r.finish()
	return out, nil
}

func (r *eapRun) run(cfg *tls.Config) error {
	e, err := r.send(&eapPacket{Code: eapResponse, ID: 0, Type: eapTypeIdentity, Data: []byte(r.identity)}, "")
	if err != nil {
		return err
	}
	// Until the server starts the method: answer Identity and
	// Notification, and Nak any other method.
	for e != nil && e.Code == eapRequest && e.Type != r.eapType {
		switch e.Type {
		case eapTypeIdentity:
			e, err = r.respond(eapTypeIdentity, []byte(r.identity), "")
		case eapTypeNotification:
			r.cs.add("EAP Notification", "info", string(e.Data), eapRef+" §5.2")
			e, err = r.respond(eapTypeNotification, nil, "")
		case eapTypeNak:
			return errors.New("the server sent a Nak, which only peers send")
		default:
			r.cs.add("EAP method negotiation", "info", fmt.Sprintf("the server proposed EAP-%s first; idpdbg answered with a Nak asking for EAP-%s", eapTypeName(e.Type), eapTypeName(r.eapType)), eapRef+" §5.3.1")
			e, err = r.respond(eapTypeNak, []byte{r.eapType}, fmt.Sprintf(" (asking for %s)", eapTypeName(r.eapType)))
		}
		if err != nil {
			return err
		}
	}
	if e == nil || e.Code != eapRequest {
		if r.final != nil && r.final.Code == eapSuccess {
			// A supplicant ignores EAP-Success before its method has run:
			// otherwise anyone answering for the server could let it in.
			r.cs.add("EAP method", "fail", fmt.Sprintf("the server sent EAP-Success before EAP-%s ran: no server certificate was checked and no keys were derived", eapTypeName(r.eapType)), eapRef+" §4.2")
		}
		if r.final != nil && r.final.Code == eapFailure {
			r.cs.add("EAP method negotiation", "fail", fmt.Sprintf("the server ended with EAP-Failure instead of starting EAP-%s: it is not enabled for this user or realm, or the outer identity is not accepted", eapTypeName(r.eapType)), eapRef+" §5.3.1")
		}
		return nil
	}
	if len(e.Data) == 0 || e.Data[0]&eapFlagStart == 0 {
		r.cs.add("EAP method start", "fail", "the first EAP-"+eapTypeName(r.eapType)+" request lacks the Start flag", eapTLSRef+" §2.1.1")
		return errEAPStopped
	}
	if r.eapType != eapTypeTLS {
		offered := e.Data[0] & 0x07
		r.out["version_offered"] = int(offered)
		r.version = 0 // PEAPv0 and EAP-TTLSv0
	}
	if r.eapType == eapTypeTEAP {
		if err := r.teapStartPacket(e.Data); err != nil {
			return err
		}
	}
	conn := &eapTLSConn{s: r.eapSession}
	tc := tls.Client(conn, cfg)
	if err := tc.Handshake(); err != nil {
		if conn.done {
			d := "the server ended the exchange during the TLS handshake"
			if r.eapType == eapTypeTLS {
				d += ": it refused the client certificate, or no TLS version or cipher suite is common"
			}
			if r.eapType == eapTypeTEAP && cfg.MinVersion >= tls.VersionTLS13 {
				d += "; some servers (FreeRADIUS 3.2) run TEAP only over TLS 1.2, as RFC 9930 does not define TEAP over TLS 1.3 in full"
			}
			r.cs.add("TLS handshake", "fail", d, eapTLSRef+" §2.1")
			r.finish() // the Access-Reject, with its Reply-Message
			return errEAPStopped
		}
		if isRemoteAlert(err) {
			r.cs.add("TLS handshake", "fail", "the server sent a TLS alert: "+err.Error(), eapTLSRef+" §2.1")
			return r.drain(conn)
		}
		if !errors.Is(err, errEAPStopped) && !anyFailed(*r.cs) {
			r.cs.add("TLS handshake", "fail", err.Error(), eapTLSRef+" §2.1")
		}
		// A supplicant that rejects the server stops here, without
		// sending credentials.
		return errEAPStopped
	}
	st := tc.ConnectionState()
	tlsOut := M{"version": tls.VersionName(st.Version), "cipher_suite": tls.CipherSuiteName(st.CipherSuite)}
	r.out["tls"] = tlsOut
	r.cs.add("TLS handshake", "pass", fmt.Sprintf("%s, %s", tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite)), map[bool]string{true: eapTLS13Ref, false: eapTLSRef}[st.Version >= tls.VersionTLS13])
	if r.eapType == eapTypeTLS && st.Version < tls.VersionTLS13 {
		r.cs.add("client certificate privacy", "info", "with TLS 1.2 the client certificate, and the identity in it, crosses the network in the clear; TLS 1.3 encrypts it", eapTLS13Ref+" §2.1.8")
	}
	var msk []byte
	var mskRef string
	if r.eapType != eapTypeTEAP {
		if msk, mskRef, err = eapMSK(st, r.eapType); err != nil {
			r.cs.add("MSK", "info", "not derived: "+err.Error(), eapTLSRef+" §2.3")
		}
	}

	buf := make([]byte, 1<<16)
	switch r.eapType {
	case eapTypeTLS:
		var app []byte
		for {
			n, err := tc.Read(buf)
			app = append(app, buf[:n]...)
			if err != nil {
				if err := r.readEnd(conn, err); err != nil {
					return err
				}
				break
			}
		}
		if st.Version >= tls.VersionTLS13 && r.final != nil && r.final.Code == eapSuccess {
			r.committed = bytes.Equal(app, []byte{0})
			r.cs.ok(bytes.Equal(app, []byte{0}), "TLS 1.3 commitment message", map[bool]string{true: "one byte of 0x00 application data before EAP-Success",
				false: fmt.Sprintf("%d bytes of application data instead of the single 0x00 byte", len(app))}[bytes.Equal(app, []byte{0})], eapTLS13Ref+" §2.5")
		}
	case eapTypePEAP:
		for {
			n, err := tc.Read(buf)
			if err != nil {
				if err := r.readEnd(conn, err); err != nil {
					return err
				}
				break
			}
			resp, err := r.peapInner(buf[:n])
			if err != nil {
				return err
			}
			if resp != nil {
				if _, err := tc.Write(resp); err != nil {
					return err
				}
			}
		}
	case eapTypeTEAP:
		if err := r.teapStart(st); err != nil {
			return err
		}
		r.teap.outer = tc
		for {
			n, err := tc.Read(buf)
			if err != nil {
				if err := r.readEnd(conn, err); err != nil {
					return err
				}
				break
			}
			msg := buf[:n]
			for msg != nil {
				resp, err := r.teapInner(msg)
				if err != nil {
					return err
				}
				if resp != nil {
					if _, err := tc.Write(resp); err != nil {
						return err
					}
				}
				// A message the inner EAP-TLS read that ended it.
				msg, r.teap.pending = r.teap.pending, nil
			}
		}
		r.teapFinish()
		r.out["msk_derived"] = r.msk != nil
		return nil
	case eapTypeTTLS:
		if err := r.ttlsInner(tc); err != nil {
			return err
		}
		for {
			n, err := tc.Read(buf)
			if err != nil {
				if err := r.readEnd(conn, err); err != nil {
					return err
				}
				break
			}
			if err := r.ttlsReply(buf[:n]); err != nil {
				return err
			}
		}
	}
	r.out["msk_derived"] = msk != nil
	r.msk, r.mskRef = msk, mskRef
	return nil
}

// readEnd handles the error that ends reading the tunnel: EOF after
// EAP-Success or -Failure, or a TLS alert from the server (such as a client
// certificate refused after a TLS 1.3 handshake), which is a result.
func (r *eapRun) readEnd(conn *eapTLSConn, err error) error {
	switch {
	case errors.Is(err, io.EOF):
		return nil
	case isRemoteAlert(err):
		d := "the server sent a TLS alert: " + err.Error()
		if r.eapType == eapTypeTLS {
			d += "; with TLS 1.3 the server judges the client certificate after the handshake, so this is usually the client certificate refused"
		}
		r.cs.add("TLS after the handshake", "fail", d, eapTLS13Ref+" §2.1.3")
		return r.drain(conn)
	}
	return err
}

// drain acknowledges the server's packets until it ends the exchange.
func (r *eapRun) drain(conn *eapTLSConn) error {
	for !conn.done {
		conn.in.Reset()
		conn.out.Reset()
		if err := r.tlsRoundTrip(conn); err != nil {
			return err
		}
	}
	return nil
}

func isRemoteAlert(err error) bool {
	var ae tls.AlertError
	return errors.As(err, &ae) || strings.HasPrefix(err.Error(), "remote error: tls:")
}

func anyFailed(cs Checks) bool {
	for _, c := range cs {
		if c.Status == "fail" {
			return true
		}
	}
	return false
}

// finish judges the final Access-Accept or Access-Reject.
func (r *eapRun) finish() {
	p := r.last
	if p == nil {
		return
	}
	*r.cs = append(*r.cs, r.respCs...)
	r.out["response"] = describePacket(p)
	if r.mschapOK != nil {
		r.cs.ok(*r.mschapOK, "MS-CHAPv2 authenticator response (the server knows the password)",
			map[bool]string{true: "S= matches", false: "wrong: the server did not prove it knows the password"}[*r.mschapOK], "RFC 2759 §8.7")
	} else if r.mschapAuth != "" && p.Code == radAccessAccept {
		r.cs.add("MS-CHAPv2 authenticator response (the server knows the password)", "warn",
			"the server accepted without sending MS-CHAP2-Success (S=), so it never proved it knows the password", "RFC 2759 §8.7")
	}
	if r.innerResult != "" {
		r.out["inner_result"] = r.innerResult
	}
	msg := string(p.get(attrReplyMessage))
	switch p.Code {
	case radAccessAccept:
		good := r.final != nil && r.final.Code == eapSuccess
		keysOK := r.mppeChecks(p)
		switch {
		case !good:
			r.cs.add("access", "fail", "Access-Accept without EAP-Success, which the supplicant needs to finish", eapRadRef+" §2.6")
		case r.out["tls"] == nil:
			r.cs.add("access", "fail", "Access-Accept with EAP-Success, but the EAP-"+eapTypeName(r.eapType)+" method never completed: a supplicant would not connect", eapRef+" §4.2")
		case r.innerResult != "" && r.innerResult != "success":
			r.cs.add("access", "fail", "Access-Accept with EAP-Success, but the inner method reported "+r.innerResult, eapRef+" §4.2")
		case r.msk == nil:
			r.cs.add("access", "warn", "Access-Accept with EAP-Success, but no MSK was derived on this side, so nothing ties the success to this method run", eapRef+" §4.2")
		case !keysOK && !r.serverProved():
			// The Access-Accept and EAP-Success are protected only by the
			// RADIUS shared secret, which a proxy between idpdbg and the EAP
			// server also holds: after relaying the handshake it could answer
			// for the EAP server. Only something from inside the tunnel, or
			// MPPE keys equal to the MSK, shows the EAP server itself agreed.
			r.cs.add("access", "warn", "Access-Accept with EAP-Success, but nothing from the EAP server proves it ran the method after the handshake (no inner result, MS-CHAPv2 proof, TLS 1.3 commitment message or MPPE keys matching the MSK): a RADIUS hop holding only the shared secret could have sent it", eapRef+" §4.2")
		default:
			r.cs.add("access", "pass", "Access-Accept with EAP-Success", eapRadRef+" §2.6")
		}
	case radAccessReject:
		d := "Access-Reject"
		if r.final != nil && r.final.Code == eapFailure {
			d += " with EAP-Failure"
		}
		for _, s := range []string{r.innerFailure, msg} {
			if s != "" {
				d += "; " + s
			}
		}
		if r.innerResult == "failure" && r.innerFailure == "" {
			d += "; the inner authentication failed"
		}
		if r.eapType == eapTypeTLS && r.out["tls"] != nil {
			d += "; after a completed handshake this usually means the server refused the client certificate (its CA, validity or revocation) or found no account for its identity"
		}
		r.cs.add("access", "fail", d, eapRadRef+" §2.6")
	default:
		r.cs.add("access", "fail", "the exchange ended with an "+radCodeName(p.Code), eapRadRef+" §2.6")
	}
}

// serverProved reports whether something only the EAP server could have
// sent arrived inside the TLS tunnel: TEAP's Crypto-Binding (its MSK exists
// only after one verified), PEAP's inner result, a verified MS-CHAPv2
// authenticator response, or the EAP-TLS 1.3 commitment message.
func (r *eapRun) serverProved() bool {
	switch {
	case r.eapType == eapTypeTEAP:
		return true
	case r.mschapOK != nil && *r.mschapOK:
		return true
	case r.eapType == eapTypePEAP && r.innerResult == "success":
		return true
	case r.eapType == eapTypeTLS && r.committed:
		return true
	}
	return false
}

// mppeChecks compares the keys the server gives the access point with the
// MSK derived on this side, and reports whether they match.
func (r *eapRun) mppeChecks(p *radPacket) bool {
	recv, send := p.vendor(vendorMicrosoft, msMPPERecvKey), p.vendor(vendorMicrosoft, msMPPESendKey)
	if recv == nil || send == nil {
		r.cs.add("MPPE keys", "warn", "the Access-Accept lacks MS-MPPE-Recv-Key and MS-MPPE-Send-Key: an access point needs them to derive the WPA2/WPA3-Enterprise keys", mppeRef)
		return false
	}
	if r.msk == nil {
		r.cs.add("MPPE keys match the MSK", "warn", "the server sent MPPE keys, but no EAP method derived an MSK on this side to compare them with", mppeRef)
		return false
	}
	rk, err1 := mppeKey(recv, r.secret, r.lastReq.Auth[:])
	sk, err2 := mppeKey(send, r.secret, r.lastReq.Auth[:])
	if err := errors.Join(err1, err2); err != nil {
		r.cs.add("MPPE keys match the MSK", "fail", err.Error(), mppeRef)
		return false
	}
	ok := hmac.Equal(rk, r.msk[:32]) && hmac.Equal(sk, r.msk[32:64])
	r.cs.ok(ok, "MPPE keys match the MSK", map[bool]string{true: "MS-MPPE-Recv-Key and -Send-Key are the MSK idpdbg derived on its side, so the access point and the client would agree on the Wi-Fi keys",
		false: "the keys differ from the MSK idpdbg derived: the client and the access point would derive different Wi-Fi keys and the 4-way handshake fails"}[ok], r.mskRef+"; "+mppeRef)
	return ok
}
