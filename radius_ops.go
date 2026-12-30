package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	radiusRef     = "RFC 2865"
	radiusMARef   = "RFC 3579 §3.2"
	blastRADIUS   = "CVE-2024-3596 (BlastRADIUS)"
	radsecRef     = "RFC 6614"
	radStatusRef  = "RFC 5997"
	radsecSecret  = "radsec" // RFC 6614 §2.3
	radTryTimeout = 3 * time.Second
)

// radiusServer is where to send packets: UDP, or RadSec (TLS over TCP).
type radiusServer struct {
	addr   string
	radsec bool
}

func parseRadiusServer(s string) (radiusServer, error) { return parseRadiusServerPort(s, "1812") }

// parseRadiusServerPort parses a server whose UDP port defaults to udpPort:
// 1812 for authentication, 1813 for accounting, 3799 for dynamic
// authorization. RadSec carries them all on 2083.
func parseRadiusServerPort(s, udpPort string) (radiusServer, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "://") {
		s = "radius://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return radiusServer{}, fmt.Errorf("server %q: want radius://host[:port] or radsec://host[:port]", s)
	}
	var rs radiusServer
	switch strings.ToLower(u.Scheme) {
	case "radius":
	case "radsec":
		rs.radsec = true
	default:
		return rs, fmt.Errorf("server %q: the scheme must be radius (UDP) or radsec (TLS)", s)
	}
	port := u.Port()
	if port == "" {
		port = map[bool]string{false: udpPort, true: "2083"}[rs.radsec]
	}
	rs.addr = net.JoinHostPort(u.Hostname(), port)
	return rs, nil
}

func (rs radiusServer) origin() string {
	if rs.radsec {
		return "radsec://" + rs.addr
	}
	return "radius://" + rs.addr
}

// radiusConn sends a request and waits for the response that matches it.
type radiusConn struct {
	c      *Ctx
	srv    radiusServer
	tlsCon *tls.Conn
	udp    net.Conn
	// secret, when set, lets exchange discard a UDP datagram that carries
	// the right identifier but does not authenticate, as RFC 2865 §4.2
	// asks, so a spoofed answer cannot hide the server's own.
	secret []byte
}

func dialRadius(c *Ctx, srv radiusServer) (*radiusConn, M, error) {
	rc := &radiusConn{c: c, srv: srv}
	// A stored shared secret or password only goes to a server the profile
	// or IDPDBG_ALLOWED_HOSTS names. The guard at the start of the run skips
	// a bare host, so the check is here, on the address actually dialled.
	if err := c.allowDestination("the RADIUS request (shared secret and password)", srv.origin()); err != nil {
		return nil, nil, err
	}
	timeout := time.Duration(c.Int("timeout")) * time.Second
	ctx := c.Context
	if ctx == nil {
		ctx = context.Background()
	}
	if !srv.radsec {
		conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "udp", srv.addr)
		if err != nil {
			return nil, nil, err
		}
		rc.udp = conn
		return rc, nil, nil
	}
	cfg := c.TLS.Clone()
	cfg.ServerName, _, _ = net.SplitHostPort(srv.addr)
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12 // RFC 6614 §2.3
	}
	if crt := c.Str("mtls_cert"); crt != "" {
		pair, err := tlsKeyPair(crt, c.Str("mtls_key"))
		if err != nil {
			return nil, nil, err
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	td := &tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: cfg}
	nc, err := td.DialContext(ctx, "tcp", srv.addr)
	var conn *tls.Conn
	if err == nil {
		conn = nc.(*tls.Conn)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("RadSec TLS handshake with %s: %w", srv.addr, err)
	}
	rc.tlsCon = conn
	st := conn.ConnectionState()
	info := M{"version": tls.VersionName(st.Version), "cipher_suite": tls.CipherSuiteName(st.CipherSuite)}
	if len(st.PeerCertificates) > 0 {
		info["server_certificate"] = st.PeerCertificates[0].Subject.String()
	}
	return rc, info, nil
}

func (rc *radiusConn) Close() {
	if rc.udp != nil {
		rc.udp.Close()
	}
	if rc.tlsCon != nil {
		rc.tlsCon.Close()
	}
}

// exchange sends pkt and returns the first response with its identifier.
// Over UDP it retransmits the same packet (RFC 5080 §2.2.1); tries is how
// often. No answer is not an error: a server that drops a request is a
// result to report.
func (rc *radiusConn) exchange(pkt []byte, tries int) ([]byte, time.Duration, error) {
	// A cancelled run (MCP notifications/cancelled, or the CLI's context)
	// stops here and unblocks a read in progress, rather than sending more
	// Access-Requests until the round limit.
	ctx := rc.c.Context
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	start := time.Now()
	deadline := start.Add(time.Duration(rc.c.Int("timeout")) * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	stop := context.AfterFunc(ctx, func() {
		if rc.udp != nil {
			rc.udp.SetReadDeadline(time.Now())
		}
		if rc.tlsCon != nil {
			rc.tlsCon.SetDeadline(time.Now())
		}
	})
	defer stop()
	if rc.tlsCon != nil {
		rc.tlsCon.SetDeadline(deadline)
		if _, err := rc.tlsCon.Write(pkt); err != nil {
			return nil, 0, err
		}
		for {
			hdr := make([]byte, 4)
			if _, err := io.ReadFull(rc.tlsCon, hdr); err != nil {
				if cerr := ctx.Err(); cerr != nil {
					return nil, 0, cerr
				}
				if ne, ok := err.(net.Error); ok && ne.Timeout() || errors.Is(err, io.EOF) {
					return nil, time.Since(start), nil
				}
				return nil, 0, err
			}
			n := int(binary.BigEndian.Uint16(hdr[2:]))
			if n < 20 || n > 4096 {
				return nil, 0, fmt.Errorf("RadSec: a packet length of %d", n)
			}
			body := make([]byte, n)
			copy(body, hdr)
			if _, err := io.ReadFull(rc.tlsCon, body[4:]); err != nil {
				return nil, 0, err
			}
			if body[1] == pkt[1] {
				return body, time.Since(start), nil
			}
		}
	}
	buf := make([]byte, 4096)
	var unverified []byte // the first ID-matching answer that did not authenticate
	authentic := func(b []byte) bool {
		if rc.secret == nil || len(pkt) < 20 {
			return true
		}
		n := int(binary.BigEndian.Uint16(b[2:]))
		if n < 20 || n > len(b) {
			return false
		}
		return hmac.Equal(b[4:20], responseAuthenticator(b[:n], pkt[4:20], rc.secret))
	}
	for try := 0; try < max(tries, 1); try++ {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		if _, err := rc.udp.Write(pkt); err != nil {
			return nil, 0, err
		}
		until := time.Now().Add(radTryTimeout)
		if until.After(deadline) {
			until = deadline
		}
		rc.udp.SetReadDeadline(until)
		for {
			n, err := rc.udp.Read(buf)
			if err != nil {
				if cerr := ctx.Err(); cerr != nil {
					return nil, 0, cerr
				}
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					break
				}
				// An ICMP port unreachable surfaces as a read error over a
				// connected UDP socket.
				return nil, 0, fmt.Errorf("%s: %w (nothing listens on that port?)", rc.srv.addr, err)
			}
			if n >= 20 && buf[1] == pkt[1] {
				b := append([]byte(nil), buf[:n]...)
				if authentic(b) {
					return b, time.Since(start), nil
				}
				// Silently discarded (RFC 2865 §4.2); the first is kept and
				// returned, to fail its checks, only if no authenticated
				// answer comes before the deadline (a wrong shared secret).
				if unverified == nil {
					unverified = b
				}
			}
		}
		if !time.Now().Before(deadline) {
			break
		}
	}
	return unverified, time.Since(start), nil
}

func tlsKeyPair(certPEM, keyPEM string) (tls.Certificate, error) {
	if keyPEM == "" {
		return tls.Certificate{}, errors.New("mtls_cert needs mtls_key")
	}
	return tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
}

// radiusSecret is the shared secret: given, or RFC 6614's fixed "radsec".
func radiusSecret(c *Ctx, srv radiusServer, cs *Checks) ([]byte, error) {
	s := c.Str("shared_secret")
	if srv.radsec {
		if s == "" {
			s = radsecSecret
		}
		if s != radsecSecret {
			cs.add("RadSec shared secret", "info", "not \"radsec\", which RFC 6614 §2.3 fixes for RadSec; some servers let it be configured", radsecRef+" §2.3")
		}
		return []byte(s), nil
	}
	if s == "" {
		return nil, errors.New("shared_secret is required for RADIUS over UDP (env IDPDBG_SHARED_SECRET or a profile)")
	}
	return []byte(s), nil
}

func transportChecks(cs *Checks, srv radiusServer, tlsInfo M) {
	if srv.radsec {
		cs.add("transport", "pass", fmt.Sprintf("RadSec (RADIUS over TLS, %v)", tlsInfo["version"]), radsecRef)
		return
	}
	cs.add("transport", "warn", "RADIUS over UDP: only passwords are hidden, with MD5 and the shared secret; attributes travel in the clear and responses are protected only by MD5. Across untrusted networks use RadSec (RFC 6614) or IPsec", radsecRef+" §1")
}

// responseChecks verifies a response against its request: identifier,
// response authenticator and Message-Authenticator, and the BlastRADIUS
// mitigations. It returns the parsed response.
func responseChecks(cs *Checks, resp []byte, req *radPacket, secret []byte, srv radiusServer) (*radPacket, bool) {
	p, err := parseRadius(resp)
	if !cs.ok(err == nil, "response is a well-formed RADIUS packet", errString(err), radiusRef+" §3") {
		return nil, false
	}
	n := binary.BigEndian.Uint16(resp[2:])
	good := cs.ok(hmac.Equal(resp[4:20], responseAuthenticator(resp[:n], req.Auth[:], secret)), "response authenticator",
		"MD5 over the response, the request authenticator and the shared secret; a mismatch means a different shared secret, or a forged or altered response", radiusRef+" §3")
	present, valid := verifyMessageAuthenticator(resp[:n], secret, req.Auth[:])
	switch {
	case present:
		good = cs.ok(valid, "response Message-Authenticator", "HMAC-MD5 over the response with the shared secret", radiusMARef) && good
		first := len(p.Attrs) > 0 && p.Attrs[0].Type == attrMessageAuthenticator && p.Attrs[0].Vendor == 0
		cs.warn(first, "Message-Authenticator is the first attribute", map[bool]string{true: "as the BlastRADIUS mitigations recommend",
			false: "it is not first; the BlastRADIUS mitigations ask servers to put it first so that clients can check it before anything else"}[first], blastRADIUS)
	case srv.radsec:
		cs.add("response Message-Authenticator", "info", "absent; over RadSec TLS protects the response", blastRADIUS)
	case signedRequest(req.Code):
		cs.add("response Message-Authenticator", "info", "absent; the response authenticator protects it, and BlastRADIUS concerns Access-Requests", blastRADIUS)
	default:
		cs.add("response Message-Authenticator", "fail", "absent: an attacker on the path can forge an Access-Accept from a Reject by an MD5 collision. Update the server (e.g. FreeRADIUS 3.2.5 or later) so it signs every response", blastRADIUS)
	}
	return p, good
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func describeAttrs(p *radPacket) []M {
	out := make([]M, 0, len(p.Attrs))
	for _, a := range p.Attrs {
		out = append(out, describeAttr(a))
	}
	return out
}

func describePacket(p *radPacket) M {
	return M{"code": radCodeName(p.Code), "identifier": int(p.ID), "attributes": describeAttrs(p)}
}

// requestBase is an Access-Request or Status-Server with
// Message-Authenticator as its first attribute (when wanted) and the NAS
// attributes.
func requestBase(c *Ctx, code byte, withMA bool) (*radPacket, error) {
	p := &radPacket{Code: code, ID: randomBytes(1)[0]}
	copy(p.Auth[:], randomBytes(16))
	if withMA {
		p.Attrs = append(p.Attrs, radAttr{Type: attrMessageAuthenticator, Value: make([]byte, 16)})
	}
	if v := c.Str("nas_identifier"); v != "" {
		p.Attrs = append(p.Attrs, radAttr{Type: attrNASIdentifier, Value: []byte(v)})
	}
	if v := c.Str("nas_ip_address"); v != "" {
		ip := net.ParseIP(v).To4()
		if ip == nil {
			return nil, fmt.Errorf("nas_ip_address %q is not an IPv4 address", v)
		}
		p.Attrs = append(p.Attrs, radAttr{Type: attrNASIPAddress, Value: ip})
	}
	return p, nil
}

// radOwnAttrs are the attributes idpdbg sets from its parameters: the
// identity, credentials, State, EAP and Message-Authenticator.
var radOwnAttrs = map[byte]bool{attrUserName: true, attrUserPassword: true, attrCHAPPassword: true, attrState: true,
	attrCHAPChallenge: true, attrEAPMessage: true, attrMessageAuthenticator: true, attrProxyState: true}

// addAttributes adds the attributes a person passed by name; own are more
// attributes the operation sets from its parameters.
func addAttributes(c *Ctx, p *radPacket, own ...byte) error {
	if !c.Has("attributes") {
		return nil
	}
	kv, ok := c.Args["attributes"].(map[string]any)
	if !ok {
		return errors.New("attributes: want a JSON object of attribute names and values")
	}
	names := make([]string, 0, len(kv))
	for name := range kv {
		names = append(names, name)
	}
	sort.Strings(names) // a stable order on the wire
	for _, name := range names {
		v := kv[name]
		t, vendor, def, ok := radAttrByName(name)
		if !ok {
			return fmt.Errorf("attributes: unknown attribute %q", name)
		}
		if vendor == 0 && (radOwnAttrs[t] || bytes.IndexByte(own, t) >= 0) {
			return fmt.Errorf("attributes: %s is set by idpdbg itself (use the parameters)", name)
		}
		vals, isList := v.([]any)
		if !isList {
			vals = []any{v}
		}
		for _, one := range vals {
			b, err := encodeAttrValue(def, one)
			if err != nil {
				return err
			}
			p.Attrs = append(p.Attrs, radAttr{Type: t, Vendor: vendor, Value: b})
		}
	}
	return nil
}

func finishRequest(p *radPacket, secret []byte) ([]byte, error) {
	pkt, err := p.encode()
	if err != nil {
		return nil, err
	}
	setMessageAuthenticator(pkt, secret, nil)
	return pkt, nil
}

func noAnswerHint(srv radiusServer) string {
	h := "no answer. Servers drop requests silently when the shared secret is wrong (the Message-Authenticator does not verify), when the client's address is not configured, or a firewall blocks the port"
	if !srv.radsec {
		h += "; check the server's log for \"unknown client\" or \"Message-Authenticator\""
	}
	return h
}

func runRadiusAccess(c *Ctx) (M, error) {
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
	user, pw, method := c.Str("username"), c.Str("password"), c.Str("method")
	if user == "" {
		return out, errors.New("username is required")
	}
	if pw == "" {
		return out, errors.New("password is required (env IDPDBG_PASSWORD or a profile)")
	}
	req, err := requestBase(c, radAccessRequest, !c.Has("message_authenticator") || c.Bool("message_authenticator"))
	if err != nil {
		return out, err
	}
	req.Attrs = append(req.Attrs, radAttr{Type: attrUserName, Value: []byte(user)})
	var mschapAuth string
	var mschapIdent byte
	switch method {
	case "pap":
		req.Attrs = append(req.Attrs, radAttr{Type: attrUserPassword, Value: hidePassword([]byte(pw), secret, req.Auth[:])})
		if !srv.radsec {
			cs.add("PAP", "info", "the password is sent hidden with MD5 and the shared secret, which anyone with the secret can undo", radiusRef+" §5.2")
		}
	case "chap":
		challenge := randomBytes(16)
		req.Attrs = append(req.Attrs, radAttr{Type: attrCHAPPassword, Value: chapPassword(randomBytes(1)[0], []byte(pw), challenge)},
			radAttr{Type: attrCHAPChallenge, Value: challenge})
		cs.add("CHAP", "info", "CHAP needs the password stored in cleartext (or reversibly) at the server, and its MD5 response can be attacked offline", radiusRef+" §5.3")
	case "mschapv2":
		authCh, peerCh := randomBytes(16), randomBytes(16)
		ntResp, authResp := msCHAPv2(user, pw, authCh, peerCh)
		ident := randomBytes(1)[0]
		resp := append([]byte{ident, 0}, peerCh...)
		resp = append(resp, make([]byte, 8)...)
		resp = append(resp, ntResp...)
		req.Attrs = append(req.Attrs, radAttr{Type: msCHAPChallenge, Vendor: vendorMicrosoft, Value: authCh},
			radAttr{Type: msCHAP2Response, Vendor: vendorMicrosoft, Value: resp})
		mschapAuth, mschapIdent = authResp, ident
		if !srv.radsec {
			cs.add("MS-CHAPv2", "warn", "an MS-CHAPv2 exchange captured outside a TLS tunnel can be cracked offline (its strength is one DES key, 2^56); use it inside PEAP or EAP-TTLS, or over RadSec", "RFC 2759")
		}
	default:
		return out, fmt.Errorf("unknown method %q", method)
	}
	if st := c.Str("state"); st != "" {
		b, err := hex.DecodeString(strings.TrimPrefix(st, "0x"))
		if err != nil {
			return out, fmt.Errorf("state: want the hex State from an Access-Challenge: %w", err)
		}
		req.Attrs = append(req.Attrs, radAttr{Type: attrState, Value: b})
	}
	if err := addAttributes(c, req); err != nil {
		return out, err
	}
	pkt, err := finishRequest(req, secret)
	if err != nil {
		return out, err
	}
	out["request"] = describePacket(req)

	rc, tlsInfo, err := dialRadius(c, srv)
	if err != nil {
		return out, err
	}
	defer rc.Close()
	rc.secret = secret
	if tlsInfo != nil {
		out["tls"] = tlsInfo
	}
	transportChecks(&cs, srv, tlsInfo)
	resp, took, err := rc.exchange(pkt, c.Int("retries")+1)
	if err != nil {
		return out, err
	}
	if !cs.ok(resp != nil, "server answered", fmt.Sprintf("after %s%s", took.Round(time.Millisecond), map[bool]string{true: "", false: ": " + noAnswerHint(srv)}[resp != nil]), radiusRef+" §2") {
		return out, nil
	}
	if c.Bool("trace") {
		out["response_hex"] = hex.EncodeToString(resp)
	}
	p, good := responseChecks(&cs, resp, req, secret, srv)
	if p == nil {
		return out, nil
	}
	out["response"] = describePacket(p)
	out["response_time_ms"] = took.Milliseconds()
	if !good {
		cs.add("access", "fail", "the "+radCodeName(p.Code)+" does not authenticate with this shared secret, so it is not the server's answer to trust: a different shared secret, or a forged or altered response", radiusRef+" §3")
		return out, nil
	}
	msg := string(p.get(attrReplyMessage))
	switch p.Code {
	case radAccessAccept:
		cs.add("access", "pass", "Access-Accept", radiusRef+" §4.2")
		if mschapAuth != "" {
			s := string(p.vendor(vendorMicrosoft, msCHAP2Success))
			got := ""
			if len(s) > 1 {
				got = strings.SplitN(s[1:], " ", 2)[0]
			}
			cs.ok(strings.EqualFold(got, mschapAuth), "MS-CHAPv2 authenticator response (the server knows the password)",
				map[bool]string{true: "S= matches", false: "missing or wrong: the server did not prove it knows the password"}[strings.EqualFold(got, mschapAuth)], "RFC 2759 §8.7")
			if s != "" {
				cs.warn(s[0] == mschapIdent, "MS-CHAP2-Success identifier", fmt.Sprintf("Ident %d; the MS-CHAP2-Response had %d", s[0], mschapIdent), "RFC 2548 §2.3.3")
			}
		}
	case radAccessReject:
		d := "Access-Reject"
		if msg != "" {
			d += ": " + msg
		}
		if e := p.vendor(vendorMicrosoft, msCHAPError); len(e) > 1 {
			d += "; MS-CHAP-Error " + describeMSCHAPError(string(e[1:]))
		}
		cs.add("access", "fail", d, radiusRef+" §4.3")
	case radAccessChallenge:
		st := p.get(attrState)
		out["state"] = hex.EncodeToString(st)
		d := "Access-Challenge"
		if msg != "" {
			d += ": " + msg
		}
		if p.get(attrEAPMessage) != nil {
			d += " (an EAP exchange: use radius eap)"
		} else {
			d += "; answer it by running again with state and the response (e.g. a one-time code) as password"
		}
		cs.add("access", "info", d, radiusRef+" §4.4")
	default:
		cs.add("access", "fail", "unexpected "+radCodeName(p.Code), radiusRef+" §4")
	}

	if c.Bool("probe_blastradius") {
		out["blastradius_probe"] = probeWithoutMA(c, rc, secret, srv, &cs)
	}
	return out, nil
}

// probeWithoutMA sends an Access-Request without Message-Authenticator for
// a made-up user with a made-up password, so that no real account is
// tried or locked out. A server that has the BlastRADIUS mitigation drops
// it; one that answers (with a Reject) accepts such requests.
func probeWithoutMA(c *Ctx, rc *radiusConn, secret []byte, srv radiusServer, cs *Checks) M {
	req, err := requestBase(c, radAccessRequest, false)
	if err != nil {
		return M{"error": err.Error()}
	}
	req.Attrs = append(req.Attrs, radAttr{Type: attrUserName, Value: []byte("idpdbg-blastradius-probe")},
		radAttr{Type: attrUserPassword, Value: hidePassword(randomBytes(12), secret, req.Auth[:])})
	pkt, err := req.encode()
	if err != nil {
		return M{"error": err.Error()}
	}
	resp, took, err := rc.exchange(pkt, 1)
	if err != nil {
		return M{"error": err.Error()}
	}
	out := M{"user": "idpdbg-blastradius-probe", "waited_ms": took.Milliseconds()}
	if resp == nil {
		cs.add("server requires Message-Authenticator in Access-Requests", "pass", "a request without it was dropped", blastRADIUS)
		return out
	}
	p, _ := parseRadius(resp)
	if p != nil {
		out["response"] = radCodeName(p.Code)
	}
	if n := int(binary.BigEndian.Uint16(resp[2:])); n < 20 || n > len(resp) || !hmac.Equal(resp[4:20], responseAuthenticator(resp[:n], req.Auth[:], secret)) {
		cs.add("server requires Message-Authenticator in Access-Requests", "info", "an answer came that does not authenticate with this shared secret, so it cannot be judged", blastRADIUS)
		return out
	}
	status := "fail"
	if srv.radsec {
		status = "info" // TLS protects RadSec
	}
	cs.add("server requires Message-Authenticator in Access-Requests", status,
		"it answered a request without one ("+fmt.Sprint(out["response"])+"); require it for this client (FreeRADIUS: require_message_authenticator = yes)", blastRADIUS)
	return out
}

func describeMSCHAPError(s string) string {
	// "E=691 R=0 C=... V=3 M=..."
	for _, f := range strings.Fields(s) {
		if code, ok := strings.CutPrefix(f, "E="); ok {
			if n, ok := msCHAPErrors[code]; ok {
				return code + " " + n
			}
			return code
		}
	}
	return s
}

func runRadiusStatus(c *Ctx) (M, error) {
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
	req, err := requestBase(c, radStatusServer, true)
	if err != nil {
		return out, err
	}
	pkt, err := finishRequest(req, secret)
	if err != nil {
		return out, err
	}
	rc, tlsInfo, err := dialRadius(c, srv)
	if err != nil {
		return out, err
	}
	defer rc.Close()
	rc.secret = secret
	if tlsInfo != nil {
		out["tls"] = tlsInfo
	}
	transportChecks(&cs, srv, tlsInfo)
	resp, took, err := rc.exchange(pkt, c.Int("retries")+1)
	if err != nil {
		return out, err
	}
	if !cs.ok(resp != nil, "server answered Status-Server", fmt.Sprintf("after %s%s", took.Round(time.Millisecond),
		map[bool]string{true: "", false: ": " + noAnswerHint(srv) + ", or Status-Server is not enabled (FreeRADIUS: the status virtual server)"}[resp != nil]), radStatusRef) {
		return out, nil
	}
	p, good := responseChecks(&cs, resp, req, secret, srv)
	if p == nil || !good {
		if p != nil {
			out["response"] = describePacket(p)
		}
		return out, nil
	}
	out["response"] = describePacket(p)
	out["response_time_ms"] = took.Milliseconds()
	cs.ok(p.Code == radAccessAccept || p.Code == radAccountingResponse, "Status-Server answered with Access-Accept or Accounting-Response",
		radCodeName(p.Code), radStatusRef+" §3")
	return out, nil
}

func runRadiusDecode(c *Ctx) (M, error) {
	b, err := krbBytes(c.Str("packet"))
	if err != nil {
		return nil, fmt.Errorf("packet: want hex or base64: %w", err)
	}
	p, err := parseRadius(b)
	if err != nil {
		return nil, err
	}
	var cs Checks
	out := describePacket(p)
	defer func() { out["checks"] = cs }()
	n := binary.BigEndian.Uint16(b[2:])
	if int(n) < len(b) {
		cs.add("trailing bytes", "info", fmt.Sprintf("%d bytes after the packet's length are ignored", len(b)-int(n)), radiusRef+" §3")
	}
	secret := []byte(c.Str("shared_secret"))
	if len(secret) == 0 {
		cs.add("authenticators", "info", "pass shared_secret to verify them", radiusRef+" §3")
		return out, nil
	}
	isResponse := p.Code == radAccessAccept || p.Code == radAccessReject || p.Code == radAccessChallenge || p.Code == radAccountingResponse ||
		signedResponse(p.Code)
	var reqAuth []byte
	if signedRequest(p.Code) {
		reqAuth = make([]byte, 16) // Message-Authenticator is computed with a zero authenticator
		cs.ok(verifyRequestAuthenticator(b[:n], secret), "request authenticator", "MD5 over the request and the shared secret; a mismatch means a different shared secret or an altered packet", map[bool]string{true: acctRef + " §3", false: dynRef + " §2.3"}[p.Code == radAccountingRequest])
	}
	if isResponse {
		ra := strings.TrimPrefix(c.Str("request_authenticator"), "0x")
		if ra == "" {
			cs.add("response authenticator", "info", "pass request_authenticator (the request's 16-byte authenticator, hex) to verify a response", radiusRef+" §3")
		} else if reqAuth, err = hex.DecodeString(ra); err != nil || len(reqAuth) != 16 {
			return out, errors.New("request_authenticator: want 16 bytes of hex")
		} else {
			cs.ok(hmac.Equal(b[4:20], responseAuthenticator(b[:n], reqAuth, secret)), "response authenticator", "", radiusRef+" §3")
		}
	}
	if present, valid := verifyMessageAuthenticator(b[:n], secret, reqAuth); present && (!isResponse || reqAuth != nil) {
		cs.ok(valid, "Message-Authenticator", "a mismatch means a different shared secret or an altered packet", radiusMARef)
	} else if !present && (p.Code == radAccessRequest || isResponse && !signedResponse(p.Code)) {
		cs.add("Message-Authenticator", "warn", "absent", blastRADIUS)
	}
	if hidden := p.get(attrUserPassword); hidden != nil && p.Code == radAccessRequest {
		pw := revealPassword(hidden, secret, p.Auth[:])
		ok := utf8.Valid(pw) && !bytes.ContainsFunc(pw, func(r rune) bool { return r < 0x20 })
		cs.ok(ok, "User-Password decrypts to text with this shared secret",
			map[bool]string{true: fmt.Sprintf("%d characters (not shown)", utf8.RuneCount(pw)), false: "garbage: the shared secret is probably not the one the client used"}[ok], radiusRef+" §5.2")
	}
	return out, nil
}

func init() {
	server := Param{Name: "server", Type: "string", Required: true, Desc: "radius://host[:port] (UDP, default port 1812) or radsec://host[:port] (RADIUS over TLS, RFC 6614, default port 2083)"}
	secret := Param{Name: "shared_secret", Type: "string", Secret: true, Desc: "The RADIUS shared secret (env IDPDBG_SHARED_SECRET or a profile); for radsec default \"radsec\""}
	nas := []Param{
		{Name: "nas_identifier", Type: "string", Default: "idpdbg", Desc: "NAS-Identifier to send"},
		{Name: "nas_ip_address", Type: "string", Desc: "NAS-IP-Address to send"},
		{Name: "mtls_cert", Type: "string", Path: true, Desc: "Client certificate for RadSec (PEM inline or a path)"},
		{Name: "mtls_key", Type: "string", Path: true, Desc: "Its private key"},
		{Name: "retries", Type: "int", Default: 2, Desc: "Retransmissions over UDP, 3 seconds apart"},
	}
	register(
		&Op{
			Name:        "radius.access",
			Summary:     "Send a RADIUS Access-Request (PAP, CHAP or MS-CHAPv2) over UDP or RadSec and check the answer: response authenticator, Message-Authenticator and the BlastRADIUS mitigations (CVE-2024-3596), MS-CHAPv2 mutual authentication, MS-CHAP error codes, and the attributes returned (VLAN, Class, vendor roles). Continues an Access-Challenge (e.g. an MFA code) with state.",
			SideEffects: true, // a sign-in attempt: it may count towards a lockout or start an MFA push
			Params: append([]Param{server, secret,
				{Name: "username", Type: "string", Required: true, Desc: "User-Name"},
				{Name: "password", Type: "string", Secret: true, Desc: "Password, or the answer to an Access-Challenge (env IDPDBG_PASSWORD or a profile)"},
				{Name: "method", Type: "string", Enum: []string{"pap", "chap", "mschapv2"}, Default: "pap", Desc: "How to send the password"},
				{Name: "state", Type: "string", Desc: "State from an Access-Challenge (hex), to answer it"},
				{Name: "attributes", Type: "json", Desc: `More attributes by name, e.g. {"Called-Station-Id":"00-11-22-33-44-55:corp","NAS-Port-Type":"Wireless-802.11"}`},
				{Name: "message_authenticator", Type: "bool", Default: true, Desc: "Send Message-Authenticator (as the first attribute); false to see whether the server accepts requests without it"},
				{Name: "probe_blastradius", Type: "bool", Desc: "Also send a request without Message-Authenticator, for a made-up user, to see whether the server drops it"}},
				nas...),
			Run: runRadiusAccess,
		},
		&Op{
			Name:        "radius.eap",
			Summary:     "Authenticate over RADIUS with EAP as a Wi-Fi or VPN client would (802.1X supplicant): EAP-TLS with a client certificate, PEAP with MS-CHAPv2, EAP-TTLS with PAP or MS-CHAPv2, or TEAP with EAP-MSCHAPv2, Basic-Password-Auth or EAP-TLS, alone or chained (a machine with its certificate, then a user). Checks the server's certificate as a supplicant does, before any credential is sent, the TLS version, the inner result, TEAP's Crypto-Binding (the server derived the same keys from the tunnel and the inner method), and that the MPPE keys the server gives the access point match the MSK derived on this side.",
			SideEffects: true, // a sign-in attempt
			Params: append([]Param{server, secret,
				{Name: "method", Type: "string", Enum: []string{"tls", "peap", "ttls", "teap"}, Default: "peap", Desc: "EAP method"},
				{Name: "username", Type: "string", Required: true, Desc: "The user name (the inner identity for peap, ttls and teap)"},
				{Name: "password", Type: "string", Secret: true, Desc: "Password for peap, ttls and teap; not needed for teap with inner tls (env IDPDBG_PASSWORD or a profile)"},
				{Name: "inner", Type: "string", Enum: []string{"mschapv2", "pap", "password", "tls", "tls+mschapv2", "tls+password"}, Desc: "Inner method: mschapv2 for peap; pap (default) or mschapv2 for ttls; for teap mschapv2 (EAP-MSCHAPv2, default), password (Basic-Password-Auth), tls (EAP-TLS with eap_cert, as for a machine), or tls+mschapv2 and tls+password to answer both, as Windows chains machine and user"},
				{Name: "anonymous_identity", Type: "string", Desc: "Outer identity; default \"anonymous\" with the user's realm for peap and ttls, the user name for tls; the same for teap as for peap"},
				{Name: "server_name", Type: "string", Desc: "Name the server's certificate must carry (Windows' \"Connect to these servers\", Android's domain)"},
				{Name: "eap_cert", Type: "string", Path: true, Desc: "Client certificate for EAP-TLS, and for TEAP's inner EAP-TLS (PEM inline or a path)"},
				{Name: "eap_key", Type: "string", Path: true, Desc: "Its private key"},
				{Name: "tls_version", Type: "string", Enum: []string{"1.2", "1.3"}, Desc: "Only this TLS version (default: 1.2 or 1.3)"},
				{Name: "fragment_size", Type: "int", Default: 1024, Desc: "Largest TLS fragment per EAP packet"},
				{Name: "attributes", Type: "json", Desc: `More attributes by name, e.g. {"Called-Station-Id":"00-11-22-33-44-55:corp","NAS-Port-Type":"Wireless-802.11"}`}},
				nas...),
			Run: runRadiusEAP,
		},
		&Op{
			Name:    "radius.status",
			Summary: "Ask a RADIUS server whether it is up with Status-Server (RFC 5997), over UDP or RadSec, checking the shared secret through the response's authenticators.",
			Params:  append([]Param{server, secret}, nas...),
			Run:     runRadiusStatus,
		},
		&Op{
			Name:    "radius.decode",
			Summary: "Decode a RADIUS packet (hex, e.g. from Wireshark, or base64): code, attributes with vendor attributes named, credentials hidden; with the shared secret, verify its authenticators and whether User-Password decrypts.",
			Params: []Param{
				{Name: "packet", Type: "string", Required: true, File: true, Desc: "The packet, hex or base64 (the UDP payload)"},
				{Name: "shared_secret", Type: "string", Secret: true, Explicit: true, Desc: "The shared secret, to verify the packet (over MCP it must be passed in the call: a stored secret would let a caller learn a captured User-Password from what decode reports)"},
				{Name: "request_authenticator", Type: "string", Desc: "For a response: the request's authenticator (hex)"}},
			Run: runRadiusDecode,
		},
	)
}
