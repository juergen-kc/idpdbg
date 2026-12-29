package main

// RADIUS accounting (RFC 2866) and Dynamic Authorization (RFC 5176): idpdbg
// as a NAS reporting a session to an accounting server, and as the dynamic
// authorization client sending a NAS CoA-Request or Disconnect-Request.

import (
	"crypto/hmac"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	radDisconnectRequest = 40
	radDisconnectACK     = 41
	radDisconnectNAK     = 42
	radCoARequest        = 43
	radCoAACK            = 44
	radCoANAK            = 45

	attrAcctStatusType = 40
	attrAcctSessionID  = 44
	attrErrorCause     = 101

	acctRef = "RFC 2866"
	dynRef  = "RFC 5176"
)

// signedRequest reports whether a request's authenticator is computed over
// the packet (Accounting-Request, CoA-Request, Disconnect-Request) rather
// than random (Access-Request, Status-Server).
func signedRequest(code byte) bool {
	return code == radAccountingRequest || code == radCoARequest || code == radDisconnectRequest
}

// signRequest serializes an Accounting-, CoA- or Disconnect-Request. The
// Message-Authenticator is computed with the authenticator zeroed, and then
// the authenticator is MD5 over the packet with 16 zero bytes in its place
// and the shared secret (RFC 2866 §3, RFC 5176 §2.3 and §3.1).
func signRequest(p *radPacket, secret []byte) ([]byte, error) {
	p.Auth = [16]byte{}
	pkt, err := p.encode()
	if err != nil {
		return nil, err
	}
	zero := make([]byte, 16)
	setMessageAuthenticator(pkt, secret, zero)
	copy(p.Auth[:], responseAuthenticator(pkt, zero, secret))
	copy(pkt[4:20], p.Auth[:])
	return pkt, nil
}

// verifyRequestAuthenticator checks a signed request's authenticator.
func verifyRequestAuthenticator(pkt, secret []byte) bool {
	n := binary.BigEndian.Uint16(pkt[2:])
	return hmac.Equal(pkt[4:20], responseAuthenticator(pkt[:n], make([]byte, 16), secret))
}

// sessionAttrs are the attributes that identify a session to a NAS (RFC 5176
// §3), Cisco's audit-session-id in Cisco-AVPair aside.
var sessionAttrs = map[byte]bool{1: true, 5: true, 8: true, 30: true, 31: true, 44: true, 50: true, 87: true, 89: true, 96: true, 97: true}

// errorCauseHints explain the Error-Cause values a NAK most often carries.
var errorCauseHints = map[uint32]string{
	401: "the NAS does not support an attribute in the request",
	402: "the NAS wants an attribute the request lacks",
	403: "NAS-Identifier or NAS-IP-Address does not match the NAS: leave them out or send the NAS's own",
	404: "the NAS considers the request malformed",
	405: "the NAS does not support this service (e.g. Service-Type=Authorize-Only)",
	501: "the NAS is configured not to accept this request from this client",
	503: "no session matches the identification attributes: check User-Name, Acct-Session-Id or Calling-Station-Id against the NAS's sessions",
	506: "the NAS lacks the resources to do it now",
}

// radiusTransact dials, sends a finished request and runs the checks common
// to every exchange. It returns nil when there was no usable answer.
func radiusTransact(c *Ctx, srv radiusServer, cs *Checks, out M, req *radPacket, pkt, secret []byte, noAnswer string, ref string) (*radPacket, error) {
	rc, tlsInfo, err := dialRadius(c, srv)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	rc.secret = secret
	if tlsInfo != nil {
		out["tls"] = tlsInfo
	}
	transportChecks(cs, srv, tlsInfo)
	resp, took, err := rc.exchange(pkt, c.Int("retries")+1)
	if err != nil {
		return nil, err
	}
	if !cs.ok(resp != nil, "server answered", fmt.Sprintf("after %s%s", took.Round(time.Millisecond),
		map[bool]string{true: "", false: ": " + noAnswer}[resp != nil]), ref) {
		return nil, nil
	}
	if c.Bool("trace") {
		out["response_hex"] = hex.EncodeToString(resp)
	}
	p, good := responseChecks(cs, resp, req, secret, srv)
	if p == nil {
		return nil, nil
	}
	out["response"] = describePacket(p)
	out["response_time_ms"] = took.Milliseconds()
	if !good {
		// Its code and attributes are not the server's to trust: report no
		// outcome rather than one a forged packet chose.
		cs.add("response authenticates", "fail", "the "+radCodeName(p.Code)+" does not authenticate with this shared secret, so its outcome is not reported", ref)
		return nil, nil
	}
	return p, nil
}

var acctStatusTypes = map[string]uint32{"start": 1, "stop": 2, "interim-update": 3, "accounting-on": 7, "accounting-off": 8}

func runRadiusAccounting(c *Ctx) (M, error) {
	srv, err := parseRadiusServerPort(c.Str("server"), "1813")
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
	status := c.Str("status_type")
	st, ok := acctStatusTypes[status]
	if !ok {
		return out, fmt.Errorf("unknown status_type %q", status)
	}
	session := st <= 3 // Start, Stop, Interim-Update are about one session
	user, sid := c.Str("username"), c.Str("session_id")
	if session && user == "" {
		return out, errors.New("username is required for start, interim-update and stop")
	}
	if sid == "" {
		if session && st != 1 {
			return out, errors.New("session_id is required for interim-update and stop: the Acct-Session-Id of the start")
		}
		sid = strings.ToUpper(hex.EncodeToString(randomBytes(8)))
	}
	req, err := requestBase(c, radAccountingRequest, c.Bool("message_authenticator"))
	if err != nil {
		return out, err
	}
	u32 := func(t byte, n uint32) {
		req.Attrs = append(req.Attrs, radAttr{Type: t, Value: binary.BigEndian.AppendUint32(nil, n)})
	}
	if user != "" {
		req.Attrs = append(req.Attrs, radAttr{Type: attrUserName, Value: []byte(user)})
	}
	u32(attrAcctStatusType, st)
	req.Attrs = append(req.Attrs, radAttr{Type: attrAcctSessionID, Value: []byte(sid)})
	u32(55, uint32(time.Now().Unix())) // Event-Timestamp
	if session {
		u32(45, 1) // Acct-Authentic: RADIUS
	}
	if st == 2 || st == 3 {
		u32(46, uint32(max(c.Int("session_time"), 0)))
		for _, ctr := range []struct {
			param    string
			low, gig byte
		}{{"input_octets", 42, 52}, {"output_octets", 43, 53}} {
			n := uint64(max(c.Int(ctr.param), 0))
			u32(ctr.low, uint32(n))
			if n>>32 != 0 {
				u32(ctr.gig, uint32(n>>32))
			}
		}
		u32(47, uint32(max(c.Int("input_packets"), 0)))
		u32(48, uint32(max(c.Int("output_packets"), 0)))
	}
	if st == 2 {
		b, err := encodeAttrValue(radAttrs[49], c.Str("terminate_cause"))
		if err != nil {
			return out, fmt.Errorf("terminate_cause: %w", err)
		}
		req.Attrs = append(req.Attrs, radAttr{Type: 49, Value: b})
	}
	if err := addAttributes(c, req, attrAcctStatusType, attrAcctSessionID); err != nil {
		return out, err
	}
	pkt, err := signRequest(req, secret)
	if err != nil {
		return out, err
	}
	out["request"] = describePacket(req)
	out["session_id"] = sid
	p, err := radiusTransact(c, srv, &cs, out, req, pkt, secret,
		noAnswerHint(srv)+". An accounting server also stays silent when it cannot record the request (RFC 2866 §2), and listens on its own port (1813)", acctRef+" §2")
	if err != nil || p == nil {
		return out, err
	}
	if cs.ok(p.Code == radAccountingResponse, "Accounting-Response", map[bool]string{true: "the server recorded the " + radAttrs[40].Values[st] + " record",
		false: "unexpected " + radCodeName(p.Code)}[p.Code == radAccountingResponse], acctRef+" §4.2") {
		var extra []string
		for _, a := range p.Attrs {
			if a.Vendor == 0 && a.Type != attrProxyState && a.Type != attrMessageAuthenticator {
				n, _ := radAttrInfo(a)
				extra = append(extra, n)
			}
		}
		if len(extra) > 0 {
			cs.add("Accounting-Response attributes", "warn", "carries "+strings.Join(extra, ", ")+"; RFC 2866 allows only Proxy-State and vendor attributes", acctRef+" §4.2")
		}
	}
	return out, nil
}

func runRadiusCoA(c *Ctx) (M, error)        { return runDynAuth(c, radCoARequest) }
func runRadiusDisconnect(c *Ctx) (M, error) { return runDynAuth(c, radDisconnectRequest) }

func runDynAuth(c *Ctx, code byte) (M, error) {
	srv, err := parseRadiusServerPort(c.Str("server"), "3799")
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
	req, err := requestBase(c, code, c.Bool("message_authenticator"))
	if err != nil {
		return out, err
	}
	if u := c.Str("username"); u != "" {
		req.Attrs = append(req.Attrs, radAttr{Type: attrUserName, Value: []byte(u)})
	}
	if s := c.Str("session_id"); s != "" {
		req.Attrs = append(req.Attrs, radAttr{Type: attrAcctSessionID, Value: []byte(s)})
	}
	if err := addAttributes(c, req, attrAcctSessionID); err != nil {
		return out, err
	}
	identified := false
	for _, a := range req.Attrs {
		identified = identified || a.Vendor == 0 && sessionAttrs[a.Type] ||
			a.Vendor == 9 && strings.HasPrefix(strings.ToLower(string(a.Value)), "audit-session-id=")
	}
	if !identified {
		return out, errors.New("name the session: username, session_id, or a session attribute such as Calling-Station-Id or Framed-IP-Address in attributes")
	}
	pkt, err := signRequest(req, secret)
	if err != nil {
		return out, err
	}
	out["request"] = describePacket(req)
	ack, nak := byte(radCoAACK), byte(radCoANAK)
	if code == radDisconnectRequest {
		ack, nak = radDisconnectACK, radDisconnectNAK
	}
	p, err := radiusTransact(c, srv, &cs, out, req, pkt, secret,
		"no answer. A NAS drops a request from a client it does not know or with a wrong shared secret; check that it accepts dynamic authorization from this address (on port 3799), and its log", dynRef+" §2.3")
	if err != nil || p == nil {
		return out, err
	}
	switch p.Code {
	case ack:
		d := radCodeName(ack)
		if code == radCoARequest {
			d += ": the NAS applied the change to the session"
		} else {
			d += ": the NAS ended the session"
		}
		cs.add("result", "pass", d, dynRef+" §3")
	case nak:
		d := radCodeName(nak)
		if ec := p.get(attrErrorCause); len(ec) == 4 {
			n := binary.BigEndian.Uint32(ec)
			d += fmt.Sprintf(", Error-Cause %v (%d)", describeAttr(radAttr{Type: attrErrorCause, Value: ec})["value"], n)
			if h := errorCauseHints[n]; h != "" {
				d += ": " + h
			}
		} else {
			d += " without an Error-Cause"
		}
		cs.add("result", "fail", d, dynRef+" §3.5")
	default:
		cs.add("result", "fail", "unexpected "+radCodeName(p.Code)+", want "+radCodeName(ack)+" or "+radCodeName(nak), dynRef+" §3")
	}
	return out, nil
}

func init() {
	server := func(port string) Param {
		return Param{Name: "server", Type: "string", Required: true, Desc: "radius://host[:port] (UDP, default port " + port + ") or radsec://host[:port] (RADIUS over TLS, RFC 6614, default port 2083)"}
	}
	secret := Param{Name: "shared_secret", Type: "string", Secret: true, Desc: "The RADIUS shared secret (env IDPDBG_SHARED_SECRET or a profile); for radsec default \"radsec\""}
	transport := []Param{
		{Name: "message_authenticator", Type: "bool", Default: true, Desc: "Send Message-Authenticator"},
		{Name: "mtls_cert", Type: "string", Path: true, Desc: "Client certificate for RadSec (PEM inline or a path)"},
		{Name: "mtls_key", Type: "string", Path: true, Desc: "Its private key"},
		{Name: "retries", Type: "int", Default: 2, Desc: "Retransmissions over UDP, 3 seconds apart"},
	}
	dyn := func(name, summary string, mutating bool, run func(*Ctx) (M, error)) *Op {
		return &Op{
			Name: name, Summary: summary, Mutating: mutating, SideEffects: !mutating, Run: run,
			Params: append([]Param{server("3799"), secret,
				{Name: "username", Type: "string", Desc: "User-Name of the session"},
				{Name: "session_id", Type: "string", Desc: "Acct-Session-Id of the session"},
				{Name: "attributes", Type: "json", Desc: `More attributes by name: other session identification (e.g. {"Calling-Station-Id":"00-11-22-33-44-55","Framed-IP-Address":"10.0.0.5"})` + map[bool]string{true: ` and the new authorization (e.g. {"Session-Timeout":600,"Filter-Id":"guest"})`, false: ""}[mutating]},
				{Name: "nas_identifier", Type: "string", Desc: "NAS-Identifier of the NAS (some NASes check it)"},
				{Name: "nas_ip_address", Type: "string", Desc: "NAS-IP-Address of the NAS"}},
				transport...),
		}
	}
	register(
		&Op{
			Name:        "radius.accounting",
			Summary:     "Send a RADIUS Accounting-Request (RFC 2866) as a NAS would: Start, Interim-Update or Stop of a session, or Accounting-On/Off, over UDP or RadSec, and check the Accounting-Response and its authenticators. Returns the session_id to use for the session's later records.",
			SideEffects: true, // writes accounting records, and a Stop ends the session in the server's session list
			Run:         runRadiusAccounting,
			Params: append([]Param{server("1813"), secret,
				{Name: "status_type", Type: "string", Enum: []string{"start", "interim-update", "stop", "accounting-on", "accounting-off"}, Default: "start", Desc: "Acct-Status-Type"},
				{Name: "username", Type: "string", Desc: "User-Name (required for start, interim-update and stop)"},
				{Name: "session_id", Type: "string", Desc: "Acct-Session-Id; a new one for start by default, the start's for interim-update and stop"},
				{Name: "session_time", Type: "int", Desc: "Acct-Session-Time in seconds (interim-update, stop)"},
				{Name: "input_octets", Type: "int", Desc: "Octets received from the user (interim-update, stop)"},
				{Name: "output_octets", Type: "int", Desc: "Octets sent to the user (interim-update, stop)"},
				{Name: "input_packets", Type: "int", Desc: "Packets received from the user"},
				{Name: "output_packets", Type: "int", Desc: "Packets sent to the user"},
				{Name: "terminate_cause", Type: "string", Default: "User-Request", Desc: "Acct-Terminate-Cause for stop, e.g. User-Request, Idle-Timeout, Session-Timeout, Admin-Reset"},
				{Name: "attributes", Type: "json", Desc: `More attributes by name, e.g. {"Calling-Station-Id":"00-11-22-33-44-55","Framed-IP-Address":"10.0.0.5"}`},
				{Name: "nas_identifier", Type: "string", Default: "idpdbg", Desc: "NAS-Identifier to send"},
				{Name: "nas_ip_address", Type: "string", Desc: "NAS-IP-Address to send"}},
				transport...),
		},
		dyn("radius.coa", "Send a NAS a CoA-Request (RFC 5176) for a session, as a RADIUS server does to change a user's authorization mid-session (VLAN, filter, session timeout), and check the CoA-ACK or the CoA-NAK and its Error-Cause.", true, runRadiusCoA),
		dyn("radius.disconnect", "Send a NAS a Disconnect-Request (RFC 5176) to end a session, and check the Disconnect-ACK or the Disconnect-NAK and its Error-Cause.", false, runRadiusDisconnect),
	)
}

// signedResponse reports whether a response answers a signed request, where
// Message-Authenticator is optional.
func signedResponse(code byte) bool {
	return code == radAccountingResponse || code >= radDisconnectACK && code <= radCoANAK && code != radCoARequest
}
