package main

// RADIUS (RFC 2865, 2866, 2869, 3579, 5997, 6614): the packet format, a
// dictionary of the standard attributes and the vendor attributes that
// matter for debugging, and the authentication crypto (User-Password hiding,
// CHAP, MS-CHAPv2, the response authenticator and Message-Authenticator).

import (
	"bytes"
	"crypto/des" //nolint:gosec // MS-CHAPv2 is DES-based by definition
	"crypto/hmac"
	"crypto/md5"  //nolint:gosec // RADIUS is MD5-based by definition
	"crypto/sha1" //nolint:gosec // MS-CHAPv2 is SHA-1-based by definition
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/crypto/md4" //nolint:staticcheck,gosec // NT password hash, as MS-CHAPv2 defines it
)

const (
	radAccessRequest      = 1
	radAccessAccept       = 2
	radAccessReject       = 3
	radAccountingRequest  = 4
	radAccountingResponse = 5
	radAccessChallenge    = 11
	radStatusServer       = 12

	attrUserName             = 1
	attrUserPassword         = 2
	attrCHAPPassword         = 3
	attrNASIPAddress         = 4
	attrReplyMessage         = 18
	attrState                = 24
	attrVendorSpecific       = 26
	attrNASIdentifier        = 32
	attrProxyState           = 33
	attrCHAPChallenge        = 60
	attrEAPMessage           = 79
	attrMessageAuthenticator = 80

	vendorMicrosoft = 311
	msCHAPError     = 2
	msCHAPChallenge = 11
	msCHAP2Response = 25
	msCHAP2Success  = 26
)

var radCodes = map[byte]string{
	1: "Access-Request", 2: "Access-Accept", 3: "Access-Reject", 4: "Accounting-Request", 5: "Accounting-Response",
	11: "Access-Challenge", 12: "Status-Server", 13: "Status-Client", 40: "Disconnect-Request", 41: "Disconnect-ACK",
	42: "Disconnect-NAK", 43: "CoA-Request", 44: "CoA-ACK", 45: "CoA-NAK",
}

func radCodeName(c byte) string {
	if n, ok := radCodes[c]; ok {
		return n
	}
	return fmt.Sprintf("code %d", c)
}

// radAttrDef describes an attribute: its name and how its value is encoded.
// Types: text, octets, octets-text (octets that are often text, shown as
// text when they are), ipaddr, ipv6addr, ipv6prefix, integer, date, hidden
// (a credential, never shown), tagged-integer and tagged-text (RFC 2868),
// and ident-text (an MS-CHAP identifier byte, then text).
type radAttrDef struct {
	Name, Type string
	Values     map[uint32]string
}

var radServiceTypes = map[uint32]string{1: "Login-User", 2: "Framed-User", 3: "Callback-Login-User", 4: "Callback-Framed-User",
	5: "Outbound-User", 6: "Administrative-User", 7: "NAS-Prompt-User", 8: "Authenticate-Only", 9: "Callback-NAS-Prompt",
	10: "Call-Check", 11: "Callback-Administrative", 17: "Authorize-Only"}

var radAttrs = map[byte]radAttrDef{
	1: {"User-Name", "text", nil}, 2: {"User-Password", "hidden", nil}, 3: {"CHAP-Password", "hidden", nil},
	4: {"NAS-IP-Address", "ipaddr", nil}, 5: {"NAS-Port", "integer", nil}, 6: {"Service-Type", "integer", radServiceTypes},
	7: {"Framed-Protocol", "integer", map[uint32]string{1: "PPP", 2: "SLIP", 3: "ARAP", 4: "Gandalf-SLML", 5: "Xylogics-IPX-SLIP", 6: "X.75-Synchronous", 7: "GPRS-PDP-Context"}},
	8: {"Framed-IP-Address", "ipaddr", nil}, 9: {"Framed-IP-Netmask", "ipaddr", nil}, 10: {"Framed-Routing", "integer", nil},
	11: {"Filter-Id", "text", nil}, 12: {"Framed-MTU", "integer", nil}, 13: {"Framed-Compression", "integer", nil},
	14: {"Login-IP-Host", "ipaddr", nil}, 15: {"Login-Service", "integer", nil}, 16: {"Login-TCP-Port", "integer", nil},
	18: {"Reply-Message", "text", nil}, 19: {"Callback-Number", "text", nil}, 20: {"Callback-Id", "text", nil},
	22: {"Framed-Route", "text", nil}, 24: {"State", "octets", nil}, 25: {"Class", "octets-text", nil},
	27: {"Session-Timeout", "integer", nil}, 28: {"Idle-Timeout", "integer", nil},
	29: {"Termination-Action", "integer", map[uint32]string{0: "Default", 1: "RADIUS-Request"}},
	30: {"Called-Station-Id", "text", nil}, 31: {"Calling-Station-Id", "text", nil}, 32: {"NAS-Identifier", "text", nil},
	33: {"Proxy-State", "octets", nil},
	40: {"Acct-Status-Type", "integer", map[uint32]string{1: "Start", 2: "Stop", 3: "Interim-Update", 7: "Accounting-On", 8: "Accounting-Off"}},
	41: {"Acct-Delay-Time", "integer", nil}, 42: {"Acct-Input-Octets", "integer", nil}, 43: {"Acct-Output-Octets", "integer", nil},
	44: {"Acct-Session-Id", "text", nil}, 45: {"Acct-Authentic", "integer", map[uint32]string{1: "RADIUS", 2: "Local", 3: "Remote"}},
	46: {"Acct-Session-Time", "integer", nil}, 47: {"Acct-Input-Packets", "integer", nil}, 48: {"Acct-Output-Packets", "integer", nil},
	49: {"Acct-Terminate-Cause", "integer", map[uint32]string{1: "User-Request", 2: "Lost-Carrier", 3: "Lost-Service", 4: "Idle-Timeout",
		5: "Session-Timeout", 6: "Admin-Reset", 7: "Admin-Reboot", 8: "Port-Error", 9: "NAS-Error", 10: "NAS-Request", 11: "NAS-Reboot",
		12: "Port-Unneeded", 13: "Port-Preempted", 14: "Port-Suspended", 15: "Service-Unavailable", 16: "Callback", 17: "User-Error", 18: "Host-Request"}}, 50: {"Acct-Multi-Session-Id", "text", nil}, 51: {"Acct-Link-Count", "integer", nil},
	52: {"Acct-Input-Gigawords", "integer", nil}, 53: {"Acct-Output-Gigawords", "integer", nil}, 55: {"Event-Timestamp", "date", nil},
	60: {"CHAP-Challenge", "octets", nil},
	61: {"NAS-Port-Type", "integer", map[uint32]string{0: "Async", 1: "Sync", 2: "ISDN", 5: "Virtual", 15: "Ethernet", 18: "Wireless-Other", 19: "Wireless-802.11"}},
	62: {"Port-Limit", "integer", nil}, 63: {"Login-LAT-Port", "text", nil},
	64: {"Tunnel-Type", "tagged-integer", map[uint32]string{1: "PPTP", 2: "L2F", 3: "L2TP", 9: "GRE", 13: "VLAN"}},
	65: {"Tunnel-Medium-Type", "tagged-integer", map[uint32]string{1: "IPv4", 2: "IPv6", 6: "802"}},
	66: {"Tunnel-Client-Endpoint", "tagged-text", nil}, 67: {"Tunnel-Server-Endpoint", "tagged-text", nil},
	69: {"Tunnel-Password", "hidden", nil}, 77: {"Connect-Info", "text", nil}, 78: {"Configuration-Token", "octets", nil},
	79: {"EAP-Message", "octets", nil}, 80: {"Message-Authenticator", "octets", nil},
	81: {"Tunnel-Private-Group-Id", "tagged-text", nil}, 85: {"Acct-Interim-Interval", "integer", nil},
	87: {"NAS-Port-Id", "text", nil}, 88: {"Framed-Pool", "text", nil}, 89: {"Chargeable-User-Identity", "octets", nil},
	95: {"NAS-IPv6-Address", "ipv6addr", nil}, 96: {"Framed-Interface-Id", "octets", nil}, 97: {"Framed-IPv6-Prefix", "ipv6prefix", nil},
	98: {"Login-IPv6-Host", "ipv6addr", nil}, 99: {"Framed-IPv6-Route", "text", nil}, 100: {"Framed-IPv6-Pool", "text", nil},
	101: {"Error-Cause", "integer", map[uint32]string{201: "Residual-Session-Context-Removed", 202: "Invalid-EAP-Packet", 401: "Unsupported-Attribute",
		402: "Missing-Attribute", 403: "NAS-Identification-Mismatch", 404: "Invalid-Request", 405: "Unsupported-Service",
		406: "Unsupported-Extension", 501: "Administratively-Prohibited", 502: "Request-Not-Routable", 503: "Session-Context-Not-Found",
		504: "Session-Context-Not-Removable", 505: "Other-Proxy-Processing-Error", 506: "Resources-Unavailable", 507: "Request-Initiated"}},
	102: {"EAP-Key-Name", "octets", nil},
}

// radVendors names vendor attributes (inside Vendor-Specific) that come up
// when debugging: MS-CHAP and MPPE keys, and the role and group attributes
// network vendors use for authorization.
var radVendors = map[uint32]struct {
	Name  string
	Attrs map[byte]radAttrDef
}{
	vendorMicrosoft: {"Microsoft", map[byte]radAttrDef{
		1: {"MS-CHAP-Response", "hidden", nil}, 2: {"MS-CHAP-Error", "ident-text", nil}, 7: {"MS-MPPE-Encryption-Policy", "integer", nil},
		8: {"MS-MPPE-Encryption-Types", "integer", nil}, 11: {"MS-CHAP-Challenge", "octets", nil}, 12: {"MS-CHAP-MPPE-Keys", "hidden", nil},
		16: {"MS-MPPE-Send-Key", "hidden", nil}, 17: {"MS-MPPE-Recv-Key", "hidden", nil}, 25: {"MS-CHAP2-Response", "hidden", nil},
		26: {"MS-CHAP2-Success", "ident-text", nil}}},
	9:     {"Cisco", map[byte]radAttrDef{1: {"Cisco-AVPair", "text", nil}}},
	2636:  {"Juniper", map[byte]radAttrDef{1: {"Juniper-Local-User-Name", "text", nil}}},
	12356: {"Fortinet", map[byte]radAttrDef{1: {"Fortinet-Group-Name", "text", nil}}},
	14823: {"Aruba", map[byte]radAttrDef{1: {"Aruba-User-Role", "text", nil}}},
	25461: {"Palo Alto Networks", map[byte]radAttrDef{1: {"PaloAlto-Admin-Role", "text", nil}, 5: {"PaloAlto-User-Group", "text", nil}}},
}

type radAttr struct {
	Type   byte
	Value  []byte
	Vendor uint32 // for a vendor attribute inside Vendor-Specific
}

type radPacket struct {
	Code, ID byte
	Auth     [16]byte
	Attrs    []radAttr
}

func (p *radPacket) get(t byte) []byte {
	for _, a := range p.Attrs {
		if a.Type == t && a.Vendor == 0 {
			return a.Value
		}
	}
	return nil
}

func (p *radPacket) vendor(vendor uint32, t byte) []byte {
	for _, a := range p.Attrs {
		if a.Vendor == vendor && a.Type == t {
			return a.Value
		}
	}
	return nil
}

// encode serializes the packet; vendor attributes are wrapped in
// Vendor-Specific, one per attribute.
func (p *radPacket) encode() ([]byte, error) {
	var b bytes.Buffer
	b.Write([]byte{p.Code, p.ID, 0, 0})
	b.Write(p.Auth[:])
	for _, a := range p.Attrs {
		if a.Vendor != 0 {
			if len(a.Value) > 247 {
				return nil, fmt.Errorf("vendor attribute %d too long", a.Type)
			}
			b.Write([]byte{attrVendorSpecific, byte(8 + len(a.Value))})
			binary.Write(&b, binary.BigEndian, a.Vendor)
			b.Write([]byte{a.Type, byte(2 + len(a.Value))})
		} else {
			if len(a.Value) > 253 {
				return nil, fmt.Errorf("attribute %d too long", a.Type)
			}
			b.Write([]byte{a.Type, byte(2 + len(a.Value))})
		}
		b.Write(a.Value)
	}
	out := b.Bytes()
	if len(out) > 4096 {
		return nil, errors.New("packet longer than 4096 bytes")
	}
	binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
	return out, nil
}

// parseRadius parses a packet, unwrapping Vendor-Specific attributes that
// follow the RFC 2865 §5.26 suggested format.
func parseRadius(b []byte) (*radPacket, error) {
	if len(b) < 20 {
		return nil, fmt.Errorf("%d bytes is shorter than a RADIUS header (20)", len(b))
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n < 20 || n > len(b) {
		return nil, fmt.Errorf("length field %d does not fit the %d bytes received", n, len(b))
	}
	p := &radPacket{Code: b[0], ID: b[1]}
	copy(p.Auth[:], b[4:20])
	for rest := b[20:n]; len(rest) > 0; {
		if len(rest) < 2 || rest[1] < 2 || int(rest[1]) > len(rest) {
			return nil, errors.New("malformed attribute")
		}
		t, v := rest[0], rest[2:rest[1]]
		rest = rest[rest[1]:]
		if t == attrVendorSpecific && len(v) >= 6 {
			vendor := binary.BigEndian.Uint32(v)
			sub := v[4:]
			ok := true
			var vs []radAttr
			for len(sub) > 0 {
				if len(sub) < 2 || sub[1] < 2 || int(sub[1]) > len(sub) {
					ok = false
					break
				}
				vs = append(vs, radAttr{Type: sub[0], Value: sub[2:sub[1]], Vendor: vendor})
				sub = sub[sub[1]:]
			}
			if ok {
				p.Attrs = append(p.Attrs, vs...)
				continue
			}
		}
		p.Attrs = append(p.Attrs, radAttr{Type: t, Value: v})
	}
	return p, nil
}

func radAttrInfo(a radAttr) (name string, def radAttrDef) {
	if a.Vendor == 0 {
		if d, ok := radAttrs[a.Type]; ok {
			return d.Name, d
		}
		return fmt.Sprintf("Attr-%d", a.Type), radAttrDef{Type: "octets"}
	}
	if v, ok := radVendors[a.Vendor]; ok {
		if d, ok := v.Attrs[a.Type]; ok {
			return d.Name, d
		}
		return fmt.Sprintf("%s-Attr-%d", v.Name, a.Type), radAttrDef{Type: "octets"}
	}
	return fmt.Sprintf("Vendor-%d-Attr-%d", a.Vendor, a.Type), radAttrDef{Type: "octets"}
}

// describeAttr renders an attribute for the result. Credentials are never
// shown, only their length.
func describeAttr(a radAttr) M {
	name, def := radAttrInfo(a)
	out := M{"name": name, "type": int(a.Type)}
	if a.Vendor != 0 {
		out["vendor"] = int(a.Vendor)
		if v, ok := radVendors[a.Vendor]; ok {
			out["vendor_name"] = v.Name
		}
	}
	v := a.Value
	switch def.Type {
	case "hidden":
		out["value"] = fmt.Sprintf("(hidden, %d bytes)", len(v))
	case "text":
		if utf8.Valid(v) {
			out["value"] = string(v)
		} else {
			out["value"] = "0x" + hex.EncodeToString(v)
		}
	case "ident-text":
		if len(v) > 0 {
			out["ident"], v = int(v[0]), v[1:]
		}
		out["value"] = string(v)
	case "octets-text":
		if len(v) > 0 && utf8.Valid(v) && !bytes.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			out["value"] = string(v)
		} else {
			out["value"] = "0x" + hex.EncodeToString(v)
		}
	case "tagged-text":
		if len(v) > 0 && v[0] <= 0x1f {
			out["tag"], v = int(v[0]), v[1:]
		}
		out["value"] = string(v)
	case "integer", "tagged-integer":
		if def.Type == "tagged-integer" && len(v) == 4 {
			out["tag"] = int(v[0])
			v = append([]byte{0}, v[1:]...)
		}
		if len(v) != 4 {
			out["value"] = "0x" + hex.EncodeToString(v)
			break
		}
		n := binary.BigEndian.Uint32(v)
		if s, ok := def.Values[n]; ok {
			out["value"] = s
			out["number"] = n
		} else {
			out["value"] = n
		}
	case "date":
		if len(v) == 4 {
			out["value"] = time.Unix(int64(binary.BigEndian.Uint32(v)), 0).UTC().Format(time.RFC3339)
		}
	case "ipaddr", "ipv6addr":
		if len(v) == 4 || len(v) == 16 {
			out["value"] = net.IP(v).String()
		} else {
			out["value"] = "0x" + hex.EncodeToString(v)
		}
	case "ipv6prefix":
		if len(v) >= 2 && len(v) <= 18 {
			ip := make(net.IP, 16)
			copy(ip, v[2:])
			out["value"] = fmt.Sprintf("%s/%d", ip, v[1])
		}
	default:
		out["value"] = "0x" + hex.EncodeToString(v)
	}
	return out
}

// radAttrByName finds a standard or vendor attribute by name, case-insensitively.
func radAttrByName(name string) (t byte, vendor uint32, def radAttrDef, ok bool) {
	for k, d := range radAttrs {
		if strings.EqualFold(d.Name, name) {
			return k, 0, d, true
		}
	}
	for vid, v := range radVendors {
		for k, d := range v.Attrs {
			if strings.EqualFold(d.Name, name) {
				return k, vid, d, true
			}
		}
	}
	return 0, 0, radAttrDef{}, false
}

// encodeAttrValue turns a value given by a person (a string, number or 0x
// hex) into an attribute's bytes.
func encodeAttrValue(def radAttrDef, v any) ([]byte, error) {
	s := strings.TrimSpace(fmt.Sprint(v))
	if strings.HasPrefix(s, "0x") {
		return hex.DecodeString(s[2:])
	}
	switch def.Type {
	case "integer", "tagged-integer":
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			found := false
			for k, name := range def.Values {
				if strings.EqualFold(name, s) {
					n, found = uint64(k), true
				}
			}
			if !found {
				return nil, fmt.Errorf("%s: %q is not a number or a known value", def.Name, s)
			}
		}
		return binary.BigEndian.AppendUint32(nil, uint32(n)), nil
	case "ipaddr":
		ip := net.ParseIP(s).To4()
		if ip == nil {
			return nil, fmt.Errorf("%s: %q is not an IPv4 address", def.Name, s)
		}
		return ip, nil
	case "ipv6addr":
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("%s: %q is not an IPv6 address", def.Name, s)
		}
		return ip.To16(), nil
	case "date":
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not an RFC 3339 time", def.Name, s)
		}
		return binary.BigEndian.AppendUint32(nil, uint32(t.Unix())), nil
	case "hidden":
		return nil, fmt.Errorf("%s is a credential: idpdbg sets it from password and method", def.Name)
	}
	return []byte(s), nil
}

// ---- authenticators ----

// setMessageAuthenticator fills in Message-Authenticator (RFC 3579 §3.2):
// HMAC-MD5 over the packet with the attribute zeroed. For a response, auth
// is the request authenticator, which stands in for the packet's own while
// computing.
func setMessageAuthenticator(pkt []byte, secret []byte, auth []byte) bool {
	off := maOffset(pkt)
	if off < 0 {
		return false
	}
	buf := append([]byte(nil), pkt...)
	clear(buf[off : off+16])
	if auth != nil {
		copy(buf[4:20], auth)
	}
	m := hmac.New(md5.New, secret)
	m.Write(buf)
	copy(pkt[off:off+16], m.Sum(nil))
	return true
}

// verifyMessageAuthenticator reports whether the packet has the attribute
// and whether it is right.
func verifyMessageAuthenticator(pkt []byte, secret []byte, auth []byte) (present, valid bool) {
	off := maOffset(pkt)
	if off < 0 {
		return false, false
	}
	got := append([]byte(nil), pkt[off:off+16]...)
	buf := append([]byte(nil), pkt...)
	setMessageAuthenticator(buf, secret, auth)
	return true, hmac.Equal(got, buf[off:off+16])
}

// maOffset is the offset of Message-Authenticator's value, or -1.
func maOffset(pkt []byte) int {
	n := int(binary.BigEndian.Uint16(pkt[2:]))
	for i := 20; i+2 <= n && pkt[i+1] >= 2; i += int(pkt[i+1]) {
		if pkt[i] == attrMessageAuthenticator && pkt[i+1] == 18 && i+18 <= n {
			return i + 2
		}
	}
	return -1
}

// responseAuthenticator is MD5(Code+ID+Length+RequestAuth+Attributes+Secret)
// (RFC 2865 §3).
func responseAuthenticator(resp []byte, reqAuth []byte, secret []byte) []byte {
	h := md5.New() //nolint:gosec
	h.Write(resp[:4])
	h.Write(reqAuth)
	h.Write(resp[20:binary.BigEndian.Uint16(resp[2:])])
	h.Write(secret)
	return h.Sum(nil)
}

// hidePassword is the User-Password hiding of RFC 2865 §5.2.
func hidePassword(pw, secret, auth []byte) []byte {
	p := append([]byte(nil), pw...)
	if r := len(p) % 16; r != 0 || len(p) == 0 {
		p = append(p, make([]byte, 16-r)...)
	}
	out := make([]byte, len(p))
	prev := auth
	for i := 0; i < len(p); i += 16 {
		h := md5.Sum(append(append([]byte(nil), secret...), prev...)) //nolint:gosec
		for j := range 16 {
			out[i+j] = p[i+j] ^ h[j]
		}
		prev = out[i : i+16]
	}
	return out
}

// revealPassword undoes hidePassword, trimming the padding.
func revealPassword(hidden, secret, auth []byte) []byte {
	out := make([]byte, len(hidden))
	prev := auth
	for i := 0; i+16 <= len(hidden); i += 16 {
		h := md5.Sum(append(append([]byte(nil), secret...), prev...)) //nolint:gosec
		for j := range 16 {
			out[i+j] = hidden[i+j] ^ h[j]
		}
		prev = hidden[i : i+16]
	}
	return bytes.TrimRight(out, "\x00")
}

// chapPassword is CHAP-Password: ident + MD5(ident + password + challenge)
// (RFC 2865 §5.3, RFC 1994).
func chapPassword(ident byte, pw, challenge []byte) []byte {
	h := md5.New() //nolint:gosec
	h.Write([]byte{ident})
	h.Write(pw)
	h.Write(challenge)
	return append([]byte{ident}, h.Sum(nil)...)
}

// ---- MS-CHAPv2 (RFC 2759) ----

func ntPasswordHash(pw string) []byte {
	u := utf16.Encode([]rune(pw))
	b := make([]byte, 2*len(u))
	for i, r := range u {
		binary.LittleEndian.PutUint16(b[2*i:], r)
	}
	h := md4.New()
	h.Write(b)
	return h.Sum(nil)
}

func challengeHash(peer, auth []byte, user string) []byte {
	if i := strings.LastIndex(user, `\`); i >= 0 {
		user = user[i+1:] // the user name without the domain (RFC 2759 §8.2)
	}
	h := sha1.New() //nolint:gosec
	h.Write(peer)
	h.Write(auth)
	h.Write([]byte(user))
	return h.Sum(nil)[:8]
}

// desKey spreads 7 bytes over 8, leaving the parity bits (which DES ignores)
// at zero.
func desKey(k7 []byte) []byte {
	k := make([]byte, 8)
	k[0] = k7[0]
	k[1] = k7[0]<<7 | k7[1]>>1
	k[2] = k7[1]<<6 | k7[2]>>2
	k[3] = k7[2]<<5 | k7[3]>>3
	k[4] = k7[3]<<4 | k7[4]>>4
	k[5] = k7[4]<<3 | k7[5]>>5
	k[6] = k7[5]<<2 | k7[6]>>6
	k[7] = k7[6] << 1
	return k
}

func challengeResponse(challenge, pwHash []byte) []byte {
	z := append(append([]byte(nil), pwHash...), make([]byte, 5)...)
	out := make([]byte, 0, 24)
	for i := 0; i < 21; i += 7 {
		blk, _ := des.NewCipher(desKey(z[i : i+7])) //nolint:gosec
		r := make([]byte, 8)
		blk.Encrypt(r, challenge)
		out = append(out, r...)
	}
	return out
}

// msCHAPv2 computes the NT-Response and the authenticator response the
// server must return ("S=..."), for mutual authentication.
func msCHAPv2(user, pw string, authChallenge, peerChallenge []byte) (ntResp []byte, authResp string) {
	ch := challengeHash(peerChallenge, authChallenge, user)
	hash := ntPasswordHash(pw)
	ntResp = challengeResponse(ch, hash)
	hh := md4.New()
	hh.Write(hash)
	d := sha1.New() //nolint:gosec
	d.Write(hh.Sum(nil))
	d.Write(ntResp)
	d.Write([]byte("Magic server to client signing constant"))
	digest := d.Sum(nil)
	d = sha1.New() //nolint:gosec
	d.Write(digest)
	d.Write(ch)
	d.Write([]byte("Pad to make it do more than one iteration"))
	return ntResp, "S=" + strings.ToUpper(hex.EncodeToString(d.Sum(nil)))
}

// msCHAPErrors names the MS-CHAP error codes (RFC 2759 §6).
var msCHAPErrors = map[string]string{
	"646": "ERROR_RESTRICTED_LOGON_HOURS", "647": "ERROR_ACCT_DISABLED", "648": "ERROR_PASSWD_EXPIRED",
	"649": "ERROR_NO_DIALIN_PERMISSION", "691": "ERROR_AUTHENTICATION_FAILURE", "709": "ERROR_CHANGING_PASSWORD",
}
