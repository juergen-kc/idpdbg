package main

// TEAP (RFC 9930, which revises RFC 7170): a TLS tunnel like PEAP's, inside
// which TLVs carry the inner methods (EAP-MSCHAPv2, EAP-TLS in
// radius_teap_tls.go, or a user name and password in Basic-Password-Auth),
// each with its Intermediate-Result and a
// Crypto-Binding TLV that proves both ends derived the same keys from the
// tunnel and the inner method. The session's MSK comes from that chain of
// keys, not from the TLS session itself.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // MS-CHAPv2 key derivation (RFC 3079) is SHA-1
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strings"

	"golang.org/x/crypto/md4" //nolint:staticcheck,gosec // MS-CHAPv2's password hash hash (RFC 3079)
)

const (
	eapTypeTEAP   = 55
	teapRef       = "RFC 9930"
	teapFlagOuter = 0x10
	teapVersion   = 1

	teapAuthorityID   = 1
	teapIdentityType  = 2
	teapResult        = 3
	teapNAK           = 4
	teapError         = 5
	teapEAPPayload    = 9
	teapIntermediate  = 10
	teapCryptoBinding = 12
	teapBasicPwReq    = 13
	teapBasicPwResp   = 14

	teapMandatory = 0x8000
)

var teapTLVNames = map[uint16]string{1: "Authority-ID", 2: "Identity-Type", 3: "Result", 4: "NAK", 5: "Error", 6: "Channel-Binding",
	7: "Vendor-Specific", 8: "Request-Action", 9: "EAP-Payload", 10: "Intermediate-Result", 11: "PAC", 12: "Crypto-Binding",
	13: "Basic-Password-Auth-Req", 14: "Basic-Password-Auth-Resp", 15: "PKCS#7", 16: "PKCS#10", 17: "Trusted-Server-Root",
	18: "CSR-Attributes", 19: "Identity-Hint"}

// teapErrors are the Error TLV codes (RFC 9930 §4.2.6).
var teapErrors = map[uint32]string{1: "user account expires soon", 2: "user account credential expires soon",
	3: "user account authorizations change soon", 4: "clock skew detected", 5: "contact administrator",
	6:    "user account credentials change required",
	1001: "inner method error", 1002: "unspecified authentication infrastructure problem", 1003: "unspecified authentication failure",
	1004: "unspecified authorization failure", 1005: "user account credentials unavailable", 1006: "user account expired",
	1007: "user account locked: try again later", 1008: "user account locked: admin intervention required",
	1009: "authentication infrastructure unavailable", 1010: "authentication infrastructure not trusted", 1011: "clock skew too great",
	1012: "invalid inner realm", 1013: "token out of sync: administrator intervention required", 1014: "token out of sync: PIN change required",
	1015: "token revoked", 1016: "tokens exhausted", 1017: "challenge expired", 1018: "challenge algorithm mismatch",
	1019: "client certificate not supplied", 1020: "client certificate rejected", 1021: "realm mismatch between inner and outer identity",
	1022: "unsupported algorithm in certificate signing request", 1023: "unsupported extension in certificate signing request",
	1024: "bad identity in certificate signing request", 1025: "bad certificate signing request", 1026: "internal CA error",
	1027: "general PKI error", 1028: "inner method's channel-binding data required but not supplied",
	1029: "inner method's channel-binding data did not include required information", 1030: "inner method's channel binding failed",
	1031: "user account credentials incorrect", 1032: "inner method not supported",
	2001: "tunnel compromise error", 2002: "unexpected TLVs exchanged", 2003: "the Crypto-Binding TLV is invalid",
	2004: "the first inner method did not derive EMSK", 2005: "no MSK Compound MAC", 2006: "the MSK Compound MAC fails verification",
	2007: "no EMSK Compound MAC", 2008: "the EMSK Compound MAC fails verification", 2009: "an EMSK Compound MAC, but the inner method derived no EMSK"}

// teapRun is the TEAP state of one exchange. Like FreeRADIUS, it keeps the
// two chains of RFC 9930 §6.2.2 apart: the MSK chain advances with every
// inner method that has a key, the EMSK chain only with methods that
// export an EMSK. The S-IMCK of the chain this side's Compound MAC used
// becomes the S-IMCK for the session keys.
type teapRun struct {
	outerServer []byte // the Outer TLVs of the server's first message
	newHash     func() hash.Hash
	simck       []byte // S-IMCK[j], for the session keys
	simckMSK    []byte
	simckEMSK   []byte
	msk, emsk   []byte // the keys of the inner method that just finished
	noKey       bool   // that method derived no key (Basic-Password-Auth)
	keyed       bool   // an earlier inner method had a key, which the chain carries on
	method      string // the inner method the server ran
	methods     []string
	idType      uint16
	idTypeM     bool // the server's Identity-Type had the M bit, which idpdbg mirrors
	idTypeNoted bool
	bindings    int
	bindingOK   bool
	result      string
	cert        *tls.Certificate // the client certificate for inner EAP-TLS
	outer       *tls.Conn        // the tunnel, which inner EAP-TLS reads and writes itself
	pending     []byte           // a message the inner EAP-TLS read that ended it
}

type teapTLV struct {
	Type      uint16
	Mandatory bool
	Value     []byte
}

func (t teapTLV) name() string {
	if n, ok := teapTLVNames[t.Type]; ok {
		return n
	}
	return fmt.Sprintf("TLV %d", t.Type)
}

func teapEncode(typ uint16, mandatory bool, v []byte) []byte {
	if mandatory {
		typ |= teapMandatory
	}
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
	return append(b, v...)
}

func parseTEAPTLVs(b []byte) ([]teapTLV, error) {
	var out []teapTLV
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errors.New("a truncated TLV")
		}
		t, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if 4+n > len(b) {
			return nil, fmt.Errorf("a TLV of type %d with length %d in %d bytes", t&0x3fff, n, len(b)-4)
		}
		out = append(out, teapTLV{Type: t & 0x3fff, Mandatory: t&teapMandatory != 0, Value: b[4 : 4+n]})
		b = b[4+n:]
	}
	return out, nil
}

// teapPRF is the TLS 1.2 PRF, P_hash(secret, label | seed), with the hash
// of the tunnel's cipher suite (RFC 9930 §6).
func teapPRF(newHash func() hash.Hash, secret []byte, label string, seed []byte, n int) []byte {
	ls := append([]byte(label), seed...)
	var out []byte
	a := ls
	for len(out) < n {
		m := hmac.New(newHash, secret)
		m.Write(a)
		a = m.Sum(nil)
		m = hmac.New(newHash, secret)
		m.Write(a)
		m.Write(ls)
		out = m.Sum(out)
	}
	return out[:n]
}

// teapSuiteHash is the hash of the cipher suite's PRF (TLS 1.2) or HKDF
// (TLS 1.3): SHA-384 for the SHA384 suites, SHA-256 for the others.
func teapSuiteHash(suite uint16) (func() hash.Hash, string) {
	if strings.HasSuffix(tls.CipherSuiteName(suite), "SHA384") {
		return sha512.New384, "SHA-384"
	}
	return sha256.New, "SHA-256"
}

// teapMSCHAPv2IMSK is the IMSK of EAP-FAST-MSCHAPv2 (RFC 9930 §3.6.4,
// RFC 5422 §3.2.3): the MS-CHAPv2 master keys of RFC 3079 with the
// server's send key first, the swap of EAP-MSCHAPv2's MSK.
func teapMSCHAPv2IMSK(pw string, ntResp []byte) []byte {
	hh := md4.New()
	hh.Write(ntPasswordHash(pw))
	h := sha1.New() //nolint:gosec // RFC 3079
	h.Write(hh.Sum(nil))
	h.Write(ntResp)
	h.Write([]byte("This is the MPPE Master Key"))
	master := h.Sum(nil)[:16]
	key := func(magic string) []byte {
		h := sha1.New() //nolint:gosec // RFC 3079
		h.Write(master)
		h.Write(make([]byte, 40))
		h.Write([]byte(magic))
		h.Write(bytes.Repeat([]byte{0xf2}, 40))
		return h.Sum(nil)[:16]
	}
	serverSend := key("On the client side, this is the receive key; on the server side, it is the send key.")
	serverRecv := key("On the client side, this is the send key; on the server side, it is the receive key.")
	return append(serverSend, serverRecv...)
}

// teapStart derives S-IMCK[0] from the tunnel once the handshake is done.
func (r *eapRun) teapStart(st tls.ConnectionState) error {
	seed, err := st.ExportKeyingMaterial("EXPORTER: teap session key seed", nil, 40)
	if err != nil {
		return fmt.Errorf("deriving the TEAP session key seed: %w", err)
	}
	var name string
	r.teap.newHash, name = teapSuiteHash(st.CipherSuite)
	r.teap.simck, r.teap.simckMSK, r.teap.simckEMSK = seed, seed, seed
	r.out["teap_prf_hash"] = name
	return nil
}

// teapCompoundMAC computes a Compound MAC over the Crypto-Binding TLV
// value with both MACs zeroed, the EAP type and the Outer TLVs (RFC 9930
// §6.3). idpdbg sends no Outer TLVs.
func (r *eapRun) teapCompoundMAC(cmk, binding []byte) []byte {
	z := append([]byte(nil), binding...)
	clear(z[36:76])
	buf := teapEncode(teapCryptoBinding, true, z)
	buf = append(buf, eapTypeTEAP)
	buf = append(buf, r.teap.outerServer...)
	m := hmac.New(r.teap.newHash, cmk)
	m.Write(buf)
	return m.Sum(nil)[:20]
}

// teapBinding checks the server's Crypto-Binding TLV and returns this
// side's, or nil and the Error TLV code when the server's does not verify
// (RFC 9930 §4.2.6).
func (r *eapRun) teapBinding(v []byte) ([]byte, uint32) {
	t := r.teap
	t.bindings++
	name := "TEAP Crypto-Binding from the server"
	if t.bindings > 1 {
		name += fmt.Sprintf(" (inner method %d)", t.bindings)
	}
	ref := teapRef + " §4.2.13"
	if len(v) != 76 {
		r.cs.add(name, "fail", fmt.Sprintf("%d bytes instead of 76", len(v)), ref)
		return nil, 2003
	}
	ver, recv, flags, sub, nonce := v[1], v[2], v[3]>>4, v[3]&0x0f, v[4:36]
	var problems []string
	code := uint32(0)
	if ver != 1 {
		problems = append(problems, fmt.Sprintf("Version %d", ver))
	}
	if recv != teapVersion {
		problems = append(problems, fmt.Sprintf("Received-Ver %d although TEAPv%d was negotiated", recv, teapVersion))
	}
	if sub != 0 {
		problems = append(problems, fmt.Sprintf("Sub-Type %d instead of 0 (Binding Request)", sub))
	}
	if flags < 1 || flags > 3 {
		problems = append(problems, fmt.Sprintf("Flags %d", flags))
	}
	if nonce[31]&1 != 0 {
		problems = append(problems, "the nonce's least significant bit is set")
	}
	if len(problems) > 0 {
		code = 2003
	}
	// IMCK[j] of each chain from the inner method that just finished
	// (RFC 9930 §6.2.1): the MSK chain from its MSK, or zeros; the EMSK
	// chain from its EMSK, when it has one.
	imskMSK := make([]byte, 32)
	copy(imskMSK, t.msk)
	imckMSK := teapPRF(t.newHash, t.simckMSK, "Inner Methods Compound Keys", imskMSK, 60)
	var imckEMSK []byte
	if t.emsk != nil {
		imsk := teapPRF(t.newHash, t.emsk, "TEAPbindkey@ietf.org", []byte{0, 0, 64}, 32)
		imckEMSK = teapPRF(t.newHash, t.simckEMSK, "Inner Methods Compound Keys", imsk, 60)
	}
	switch {
	case code != 0:
	case flags&2 == 0 && t.emsk == nil:
		problems = append(problems, "no MSK Compound MAC: the inner method derives no EMSK, so only an MSK Compound MAC can be checked")
		code = 2005
	case flags&2 != 0 && !hmac.Equal(r.teapCompoundMAC(imckMSK[40:], v), v[56:76]):
		problems = append(problems, "the MSK Compound MAC does not verify: the server derived other keys (another inner MSK, another tunnel: a man in the middle), or computes the MAC another way")
		code = 2006
	case flags&1 != 0 && t.emsk == nil:
		problems = append(problems, "an EMSK Compound MAC, although the inner method derives no EMSK")
		code = 2009
	case flags&1 != 0 && !hmac.Equal(r.teapCompoundMAC(imckEMSK[40:], v), v[36:56]):
		problems = append(problems, "the EMSK Compound MAC does not verify: the server derived another inner EMSK or another tunnel (a man in the middle), or computes the MAC another way")
		code = 2008
	}
	if len(problems) > 0 {
		r.cs.add(name, "fail", strings.Join(problems, "; "), ref)
		return nil, code
	}
	macs := map[byte]string{1: "the EMSK Compound MAC verifies", 2: "the MSK Compound MAC verifies", 3: "the MSK and EMSK Compound MACs verify"}[flags]
	imsk := "the inner MSK"
	switch {
	case t.emsk != nil:
		imsk = "the inner EMSK and MSK"
	case t.noKey || t.msk == nil:
		imsk = "zeros"
	}
	r.cs.add(name, "pass", fmt.Sprintf("%s (inner method %d, %s, IMSK from %s)", macs, t.bindings, t.method, imsk), teapRef+" §6.3")
	if t.emsk != nil && flags&1 == 0 {
		r.cs.add("TEAP EMSK Compound MAC", "info", "the inner method exports an EMSK, but the server sent only the MSK Compound MAC; RFC 9930 prefers the EMSK, which binds the inner method to the tunnel more tightly", teapRef+" §6.2.1")
	}
	if (t.noKey || t.msk == nil) && t.emsk == nil {
		if t.keyed {
			r.cs.add("TEAP crypto-binding strength", "info", "the inner method derives no key; its Compound MAC is still bound to the tunnel through the keys of the earlier inner method", teapRef+" §6.2.1")
		} else {
			r.cs.add("TEAP crypto-binding strength", "warn", "the inner method derives no key, so the Compound MAC is computed from an all-zero IMSK: it does not tie the password exchange to this tunnel, and a man in the middle who terminates the tunnel goes unnoticed", teapRef+" §6.2.1")
		}
	}
	// S-IMCK[j]. Like wpa_supplicant and FreeRADIUS, a method without a key
	// keeps S-IMCK[j-1] for the session keys.
	if !t.noKey && t.msk != nil {
		t.simckMSK = imckMSK[:40]
		t.keyed = true
	}
	t.simck = t.simckMSK
	respFlags := byte(2)
	if t.emsk != nil {
		t.simckEMSK, t.simck = imckEMSK[:40], imckEMSK[:40]
		respFlags = 3
	}
	t.msk, t.emsk, t.noKey = nil, nil, false
	t.bindingOK = true

	resp := make([]byte, 76)
	resp[1], resp[2], resp[3] = 1, teapVersion, respFlags<<4|1 // Binding Response
	copy(resp[4:36], nonce)
	resp[35] |= 1
	if respFlags&1 != 0 {
		copy(resp[36:56], r.teapCompoundMAC(imckEMSK[40:], resp))
	}
	copy(resp[56:], r.teapCompoundMAC(imckMSK[40:], resp))
	return resp, 0
}

// teapInner answers one message from the server inside the tunnel.
func (r *eapRun) teapInner(b []byte) ([]byte, error) {
	t := r.teap
	tlvs, err := parseTEAPTLVs(b)
	if err != nil {
		return nil, fmt.Errorf("TLVs in the TEAP tunnel: %w", err)
	}
	var names []string
	var payload, binding []byte
	var bpReq, bindingSeen bool
	var intermediate, result uint16
	var naks []uint16
	for _, tl := range tlvs {
		n := tl.name()
		switch tl.Type {
		case teapAuthorityID:
			n += " " + string(tl.Value)
		case teapIdentityType:
			if len(tl.Value) == 2 {
				t.idType, t.idTypeM = binary.BigEndian.Uint16(tl.Value), tl.Mandatory
				if !tl.Mandatory {
					r.cs.add("TEAP Identity-Type", "info", "the server sent Identity-Type without the M (mandatory) bit, which RFC 9930 sets; idpdbg answers the same way, as some servers (FreeRADIUS 3.2) refuse it with the bit set", teapRef+" §4.2.3")
				}
				n += map[uint16]string{1: " (user)", 2: " (machine)"}[t.idType]
			}
		case teapResult, teapIntermediate:
			if len(tl.Value) < 2 {
				return nil, fmt.Errorf("a %s TLV without a status", n)
			}
			s := binary.BigEndian.Uint16(tl.Value)
			n += map[uint16]string{1: " (success)", 2: " (failure)"}[s]
			if tl.Type == teapResult {
				result = s
			} else {
				intermediate = s
			}
		case teapError:
			if len(tl.Value) == 4 {
				code := binary.BigEndian.Uint32(tl.Value)
				d := fmt.Sprintf("%d", code)
				if s, ok := teapErrors[code]; ok {
					d += " " + s
				}
				n += " " + d
				r.innerFailure = strings.TrimPrefix(r.innerFailure+"; ", "; ") + "TEAP Error " + d
			}
		case teapEAPPayload:
			payload = tl.Value
			if e, err := parseEAP(tl.Value); err == nil {
				n += " (" + e.String() + ")"
			}
		case teapCryptoBinding:
			binding, bindingSeen = tl.Value, true
		case teapBasicPwReq:
			bpReq = true
			if len(tl.Value) > 0 {
				n += fmt.Sprintf(" (prompt %q)", tl.Value)
			}
		default:
			if tl.Mandatory {
				naks = append(naks, tl.Type)
			}
		}
		names = append(names, n)
	}
	r.exchange = append(r.exchange, "   ⇐ inner "+strings.Join(names, ", "))

	var out [][]byte
	sent := func(v []byte, name string) {
		out = append(out, v)
		names = append(names, name)
	}
	names = nil
	idType := func() {
		if t.idType != 0 {
			sent(teapEncode(teapIdentityType, t.idTypeM, binary.BigEndian.AppendUint16(nil, t.idType)), "Identity-Type")
		}
	}
	switch {
	case len(naks) > 0:
		for _, k := range naks {
			v := binary.BigEndian.AppendUint32(nil, 0)
			v = binary.BigEndian.AppendUint16(v, k)
			sent(teapEncode(teapNAK, true, v), fmt.Sprintf("NAK (%s)", teapTLV{Type: k}.name()))
		}
		r.cs.add("TEAP TLVs", "warn", "the server sent mandatory TLVs idpdbg does not support; it answered with NAK TLVs", teapRef+" §4.2.5")

	case bindingSeen || intermediate != 0:
		// The end of an inner method. The Crypto-Binding is checked before
		// any result is believed (RFC 9930 §4.2.13).
		ok := intermediate == 1
		if intermediate != 0 {
			r.innerResult = map[bool]string{true: "success", false: "failure"}[ok]
		}
		var mine []byte
		var code uint32
		if bindingSeen {
			if mine, code = r.teapBinding(binding); mine == nil {
				ok = false
			}
		} else if intermediate == 1 {
			r.cs.add("TEAP Crypto-Binding from the server", "fail", "an Intermediate-Result of success without a Crypto-Binding TLV", teapRef+" §4.2.11")
			ok = false
		}
		status := map[bool]uint16{true: 1, false: 2}[ok]
		if intermediate != 0 {
			sent(teapEncode(teapIntermediate, true, binary.BigEndian.AppendUint16(nil, status)), map[bool]string{true: "Intermediate-Result (success)", false: "Intermediate-Result (failure)"}[ok])
		}
		if ok && mine != nil {
			sent(teapEncode(teapCryptoBinding, true, mine), "Crypto-Binding (response)")
		}
		if code != 0 {
			sent(teapEncode(teapError, true, binary.BigEndian.AppendUint32(nil, code)), fmt.Sprintf("Error (%d, %s)", code, teapErrors[code]))
		}
		if result != 0 {
			r.teapResult(result, ok, sent)
		}
		if !ok && result == 0 {
			sent(teapEncode(teapResult, true, binary.BigEndian.AppendUint16(nil, 2)), "Result (failure)")
		}
		if ok && result == 0 && payload != nil {
			// The next inner method starts in the same message.
			if err := r.teapPayload(payload, sent, idType); err != nil {
				return nil, err
			}
		}

	case result != 0:
		r.teapResult(result, t.bindingOK, sent)

	case bpReq:
		if r.teapPasswordInner() != "password" {
			sent(teapEncode(teapNAK, true, []byte{0, 0, 0, 0, 0, teapBasicPwReq}), "NAK (Basic-Password-Auth-Req)")
			r.cs.add("TEAP inner method", "info", "the server asked for Basic-Password-Auth; inner is "+r.inner+", so idpdbg declined it", teapRef+" §3.6.3")
			break
		}
		t.method, t.noKey = "Basic-Password-Auth", true
		v := append([]byte{byte(len(r.user))}, r.user...)
		v = append(v, byte(len(r.pw)))
		v = append(v, r.pw...)
		idType()
		sent(teapEncode(teapBasicPwResp, true, v), "Basic-Password-Auth-Resp (user name and password)")
		t.methods = append(t.methods, t.method)

	case payload != nil:
		if err := r.teapPayload(payload, sent, idType); err != nil {
			return nil, err
		}

	default:
		return nil, errors.New("a TEAP message without an inner method, result or Crypto-Binding")
	}
	if len(out) == 0 {
		return nil, nil
	}
	r.exchange = append(r.exchange, "   ⇒ inner "+strings.Join(names, ", "))
	return bytes.Join(out, nil), nil
}

// teapPayload answers the inner EAP packet in an EAP-Payload TLV.
func (r *eapRun) teapPayload(payload []byte, sent func([]byte, string), idType func()) error {
	e, err := parseEAP(payload)
	if err != nil {
		return fmt.Errorf("EAP-Payload: %w", err)
	}
	resp, err := r.teapEAP(e)
	if err != nil || resp == nil {
		return err
	}
	if e.Type == eapTypeIdentity {
		idType()
	}
	n := "EAP-Payload"
	if p, err := parseEAP(resp); err == nil {
		n += " (" + p.String() + ")"
	}
	sent(teapEncode(teapEAPPayload, true, resp), n)
	return nil
}

// teapResult answers the server's Result TLV, the protected result
// indication (RFC 9930 §3.6.6).
func (r *eapRun) teapResult(result uint16, ok bool, sent func([]byte, string)) {
	t := r.teap
	switch {
	case result == 1 && ok:
		t.result = "success"
		sent(teapEncode(teapResult, true, []byte{0, 1}), "Result (success)")
	case result == 1:
		t.result = "failure"
		sent(teapEncode(teapResult, true, []byte{0, 2}), "Result (failure)")
		r.cs.add("TEAP result", "fail", "the server reported success, but idpdbg could not verify the Crypto-Binding, so it answered with failure", teapRef+" §3.6.6")
	default:
		t.result = "failure"
		sent(teapEncode(teapResult, true, []byte{0, 2}), "Result (failure)")
	}
}

// teapEAP runs the inner EAP method carried in EAP-Payload TLVs: whole EAP
// packets, header included (RFC 9930 §4.2.10).
func (r *eapRun) teapEAP(e *eapPacket) ([]byte, error) {
	reply := func(t byte, data []byte) []byte {
		p := &eapPacket{Code: eapResponse, ID: e.ID, Type: t, Data: data}
		return p.encode()
	}
	switch {
	case e.Code == eapSuccess || e.Code == eapFailure:
		r.cs.add("TEAP inner EAP result", "warn", "the server ended the inner method with an EAP-"+map[byte]string{eapSuccess: "Success", eapFailure: "Failure"}[e.Code]+"; TEAP servers signal it with an Intermediate-Result TLV instead", teapRef+" §3.6.2")
		return nil, nil
	case e.Code != eapRequest:
		return nil, fmt.Errorf("unexpected inner %s", e)
	case e.Type == eapTypeIdentity:
		return reply(eapTypeIdentity, []byte(r.teapIdentity())), nil
	case e.Type == eapTypeTLS && r.teapInnerTLS():
		resp, err := r.teapTLS(e)
		if err == nil && len(e.Data) > 0 && e.Data[0]&eapFlagStart != 0 {
			r.teap.methods = append(r.teap.methods, "EAP-TLS")
		}
		return resp, err
	case e.Type == eapTypeMSCHAPv2 && r.teapPasswordInner() == "mschapv2":
		if len(e.Data) > 0 && e.Data[0] == 1 { // the Challenge starts the method
			r.teap.methods = append(r.teap.methods, "EAP-MSCHAPv2")
		}
		r.teap.method = "EAP-MSCHAPv2"
		resp, err := r.mschapInner(e, reply)
		if err == nil && len(e.Data) > 0 && e.Data[0] == 3 && r.mschapNT != nil {
			// MS-CHAPv2 Success: the inner method has finished.
			r.teap.msk = teapMSCHAPv2IMSK(r.pw, r.mschapNT)
		}
		return resp, err
	}
	var offer []byte
	var names []string
	if r.teapInnerTLS() {
		offer, names = append(offer, eapTypeTLS), append(names, "EAP-TLS")
	}
	if r.teapPasswordInner() == "mschapv2" {
		offer, names = append(offer, eapTypeMSCHAPv2), append(names, "EAP-MSCHAPv2")
	}
	if len(offer) == 0 {
		r.cs.add("TEAP inner method", "fail", fmt.Sprintf("the server runs inner EAP-%s instead of Basic-Password-Auth; idpdbg answered with a Nak offering no other EAP method (use inner mschapv2)", eapTypeName(e.Type)), teapRef+" §3.6.3")
		return reply(eapTypeNak, []byte{0}), nil
	}
	r.cs.add("TEAP inner method", "info", fmt.Sprintf("the server proposed inner EAP-%s; idpdbg answered with a Nak asking for %s", eapTypeName(e.Type), strings.Join(names, " or ")), eapRef+" §5.3.1")
	return reply(eapTypeNak, offer), nil
}

// teapIdentity is the inner identity: for a machine (Identity-Type 2) with
// a client certificate, the certificate's common name, as Windows sends
// host/ and the machine's name; otherwise the user name.
func (r *eapRun) teapIdentity() string {
	if r.teap.idType == 2 && r.teap.cert != nil && r.teap.cert.Leaf != nil && r.teap.cert.Leaf.Subject.CommonName != "" {
		return r.teap.cert.Leaf.Subject.CommonName
	}
	return r.user
}

// teapFinish derives the TEAP MSK from the last S-IMCK (RFC 9930 §6.4).
func (r *eapRun) teapFinish() {
	t := r.teap
	if t.newHash == nil {
		return
	}
	if t.result != "" {
		r.out["teap_result"] = t.result
	}
	switch {
	case len(t.methods) > 1:
		r.out["inner"] = strings.Join(t.methods, ", then ")
	case t.method != "":
		r.out["inner"] = t.method
	}
	if t.result == "success" {
		r.msk = teapPRF(t.newHash, t.simck, "Session Key Generating Function", nil, 64)
		r.mskRef = teapRef + " §6.4"
	}
}

// teapStartPacket checks the server's TEAP/Start: its version, and the
// Outer TLVs it may carry (an Authority-ID), which the Compound MAC covers.
func (r *eapRun) teapStartPacket(data []byte) error {
	offered := data[0] & 0x07
	r.version = teapVersion
	if offered != teapVersion {
		r.cs.add("TEAP version", "fail", fmt.Sprintf("the server offered TEAP version %d; idpdbg speaks TEAPv1", offered), teapRef+" §3.2")
		return errEAPStopped
	}
	outer, err := teapOuterTLVs(data)
	if err != nil {
		r.cs.add("TEAP start", "fail", err.Error(), teapRef+" §4.1")
		return errEAPStopped
	}
	r.teap.outerServer = outer
	tlvs, err := parseTEAPTLVs(outer)
	if err != nil {
		r.cs.add("TEAP Outer TLVs", "fail", err.Error(), teapRef+" §4.3")
		return errEAPStopped
	}
	for _, t := range tlvs {
		if t.Type == teapAuthorityID {
			r.out["teap_authority_id"] = string(t.Value)
		}
	}
	return nil
}

// teapOuterTLVs splits the server's first TEAP message (RFC 9930 §4.1):
// the flags, an optional message length, the Outer TLV Length, the TLS
// data and the Outer TLVs.
func teapOuterTLVs(data []byte) (outer []byte, err error) {
	if len(data) == 0 || data[0]&teapFlagOuter == 0 {
		return nil, nil
	}
	d := data[1:]
	if data[0]&eapFlagLength != 0 {
		if len(d) < 4 {
			return nil, errors.New("TEAP start: the L flag without a length")
		}
		d = d[4:]
	}
	if len(d) < 4 {
		return nil, errors.New("TEAP start: the O flag without an Outer TLV Length")
	}
	n := int(binary.BigEndian.Uint32(d))
	if n > len(d)-4 {
		return nil, fmt.Errorf("TEAP start: Outer TLV Length %d in %d bytes", n, len(d)-4)
	}
	return d[len(d)-n:], nil
}
