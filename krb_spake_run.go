package main

import (
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"

	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

const spakeRef = "RFC 9588"

// spakeASReq sends one AS-REQ whose pre-authentication data depends on the
// encoded request body (SPAKE keys are bound to it), armored when f is set.
func spakeASReq(c *Ctx, s *krbSetup, f *fastTunnel, inner func(body []byte) (types.PADataSequence, error)) (messages.ASReq, []byte, []byte, error) {
	req, err := messages.NewASReqForTGT(s.realm, s.cfg, s.cname)
	if err != nil {
		return req, nil, nil, err
	}
	body, err := req.ReqBody.Marshal()
	if err != nil {
		return req, nil, nil, err
	}
	var pas types.PADataSequence
	if inner != nil {
		if pas, err = inner(body); err != nil {
			return req, nil, nil, err
		}
	}
	if f != nil {
		fx, err := f.wrap(body, append(append(types.PADataSequence{}, req.PAData...), pas...), body)
		if err != nil {
			return req, nil, nil, err
		}
		req.PAData = types.PADataSequence{fx}
	} else {
		req.PAData = append(req.PAData, pas...)
	}
	b, err := req.Marshal()
	if err != nil {
		return req, nil, nil, err
	}
	reply, err := krbSendAny(c, s, b)
	return req, body, reply, err
}

// spakeError reads a KRB-ERROR reply: its code and method data, from the
// armored response inside FAST.
func spakeError(f *fastTunnel, reply []byte, nonce int, cs *Checks, step string, out M) (int32, types.PADataSequence, error) {
	var ke messages.KRBError
	if err := ke.Unmarshal(reply); err != nil {
		return 0, nil, fmt.Errorf("KRB-ERROR: %w", err)
	}
	if f != nil {
		fr, info := fastError(f, ke, nonce, cs, step)
		out[strings.ReplaceAll(step, " ", "_")+"_error"] = info
		if fr == nil {
			return ke.ErrorCode, nil, nil
		}
		return ke.ErrorCode, fr.PAData, nil
	}
	out[strings.ReplaceAll(step, " ", "_")+"_error"] = describeKRBError(ke)
	var md types.PADataSequence
	if len(ke.EData) > 0 {
		md.Unmarshal(ke.EData)
	}
	return ke.ErrorCode, md, nil
}

func withCookie(md types.PADataSequence, pa types.PAData) types.PADataSequence {
	out := types.PADataSequence{}
	if cookie, ok := findPA(md, paFXCookie); ok {
		out = append(out, cookie)
	}
	return append(out, pa)
}

func runSPAKE(c *Ctx) (M, error) {
	s, err := krbPrepare(c)
	if err != nil {
		return nil, err
	}
	if s.user == "" {
		return nil, errors.New("pass principal")
	}
	var offer []*spakeGroup
	var offerNames []string
	for _, n := range c.List("groups") {
		g := spakeGroupByName(n)
		if g == nil {
			return nil, fmt.Errorf("group %q: use edwards25519, P-256, P-384 or P-521", n)
		}
		offer, offerNames = append(offer, g), append(offerNames, g.name)
	}
	var cs Checks
	out := M{"realm": s.realm, "kdcs": s.kdcs, "client": principalString(s.cname, s.realm)}
	if s.found != nil {
		out["kdc_discovery"] = s.found
	}
	defer func() { out["checks"] = cs }()
	info := M{"offered_groups": offerNames}
	out["spake"] = info

	var f *fastTunnel
	if c.Bool("fast") {
		if f, err = armorTicket(c, s, &cs, out); err != nil || f == nil {
			return out, err
		}
	}

	// First pass: no pre-authentication; the KDC names its methods.
	req, _, reply, err := spakeASReq(c, s, f, nil)
	if err != nil {
		return out, err
	}
	if len(reply) > 0 && reply[0] != 0x7e {
		cs.add("pre-authentication required", "warn", "the KDC issued a ticket without pre-authentication, so SPAKE was never needed (set +requires_preauth on the principal)", "RFC 6113 §2")
		return out, nil
	}
	code, methods, err := spakeError(f, reply, req.ReqBody.Nonce, &cs, "first pass", out)
	if err != nil || (f != nil && methods == nil) {
		return out, err
	}
	if code != errorcode.KDC_ERR_PREAUTH_REQUIRED {
		cs.add("KDC asks for pre-authentication", "fail", errorcode.Lookup(code)+" "+fastHint(code), "RFC 6113 §2")
		return out, nil
	}
	pa, offered := findPA(methods, paSPAKE)
	var names []string
	for _, m := range methods {
		names = append(names, paTypeName(m.PADataType))
	}
	if !cs.ok(offered, "KDC offers SPAKE (PA-SPAKE in the method data)", "methods: "+strings.Join(names, ", "), spakeRef+" §4.1") {
		cs.add("hint", "info", "MIT Kerberos offers SPAKE when spake_preauth_groups is set in the KDC's krb5.conf; Active Directory does not support it", spakeRef)
		return out, nil
	}
	long, err := longTermKey(c, s, methods)
	if !cs.ok(err == nil, "client long-term key", detailOr(err, etypeNameOK(err, long)), "RFC 4120 §3.1.3") {
		return out, nil
	}
	if _, err := krbKeyLen(long.KeyType); err != nil {
		cs.add("initial reply key usable for SPAKE", "fail", err.Error(), spakeRef+" §7")
		return out, nil
	}

	var g *spakeGroup
	var tr *spakeTranscript
	var ch spakeChallenge
	md := methods
	if len(pa.PADataValue) > 0 {
		// The KDC's optimistic challenge (§4.6): use it if the group is ours.
		tag, inner, err := parsePASPAKE(pa.PADataValue)
		if err == nil && tag == 1 {
			_, err = asn1.Unmarshal(inner, &ch)
		}
		if err != nil || tag != 1 {
			cs.add("optimistic challenge", "fail", "the PA-SPAKE in PREAUTH_REQUIRED is neither empty nor a challenge", spakeRef+" §4.6")
			return out, nil
		}
		info["optimistic_challenge_group"] = groupName(ch.Group)
		for _, og := range offer {
			if og.id == ch.Group {
				g = og
			}
		}
		if g != nil {
			info["optimistic"] = true
			cs.add("optimistic challenge", "info", "the KDC sent its challenge right away for "+g.name+", which idpdbg accepts (no support message)", spakeRef+" §4.6")
			tr = newSPAKETranscript(g)
			tr.update(pa.PADataValue)
		} else {
			cs.add("optimistic challenge", "info", "the KDC challenged with "+groupName(ch.Group)+", which is not among the offered groups: idpdbg answers with its support message", spakeRef+" §4.6")
		}
	}

	if g == nil {
		// Second pass: the groups idpdbg supports, most preferred first.
		ids := make([]int32, len(offer))
		for i, og := range offer {
			ids[i] = og.id
		}
		sup, err := spakeChoice(0, spakeSupport{Groups: ids})
		if err != nil {
			return out, err
		}
		req, _, reply, err := spakeASReq(c, s, f, func([]byte) (types.PADataSequence, error) {
			return withCookie(methods, types.PAData{PADataType: paSPAKE, PADataValue: sup}), nil
		})
		if err != nil {
			return out, err
		}
		if len(reply) == 0 || reply[0] != 0x7e {
			cs.add("KDC challenges the client", "fail", "the KDC issued a ticket to a support message", spakeRef+" §4.2")
			return out, nil
		}
		code, md2, err := spakeError(f, reply, req.ReqBody.Nonce, &cs, "support", out)
		if err != nil || (f != nil && md2 == nil) {
			return out, err
		}
		pa2, ok := findPA(md2, paSPAKE)
		if !cs.ok(code == krbMorePreauth && ok, "KDC challenges the client (MORE_PREAUTH_DATA_REQUIRED with a SPAKE challenge)", krbErrorName(code), spakeRef+" §4.2") {
			return out, nil
		}
		tag, inner, err := parsePASPAKE(pa2.PADataValue)
		if err == nil && tag == 1 {
			_, err = asn1.Unmarshal(inner, &ch)
		}
		if !cs.ok(err == nil && tag == 1, "challenge is a well-formed SPAKEChallenge", detailOr(err, ""), spakeRef+" §4.2") {
			return out, nil
		}
		for _, og := range offer {
			if og.id == ch.Group {
				g = og
			}
		}
		if !cs.ok(g != nil, "KDC chose one of the offered groups", groupName(ch.Group), spakeRef+" §4.2") {
			return out, nil
		}
		tr = newSPAKETranscript(g)
		tr.update(sup, pa2.PADataValue)
		md = md2
	}
	info["group"] = g.name

	var factors []string
	none := false
	for _, fc := range ch.Factors {
		factors = append(factors, map[int32]string{spakeSFNone: "SF-NONE"}[fc.Type])
		if fc.Type == spakeSFNone {
			none = true
			cs.ok(len(fc.Data) == 0, "SF-NONE carries no data", "", spakeRef+" §8")
		} else {
			factors[len(factors)-1] = fmt.Sprintf("type %d", fc.Type)
		}
	}
	info["factors"] = factors
	if !cs.ok(none, "challenge offers SF-NONE (password only)", strings.Join(factors, ", "), spakeRef+" §8") {
		cs.add("second factor", "info", "the KDC requires a second factor idpdbg does not provide", spakeRef+" §8")
		return out, nil
	}
	T, err := g.decode(ch.Pubkey)
	if !cs.ok(err == nil && !g.isIdentity(T), "KDC public key T is a valid group element", detailOr(err, fmt.Sprintf("%d bytes", len(ch.Pubkey))), spakeRef+" §5") {
		return out, nil
	}
	if g.ec == nil && g.isIdentity(g.mult(T, edL)) == false {
		cs.add("KDC public key T is in the prime-order subgroup", "info", "it has a small-order component; the cofactor in y removes it", spakeRef+" §10.1")
	}

	// Third pass: the client's public key and the factor, encrypted in K'[1].
	prf, w, err := spakeW(g, long)
	if err != nil {
		return out, err
	}
	y, err := spakeSecret(g)
	if err != nil {
		return out, err
	}
	S, err := spakePublic(g, y, w, g.n)
	if err != nil {
		return out, err
	}
	K, err := spakeShared(g, y, w, T, g.m)
	if err != nil {
		return out, err
	}
	sBytes, kBytes := g.encode(S), g.encode(K)
	tr.update(sBytes)
	var body3 []byte
	req3, _, reply, err := spakeASReq(c, s, f, func(body []byte) (types.PADataSequence, error) {
		body3 = body
		k1, err := spakeKey(g, long, prf, kBytes, tr.sum, body, 1)
		if err != nil {
			return nil, err
		}
		fb, _ := asn1.Marshal(spakeFactor{Type: spakeSFNone})
		ed, err := crypto.GetEncryptedData(fb, k1, usageSPAKE, 0)
		if err != nil {
			return nil, err
		}
		resp, err := spakeChoice(2, spakeResponse{Pubkey: sBytes, Factor: ed})
		if err != nil {
			return nil, err
		}
		return withCookie(md, types.PAData{PADataType: paSPAKE, PADataValue: resp}), nil
	})
	if err != nil {
		return out, err
	}
	if len(reply) > 0 && reply[0] == 0x7e {
		code, md3, err := spakeError(f, reply, req3.ReqBody.Nonce, &cs, "response", out)
		if err != nil {
			return out, err
		}
		detail := krbErrorName(code)
		if _, more := findPA(md3, paSPAKE); code == krbMorePreauth && more {
			detail = "the KDC asks for further second-factor rounds (encdata), which idpdbg does not continue"
		}
		cs.add("SPAKE response accepted (TGT issued)", "fail", detail, spakeRef+" §4.3")
		return out, nil
	}
	var rep messages.ASRep
	if err := rep.Unmarshal(reply); err != nil {
		return out, fmt.Errorf("AS-REP: %w", err)
	}
	cs.add("SPAKE response accepted (TGT issued)", "pass", "krbtgt/"+s.realm, spakeRef+" §4.3")
	replyKey, err := spakeKey(g, long, prf, kBytes, tr.sum, body3, 0)
	if err != nil {
		return out, err
	}
	if f != nil {
		fr, err := f.unwrap(rep.PAData)
		if fr == nil {
			cs.add("AS-REP carries PA-FX-FAST", "fail", detailOr(err, "the reply is not armored"), "RFC 6113 §5.4.3")
			return out, nil
		}
		cs.add("AS-REP carries PA-FX-FAST", "pass", "KrbFastResponse decrypts with the armor key", "RFC 6113 §5.4.3")
		cs.ok(fr.Nonce == int64(req3.ReqBody.Nonce), "FAST response nonce matches the request", "", "RFC 6113 §5.4.3")
		if fin := verifyFinished(f, fr, reply, &cs, "AS-REP"); fin != nil {
			out["finished"] = fin
		}
		if fr.StrengthenKey.KeyType != 0 {
			if replyKey, err = krbCF2(fr.StrengthenKey, replyKey, "strengthenkey", "replykey"); err != nil {
				return out, err
			}
			cs.add("FAST strengthen-key applied", "info", etypeName(fr.StrengthenKey.KeyType), "RFC 6113 §5.4.3")
		}
	}
	b, err := crypto.DecryptEncPart(rep.EncPart, replyKey, keyusage.AS_REP_ENCPART)
	if err == nil {
		err = rep.DecryptedEncPart.Unmarshal(b)
	}
	if !cs.ok(err == nil, "AS-REP decrypts with the SPAKE reply key K'[0] (reply key strengthened)", detailOr(err, ""), spakeRef+" §4.5") {
		if _, lerr := crypto.DecryptEncPart(rep.EncPart, long, keyusage.AS_REP_ENCPART); lerr == nil {
			cs.add("reply key", "fail", "the AS-REP is encrypted in the password's key: the KDC did not strengthen it", spakeRef+" §4.5")
		}
		return out, nil
	}
	d := rep.DecryptedEncPart
	cs.ok(d.Nonce == req3.ReqBody.Nonce, "AS-REP nonce matches the request", "", "RFC 4120 §3.1.5")
	out["ticket"] = describeTicket(rep.Ticket)
	out["tgt"] = M{"flags": flagList(d.Flags), "session_key_type": etypeName(d.Key.KeyType), "auth_time": krbTime(d.AuthTime),
		"end_time": krbTime(d.EndTime), "server": d.SName.PrincipalNameString() + "@" + d.SRealm}
	etypeCheck(&cs, "TGT session key", d.Key.KeyType)
	if f == nil {
		cs.add("FAST", "info", "SPAKE alone keeps the password safe from offline attack, but the messages travel in the clear; pass fast to armor them", spakeRef+" §1")
	}
	return out, nil
}

// krbErrorName names a Kerberos error code, including those gokrb5 lacks.
func krbErrorName(code int32) string {
	if code == krbMorePreauth {
		return "KDC_ERR_MORE_PREAUTH_DATA_REQUIRED"
	}
	return strings.TrimSpace(errorcode.Lookup(code) + " " + fastHint(code))
}

func groupName(id int32) string {
	if g := spakeGroupByID(id); g != nil {
		return g.name
	}
	return fmt.Sprintf("group %d", id)
}

// fastArmorParams are the FAST armor options krb.fast and krb.spake share.
var fastArmorParams = []Param{
	{Name: "armor_principal", Type: "string", Desc: "Principal whose TGT armors the request, usually a machine account (host/client.example.com, or CLIENT$ on Active Directory); in another realm (user@OTHER.REALM) its TGT is exchanged for a cross-realm TGT; default: the client itself"},
	{Name: "armor_keytab", Type: "string", Path: true, Desc: "Keytab of armor_principal (a path, or base64)"},
	{Name: "armor_password", Type: "string", Secret: true, Desc: "Password of armor_principal"},
	{Name: "armor_kdc", Type: "list", Desc: "KDC host[:port] list of armor_principal's realm when it is another realm; default: kdc"},
	{Name: "armor_anonymous", Type: "bool", Desc: "Armor with a TGT from anonymous PKINIT (RFC 8062) instead: no machine account needed, and the KDC is authenticated by its certificate (pass its CA as ca_cert)"},
}

func init() {
	register(&Op{
		Name: "krb.spake",
		Summary: "Get a TGT with SPAKE pre-authentication (RFC 9588), the password-authenticated key exchange MIT Kerberos offers: checks the KDC offers it, negotiates a group (edwards25519, P-256, P-384, P-521; the KDC's optimistic challenge is accepted), " +
			"validates the KDC's public key, proves the password without exposing anything to offline guessing, and verifies the reply key was strengthened. With fast it runs inside FAST armor (same armor options as krb.fast). Returns ticket descriptions only, never usable tickets or keys.",
		Params: joinParams(krbParams, []Param{
			{Name: "groups", Type: "list", Default: "edwards25519,P-256,P-384,P-521", Desc: "Groups to offer, most preferred first"},
			{Name: "fast", Type: "bool", Desc: "Run SPAKE inside FAST armor"},
		}, fastArmorParams),
		Run: runSPAKE,
	})
}
