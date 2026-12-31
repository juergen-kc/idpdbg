package main

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// CRLs (RFC 5280 §5, §6.3): download the CRLs a certificate names, or
// check a supplied one, and say whether the certificate is on it.

var (
	oidIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidDeltaCRLIndicator        = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidFreshestCRL              = asn1.ObjectIdentifier{2, 5, 29, 46}
	oidCertificateIssuer        = asn1.ObjectIdentifier{2, 5, 29, 29}
	oidCRLDistributionPoints    = asn1.ObjectIdentifier{2, 5, 29, 31}
)

// directoryNames returns the DER of every directoryName in GeneralNames
// (the content of a SEQUENCE OF GeneralName).
func directoryNames(b []byte) [][]byte {
	var out [][]byte
	for len(b) > 0 {
		var gn asn1.RawValue
		rest, err := asn1.Unmarshal(b, &gn)
		if err != nil {
			break
		}
		if gn.Class == asn1.ClassContextSpecific && gn.Tag == 4 {
			out = append(out, gn.Bytes)
		}
		b = rest
	}
	return out
}

// crlIssuersOf returns, for each of the certificate's CRL distribution
// points that names a cRLIssuer, the CRL issuers' names (DER) and the
// point's URIs: the CAs that may sign an indirect CRL for it.
func crlIssuersOf(cert *x509.Certificate) (names [][]byte, uris [][]string) {
	for _, e := range cert.Extensions {
		if !e.Id.Equal(oidCRLDistributionPoints) {
			continue
		}
		type dpName struct {
			FullName []asn1.RawValue `asn1:"optional,tag:0"`
		}
		type distPoint struct {
			DistributionPoint dpName         `asn1:"optional,tag:0"`
			Reasons           asn1.BitString `asn1:"optional,tag:1"`
			CRLIssuer         asn1.RawValue  `asn1:"optional,tag:2"`
		}
		var dps []distPoint
		if _, err := asn1.Unmarshal(e.Value, &dps); err != nil {
			return nil, nil
		}
		for _, dp := range dps {
			var u []string
			for _, n := range dp.DistributionPoint.FullName {
				if n.Class == asn1.ClassContextSpecific && n.Tag == 6 {
					u = append(u, string(n.Bytes))
				}
			}
			for _, dn := range directoryNames(dp.CRLIssuer.Bytes) {
				names, uris = append(names, dn), append(uris, u)
			}
		}
	}
	return names, uris
}

// crlAncestors returns issuer and the CAs above it, each found among
// candidates by name and verified signature, up to a self-signed root.
func crlAncestors(issuer *x509.Certificate, candidates []*x509.Certificate) []*x509.Certificate {
	out := []*x509.Certificate{issuer}
	for cur := issuer; len(out) < 8 && !bytes.Equal(cur.RawIssuer, cur.RawSubject); {
		var next *x509.Certificate
		for _, c := range candidates {
			if c != cur && c.IsCA && bytes.Equal(c.RawSubject, cur.RawIssuer) && certSignedBy(cur, c) == nil {
				next = c
				break
			}
		}
		if next == nil {
			break
		}
		out, cur = append(out, next), next
	}
	return out
}

// crlEntriesFor returns the entries of a CRL that revoke cert: same serial,
// and, on an indirect CRL, issued by cert's issuer. An entry's
// certificateIssuer extension names the issuer for it and every entry after
// it; before the first one, the issuer is the CRL's (RFC 5280 §5.3.3).
func crlEntriesFor(l *x509.RevocationList, cert *x509.Certificate) (match []x509.RevocationListEntry, namesIssuers bool) {
	current := l.RawIssuer
	for _, r := range l.RevokedCertificateEntries {
		for _, e := range r.Extensions {
			if e.Id.Equal(oidCertificateIssuer) {
				var seq asn1.RawValue
				if _, err := asn1.Unmarshal(e.Value, &seq); err == nil {
					if dns := directoryNames(seq.Bytes); len(dns) > 0 {
						current, namesIssuers = dns[0], true
					}
				}
			}
		}
		if r.SerialNumber.Cmp(cert.SerialNumber) == 0 && bytes.Equal(current, cert.RawIssuer) {
			match = append(match, r)
		}
	}
	return match, namesIssuers
}

// issuingDistPoint is the decoded IDP extension: it scopes a CRL (a shard
// of a partitioned CRL, or one for only CA or only end-entity certificates).
type issuingDistPoint struct {
	URIs                       []string
	HasDP                      bool // names a distribution point: the CRL is one shard
	OnlyUser, OnlyCA, OnlyAttr bool
	SomeReasons, Indirect      bool
}

func parseIDP(der []byte) (*issuingDistPoint, error) {
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &seq); err != nil || len(rest) > 0 || seq.Tag != asn1.TagSequence {
		return nil, errors.New("issuingDistributionPoint is not a SEQUENCE")
	}
	idp := &issuingDistPoint{}
	for b := seq.Bytes; len(b) > 0; {
		var f asn1.RawValue
		var err error
		if b, err = asn1.Unmarshal(b, &f); err != nil {
			return nil, err
		}
		if f.Class != asn1.ClassContextSpecific {
			return nil, errors.New("unexpected field in issuingDistributionPoint")
		}
		isTrue := len(f.Bytes) == 1 && f.Bytes[0] != 0
		switch f.Tag {
		case 0: // distributionPoint: [0] EXPLICIT DistributionPointName
			idp.HasDP = true
			var name asn1.RawValue
			if _, err := asn1.Unmarshal(f.Bytes, &name); err != nil {
				return nil, err
			}
			if name.Tag != 0 { // nameRelativeToCRLIssuer: no URIs to compare
				continue
			}
			for g := name.Bytes; len(g) > 0; {
				var gn asn1.RawValue
				if g, err = asn1.Unmarshal(g, &gn); err != nil {
					return nil, err
				}
				if gn.Class == asn1.ClassContextSpecific && gn.Tag == 6 { // uniformResourceIdentifier
					idp.URIs = append(idp.URIs, string(gn.Bytes))
				}
			}
		case 1:
			idp.OnlyUser = isTrue
		case 2:
			idp.OnlyCA = isTrue
		case 3:
			idp.SomeReasons = true
		case 4:
			idp.Indirect = isTrue
		case 5:
			idp.OnlyAttr = isTrue
		}
	}
	return idp, nil
}

func parseCRLBytes(b []byte) (*x509.RevocationList, error) {
	if blk, _ := pem.Decode(b); blk != nil {
		b = blk.Bytes
	} else if !bytes.HasPrefix(b, []byte{0x30}) { // base64 DER pasted as text
		if d, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(b)), "")); err == nil {
			b = d
		}
	}
	return x509.ParseRevocationList(b)
}

// checkCRL validates one CRL for cert and reports whether cert is on it.
// fetchedFrom is the URL it came from ("" for a supplied CRL).
//
// An indirect CRL (issuingDistributionPoint indirectCRL) may be signed by
// another CA than cert's issuer, when cert's distribution point names it as
// cRLIssuer; crlIssuers are candidates for that CA's certificate. The
// certificate that signed the CRL is returned, for its delta CRL.
func checkCRL(cs *Checks, prefix string, l *x509.RevocationList, cert, issuer *x509.Certificate, fetchedFrom string, crlIssuers []*x509.Certificate) (M, *x509.Certificate) {
	out := M{"issuer": l.Issuer.String(), "this_update": l.ThisUpdate.UTC().Format(time.RFC3339), "entries": len(l.RevokedCertificateEntries)}
	if fetchedFrom != "" {
		out["url"] = fetchedFrom
	}
	if l.Number != nil {
		out["crl_number"] = l.Number.String()
	}

	var idp *issuingDistPoint
	for _, e := range l.Extensions {
		if e.Id.Equal(oidIssuingDistributionPoint) {
			idp, _ = parseIDP(e.Value)
		}
	}
	indirect := idp != nil && idp.Indirect

	// Who issued it, and is the signature good.
	signer, authoritative := issuer, true
	if bytes.Equal(l.RawIssuer, cert.RawIssuer) {
		cs.add(prefix+"CRL issuer is the certificate's issuer", "pass", l.Issuer.String(), "RFC 5280 §6.3.3(b)(1)")
	} else if !indirect {
		cs.add(prefix+"CRL issuer is the certificate's issuer", "fail", l.Issuer.String()+" (and the CRL is not indirect)", "RFC 5280 §6.3.3(b)(1)")
		authoritative = false
	} else {
		out["indirect_crl_issuer"] = l.Issuer.String()
		names, uris := crlIssuersOf(cert)
		named := false
		for i, n := range names {
			if bytes.Equal(n, l.RawIssuer) && (fetchedFrom == "" || len(uris[i]) == 0 || contains(uris[i], fetchedFrom)) {
				named = true
			}
		}
		authoritative = cs.ok(named, prefix+"certificate names this CRL's issuer (cRLIssuer in its distribution point)", l.Issuer.String()+" issues an indirect CRL for "+cert.Issuer.String(), "RFC 5280 §6.3.3(b)(1)")
		signer = nil
		for _, ci := range crlIssuers {
			if bytes.Equal(ci.RawSubject, l.RawIssuer) && crlSignedBy(l, ci) == nil {
				signer = ci
			}
		}
		if signer == nil {
			cs.add(prefix+"CRL signature", "fail", "no certificate for the indirect CRL's issuer "+l.Issuer.String()+" verifies it: pass crl_issuer (or add it to the chain)", "RFC 5280 §6.3.3(f)")
			out["cert_status"] = "undetermined"
			return out, nil
		}
		// The CRL issuer's certificate must chain to the certificate's trust
		// anchor: it must be issued by the certificate's issuer or one of
		// that issuer's own issuers, found by signature through the chain.
		// Any other certificate (one a CRL server or the chain slipped in,
		// self-signed with the right name) cannot vouch for the CRL.
		var by *x509.Certificate
		for _, a := range crlAncestors(issuer, crlIssuers) {
			if a != signer && bytes.Equal(signer.RawIssuer, a.RawSubject) && certSignedBy(signer, a) == nil {
				by = a
			}
		}
		if !cs.ok(by != nil, prefix+"CRL issuer's certificate is issued within the certificate's PKI", map[bool]string{true: "issued by " + signer.Issuer.String(), false: signer.Subject.String() + " is not issued by the certificate's issuer or any CA above it in the chain"}[by != nil], "RFC 5280 §6.3.3(f)") {
			authoritative = false
		}
	}
	if err := crlSignedBy(l, signer); err != nil {
		cs.add(prefix+"CRL signature", "fail", err.Error(), "RFC 5280 §6.3.3(f)")
		return out, signer
	}
	cs.add(prefix+"CRL signature", "pass", "signed by "+signer.Subject.String(), "RFC 5280 §6.3.3(f)")
	if signer.KeyUsage != 0 && signer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		cs.add(prefix+"CRL issuer may sign CRLs (cRLSign)", "fail", "the issuer's keyUsage lacks cRLSign", "RFC 5280 §4.2.1.3")
	}
	if len(l.AuthorityKeyId) > 0 && len(signer.SubjectKeyId) > 0 && !bytes.Equal(l.AuthorityKeyId, signer.SubjectKeyId) {
		cs.add(prefix+"CRL authorityKeyIdentifier matches the issuer", "warn", "the CRL names a different key; a rekeyed CA?", "RFC 5280 §5.2.1")
	}

	// Freshness: a CRL that is not current cannot vouch that a certificate
	// is unrevoked.
	now := time.Now()
	scopeOK := authoritative && cs.ok(!l.ThisUpdate.After(now.Add(ocspSkew)), prefix+"CRL thisUpdate not in the future", "this update "+relTime(l.ThisUpdate), "RFC 5280 §5.1.2.4")
	if l.NextUpdate.IsZero() {
		cs.add(prefix+"CRL nextUpdate", "fail", "absent; CAs must include it", "RFC 5280 §5.1.2.5")
		scopeOK = false
	} else {
		out["next_update"] = l.NextUpdate.UTC().Format(time.RFC3339)
		if !cs.ok(now.Before(l.NextUpdate.Add(ocspSkew)), prefix+"CRL fresh (before nextUpdate)", "next update "+relTime(l.NextUpdate), "RFC 5280 §6.3.3(a)") {
			scopeOK = false
		}
	}

	// Scope: a delta CRL is incomplete on its own; an IDP narrows what the
	// CRL covers and, for a fetched shard, must name where it came from.
	for _, e := range l.Extensions {
		switch {
		case e.Id.Equal(oidDeltaCRLIndicator):
			cs.add(prefix+"complete CRL", "fail", "this is a delta CRL; it only lists changes since a base CRL", "RFC 5280 §5.2.4")
			scopeOK = false
		case e.Id.Equal(oidFreshestCRL):
			cs.add(prefix+"delta CRLs", "info", "the CA also publishes delta CRLs (freshestCRL)", "RFC 5280 §5.2.6")
		case e.Id.Equal(oidIssuingDistributionPoint):
			idp, err := parseIDP(e.Value)
			if err != nil {
				cs.add(prefix+"CRL issuingDistributionPoint", "fail", err.Error(), "RFC 5280 §5.2.5")
				scopeOK = false
				continue
			}
			out["distribution_point"] = idp.URIs
			isCA := cert.BasicConstraintsValid && cert.IsCA
			if idp.OnlyCA && !isCA || idp.OnlyUser && isCA || idp.OnlyAttr {
				cs.add(prefix+"CRL scope covers this certificate", "fail", "the CRL's issuingDistributionPoint limits it to other kinds of certificate", "RFC 5280 §6.3.3(b)(2)")
				scopeOK = false
			}
			if idp.Indirect {
				cs.add(prefix+"indirect CRL", "info", "it lists certificates of several CAs: entries are matched by the issuer they name (certificateIssuer)", "RFC 5280 §5.2.5, §5.3.3")
			}
			// A CRL for only some reasons can show a revocation, but not
			// that the certificate is unrevoked: the other reasons are on
			// another CRL.
			if idp.SomeReasons {
				cs.add(prefix+"CRL scope covers this certificate", "warn", "covers only some revocation reasons (onlySomeReasons): it can show a revocation, not that the certificate is unrevoked", "RFC 5280 §6.3.3(d)")
				scopeOK = false
			}
			// A shard of a partitioned CRL vouches only for certificates
			// that name its distribution point: the one it was fetched
			// from, or for a supplied CRL one of the certificate's own.
			if idp.HasDP {
				match := false
				if fetchedFrom != "" {
					match = contains(idp.URIs, fetchedFrom)
				} else {
					for _, u := range cert.CRLDistributionPoints {
						match = match || contains(idp.URIs, u)
					}
				}
				if !match {
					detail := "the CRL is the shard " + strings.Join(idp.URIs, ", ") + ", which the certificate does not name"
					if len(idp.URIs) == 0 {
						detail = "the CRL names its distribution point relative to its issuer, which cannot be matched with the certificate's"
					} else if fetchedFrom != "" {
						detail = fmt.Sprintf("fetched from %s, but the CRL says it is %s", fetchedFrom, strings.Join(idp.URIs, ", "))
					}
					cs.add(prefix+"CRL distribution point matches", "fail", detail, "RFC 5280 §6.3.3(b)(2)(i)")
					scopeOK = false
				}
			}
		}
	}

	// RFC 5280 §5.2: a CRL with a critical extension the verifier cannot
	// process must not decide any certificate's status.
	for _, e := range l.Extensions {
		if e.Critical && !crlExtensionKnown(e.Id) {
			cs.add(prefix+"CRL extensions understood", "fail", "unrecognized critical extension "+e.Id.String()+": the CRL cannot be used", "RFC 5280 §5.2")
			out["cert_status"] = "undetermined"
			return out, signer
		}
	}

	// The answer. Whether this CRL could vouch for the certificate also
	// decides whether a delta CRL may release a hold on it.
	out[baseVouchesKey] = scopeOK
	entries, namesIssuers := crlEntriesFor(l, cert)
	if namesIssuers && !indirect {
		cs.add(prefix+"certificateIssuer entries", "fail", "entries name other certificate issuers, but the CRL is not marked indirect", "RFC 5280 §5.3.3")
	}
	for _, r := range entries {
		reason := revocationReasons[r.ReasonCode]
		out["cert_status"] = "revoked"
		out["revoked_at"] = r.RevocationTime.UTC().Format(time.RFC3339)
		out["revocation_reason"] = reason
		detail := fmt.Sprintf("revoked %s (%s)", relTime(r.RevocationTime), reason)
		if r.ReasonCode == 6 {
			detail = fmt.Sprintf("on hold since %s (certificateHold): treat as revoked until released", relTime(r.RevocationTime))
		}
		cs.add(prefix+"certificate status", "fail", detail, "RFC 5280 §5.3.1")
		return out, signer
	}
	if scopeOK {
		out["cert_status"] = "good"
		cs.add(prefix+"certificate status", "pass", fmt.Sprintf("serial %X is not on the CRL", cert.SerialNumber), "RFC 5280 §6.3.3(i)")
	} else {
		out["cert_status"] = "undetermined"
		cs.add(prefix+"certificate status", "warn", "not listed, but this CRL cannot vouch for the certificate (see above)", "RFC 5280 §6.3.3")
	}
	return out, signer
}

// fetchCRLs downloads and checks the certificate's CRLs from http(s) and
// ldap(s) distribution points (at most two, public addresses only unless
// allowPrivate), with the delta CRL where the CA publishes one.
func fetchCRLs(c *Ctx, cs *Checks, prefix string, cert, issuer *x509.Certificate, allowPrivate bool, crlIssuers []*x509.Certificate) []M {
	var urls []string
	for _, u := range cert.CRLDistributionPoints {
		switch scheme, _, _ := strings.Cut(strings.ToLower(u), "://"); scheme {
		case "http", "https", "ldap", "ldaps":
			urls = append(urls, u)
		default:
			cs.add(prefix+"CRL distribution point", "info", "skipped "+u+" (only http, https, ldap and ldaps are fetched)", "RFC 5280 §4.2.1.13")
		}
	}
	if len(urls) == 0 {
		cs.add(prefix+"CRL distribution point named", "info", "the certificate names no CRL location; check OCSP instead", "RFC 5280 §4.2.1.13")
		return nil
	}
	if len(urls) > 2 {
		urls = urls[:2]
	}
	var out []M
	for _, u := range urls {
		b, where, err := fetchCRLBytes(c, u, allowPrivate)
		if err != nil {
			cs.add(prefix+"CRL download", "fail", err.Error(), "RFC 5280 §4.2.1.13")
			continue
		}
		cs.add(prefix+"CRL download", "pass", where, "RFC 5280 §4.2.1.13")
		l, err := parseCRLBytes(b)
		if err != nil {
			cs.add(prefix+"CRL parses", "fail", err.Error(), "RFC 5280 §5.1")
			continue
		}
		out = append(out, checkCRLWithDelta(c, cs, prefix, l, cert, issuer, u, allowPrivate, crlIssuers))
		// One complete, valid CRL that covers the certificate answers it.
		if r := out[len(out)-1]["cert_status"]; r == "good" || r == "revoked" {
			break
		}
	}
	return out
}

func runCRL(c *Ctx) (M, error) {
	o, err := parsePKI(c.Str("cert"))
	if err != nil {
		return nil, err
	}
	if len(o.Certs) == 0 {
		return nil, errors.New("cert: no certificate found")
	}
	cert := o.Certs[0]
	candidates := o.Certs[1:]
	if s := c.Str("issuer"); s != "" {
		io, err := parsePKI(s)
		if err != nil {
			return nil, fmt.Errorf("issuer: %w", err)
		}
		candidates = append(io.Certs, candidates...)
	}
	allowPrivate := c.Bool("allow_private_urls")
	var cs Checks
	out := M{"certificate": certSummary(cert)}
	issuer, err := issuerFor(c, &cs, cert, candidates, true, allowPrivate)
	if err != nil {
		return nil, err
	}
	out["issuer"] = certSummary(issuer)
	// Candidates for the issuer of an indirect CRL: crl_issuer, then the chain.
	var crlIssuers []*x509.Certificate
	if s := c.Str("crl_issuer"); s != "" {
		co, err := parsePKI(s)
		if err != nil || len(co.Certs) == 0 {
			return nil, fmt.Errorf("crl_issuer: no certificate (%v)", err)
		}
		crlIssuers = append(crlIssuers, co.Certs...)
	}
	crlIssuers = append(append(crlIssuers, o.Certs[1:]...), issuer)
	var crls []M
	if s := c.Str("crl"); s != "" {
		l, err := parseCRLBytes([]byte(s))
		if err != nil {
			return nil, fmt.Errorf("crl: %w", err)
		}
		crls = []M{checkCRLWithDelta(c, &cs, "", l, cert, issuer, "", allowPrivate, crlIssuers)}
		out["source"] = "supplied CRL"
	} else {
		crls = fetchCRLs(c, &cs, "", cert, issuer, allowPrivate, crlIssuers)
		out["source"] = "downloaded"
	}
	out["crls"] = crls
	out["cert_status"] = "undetermined"
	for _, r := range crls {
		if s := r["cert_status"]; s == "good" || s == "revoked" {
			out["cert_status"] = s
		}
	}
	out["checks"] = cs
	return out, nil
}

func init() {
	register(&Op{
		Name: "pki.crl",
		Summary: "Check a certificate's revocation status against its CRL (RFC 5280): finds the issuer, downloads the CRL from the certificate's distribution points over http(s) or from a directory over ldap(s) (Active Directory Certificate Services' ldap:/// locations included), or takes a supplied one, and checks the CRL's issuer and signature, freshness, scope (issuingDistributionPoint shards: only CA or end-entity certificates, some reasons, the URL it was fetched from), then whether the serial is listed, with time and reason. Indirect CRLs, which a separate CRL issuer signs for several CAs, are checked against the cRLIssuer the certificate names, and their entries matched by the issuer each names (certificateIssuer). " +
			"Where the CA publishes delta CRLs (freshestCRL), fetches the delta, checks that it belongs to the base CRL, and merges it: newer revocations, and certificates released from hold. " +
			"For CAs that publish no OCSP (Let's Encrypt, Google Trust Services).",
		Params: []Param{
			{Name: "cert", Type: "string", Path: true, Required: true, File: true, Desc: "Certificate (PEM or base64 DER); a PEM chain may follow it"},
			{Name: "issuer", Type: "string", Path: true, File: true, Desc: "Issuer certificate, if not in the chain or fetchable"},
			{Name: "crl", Type: "string", Path: true, File: true, Desc: "A CRL (PEM or base64 DER) to check instead of downloading"},
			{Name: "crl_issuer", Type: "string", Path: true, File: true, Desc: "Certificate of the CA that signs an indirect CRL (the cRLIssuer the certificate's distribution point names), if not in the chain"},
			{Name: "delta_crl", Type: "string", Path: true, File: true, Desc: "A delta CRL (PEM or base64 DER) to apply instead of downloading the one the CRL or certificate names (freshestCRL)"},
			{Name: "ldap_url", Type: "string", Desc: "Directory for ldap:/// CRL locations that name no host, as Active Directory Certificate Services writes them, e.g. ldaps://dc1.corp.example; default: the domain in the entry's DN"},
			{Name: "starttls", Type: "bool", Desc: "Upgrade ldap:// connections for CRLs with StartTLS"},
			{Name: "bind_dn", Type: "string", Desc: "DN to bind as to read CRLs from the directory in ldap_url (needs ldaps:// or starttls); other directories, which the certificate chose, are read anonymously"},
			{Name: "ldap_password", Type: "string", Secret: true, Desc: "Bind password (prefer env IDPDBG_LDAP_PASSWORD or a profile)"},
		},
		Run: runCRL,
	})
}

// crlCurrent reports whether l is current at now, as checkCRL judges it.
func crlCurrent(l *x509.RevocationList, now time.Time) bool {
	return !l.ThisUpdate.After(now.Add(ocspSkew)) && !l.NextUpdate.IsZero() && now.Before(l.NextUpdate.Add(ocspSkew))
}

// crlIncomplete says why l alone cannot show that a serial is unrevoked
// when the certificate itself is not at hand: a delta CRL, an
// issuingDistributionPoint that narrows (or, indirect, widens) its scope,
// or a critical extension checkCRL does not process. "" if none applies.
func crlIncomplete(l *x509.RevocationList) string {
	for _, e := range l.Extensions {
		if e.Critical && !crlExtensionKnown(e.Id) {
			return "unrecognized critical extension " + e.Id.String()
		}
	}
	for _, e := range l.Extensions {
		switch {
		case e.Id.Equal(oidDeltaCRLIndicator):
			return "it is a delta CRL, which only lists changes since a base CRL"
		case e.Id.Equal(oidIssuingDistributionPoint):
			idp, err := parseIDP(e.Value)
			switch {
			case err != nil:
				return "its issuingDistributionPoint does not parse: " + err.Error()
			case idp.OnlyUser || idp.OnlyCA || idp.OnlyAttr:
				return "its issuingDistributionPoint limits it to some kinds of certificate"
			case idp.SomeReasons:
				return "it covers only some revocation reasons (onlySomeReasons)"
			case idp.HasDP:
				return "it is one shard of a partitioned CRL (issuingDistributionPoint " + strings.Join(idp.URIs, ", ") + "); pass the certificate to pki.crl"
			case idp.Indirect:
				return "it is an indirect CRL, whose entries are matched by the issuer they name"
			}
		}
	}
	return ""
}

// crlExtensionKnown lists the CRL extensions checkCRL processes or that
// carry no status semantics it could get wrong.
func crlExtensionKnown(id asn1.ObjectIdentifier) bool {
	for _, k := range []asn1.ObjectIdentifier{oidIssuingDistributionPoint, oidDeltaCRLIndicator, oidFreshestCRL,
		{2, 5, 29, 35}, {2, 5, 29, 20}, {1, 3, 6, 1, 5, 5, 7, 1, 1}} { // AKI, CRL number, AIA
		if id.Equal(k) {
			return true
		}
	}
	return false
}
