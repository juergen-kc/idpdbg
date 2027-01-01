package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// CRLs published in a directory (ldap:// distribution points, as Active
// Directory Certificate Services writes them by default), and delta CRLs
// (RFC 5280 §5.2.4, §5.2.6).

var oidCRLNumber = asn1.ObjectIdentifier{2, 5, 29, 20}

// ldapCRLURL is an RFC 4516 LDAP URL as used in CRL distribution points:
// ldap://host:port/dn?attributes?scope?filter. AD CS leaves the host out
// (ldap:///CN=…), meaning the client's own directory.
type ldapCRLURL struct {
	Scheme, Host, Port string
	DN, Attr, Filter   string
	Scope              int
}

func parseLDAPCRLURL(raw string) (*ldapCRLURL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "ldap" && u.Scheme != "ldaps" {
		return nil, fmt.Errorf("%s is not an LDAP URL", raw)
	}
	l := &ldapCRLURL{Scheme: u.Scheme, Host: u.Hostname(), Port: u.Port(), Attr: "certificateRevocationList", Filter: "(objectClass=*)", Scope: ldap.ScopeBaseObject}
	if l.DN, err = url.PathUnescape(strings.TrimPrefix(u.EscapedPath(), "/")); err != nil {
		return nil, err
	}
	if l.DN == "" {
		return nil, fmt.Errorf("%s names no entry", raw)
	}
	q := strings.SplitN(u.RawQuery, "?", 4) // attributes ? scope ? filter ? extensions
	if len(q) > 0 && q[0] != "" {
		a, _ := url.QueryUnescape(strings.Split(q[0], ",")[0])
		l.Attr = a
	}
	if len(q) > 1 && q[1] != "" {
		switch strings.ToLower(q[1]) {
		case "base":
		case "one":
			l.Scope = ldap.ScopeSingleLevel
		case "sub":
			l.Scope = ldap.ScopeWholeSubtree
		default:
			return nil, fmt.Errorf("%s: unknown scope %q", raw, q[1])
		}
	}
	if len(q) > 2 && q[2] != "" {
		f, err := url.QueryUnescape(q[2])
		if err != nil {
			return nil, fmt.Errorf("%s: filter: %w", raw, err)
		}
		if !strings.HasPrefix(f, "(") { // RFC 4516 §2 allows a bare filter
			f = "(" + f + ")"
		}
		l.Filter = f
	}
	return l, nil
}

// domainOfDN turns the DC components of a DN into a DNS name:
// CN=…,DC=corp,DC=example → corp.example.
func domainOfDN(dn string) string {
	parsed, err := ldap.ParseDN(dn)
	if err != nil {
		return ""
	}
	var labels []string
	for _, rdn := range parsed.RDNs {
		for _, a := range rdn.Attributes {
			if strings.EqualFold(a.Type, "DC") {
				labels = append(labels, a.Value)
			}
		}
	}
	return strings.Join(labels, ".")
}

// fetchLDAPCRL reads a CRL from a directory. A URL without a host goes to
// ldap_url, or to the domain named by the DN's DC components. The host is
// held to the rules for URLs taken from certificates: public addresses
// only unless allowPrivate. The bind credentials go only to the directory
// the operator named in ldap_url (and through the stored-secret guard);
// a directory that a certificate or CRL chose is read anonymously.
func fetchLDAPCRL(c *Ctx, raw string, allowPrivate bool) (crl []byte, target string, bound bool, err error) {
	l, err := parseLDAPCRLURL(raw)
	if err != nil {
		return nil, "", false, err
	}
	scheme, host, port := l.Scheme, l.Host, l.Port
	if host == "" {
		if lu := c.Str("ldap_url"); lu != "" {
			pu, err := url.Parse(lu)
			if err != nil || (pu.Scheme != "ldap" && pu.Scheme != "ldaps") {
				return nil, "", false, fmt.Errorf("ldap_url %q must be an ldap:// or ldaps:// URL", lu)
			}
			scheme, host, port = pu.Scheme, pu.Hostname(), pu.Port()
		} else if host = domainOfDN(l.DN); host == "" {
			return nil, "", false, fmt.Errorf("%s names no host and its DN has no DC components; pass ldap_url", raw)
		}
	}
	if port == "" {
		port = defaultPorts[scheme]
	}
	target = scheme + "://" + net.JoinHostPort(strings.ToLower(host), port)
	bind := c.Str("bind_dn") != "" && c.Str("ldap_url") != "" && strings.EqualFold(targetOrigin(c.Str("ldap_url")), target)
	// The URL comes from a certificate or CRL: under the operator's
	// identity it may only read a CRL attribute of the entry it names, with
	// a fixed filter (AD CS URLs carry objectClass=cRLDistributionPoint).
	if bind {
		if !ldapCRLAttrRead(l) {
			return nil, target, false, fmt.Errorf("%s: with bind_dn only a base-scope read of a CRL attribute (certificateRevocationList, deltaRevocationList or authorityRevocationList) is made", raw)
		}
		l.Filter = "(objectClass=*)"
	}
	var ips []net.IP
	if allowPrivate {
		addrs, err := net.DefaultResolver.LookupIPAddr(c, host)
		if err != nil {
			return nil, target, false, err
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	} else if ips, err = publicIPs(c, host); err != nil {
		return nil, target, false, err
	}
	if len(ips) == 0 {
		return nil, target, false, fmt.Errorf("%s does not resolve", host)
	}
	if bind {
		if err := c.allowDestination("the LDAP bind for the CRL", target); err != nil {
			return nil, target, false, err
		}
	}
	// Dial the vetted address itself, so DNS cannot change it in between,
	// verify TLS against the host name, and cap what the server may send.
	cfg := c.tlsConfig()
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	timeout := time.Duration(c.Int("timeout")) * time.Second
	conn, err := dialLDAPCapped(scheme, ips, port, cfg, timeout, c.Bool("starttls") && scheme == "ldap")
	if err != nil {
		return nil, target, false, fmt.Errorf("connect to %s: %w", target, err)
	}
	defer conn.Close()
	conn.SetTimeout(timeout)
	if bind {
		if _, encrypted := ldapTLSState(conn); !encrypted {
			return nil, target, false, fmt.Errorf("refusing to send the bind password for the CRL over unencrypted %s; use ldaps://, starttls, or no bind_dn", target)
		}
		if err := conn.Bind(c.Str("bind_dn"), c.Str("ldap_password")); err != nil {
			return nil, target, false, fmt.Errorf("bind as %s: %w", c.Str("bind_dn"), err)
		}
	}
	attrs := []string{l.Attr}
	if !strings.Contains(l.Attr, ";") {
		attrs = append(attrs, l.Attr+";binary") // AD stores it with the binary option
	}
	res, err := conn.Search(ldap.NewSearchRequest(l.DN, l.Scope, ldap.NeverDerefAliases, 2, int(timeout.Seconds()), false, l.Filter, attrs, nil))
	if err != nil {
		hint := ""
		if !bind && (ldap.IsErrorWithCode(err, ldap.LDAPResultOperationsError) || ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights)) {
			hint = " (the directory refused an anonymous read, as Active Directory does: read the CRL with pki crl and ldap_url, bind_dn and ldap_password)"
		}
		return nil, target, bind, fmt.Errorf("search %s on %s: %w%s", l.DN, target, err, hint)
	}
	for _, e := range res.Entries {
		for _, a := range e.Attributes {
			if strings.EqualFold(strings.Split(a.Name, ";")[0], strings.Split(l.Attr, ";")[0]) && len(a.ByteValues) > 0 && len(a.ByteValues[0]) > 0 {
				return a.ByteValues[0], target, bind, nil
			}
		}
	}
	how := "anonymously"
	if bind {
		how = "as " + c.Str("bind_dn")
	}
	return nil, target, bind, fmt.Errorf("%s on %s has no %s value readable %s", l.DN, target, l.Attr, how)
}

// ldapCRLAttrRead reports whether l reads a CRL attribute, with at most
// the binary option, from the entry it names (base scope).
func ldapCRLAttrRead(l *ldapCRLURL) bool {
	attr, opt, hasOpt := strings.Cut(strings.ToLower(l.Attr), ";")
	if hasOpt && opt != "binary" {
		return false
	}
	switch attr {
	case "certificaterevocationlist", "deltarevocationlist", "authorityrevocationlist":
		return l.Scope == ldap.ScopeBaseObject
	}
	return false
}

// cappedConn fails reads once a connection has delivered limit bytes, so
// a directory cannot make idpdbg hold more than an HTTP response may.
type cappedConn struct {
	net.Conn
	left, limit int64
}

func (c *cappedConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, fmt.Errorf("the directory sent more than %d bytes", c.limit)
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	c.left -= int64(n)
	return n, err
}

// maxCRLBytes bounds a CRL idpdbg parses: x509.ParseRevocationList keeps
// about ten times its size (two Go structures per entry), and a CRL comes
// from wherever a certificate's distribution point names.
var maxCRLBytes = 32 << 20

// dialLDAPCapped dials a CRL directory: whole checked messages, and at most
// a CRL's worth of bytes (with room for the protocol around it).
func dialLDAPCapped(scheme string, ips []net.IP, port string, cfg *tls.Config, timeout time.Duration, starttls bool) (*ldap.Conn, error) {
	var raw net.Conn
	var err error
	for _, ip := range ips {
		if raw, err = (&net.Dialer{Timeout: timeout}).Dial("tcp", net.JoinHostPort(ip.String(), port)); err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	return dialLDAPBounded(raw, scheme, cfg, timeout, min(maxResponseBody, int64(maxCRLBytes)+1<<20), starttls)
}

// fetchCRLBytes downloads a CRL from an http(s) or ldap(s) distribution
// point and says where it came from.
func fetchCRLBytes(c *Ctx, u string, allowPrivate bool) ([]byte, string, error) {
	if strings.HasPrefix(u, "ldap://") || strings.HasPrefix(u, "ldaps://") {
		b, target, bound, err := fetchLDAPCRL(c, u, allowPrivate)
		if err != nil {
			return nil, "", err
		}
		how := "anonymous"
		if bound {
			how = "bound as " + c.Str("bind_dn")
		} else if c.Str("bind_dn") != "" {
			how = "anonymous: bind_dn is used only for the directory in ldap_url"
		}
		if len(b) > maxCRLBytes {
			return nil, "", fmt.Errorf("CRL of %d bytes from %s: more than the %d bytes idpdbg parses", len(b), u, maxCRLBytes)
		}
		return b, fmt.Sprintf("LDAP %s, %s (%d bytes)", target, how, len(b)), nil
	}
	res, err := c.withBodyLimit(int64(maxCRLBytes)+1).doPublic(allowPrivate, "GET", u, nil, nil)
	if err != nil {
		return nil, "", err
	}
	if res.Status != 200 {
		return nil, "", fmt.Errorf("HTTP %d from %s", res.Status, u)
	}
	if len(res.Body) > maxCRLBytes {
		return nil, "", fmt.Errorf("CRL of %d bytes from %s: more than the %d bytes idpdbg parses", len(res.Body), u, maxCRLBytes)
	}
	return res.Body, fmt.Sprintf("HTTP %d from %s (%d bytes)", res.Status, u, len(res.Body)), nil
}

// distributionPointURIs reads the URIs of a CRLDistributionPoints-shaped
// extension (also the syntax of freshestCRL).
func distributionPointURIs(der []byte) ([]string, error) {
	type dpName struct {
		FullName []asn1.RawValue `asn1:"optional,tag:0"`
	}
	type distPoint struct {
		DistributionPoint dpName         `asn1:"optional,tag:0"`
		Reasons           asn1.BitString `asn1:"optional,tag:1"`
		CRLIssuer         asn1.RawValue  `asn1:"optional,tag:2"`
	}
	var dps []distPoint
	if rest, err := asn1.Unmarshal(der, &dps); err != nil {
		return nil, err
	} else if len(rest) > 0 {
		return nil, errors.New("trailing data after the distribution points")
	}
	var uris []string
	for _, dp := range dps {
		for _, n := range dp.DistributionPoint.FullName {
			if n.Class == asn1.ClassContextSpecific && n.Tag == 6 {
				uris = append(uris, string(n.Bytes))
			}
		}
	}
	return uris, nil
}

// deltaURIs are where the delta CRLs for a base CRL are published: the
// base CRL's freshestCRL, else the certificate's.
func deltaURIs(base *x509.RevocationList, cert *x509.Certificate) []string {
	for _, exts := range [][]pkix.Extension{base.Extensions, cert.Extensions} {
		for _, e := range exts {
			if e.Id.Equal(oidFreshestCRL) {
				if u, err := distributionPointURIs(e.Value); err == nil && len(u) > 0 {
					return u
				}
			}
		}
	}
	return nil
}

// crlBigNumber reads an INTEGER extension value (CRL number, BaseCRLNumber).
func crlBigNumber(l *x509.RevocationList, oid asn1.ObjectIdentifier) *big.Int {
	if oid.Equal(oidCRLNumber) && l.Number != nil {
		return l.Number
	}
	for _, e := range l.Extensions {
		if e.Id.Equal(oid) {
			n := new(big.Int)
			if _, err := asn1.Unmarshal(e.Value, &n); err == nil {
				return n
			}
		}
	}
	return nil
}

// applyDelta checks a delta CRL against its base and merges the verdict
// into base's result (out): a serial on the delta is revoked, unless the
// delta removes it (removeFromCRL), which releases a certificate on hold.
func applyDelta(cs *Checks, prefix string, delta, base *x509.RevocationList, cert, issuer *x509.Certificate, out M, from string) M {
	d := M{"this_update": delta.ThisUpdate.UTC().Format(time.RFC3339), "entries": len(delta.RevokedCertificateEntries)}
	if from != "" {
		d["url"] = from
	}
	p := prefix + "delta CRL: "
	baseNum, deltaNum := crlBigNumber(base, oidCRLNumber), crlBigNumber(delta, oidCRLNumber)
	indicator := crlBigNumber(delta, oidDeltaCRLIndicator)
	if !cs.ok(indicator != nil, p+"is a delta CRL (deltaCRLIndicator)", "", "RFC 5280 §5.2.4") {
		return d
	}
	d["base_crl_number"] = indicator.String()
	if !cs.ok(bytes.Equal(delta.RawIssuer, base.RawIssuer), p+"same issuer as the base CRL", delta.Issuer.String(), "RFC 5280 §5.2.4") {
		return d
	}
	if err := crlSignedBy(delta, issuer); err != nil {
		cs.add(p+"signature", "fail", err.Error(), "RFC 5280 §6.3.3(f)")
		return d
	}
	cs.add(p+"signature", "pass", "signed by "+issuer.Subject.String(), "RFC 5280 §6.3.3(f)")
	now := time.Now()
	if delta.NextUpdate.IsZero() || now.After(delta.NextUpdate.Add(ocspSkew)) {
		cs.add(p+"fresh (before nextUpdate)", "fail", "next update "+relTime(delta.NextUpdate), "RFC 5280 §6.3.3(a)")
		return d
	}
	cs.add(p+"fresh (before nextUpdate)", "pass", "next update "+relTime(delta.NextUpdate), "RFC 5280 §6.3.3(a)")
	if baseNum == nil || indicator.Cmp(baseNum) > 0 {
		cs.add(p+"applies to this base CRL", "fail", fmt.Sprintf("it needs a base CRL numbered %s or later; the base is %v", indicator, baseNum), "RFC 5280 §5.2.4")
		return d
	}
	// Base and delta CRLs share one number sequence, and ones issued
	// together carry the same number (RFC 5280 §5.2.3, as AD CS does). An
	// older delta is a replay, which could release a hold it no longer
	// means.
	if deltaNum == nil || deltaNum.Cmp(baseNum) < 0 {
		cs.add(p+"not older than the base CRL", "fail", fmt.Sprintf("delta CRL number %v is below the base's %s; not applied", deltaNum, baseNum), "RFC 5280 §5.2.3, §5.2.4")
		return d
	}
	detail := fmt.Sprintf("base %s, delta %s", baseNum, deltaNum)
	if deltaNum.Cmp(baseNum) == 0 {
		detail += " (issued together, with the same revocations)"
	}
	cs.add(p+"applies to this base CRL", "pass", detail, "RFC 5280 §5.2.3, §5.2.4")
	d["applied"] = true
	entries, _ := crlEntriesFor(delta, cert)
	for _, r := range entries {
		if r.ReasonCode == 8 { // removeFromCRL
			d["cert_status"] = "removed"
			if out["cert_status"] == "revoked" && out["revocation_reason"] == revocationReasons[6] {
				delete(out, "revoked_at")
				delete(out, "revocation_reason")
				// A release only says the hold is over: the certificate is
				// good only if the base CRL could have vouched for it.
				if out[baseVouchesKey] != true {
					out["cert_status"] = "undetermined"
					cs.add(prefix+"certificate status with delta CRL", "warn", "released from hold by the delta CRL, but the base CRL cannot vouch for the certificate (see above)", "RFC 5280 §6.3.3")
					return d
				}
				out["cert_status"] = "good"
				cs.add(prefix+"certificate status with delta CRL", "pass", "released from hold by the delta CRL (removeFromCRL)", "RFC 5280 §5.3.1")
			} else {
				cs.add(prefix+"certificate status with delta CRL", "info", "the delta CRL removes this serial (removeFromCRL)", "RFC 5280 §5.3.1")
			}
			return d
		}
		reason := revocationReasons[r.ReasonCode]
		d["cert_status"] = "revoked"
		out["cert_status"] = "revoked"
		out["revoked_at"] = r.RevocationTime.UTC().Format(time.RFC3339)
		out["revocation_reason"] = reason
		cs.add(prefix+"certificate status with delta CRL", "fail", fmt.Sprintf("revoked %s (%s), listed on the delta CRL", relTime(r.RevocationTime), reason), "RFC 5280 §5.3.1")
		return d
	}
	if out["cert_status"] == "good" {
		cs.add(prefix+"certificate status with delta CRL", "pass", fmt.Sprintf("serial %X is on neither the base nor the delta CRL", cert.SerialNumber), "RFC 5280 §6.3.3(i)")
	}
	return d
}

// fetchAndApplyDelta finds the delta CRL for base (or takes the supplied
// one), and merges it into out.
func fetchAndApplyDelta(c *Ctx, cs *Checks, prefix string, base *x509.RevocationList, cert, issuer *x509.Certificate, out M, allowPrivate bool) {
	if s := c.Str("delta_crl"); s != "" {
		delta, err := parseCRLBytes([]byte(s))
		if err != nil {
			cs.add(prefix+"delta CRL parses", "fail", err.Error(), "RFC 5280 §5.1")
			return
		}
		d := applyDelta(cs, prefix, delta, base, cert, issuer, out, "")
		out["delta_crl"] = d
		if d["applied"] != true {
			deltaUnusable(cs, prefix, out)
		}
		return
	}
	uris := deltaURIs(base, cert)
	if len(uris) == 0 {
		return
	}
	if len(uris) > 2 {
		uris = uris[:2]
	}
	for _, u := range uris {
		b, where, err := fetchCRLBytes(c, u, allowPrivate)
		if err != nil {
			cs.add(prefix+"delta CRL download", "fail", err.Error(), "RFC 5280 §5.2.6")
			continue
		}
		cs.add(prefix+"delta CRL download", "pass", where, "RFC 5280 §5.2.6")
		delta, err := parseCRLBytes(b)
		if err != nil {
			cs.add(prefix+"delta CRL parses", "fail", err.Error(), "RFC 5280 §5.1")
			continue
		}
		d := applyDelta(cs, prefix, delta, base, cert, issuer, out, u)
		out["delta_crl"] = d
		if d["applied"] != true {
			deltaUnusable(cs, prefix, out)
		}
		return
	}
	deltaUnusable(cs, prefix, out)
}

// deltaUnusable: the CA publishes delta CRLs but the current one could not
// be used, so a certificate the base CRL clears may have been revoked
// since. Its status is undetermined, as Windows judges it (revocation
// offline, which an Active Directory KDC answers with
// KDC_ERR_CLIENT_NOT_TRUSTED for PKINIT).
func deltaUnusable(cs *Checks, prefix string, out M) {
	if out["cert_status"] != "good" {
		return
	}
	out["cert_status"] = "undetermined"
	cs.add(prefix+"certificate status with delta CRL", "warn", "not on the base CRL, but the CA publishes delta CRLs and no current one could be used (see above), so a later revocation would go unseen. Windows treats this as revocation offline: an Active Directory KDC then refuses PKINIT with KDC_ERR_CLIENT_NOT_TRUSTED", "RFC 5280 §6.3.3")
}

// baseVouchesKey carries, inside checkCRLWithDelta only, whether the base
// CRL could vouch that a certificate is unrevoked (an authoritative signer,
// current, complete and in scope).
const baseVouchesKey = "_base_vouches"

// checkCRLWithDelta checks a base CRL and, where it leaves the certificate
// good or on hold, applies the delta CRL.
func checkCRLWithDelta(c *Ctx, cs *Checks, prefix string, l *x509.RevocationList, cert, issuer *x509.Certificate, from string, allowPrivate bool, crlIssuers []*x509.Certificate) M {
	out, signer := checkCRL(cs, prefix, l, cert, issuer, from, crlIssuers)
	defer delete(out, baseVouchesKey)
	if crlBigNumber(l, oidDeltaCRLIndicator) != nil || signer == nil {
		return out
	}
	// A delta CRL comes from the same issuer as its base: for an indirect
	// CRL, the CRL issuer.
	if out["cert_status"] == "good" || (out["cert_status"] == "revoked" && out["revocation_reason"] == revocationReasons[6]) {
		fetchAndApplyDelta(c, cs, prefix, l, cert, signer, out, allowPrivate)
	}
	return out
}
