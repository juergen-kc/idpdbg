package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"time"
	"weak"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// A directory's replies are decoded by go-asn1-ber into about 200 bytes of
// Go objects per element, so a byte cap alone still lets a small reply of
// empty elements cost a hundred times its size. Every LDAP connection idpdbg
// opens reads whole messages through ldapFramer, which refuses one larger
// than maxLDAPMessage or with more than maxLDAPElements elements before
// go-ldap decodes it.
const (
	maxLDAPMessage  = 64 << 20
	maxLDAPElements = 500_000
)

// ldapFramer hands go-ldap one checked LDAPMessage at a time. LDAP messages
// use the definite length form only (RFC 4511 §5.1).
type ldapFramer struct {
	net.Conn
	pending []byte
}

func (f *ldapFramer) Read(p []byte) (int, error) {
	if len(f.pending) == 0 {
		msg, err := readLDAPMessage(f.Conn, maxLDAPMessage, maxLDAPElements)
		if err != nil {
			return 0, err
		}
		f.pending = msg
	}
	n := copy(p, f.pending)
	f.pending = f.pending[n:]
	return n, nil
}

// readLDAPMessage reads one BER SEQUENCE from r, refusing one longer than
// maxBytes or holding more than maxElems elements.
func readLDAPMessage(r io.Reader, maxBytes int64, maxElems int) ([]byte, error) {
	hdr := make([]byte, 2, 6)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	if hdr[0] != 0x30 {
		return nil, fmt.Errorf("the directory sent something that is not an LDAPMessage (tag 0x%02x)", hdr[0])
	}
	var length int64
	switch l := hdr[1]; {
	case l < 0x80:
		length = int64(l)
	case l == 0x80:
		return nil, errors.New("the directory sent an LDAPMessage of indefinite length (RFC 4511 §5.1 allows only definite lengths)")
	default:
		k := int(l & 0x7f)
		if k > 4 {
			return nil, fmt.Errorf("the directory sent an LDAPMessage with a %d-byte length", k)
		}
		lb := make([]byte, k)
		if _, err := io.ReadFull(r, lb); err != nil {
			return nil, err
		}
		hdr = append(hdr, lb...)
		for _, b := range lb {
			length = length<<8 | int64(b)
		}
	}
	if length > maxBytes {
		return nil, fmt.Errorf("the directory sent an LDAPMessage of %d bytes: more than the %d MiB idpdbg reads", length, maxBytes>>20)
	}
	msg := make([]byte, len(hdr)+int(length))
	copy(msg, hdr)
	if _, err := io.ReadFull(r, msg[len(hdr):]); err != nil {
		return nil, err
	}
	if err := berElementsOK(msg[len(hdr):], maxElems); err != nil {
		return nil, err
	}
	return msg, nil
}

// berElementsOK counts the TLV elements in b, constructed ones included, in
// one flat pass (a constructed element's contents are themselves TLVs), and
// refuses more than max or a malformed encoding.
func berElementsOK(b []byte, max int) error {
	bad := errors.New("the directory sent a malformed LDAPMessage")
	n := 0
	for i := 0; i < len(b); {
		tag := b[i]
		i++
		if tag&0x1f == 0x1f { // high tag number: base-128 octets
			for i < len(b) && b[i]&0x80 != 0 {
				i++
			}
			i++
		}
		if i >= len(b) {
			return bad
		}
		l := int64(b[i])
		i++
		switch {
		case l == 0x80:
			return bad
		case l > 0x80:
			k := int(l & 0x7f)
			if k > 4 || i+k > len(b) {
				return bad
			}
			l = 0
			for j := 0; j < k; j++ {
				l = l<<8 | int64(b[i])
				i++
			}
		}
		if l > int64(len(b)-i) {
			return bad
		}
		if n++; n > max {
			return fmt.Errorf("the directory sent an LDAPMessage of more than %d elements", max)
		}
		if tag&0x20 == 0 { // primitive: skip its contents
			i += int(l)
		}
	}
	return nil
}

// ldapStartTLS sends the StartTLS extended request (RFC 4511 §4.14) on a
// connection go-ldap has not taken over yet, and completes the handshake,
// so that the framer can sit above TLS.
func ldapStartTLS(nc net.Conn, cfg *tls.Config, timeout time.Duration) (*tls.Conn, error) {
	req := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	req.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int64(1), ""))
	ext := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationExtendedRequest, nil, "")
	ext.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, "1.3.6.1.4.1.1466.20037", ""))
	req.AppendChild(ext)
	if timeout > 0 {
		nc.SetDeadline(time.Now().Add(timeout))
		defer nc.SetDeadline(time.Time{})
	}
	if _, err := nc.Write(req.Bytes()); err != nil {
		return nil, err
	}
	msg, err := readLDAPMessage(nc, 1<<20, 1000)
	if err != nil {
		return nil, err
	}
	p, err := ber.DecodePacketErr(msg)
	if err != nil {
		return nil, err
	}
	if len(p.Children) < 2 || p.Children[1].Tag != ldap.ApplicationExtendedResponse || len(p.Children[1].Children) < 3 {
		return nil, errors.New("the directory's StartTLS answer is not an ExtendedResponse")
	}
	r := p.Children[1].Children
	code, _ := r[0].Value.(int64)
	if code != ldap.LDAPResultSuccess {
		msg, _ := r[2].Value.(string)
		return nil, ldap.NewError(uint16(code), errors.New(msg))
	}
	tc := tls.Client(nc, cfg)
	if err := tc.Handshake(); err != nil {
		return nil, err
	}
	return tc, nil
}

// ldapTLSConns maps a connection opened by dialLDAPBounded to its TLS
// connection: go-ldap finds TLS only when it holds the *tls.Conn itself,
// and here it holds the framer.
var ldapTLSConns sync.Map // weak.Pointer[ldap.Conn] -> *tls.Conn

// ldapTLSState is conn.TLSConnectionState for any LDAP connection.
func ldapTLSState(conn *ldap.Conn) (tls.ConnectionState, bool) {
	if v, ok := ldapTLSConns.Load(weak.Make(conn)); ok {
		return v.(*tls.Conn).ConnectionState(), true
	}
	return conn.TLSConnectionState()
}

// dialLDAPBounded opens an LDAP connection over raw that delivers at most
// limit bytes in all, reads whole checked messages (ldapFramer), and does
// TLS first for ldaps or StartTLS before go-ldap takes over. raw is closed
// on error.
func dialLDAPBounded(raw net.Conn, scheme string, cfg *tls.Config, timeout time.Duration, limit int64, starttls bool) (*ldap.Conn, error) {
	var nc net.Conn = &cappedConn{Conn: raw, left: limit, limit: limit}
	var tc *tls.Conn
	switch {
	case scheme == "ldaps":
		tc = tls.Client(nc, cfg)
		if timeout > 0 {
			raw.SetDeadline(time.Now().Add(timeout))
		}
		if err := tc.Handshake(); err != nil {
			raw.Close()
			return nil, err
		}
		raw.SetDeadline(time.Time{})
	case starttls:
		var err error
		if tc, err = ldapStartTLS(nc, cfg, timeout); err != nil {
			raw.Close()
			return nil, fmt.Errorf("StartTLS: %w", err)
		}
	}
	top := nc
	if tc != nil {
		top = tc
	}
	conn := ldap.NewConn(&ldapFramer{Conn: top}, tc != nil)
	conn.Start()
	if tc != nil {
		key := weak.Make(conn)
		ldapTLSConns.Store(key, tc)
		runtime.AddCleanup(conn, func(k weak.Pointer[ldap.Conn]) { ldapTLSConns.Delete(k) }, key)
	}
	return conn, nil
}
