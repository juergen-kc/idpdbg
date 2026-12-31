package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"
	"weak"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// A directory's replies are decoded by go-asn1-ber into about 200 bytes of
// Go objects per element, and every constructed element keeps its own copy
// of its contents (so a value nested n deep is held n+1 times). A byte cap
// alone therefore still lets a small reply cost a hundred times its size.
// Every LDAP connection idpdbg opens reads whole messages through
// ldapFramer, which refuses, before go-ldap decodes it, a message larger
// than maxLDAPMessage, with more than maxLDAPElements elements, or whose
// decoded cost (berCost) is above ldapDecodedBudget; and a connection whose
// messages together pass maxLDAPConnElts elements or maxLDAPConnDecoded.
const (
	maxLDAPMessage     = 64 << 20
	maxLDAPElements    = 500_000   // per message
	maxLDAPConnElts    = 4_000_000 // per connection: go-ldap keeps every search entry
	maxLDAPDepth       = 32        // LDAP needs about ten levels
	maxLDAPDecoded     = 128 << 20 // decoded cost of one message
	maxLDAPConnDecoded = 512 << 20 // decoded cost of all messages on a connection
	berElemOverhead    = 200       // Go objects per decoded element
)

// ldapDecodedBudget is the decoded cost one message of n bytes may have:
// an ordinary search entry nests its values about six deep, which costs
// about seven times their size.
func ldapDecodedBudget(n int) int64 { return min(12*int64(n)+1<<20, maxLDAPDecoded) }

// ldapFramer hands go-ldap one checked LDAPMessage at a time. LDAP messages
// use the definite length form only (RFC 4511 §5.1).
type ldapFramer struct {
	net.Conn
	pending []byte
	elems   int   // elements delivered on this connection
	decoded int64 // decoded cost delivered on this connection
}

func (f *ldapFramer) Read(p []byte) (int, error) {
	if len(f.pending) == 0 {
		msg, err := readLDAPMessage(f.Conn, maxLDAPMessage, min(maxLDAPElements, maxLDAPConnElts-f.elems))
		if err != nil {
			if f.elems > 0 && strings.Contains(err.Error(), "elements") {
				err = fmt.Errorf("the directory sent more than %d elements on this connection", maxLDAPConnElts)
			}
			return 0, err
		}
		n, cost := berCount(msg)
		if f.decoded+cost > maxLDAPConnDecoded {
			return 0, fmt.Errorf("the directory sent more than %d MiB of decoded data on this connection", maxLDAPConnDecoded>>20)
		}
		f.elems += n
		f.decoded += cost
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
	// Read what arrives rather than allocating the declared length first:
	// a peer that announces 64 MiB and sends nothing costs nothing.
	body, err := io.ReadAll(io.LimitReader(r, length))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) < length {
		return nil, io.ErrUnexpectedEOF
	}
	msg := append(hdr, body...)
	if err := berElementsOK(msg[len(hdr):], maxElems); err != nil {
		return nil, err
	}
	if _, cost := berCount(msg); cost > ldapDecodedBudget(len(msg)) {
		return nil, fmt.Errorf("the directory sent an LDAPMessage whose decoded form would take about %d MiB (nested values are copied at every level)", cost>>20)
	}
	return msg, nil
}

// berCount is the number of elements in a message berElementsOK accepted,
// and its decoded cost: go-asn1-ber keeps every element's contents (twice
// for a primitive: its bytes and its value) plus about berElemOverhead
// bytes of objects.
func berCount(msg []byte) (n int, cost int64) {
	berWalk(msg, 1<<30, func(constructed bool, l int) {
		n++
		cost += berElemOverhead + int64(l)
		if !constructed {
			cost += int64(l)
		}
	})
	return n, cost
}

// berElementsOK counts the TLV elements in b, constructed ones included, in
// one flat pass (a constructed element's contents are themselves TLVs), and
// refuses more than max, nesting deeper than maxLDAPDepth, a child that
// runs past its parent, or a malformed encoding.
func berElementsOK(b []byte, max int) error {
	n := 0
	err := berWalk(b, maxLDAPDepth, func(bool, int) { n++ })
	if err == nil && n > max {
		err = fmt.Errorf("the directory sent an LDAPMessage of more than %d elements", max)
	}
	return err
}

func berWalk(b []byte, maxDepth int, each func(constructed bool, contentLen int)) error {
	bad := errors.New("the directory sent a malformed LDAPMessage")
	var ends []int // end offsets of the open constructed elements
	for i := 0; i < len(b); {
		for len(ends) > 0 && i >= ends[len(ends)-1] {
			if i > ends[len(ends)-1] {
				return bad
			}
			ends = ends[:len(ends)-1]
		}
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
		if l > int64(len(b)-i) || (len(ends) > 0 && i+int(l) > ends[len(ends)-1]) {
			return bad
		}
		each(tag&0x20 != 0, int(l))
		if tag&0x20 == 0 { // primitive: skip its contents
			i += int(l)
		} else {
			if len(ends) >= maxDepth {
				return fmt.Errorf("the directory sent an LDAPMessage nested more than %d deep", maxDepth)
			}
			ends = append(ends, i+int(l))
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
	if scheme != "ldap" && scheme != "ldaps" {
		raw.Close()
		return nil, fmt.Errorf("unsupported LDAP scheme %q: use ldap:// or ldaps://", scheme)
	}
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
