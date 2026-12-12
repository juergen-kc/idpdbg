package main

// Regression tests for the second security review: Kerberos. Mock KDCs on
// loopback and dummy passwords only.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	kasn1 "github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	krbcrypto "github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
)

// Anonymous PKINIT armor is only said to authenticate the KDC when the KDC
// signed with a KDC certificate: a client-auth certificate from the same CA
// that happens to name the KDC's address is not one.
func TestFASTArmorNeedsKDCCertificate(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir())
	pki := newTestPKI(t)
	kdc := newMockKDC(t, "IDPDBG.TEST")
	roots := x509.NewCertPool()
	roots.AddCert(pki.caCert)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(200), Subject: pkix.Name{CommonName: "laptop7.idpdbg.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, pki.caCert, key.Public(), pki.caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	kdc.pk = &mockPKINIT{kdcChain: []*x509.Certificate{cert}, kdcKey: key, clientRoots: roots}
	res := run(t, "krb.fast", M{"principal": "alice@IDPDBG.TEST", "kdc": kdc.addr, "ca_cert": pki.caPEM, "armor_anonymous": true, "password": "dummy-pass"}, nil)
	wantStatus(t, res, "armor authenticates the KDC", "warn")

	// The realm's KDC certificate raises no warning.
	kdc.pk = &mockPKINIT{kdcChain: []*x509.Certificate{pki.kdcCert}, kdcKey: pki.kdcKey, clientRoots: roots}
	res = run(t, "krb.fast", M{"principal": "alice@IDPDBG.TEST", "kdc": kdc.addr, "ca_cert": pki.caPEM, "armor_anonymous": true, "password": "dummy-pass"}, nil)
	if c := checkOf(res, "armor authenticates the KDC"); c != nil {
		t.Errorf("a KDC certificate was not accepted: %s", c.Detail)
	}
}

// s2kKDC answers every request with PREAUTH_REQUIRED whose PA-ETYPE-INFO2
// asks for iters PBKDF2 iterations.
func s2kKDC(t *testing.T, iters uint32) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s2k := binary.BigEndian.AppendUint32(nil, iters)
	info, _ := kasn1.Marshal(types.ETypeInfo2{{EType: 18, Salt: "IDPDBG.TESTalice", S2KParams: s2k}})
	edata, _ := kasn1.Marshal(types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: info}, {PADataType: patype.PA_ENC_TIMESTAMP}})
	e := messages.NewKRBError(types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/IDPDBG.TEST"), "IDPDBG.TEST", errorcode.KDC_ERR_PREAUTH_REQUIRED, "preauth required")
	e.EData = edata
	reply, _ := e.Marshal()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hdr := make([]byte, 4)
				if _, err := io.ReadFull(conn, hdr); err != nil {
					return
				}
				if _, err := io.ReadFull(conn, make([]byte, binary.BigEndian.Uint32(hdr))); err != nil {
					return
				}
				conn.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(reply))), reply...))
			}(conn)
		}
	}()
	return l.Addr().String()
}

// A KDC cannot make idpdbg run billions of PBKDF2 iterations: the count it
// asks for is capped, through gokrb5 (kinit) and idpdbg's own exchanges.
func TestKDCS2KParamsCapped(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir())
	for _, op := range []string{"krb.kinit", "krb.fast"} {
		for _, iters := range []uint32{50_000_000, 0} {
			addr := s2kKDC(t, iters)
			start := time.Now()
			res, err := tryOp(t, op, M{"principal": "alice@IDPDBG.TEST", "kdc": addr, "password": "dummy-pass"})
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("%s s2kparams=%d: took %v", op, iters, d)
			}
			got := ""
			if err != nil {
				got = err.Error()
			}
			cs, _ := res["checks"].(Checks)
			for _, c := range cs {
				got += " " + c.Detail
			}
			if !strings.Contains(got, "PBKDF2 iterations") {
				t.Errorf("%s s2kparams=%d: the cap was not reported: %s", op, iters, got)
			}
		}
	}
}

func negTokenResp(t *testing.T, state int, respTok []byte) string {
	tok := spnego.SPNEGOToken{Resp: true, NegTokenResp: spnego.NegTokenResp{NegState: kasn1.Enumerated(state), ResponseToken: respTok}}
	b, err := tok.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return "Negotiate " + base64.StdEncoding.EncodeToString(b)
}

// apRepFor answers an SPNEGO Authorization header the way a server holding
// the service key does: an AP-REP echoing the authenticator's time, with
// cusec shifted by skew to make a reply for another request.
func apRepFor(t *testing.T, header string, kt *keytab.Keytab, skew int) []byte {
	b, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(header, "Negotiate "))
	var tok spnego.SPNEGOToken
	if err := tok.Unmarshal(b); err != nil || !tok.Init {
		t.Fatalf("not a NegTokenInit: %v", err)
	}
	var mt spnego.KRB5Token
	if err := mt.Unmarshal(tok.NegTokenInit.MechTokenBytes); err != nil {
		t.Fatal(err)
	}
	if err := mt.APReq.Ticket.DecryptEncPart(kt, nil); err != nil {
		t.Fatal(err)
	}
	key := mt.APReq.Ticket.DecryptedEncPart.Key
	if err := mt.APReq.DecryptAuthenticator(key); err != nil {
		t.Fatal(err)
	}
	part := messages.EncAPRepPart{CTime: mt.APReq.Authenticator.CTime, Cusec: mt.APReq.Authenticator.Cusec + skew}
	pb, err := kasn1.Marshal(part)
	pb = asn1tools.AddASNAppTag(pb, 27)
	if err != nil {
		t.Fatal(err)
	}
	ed, err := krbcrypto.GetEncryptedData(pb, key, 12, 0)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := kasn1.Marshal(messages.APRep{PVNO: 5, MsgType: 15, EncPart: ed})
	rep = asn1tools.AddASNAppTag(rep, 15)
	if err != nil {
		t.Fatal(err)
	}
	oid, _ := kasn1.Marshal(gssapi.OIDKRB5.OID())
	return asn1tools.AddASNAppTag(append(append(oid, 2, 0), rep...), 0)
}

// Mutual authentication passes only for an AP-REP made with the session key
// for this request, not for a keyless server's made-up NegTokenResp.
func TestSPNEGOMutualAuthVerified(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir())
	kdc := newMockKDC(t, "IDPDBG.TEST")
	kdc.users["alice"] = "alice-pw"
	svcKT := kdc.addService("HTTP/127.0.0.1", "http-secret", 18)
	cases := []struct {
		name   string
		answer func(authz string) (string, int)
		want   string
	}{
		{"forged accept-completed without AP-REP", func(string) (string, int) { return negTokenResp(t, 0, nil), 200 }, "warn"},
		{"forged garbage AP-REP", func(string) (string, int) { return negTokenResp(t, 0, []byte("not-an-ap-rep")), 200 }, "fail"},
		{"reject", func(string) (string, int) { return negTokenResp(t, 2, nil), 401 }, "fail"},
		{"AP-REP for another request", func(a string) (string, int) { return negTokenResp(t, 0, apRepFor(t, a, svcKT, 1)), 200 }, "fail"},
		{"AP-REP from the service", func(a string) (string, int) { return negTokenResp(t, 0, apRepFor(t, a, svcKT, 0)), 200 }, "pass"},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authz := r.Header.Get("Authorization")
			if authz == "" {
				w.Header().Set("WWW-Authenticate", "Negotiate")
				w.WriteHeader(401)
				return
			}
			h, code := tc.answer(authz)
			w.Header().Set("WWW-Authenticate", h)
			w.WriteHeader(code)
		}))
		res := run(t, "spnego.http", M{"principal": "alice@IDPDBG.TEST", "password": "alice-pw", "kdc": kdc.addr, "url": srv.URL}, nil)
		srv.Close()
		if c := checkOf(res, "mutual authentication"); c == nil || c.Status != tc.want {
			t.Errorf("%s: mutual authentication %+v, want %s", tc.name, c, tc.want)
		}
	}
}
