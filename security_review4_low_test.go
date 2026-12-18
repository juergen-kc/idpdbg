package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// The guarded MCP result scrub covers every carrier: typed values, check
// names and refs, object keys, and a secret sent trimmed.
func TestSR4ScrubEveryCarrier(t *testing.T) {
	const tok = "sr4-stored-scrub-token"
	r := newRecorder(nil)
	r.addSecret(tok + "\n") // stored with a trailing newline, sent trimmed
	type carrier struct{ Params map[string]string }
	res := M{
		"challenges": []carrier{{Params: map[string]string{"error_description": "token " + tok + " expired"}}},
		"headers":    map[string]string{"X-Echo": tok},
		"metadata":   M{tok: "as a key", "nested": M{tok: true}},
		"checks":     Checks{{Name: "authorization server " + tok + ": issuer", Status: "fail", Ref: tok}},
	}
	b, _ := json.Marshal(scrubValues(res, r.scrub))
	if strings.Contains(string(b), tok) {
		t.Errorf("stored token survived the scrub: %s", b)
	}
}

// Over MCP, oidc.resource sends a stored token only with a safe request to
// the profile's resource, and is not advertised as read-only.
func TestSR4ResourceStoredTokenRequest(t *testing.T) {
	const tok = "sr4-stored-resource-token"
	var bearer atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			bearer.Add(1)
			w.WriteHeader(204)
			return
		}
		w.WriteHeader(401)
	}))
	defer srv.Close()
	sr3Profile(t, M{"resource_url": srv.URL + "/api/resource", "access_token": tok})
	op := findOp("oidc.resource")
	for _, args := range []M{
		{"profile": "p", "resource_url": srv.URL + "/api/v1/users/42/lifecycle/deactivate", "method": "POST"},
		{"profile": "p", "method": "POST"},
		{"profile": "p", "resource_url": srv.URL + "/other/mcp", "mcp": true},
	} {
		if _, err := runOp(context.Background(), op, args, false, nil); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%v: want a refusal, got %v", args, err)
		}
	}
	if n := bearer.Load(); n != 0 {
		t.Errorf("%d authenticated requests reached the resource", n)
	}
	// The profile's own resource with a GET still works.
	if _, err := runOp(context.Background(), op, M{"profile": "p"}, false, nil); err != nil {
		t.Errorf("GET to the profile's resource: %v", err)
	}
	for _, tl := range toolList() {
		if tl["name"] == op.tool() && tl["annotations"].(M)["readOnlyHint"] != false {
			t.Error("oidc_resource is advertised as read-only")
		}
	}
}

func sr4CRL(t *testing.T, p *crlPKI, idp []byte, revoked ...int64) []byte {
	t.Helper()
	now := time.Now()
	tpl := &x509.RevocationList{Number: big.NewInt(7), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(24 * time.Hour)}
	for _, s := range revoked {
		tpl.RevokedCertificateEntries = append(tpl.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: now.Add(-2 * time.Hour), ReasonCode: 1})
	}
	tpl.ExtraExtensions = []pkix.Extension{{Id: oidIssuingDistributionPoint, Critical: true, Value: idp}}
	der, err := x509.CreateRevocationList(rand.Reader, tpl, p.ca, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func sr4PEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
}

// A shard of a partitioned CRL vouches only for certificates that name it.
func TestSR4CRLShardScope(t *testing.T) {
	p := newCRLPKI(t)
	chain := pemOf(p.leaf, p.ca)
	other := sr4PEM(sr4CRL(t, p, idpDER("http://elsewhere.example/shard7.crl", false, false)))
	if r := run(t, "pki.crl", M{"cert": chain, "crl": other}, nil); r["cert_status"] == "good" {
		t.Errorf("a shard the certificate does not name vouched for it: %v", r["checks"])
	}
	own := sr4PEM(sr4CRL(t, p, idpDER(p.leaf.CRLDistributionPoints[0], false, false)))
	if r := run(t, "pki.crl", M{"cert": chain, "crl": own}, nil); r["cert_status"] != "good" {
		t.Errorf("the certificate's own shard: %v %v", r["cert_status"], r["checks"])
	}
	// Without the certificate, a shard cannot show a serial is unrevoked.
	r := run(t, "pki.decode", M{"input": other, "issuer_cert": pemOf(p.ca), "check_serial": "0a"}, nil)
	if b, _ := json.Marshal(r["checks"]); !strings.Contains(string(b), "shard") {
		t.Errorf("pki.decode check_serial treated a shard as complete: %s", b)
	}
}

// A CRL for only some reasons cannot show a certificate is unrevoked; the
// next distribution point is then checked.
func TestSR4CRLOnlySomeReasons(t *testing.T) {
	for _, indirect := range []bool{false, true} {
		p := newCRLPKI(t)
		var aDER, bDER []byte
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/a":
				w.Write(aDER)
			case "/b":
				w.Write(bDER)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		now := time.Now()
		leaf := mkCert(t, &x509.Certificate{SerialNumber: big.NewInt(0x6161), Subject: pkix.Name{CommonName: "leaf"}, NotBefore: now.Add(-time.Hour),
			NotAfter: now.Add(12 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, CRLDistributionPoints: []string{srv.URL + "/a", srv.URL + "/b"}},
			p.ca, &p.leafKey.PublicKey, p.caKey)
		aDER = sr4CRL(t, p, sr4IDP(srv.URL+"/a", true, indirect))
		bDER = sr4CRL(t, p, sr4IDP(srv.URL+"/b", false, false), 0x6161)
		r := run(t, "pki.crl", M{"cert": pemOf(leaf, p.ca), "allow_private_urls": true}, nil)
		if r["cert_status"] != "revoked" {
			t.Errorf("indirect=%v: a keyCompromise-only CRL decided the status: %v %v", indirect, r["cert_status"], r["checks"])
		}
	}
}

func sr4IDP(uri string, someReasons, indirect bool) []byte {
	mk := func(v asn1.RawValue) []byte { b, _ := asn1.Marshal(v); return b }
	gn := mk(asn1.RawValue{Class: 2, Tag: 6, Bytes: []byte(uri)})
	full := mk(asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: gn})
	body := mk(asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: full})
	if someReasons { // onlySomeReasons = {keyCompromise}
		body = append(body, mk(asn1.RawValue{Class: 2, Tag: 3, Bytes: []byte{0x06, 0x40}})...)
	}
	if indirect {
		body = append(body, mk(asn1.RawValue{Class: 2, Tag: 4, Bytes: []byte{0xFF}})...)
	}
	return mk(asn1.RawValue{Class: 0, Tag: 16, IsCompound: true, Bytes: body})
}

// map over a cross product of bags counts against the step budget.
func TestSR4XACMLMapBudget(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="p" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides"><Target/><VariableDefinition VariableId="B"><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-bag">`)
	for i := 0; i < 24; i++ {
		b.WriteString(`<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">a</AttributeValue>`)
	}
	b.WriteString(`</Apply></VariableDefinition><Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:integer-equal"><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-bag-size"><Apply FunctionId="urn:oasis:names:tc:xacml:3.0:function:map"><Function FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-concatenate"/>`)
	b.WriteString(strings.Repeat(`<VariableReference VariableId="B"/>`, 4))
	b.WriteString(`</Apply></Apply><AttributeValue DataType="http://www.w3.org/2001/XMLSchema#integer">0</AttributeValue></Apply></Condition></Rule></Policy>`)
	res, err := runOp(context.Background(), findOp("xacml.evaluate"), M{"policy": b.String(), "request": subjectRequest("a@med.example.com")}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res["decision"] != "Indeterminate" || !strings.Contains(fmt.Sprint(res["status"]), "steps") {
		t.Errorf("24^4 map tuples ran past the step budget: %v %v", res["decision"], res["status"])
	}
}

// A client metadata document's keys are bounded, and scrubbing stays
// linear in what was recorded.
func TestSR4CIMDKeysBounded(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var b strings.Builder
		b.WriteString(`{"client_id":"` + srv.URL + `/c.json","client_name":"x","jwks":{"keys":[`)
		for i := 0; i < 200; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"kty":"EC","d":"sr4-dummy-d-%04d"}`, i)
		}
		b.WriteString(`]}}`)
		w.Write([]byte(b.String()))
	}))
	defer srv.Close()
	res, err := runOp(context.Background(), findOp("oidc.client_metadata"), M{"client_id_url": srv.URL + "/c.json"}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if keys, _ := res["keys"].([]M); len(keys) != 100 {
		t.Errorf("checked %d keys, want 100", len(keys))
	}
}

// A directory that ignores page_size cannot make a paged search read past
// limit.
func TestSR4LDAPPageBounded(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					p, err := ber.ReadPacket(conn)
					if err != nil || len(p.Children) < 2 {
						return
					}
					id, op := pint(p.Children[0]), p.Children[1]
					switch op.Tag {
					case ldap.ApplicationBindRequest:
						conn.Write(envelope(id, ldapResult(ldap.ApplicationBindResponse, 0, "")))
					case ldap.ApplicationSearchRequest:
						for i := 0; i < 2000; i++ { // ignores the page size
							e := &mockEntry{dn: fmt.Sprintf("cn=e%d,dc=x", i), attrs: map[string][]string{"cn": {"x"}}, names: map[string]string{"cn": "cn"}}
							if _, err := conn.Write(envelope(id, entryPacket(e, nil))); err != nil {
								return
							}
						}
						time.Sleep(2 * time.Second)
						conn.Write(envelope(id, ldapResult(ldap.ApplicationSearchResultDone, 0, ""), &ldap.ControlPaging{}))
					default:
						return
					}
				}
			}(conn)
		}
	}()
	t0 := time.Now()
	res, err := runOp(context.Background(), findOp("ldap.search"), M{"url": "ldap://" + l.Addr().String(), "base_dn": "dc=x", "limit": 1, "page_size": 1}, false, nil)
	if el := time.Since(t0); el > time.Second {
		t.Errorf("paged search read the whole page past limit=1 (%v)", el)
	}
	if err != nil || res["count"] != 1 || res["truncated"] != true {
		t.Errorf("want 1 entry, truncated: %v %v %v", err, res["count"], res["truncated"])
	}
}
