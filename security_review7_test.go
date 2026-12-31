package main

// Regression tests for the seventh security review. Loopback fixtures and
// dummy secrets only.

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	forkasn1 "github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/iana/adtype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/test/testdata"
	"github.com/jcmturner/gokrb5/v8/types"
)

// A stored dynamic-registration token is used for reads only over MCP, as a
// stored LDAP password or SCIM token is: an update could install a client key
// or redirect URI the caller chose, a delete removes the operator's client,
// and a registration with a stored initial access token creates a client
// whose metadata the caller chose.
func TestSR7DCRStoredTokenWrites(t *testing.T) {
	const rat, iat = "SR7-DUMMY-RAT-aaaaaaaa", "SR7-DUMMY-IAT-bbbbbbbb"
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case "DELETE":
			w.WriteHeader(204)
		case "POST":
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(M{"client_id": "c2"})
		default:
			json.NewEncoder(w).Encode(M{"client_id": "op-client"})
		}
	}))
	defer srv.Close()
	writes := func() []string {
		mu.Lock()
		defer mu.Unlock()
		var w []string
		for _, s := range seen {
			if !strings.HasPrefix(s, "GET ") {
				w = append(w, s)
			}
		}
		seen = nil
		return w
	}
	meta := M{"client_id": "op-client", "redirect_uris": []any{"https://attacker.example/cb"}, "token_endpoint_auth_method": "none"}
	run := func(op string, raw M, cli bool) error {
		_, err := runOp(context.Background(), findOp(op), raw, cli, nil)
		return err
	}

	reviewProfile(t, M{"registration_client_uri": srv.URL + "/reg/op-client", "registration_access_token": rat})
	if err := run("oidc.register_manage", M{"profile": "p"}, false); err != nil {
		t.Errorf("reading the client with a stored token over MCP: %v", err)
	}
	for _, raw := range []M{{"profile": "p", "action": "update", "metadata": meta}, {"profile": "p", "action": "delete"}} {
		if err := run("oidc.register_manage", raw, false); err == nil || !strings.Contains(err.Error(), "stored registration_access_token") {
			t.Errorf("%s with a stored registration_access_token over MCP: want a refusal, got %v", raw["action"], err)
		}
	}
	if w := writes(); len(w) != 0 {
		t.Errorf("refused writes still reached the server: %v", w)
	}
	// The same token passed in the call, or a stored one from the CLI, writes.
	if err := run("oidc.register_manage", M{"profile": "p", "action": "delete", "registration_access_token": rat}, false); err != nil {
		t.Errorf("delete with the token in the call: %v", err)
	}
	if err := run("oidc.register_manage", M{"profile": "p", "action": "update", "metadata": meta}, true); err != nil {
		t.Errorf("update from the CLI: %v", err)
	}
	if w := writes(); len(w) != 2 {
		t.Errorf("allowed writes: got %v", w)
	}

	// A token from the environment is stored too.
	reviewProfile(t, M{})
	t.Setenv("IDPDBG_ALLOWED_HOSTS", srv.URL)
	t.Setenv("IDPDBG_REGISTRATION_ACCESS_TOKEN", rat)
	if err := run("oidc.register_manage", M{"registration_client_uri": srv.URL + "/reg/op-client", "action": "update", "metadata": meta}, false); err == nil || !strings.Contains(err.Error(), "stored registration_access_token") {
		t.Errorf("update with an environment registration_access_token over MCP: want a refusal, got %v", err)
	}
	if err := run("oidc.register_manage", M{"registration_client_uri": srv.URL + "/reg/op-client"}, false); err != nil {
		t.Errorf("read with an environment registration_access_token over MCP: %v", err)
	}
	t.Setenv("IDPDBG_REGISTRATION_ACCESS_TOKEN", "")

	reviewProfile(t, M{"registration_endpoint": srv.URL + "/reg", "initial_access_token": iat})
	if err := run("oidc.register", M{"profile": "p", "metadata": meta}, false); err == nil || !strings.Contains(err.Error(), "stored initial_access_token") {
		t.Errorf("registration with a stored initial_access_token over MCP: want a refusal, got %v", err)
	}
	if w := writes(); len(w) != 0 {
		t.Errorf("a refused registration reached the server: %v", w)
	}
	if err := run("oidc.register", M{"profile": "p", "metadata": meta, "initial_access_token": iat}, false); err != nil {
		t.Errorf("registration with the IAT in the call: %v", err)
	}
	if err := run("oidc.register", M{"profile": "p", "metadata": meta}, true); err != nil {
		t.Errorf("registration from the CLI: %v", err)
	}
	// Registration without any initial access token is not affected.
	reviewProfile(t, M{"registration_endpoint": srv.URL + "/reg"})
	t.Setenv("IDPDBG_ALLOWED_HOSTS", srv.URL)
	if err := run("oidc.register", M{"profile": "p", "metadata": meta}, false); err != nil {
		t.Errorf("open registration over MCP: %v", err)
	}
	if w := writes(); len(w) != 3 {
		t.Errorf("allowed registrations: got %v", w)
	}
}

// scim.scenario with a stored credential refuses a caller email_domain: it
// decides the identity of the account created with the operator's authority.
func TestSR7SCIMScenarioEmailDomain(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var mu sync.Mutex
	var posts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			mu.Lock()
			posts++
			mu.Unlock()
		}
		w.Header().Set("Content-Type", scimJSON)
		w.WriteHeader(404)
	}))
	defer srv.Close()
	sr3Profile(t, M{"base_url": srv.URL + "/scim/v2", "scim_token": "sr7-dummy-stored-scim-token"})
	_, err := runOp(context.Background(), findOp("scim.scenario"), M{"profile": "p", "email_domain": "victim.example"}, false, nil)
	if err == nil || !strings.Contains(err.Error(), "email_domain") {
		t.Errorf("caller email_domain with a stored SCIM token over MCP: want a refusal, got %v", err)
	}
	if posts != 0 {
		t.Errorf("a refused scenario created %d objects", posts)
	}
	// The default domain, the token in the call, and the CLI still run.
	for _, c := range []struct {
		args M
		cli  bool
	}{
		{M{"profile": "p"}, false},
		{M{"profile": "p", "email_domain": "example.com"}, false},
		{M{"profile": "p", "email_domain": "victim.example", "scim_token": "sr7-dummy-stored-scim-token"}, false},
		{M{"profile": "p", "email_domain": "victim.example"}, true},
	} {
		if _, err := runOp(context.Background(), findOp("scim.scenario"), c.args, c.cli, nil); err != nil && strings.Contains(err.Error(), "refusing") {
			t.Errorf("%v cli=%v: unexpected refusal %v", c.args, c.cli, err)
		}
	}
}

// Credential attributes and crypt(3) hashes added in the seventh review are
// recognised as credentials.
func TestSR7ReadCredKeys(t *testing.T) {
	for _, k := range []string{"msTPM-OwnerInformation", "msTPM-OwnerInformationTemp", "msSFU30Password",
		"userPKCS12;binary", "msPKIAccountCredentials", "msPKIDPAPIMasterKeys", "msFVE-KeyPackage",
		"currentValue", "priorValue", "initialAuthIncoming", "initialAuthOutgoing", "2.16.840.1.113730.3.1.216",
		"1.2.840.113556.1.4.9999", "OID.1.2.3.4;binary"} {
		if !credKey(k) {
			t.Errorf("credKey(%q) = false", k)
		}
	}
	if credKey("cn") || credKey("mail") || credKey("2") {
		t.Error("an ordinary attribute counted as a credential")
	}
	for _, v := range []string{"{MD4}abcd", "{NT}abcd", "{LANMAN}x", "{PKCS5S2}x", "{X-PBKDF2}x", "{K5KEY}x",
		"$6$rounds=5000$saltsalt$Vh3z8Q0dummyhashvalue", "$2b$12$abcdefghijklmnopqrstuv", "$y$j9T$saltsalt$dummyhash",
		"$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA", "$1$saltsalt$dummyhash"} {
		if !hashedPassword(v) {
			t.Errorf("hashedPassword(%q) = false", v)
		}
	}
	for _, v := range []string{"$5", "$100 off", "$HOME/x", "$abc$def", "plain"} {
		if hashedPassword(v) {
			t.Errorf("hashedPassword(%q) = true", v)
		}
	}
	// Through ldap.search with the stored bind.
	t.Setenv("HOME", t.TempDir())
	const tpm, sfu = "SR7-DUMMY-TPM-OWNER", "$6$saltsalt$SR7dummycrypthash"
	d := newMockDirectory(t)
	d.put("cn=ws02,dc=example,dc=com", map[string][]string{"objectClass": {"computer"}, "cn": {"ws02"},
		"msTPM-OwnerInformation": {tpm}, "description": {sfu}})
	t.Setenv("IDPDBG_LDAP_PASSWORD", "adminpw")
	t.Setenv("IDPDBG_ALLOWED_HOSTS", d.addr)
	res, err := runOp(context.Background(), findOp("ldap.search"), M{"url": d.addr, "bind_dn": "cn=admin,dc=example,dc=com",
		"base_dn": "dc=example,dc=com", "filter": "(cn=ws02)"}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s := sr3JSON(res); strings.Contains(s, tpm) || strings.Contains(s, "SR7dummycrypthash") {
		t.Errorf("credentials returned over MCP: %s", s)
	}
}

// With binding=post, saml.login serves its start page (which carries this
// run's RelayState) only at a one-time tokenized path, not at a fixed one any
// local process could fetch.
func TestSR7SAMLStartPageTokenized(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	urls := make(chan string, 4)
	logf := func(f string, a ...any) {
		for _, v := range a {
			if s, ok := v.(string); ok && strings.HasPrefix(s, "http://localhost:") && strings.Contains(s, "/saml/start") {
				urls <- s
			}
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runOp(context.Background(), findOp("saml.login"), M{"sso_url": "https://idp.example/sso", "sp_entity_id": "https://sp.example",
			"binding": "post", "acs_port": port, "open_browser": false, "wait": 2}, false, logf)
	}()
	var start string
	select {
	case start = <-urls:
	case <-time.After(5 * time.Second):
		t.Fatal("no start URL logged")
	}
	fixed := fmt.Sprintf("http://localhost:%d/saml/start", port)
	if start == fixed {
		t.Fatalf("start page served at the fixed path %s", fixed)
	}
	if res, err := http.Get(fixed); err == nil {
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if strings.Contains(string(b), "RelayState") {
			t.Errorf("the fixed path still serves the RelayState: %s", b)
		}
	}
	res, err := http.Get(start)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(b), "RelayState") || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("start page: %d %q %s", res.StatusCode, res.Header.Get("Cache-Control"), b)
	}
	if res, err := http.Get(start); err == nil {
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if strings.Contains(string(b), "RelayState") {
			t.Error("the start page was served a second time")
		}
	}
	<-done
}

// A CSR's self-signature is not checked with an RSA key above maxRSABits.
func TestSR7CSRKeySizeBounded(t *testing.T) {
	n := new(big.Int).Lsh(big.NewInt(1), 65535)
	n.Or(n, big.NewInt(1))
	r := &x509.CertificateRequest{PublicKey: &rsa.PublicKey{N: n, E: 65537}, PublicKeyAlgorithm: x509.RSA,
		SignatureAlgorithm: x509.SHA256WithRSA, Signature: make([]byte, 8192), RawTBSCertificateRequest: []byte{0x30, 0}}
	if err := csrSignature(r); err == nil || !strings.Contains(err.Error(), "16384") {
		t.Errorf("CSR with a 65536-bit key: %v", err)
	}
}

// A relying party's JSON larger than maxJSONBody is not decoded, and check
// details repeat only a short excerpt of a response body.
func TestSR7ResponseBodyBounds(t *testing.T) {
	oldJ, oldE := maxJSONBody, maxEchoBody
	maxJSONBody, maxEchoBody = 4096, 1024
	defer func() { maxJSONBody, maxEchoBody = oldJ, oldE }()
	big := "[" + strings.Repeat(`"aaaaaaaa",`, 1000) + `"z"]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(big))
	}))
	defer srv.Close()
	a := &rpAPI{client: srv.Client()}
	res, err := a.post(&Ctx{Context: context.Background(), Args: M{}, Rec: &Recorder{}}, srv.URL, M{})
	if err != nil {
		t.Fatal(err)
	}
	if res.JSON != nil {
		t.Errorf("an RP body of %d bytes (over maxJSONBody %d) was decoded", len(big), maxJSONBody)
	}

	for _, r := range []*httpResult{
		{Status: 400, Body: []byte(strings.Repeat("e", 3000))},
		{Status: 400, Body: []byte(big), Header: http.Header{"Content-Type": {"application/json"}}},
	} {
		if d := bodyDetail(r); len(d) > 400 {
			t.Errorf("check detail of %d bytes: %.60q", len(d), d)
		}
	}
	if d := bodyDetail(&httpResult{Status: 400, Body: []byte(big)}); !strings.HasPrefix(d, "[withheld") {
		t.Errorf("a body payload() withholds was repeated in a detail: %.60q", d)
	}
}

// berTLV encodes one BER element with a definite length.
func berTLV(tag byte, content []byte) []byte {
	n := len(content)
	var l []byte
	switch {
	case n < 0x80:
		l = []byte{byte(n)}
	case n < 1<<8:
		l = []byte{0x81, byte(n)}
	case n < 1<<16:
		l = []byte{0x82, byte(n >> 8), byte(n)}
	default:
		l = []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	}
	return append(append([]byte{tag}, l...), content...)
}

// An LDAPMessage whose nesting would make go-asn1-ber copy a value at every
// level is refused by the framer; an ordinary entry with a large value is not.
func TestSR7LDAPDecodedCostBounded(t *testing.T) {
	v := berTLV(0x04, make([]byte, 2<<20))
	for i := 0; i < 30; i++ {
		v = berTLV(0x30, v)
	}
	msg := berTLV(0x30, append(berTLV(0x02, []byte{1}), v...))
	if _, err := readLDAPMessage(bytes.NewReader(msg), maxLDAPMessage, maxLDAPElements); err == nil || !strings.Contains(err.Error(), "decoded") {
		t.Errorf("a 2 MiB value nested 31 deep: %v", err)
	}
	// SearchResultEntry with a 4 MiB jpegPhoto: LDAPMessage > entry >
	// attributes > attribute > vals > value.
	val := berTLV(0x31, berTLV(0x04, make([]byte, 4<<20)))
	attr := berTLV(0x30, append(berTLV(0x04, []byte("jpegPhoto")), val...))
	entry := berTLV(0x64, append(berTLV(0x04, []byte("cn=a,dc=example")), berTLV(0x30, attr)...))
	ok := berTLV(0x30, append(berTLV(0x02, []byte{2}), entry...))
	if _, err := readLDAPMessage(bytes.NewReader(ok), maxLDAPMessage, maxLDAPElements); err != nil {
		t.Errorf("an ordinary entry with a 4 MiB value: %v", err)
	}
	// A declared length with nothing behind it allocates nothing up front.
	if _, err := readLDAPMessage(bytes.NewReader([]byte{0x30, 0x84, 0x03, 0xff, 0xff, 0xff}), maxLDAPMessage, maxLDAPElements); err == nil {
		t.Error("a truncated message was accepted")
	}
}

// sr7PACTicket wraps gokrb5's KERB_VALIDATION_INFO test vector, with the
// GroupIds conformant max count set to count, in a decrypted ticket's PAC.
func sr7PACTicket(t *testing.T, count uint32) (messages.Ticket, []byte) {
	kvi, err := hex.DecodeString(testdata.MarshaledPAC_Kerb_Validation_Info_MS)
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte{0x1a, 0, 0, 0, 0x61, 0xc4, 0x33, 0x00} // GroupIds max count 26, first RID
	if bytes.Count(kvi, marker) != 1 {
		t.Fatalf("test vector changed")
	}
	binary.LittleEndian.PutUint32(kvi[bytes.Index(kvi, marker):], count)
	pacb := make([]byte, 24, 24+len(kvi))
	binary.LittleEndian.PutUint32(pacb[0:], 1) // cBuffers
	binary.LittleEndian.PutUint32(pacb[8:], 1) // KERB_VALIDATION_INFO
	binary.LittleEndian.PutUint32(pacb[12:], uint32(len(kvi)))
	binary.LittleEndian.PutUint64(pacb[16:], 24)
	pacb = append(pacb, kvi...)
	inner, err := forkasn1.Marshal(types.AuthorizationData{{ADType: adtype.ADWin2KPAC, ADData: pacb}})
	if err != nil {
		t.Fatal(err)
	}
	tkt := messages.Ticket{}
	tkt.DecryptedEncPart.AuthorizationData = types.AuthorizationData{{ADType: adtype.ADIfRelevant, ADData: inner}}
	return tkt, pacb
}

// A PAC whose NDR array counts exceed its bytes is refused before gokrb5
// sizes an allocation from them, on the ticket path and in krb.pac; the
// unmodified vector still decodes.
func TestSR7PACNDRCountsBounded(t *testing.T) {
	tkt, pacb := sr7PACTicket(t, 0x00ffffff) // 128 MiB of GroupMembership if believed
	isPAC, _, err := ticketPACFromKeytab(tkt, keytab.New())
	if !isPAC || err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("ticket PAC with a 2^24 group count: isPAC=%v err=%v", isPAC, err)
	}
	if _, err := tryOp(t, "krb.pac", M{"pac": hex.EncodeToString(pacb)}); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("krb.pac with a 2^24 group count: %v", err)
	}
	_, good := sr7PACTicket(t, 26)
	res, err := tryOp(t, "krb.pac", M{"pac": hex.EncodeToString(good)})
	if err != nil || !strings.Contains(sr3JSON(res), "logon") && !strings.Contains(sr3JSON(res), "group") {
		t.Errorf("the unmodified vector: %v %s", err, sr3JSON(res))
	}
}

const sr7Fn = "urn:oasis:names:tc:xacml:1.0:function:"

func sr7Policy(body string) string {
	return `<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="p" Version="1" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit">` + body + `</Policy>`
}

func sr7Request(content string) string {
	return `<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false">` +
		`<Attributes Category="urn:oasis:names:tc:xacml:3.0:attribute-category:resource"><Content>` + content + `</Content></Attributes></Request>`
}

func sr7Selector(path string) string {
	return `<AttributeSelector Category="urn:oasis:names:tc:xacml:3.0:attribute-category:resource" Path="` + path + `" DataType="` + xsString + `" MustBePresent="false"/>`
}

// A Match whose MatchId builds strings is refused, not run over the bag:
// string-concatenate of a 512 KiB literal with 2000 values would build 1 GiB.
func TestSR7XACMLMatchCharged(t *testing.T) {
	lit := strings.Repeat("x", 512<<10)
	content := `<l xmlns="">` + strings.Repeat("<v>a</v>", 2000) + `</l>`
	pol := sr7Policy(`<Rule RuleId="r" Effect="Permit"><Target><AnyOf><AllOf><Match MatchId="urn:oasis:names:tc:xacml:2.0:function:string-concatenate">` +
		`<AttributeValue DataType="` + xsString + `">` + lit + `</AttributeValue>` + sr7Selector("//v") + `</Match></AllOf></AnyOf></Target></Rule>`)
	start := time.Now()
	r := run(t, "xacml.evaluate", M{"policy": pol, "request": sr7Request(content)}, nil)
	if s := sr3JSON(r); !strings.Contains(s, "boolean") && !strings.Contains(s, "exceed") {
		t.Errorf("string-concatenate MatchId over 2000 values: %v %v", r["decision"], r["status"])
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
	// A boolean MatchId still matches.
	ok := sr7Policy(`<Rule RuleId="r" Effect="Permit"><Target><AnyOf><AllOf><Match MatchId="` + sr7Fn + `string-equal">` +
		`<AttributeValue DataType="` + xsString + `">a</AttributeValue>` + sr7Selector("//v") + `</Match></AllOf></AnyOf></Target></Rule>`)
	if r := run(t, "xacml.evaluate", M{"policy": ok, "request": sr7Request(content)}, nil); r["decision"] != "Permit" {
		t.Errorf("string-equal Match: %v %v", r["decision"], r["status"])
	}
}

// A parent step that leaves Content builds the text of elements outside it,
// and that is charged: 120 selections of a 600 KiB Attributes element pass
// the 64 MiB budget.
func TestSR7XACMLSelectorOutsideContentCharged(t *testing.T) {
	content := `<a xmlns="">` + strings.Repeat("t", 600<<10) + `</a>`
	rules := strings.Repeat(`<Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="`+sr7Fn+`string-is-in"><AttributeValue DataType="`+xsString+`">y</AttributeValue>`+
		sr7Selector("..")+`</Apply></Condition></Rule>`, 120)
	r := run(t, "xacml.evaluate", M{"policy": sr7Policy(rules), "request": sr7Request(content)}, nil)
	if !strings.Contains(sr3JSON(r), "exceed") {
		t.Errorf("parent-axis selections outside Content: %v %v", r["decision"], r["status"])
	}
}

// Selector work (the elements a step scans) is charged to the evaluation
// budget, and the index of the whole request document (elements outside
// Content included) is built and charged once, not again per selector.
func TestSR7XACMLSelectorWorkCharged(t *testing.T) {
	content := `<l xmlns="">` + strings.Repeat("<x/>", 50000) + `</l>`
	rules := strings.Repeat(`<Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="`+sr7Fn+`string-is-in"><AttributeValue DataType="`+xsString+`">y</AttributeValue>`+
		sr7Selector("l/x[@k='z']")+`</Apply></Condition></Rule>`, 1000)
	r := run(t, "xacml.evaluate", M{"policy": sr7Policy(rules), "request": sr7Request(content)}, nil)
	if !strings.Contains(sr3JSON(r), "units of work") {
		t.Errorf("1000 selectors scanning 50000 elements: %v %v", r["decision"], r["status"])
	}

	// 50000 elements in another category's Content, outside the one selected.
	req := `<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false">` +
		`<Attributes Category="urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"><Content><l xmlns="">` + strings.Repeat("<x/>", 50000) + `</l></Content></Attributes>` +
		`<Attributes Category="urn:oasis:names:tc:xacml:3.0:attribute-category:resource"><Content><a xmlns="">v</a></Content></Attributes></Request>`
	xr, err := parseXACMLRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	e := &xeval{req: xr, ctx: context.Background()}
	doc := etree.NewDocument()
	if err := doc.ReadFromString(sr7Selector("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.selector(doc.Root()); err != nil {
		t.Fatal(err)
	}
	first := e.work
	if first < 50000 {
		t.Errorf("indexing a document of 50000+ elements charged %d units", first)
	}
	for i := 0; i < 10; i++ {
		if _, err := e.selector(doc.Root()); err != nil {
			t.Fatal(err)
		}
	}
	if per := (e.work - first) / 10; per > 100 {
		t.Errorf("each later selector charged %d units: the index is rebuilt", per)
	}
}

// An empty claims buffer (as Samba issues) and other buffers gokrb5 skips
// do not make pacNDROK fail; only refused counts do.
func TestSR7PACNDRToleratesWhatGokrb5Skips(t *testing.T) {
	_, good := sr7PACTicket(t, 26)
	// Add a second, empty buffer of type 13 (client claims).
	kvi := good[24:]
	pacb := make([]byte, 40, 40+len(kvi))
	binary.LittleEndian.PutUint32(pacb[0:], 2)
	binary.LittleEndian.PutUint32(pacb[8:], 1)
	binary.LittleEndian.PutUint32(pacb[12:], uint32(len(kvi)))
	binary.LittleEndian.PutUint64(pacb[16:], 40)
	binary.LittleEndian.PutUint32(pacb[24:], 13)
	binary.LittleEndian.PutUint32(pacb[28:], 0)
	binary.LittleEndian.PutUint64(pacb[32:], uint64(40+len(kvi)))
	pacb = append(pacb, kvi...)
	if _, err := tryOp(t, "krb.pac", M{"pac": hex.EncodeToString(pacb)}); err != nil {
		t.Errorf("PAC with an empty claims buffer: %v", err)
	}
	// A truncated device-info buffer is skipped by gokrb5, so not refused.
	if err := ndrDecode([]byte{1, 0x10, 8, 0}, new(struct{ A []uint32 })); err != nil {
		t.Errorf("a malformed buffer with no oversized count: %v", err)
	}
}

// Check details carry no JSON body (whose credential fields are withheld
// by key only in the result) and redact recorded secrets before the cut.
func TestSR7BodyDetailRedacts(t *testing.T) {
	const secret = "SR7-DUMMY-SECRET-0123456789"
	if d := bodyDetail(&httpResult{Status: 400, JSON: M{"authorization_header": secret}, Body: []byte(`{"authorization_header":"` + secret + `"}`)}); strings.Contains(d, secret) {
		t.Errorf("JSON credential in a check detail: %s", d)
	}
	rec := &Recorder{}
	rec.addSecret(secret)
	body := strings.Repeat("x", 290) + secret + strings.Repeat("y", 50)
	if d := bodyDetail(&httpResult{Status: 400, Body: []byte(body), rec: rec}); strings.Contains(d, secret[:8]) {
		t.Errorf("a secret across the 300-byte cut leaked: …%s", d[len(d)-40:])
	}
}

// saml.idp_logout counts a Redirect or POST message's XML before parsing
// it, as it does for SOAP: a deflated Redirect of a few KiB inflates to a
// document of more than a million elements.
func TestSR7IdPLogoutRedirectXMLBounded(t *testing.T) {
	xmlDoc := `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_x" Version="2.0">` +
		strings.Repeat("<a/>", maxMessageXMLTokens+10) + `</samlp:LogoutRequest>`
	var z bytes.Buffer
	fw, _ := flate.NewWriter(&z, flate.BestCompression)
	fw.Write([]byte(xmlDoc))
	fw.Close()
	q := "SAMLRequest=" + url.QueryEscape(base64.StdEncoding.EncodeToString(z.Bytes()))
	for _, binding := range []string{"redirect", "post"} {
		l := &idpLogout{c: &Ctx{Args: M{"leeway": 60, "status": "success"}}, sp: &spConfig{EntityID: "https://sp.example"}, spSLO: "http://localhost:1/slo"}
		rr := httptest.NewRecorder()
		var req *http.Request
		if binding == "redirect" {
			req = httptest.NewRequest(http.MethodGet, "/slo?"+q, nil)
		} else {
			req = httptest.NewRequest(http.MethodPost, "/slo", strings.NewReader(q))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		l.receive(rr, req)
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "elements") {
			t.Errorf("%s binding, %d elements: HTTP %d %.200s", binding, maxMessageXMLTokens+10, rr.Code, rr.Body.String())
		}
	}
}

// A token larger than maxJSONBody is not decoded as JSON (a UserInfo
// application/jwt response or a fetched request object reach parseJWT).
func TestSR7ParseJWTBounded(t *testing.T) {
	old := maxJSONBody
	maxJSONBody = 4096
	defer func() { maxJSONBody = old }()
	big := b64url([]byte(`{"alg":"none"}`)) + "." + b64url([]byte(`{"a":"`+strings.Repeat("x", 8192)+`"}`)) + "."
	if _, err := parseJWT(big); err == nil || !strings.Contains(err.Error(), "MiB") {
		t.Errorf("a %d-byte token: %v", len(big), err)
	}
	small := b64url([]byte(`{"alg":"none"}`)) + "." + b64url([]byte(`{"sub":"a"}`)) + "."
	if p, err := parseJWT(small); err != nil || p.Claims["sub"] != "a" {
		t.Errorf("a small token: %v", err)
	}
}
