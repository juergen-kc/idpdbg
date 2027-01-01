package main

// Response and reply caps (follow-up to the eighth security review).
// Loopback fixtures and dummy values only.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A response is read only up to defaultResponseBody, unless the request is
// for federation metadata, which may be an aggregate.
func TestSR8DefaultResponseLimit(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("IDPDBG_ALLOWED_HOSTS", "")
	old := defaultResponseBody
	defaultResponseBody = 4096
	defer func() { defaultResponseBody = old }()
	pad := strings.Repeat(" ", 8192)
	meta := `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example">` + pad +
		`<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jwks":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"keys":[]%s}`, pad)
		case "/metadata":
			w.Header().Set("Content-Type", "application/samlmetadata+xml")
			w.Write([]byte(meta))
		}
	}))
	defer srv.Close()
	_, err := runOp(t.Context(), findOp("jwks.fetch"), M{"jwks_uri": srv.URL + "/jwks"}, true, nil)
	if err == nil || !strings.Contains(err.Error(), "exceeds 4096 bytes") {
		t.Errorf("an %d-byte JWKS with a %d-byte limit: %v", len(pad)+12, defaultResponseBody, err)
	}
	if _, err := runOp(t.Context(), findOp("saml.metadata"), M{"idp_metadata": srv.URL + "/metadata"}, true, nil); err != nil {
		t.Errorf("%d-byte metadata: %v", len(meta), err)
	}
}

// A tool result larger than maxMCPReply is not sent over MCP: the call
// returns an error saying so.
func TestSR8MCPReplyCap(t *testing.T) {
	old := maxMCPReply
	maxMCPReply = 2048
	defer func() { maxMCPReply = old }()
	call := func(id int, input string) M {
		in := strings.Join([]string{
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`,
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"tools_encode","arguments":{"input":%q}}}`, id, input),
		}, "\n") + "\n"
		var out bytes.Buffer
		if err := serveMCP(strings.NewReader(in), &out); err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
			var m M
			json.Unmarshal([]byte(line), &m)
			if m["id"] == float64(id) {
				return m["result"].(map[string]any)
			}
		}
		t.Fatalf("no reply to call %d", id)
		return nil
	}
	if r := call(2, "small"); r["isError"] != false {
		t.Errorf("a small result: %v", r)
	}
	r := call(3, strings.Repeat("x", 4096))
	if r["isError"] != true || !strings.Contains(fmt.Sprint(r["content"]), "more than the 2048 bytes idpdbg returns over MCP") || r["structuredContent"] != nil {
		t.Errorf("a large result: isError=%v, %.300v", r["isError"], r["content"])
	}
}
