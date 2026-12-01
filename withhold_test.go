package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Over MCP, what a stored credential produces (tokens, signed request
// objects) must not reach the caller, who could relay it anywhere.
func TestStoredCredentialOutputsWithheld(t *testing.T) {
	opKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	op := mockOP(t, opKey)
	clientKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(clientKey)
	keyFile := filepath.ToSlash(filepath.Join(t.TempDir(), "client.pem"))
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IDPDBG_CONFIG", t.TempDir()+"/config.json")
	cfg := `{"profiles":{"svc":{"issuer":"` + op.URL + `","client_id":"svc","client_secret":"s3cret","client_auth":"post"},
		"jar":{"client_id":"client1","client_key":"` + keyFile + `","authorization_endpoint":"https://idp.example/authorize","token_endpoint":"https://idp.example/token"}}}`
	if err := os.WriteFile(configPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	t.Run("tokens minted with a stored secret", func(t *testing.T) {
		cli, err := runOp(ctx, findOp("oidc.client_credentials"), M{"profile": "svc"}, true, nil)
		if err != nil || !strings.HasPrefix(str(cli["response"].(map[string]any)["access_token"]), "eyJ") {
			t.Fatalf("CLI: the token should be shown: %v %v", err, cli["response"])
		}
		res, err := runOp(ctx, findOp("oidc.client_credentials"), M{"profile": "svc", "trace": true}, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(res)
		if strings.Contains(string(b), "eyJ") || strings.Contains(string(b), "s3cret") {
			t.Errorf("a minted token reached the MCP caller: %s", b)
		}
		wantStatus(t, res, "tokens", "info")
		for _, ex := range res["http_trace"].([]any) {
			if body := str(ex.(map[string]any)["response_body"]); body != "" && !strings.HasPrefix(body, "[withheld") {
				t.Errorf("a response body reached the MCP caller: %s", body)
			}
		}
		if res["access_token_decoded"] == nil {
			t.Error("decoded claims should still be shown")
		}
		// A secret passed in the call shows what it got.
		own, err := runOp(ctx, findOp("oidc.client_credentials"), M{"issuer": op.URL, "client_id": "svc", "client_secret": "s3cret", "client_auth": "post"}, false, nil)
		if err != nil || !strings.HasPrefix(str(own["response"].(map[string]any)["access_token"]), "eyJ") {
			t.Errorf("explicit secret: token withheld: %v %v", err, own["response"])
		}
	})

	t.Run("request objects signed with a stored key", func(t *testing.T) {
		base := M{"profile": "jar", "redirect_uri": "http://localhost:8765/cb", "jar": true, "scope": "openid"}
		if _, err := runOp(ctx, findOp("oidc.auth_url"), base, false, nil); err == nil {
			t.Error("MCP caller got a request object signed with the profile's client_key")
		}
		res, err := runOp(ctx, findOp("oidc.auth_url"), base, true, nil)
		if err != nil || !strings.Contains(str(res["authorization_url"]), "request=") {
			t.Fatalf("CLI JAR: %v %v", err, res)
		}
		for _, claim := range []string{"iss", "sub", "aud", "exp"} {
			raw := M{"extra": map[string]any{claim: "forged"}}
			for k, v := range base {
				raw[k] = v
			}
			if _, err := runOp(ctx, findOp("oidc.auth_url"), raw, true, nil); err == nil {
				t.Errorf("an authorization parameter %q overrode a request-object claim", claim)
			}
		}
	})
}

// Tokens nested the GNAP way ({"value": ...}) are found too.
func TestCollectMintedGNAP(t *testing.T) {
	res := M{"response": map[string]any{
		"access_token": map[string]any{"value": "gnap-access-1234", "manage": map[string]any{"access_token": map[string]any{"value": "gnap-manage-5678"}}},
		"continue":     map[string]any{"access_token": map[string]any{"value": "gnap-continue-90"}},
	}}
	var minted []string
	collectMinted(res, &minted)
	if len(minted) != 3 {
		t.Errorf("found %v", minted)
	}
}
