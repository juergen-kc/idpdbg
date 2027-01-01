package main

// Regression tests for the second security review: what a stored credential
// produces must not reach an MCP caller, and identifiers must not lift the
// loopback rule. Dummy values and loopback servers only.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/agent/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func reviewProfile(t *testing.T, prof M) {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "config.json")
	b, _ := json.Marshal(M{"profiles": M{"p": prof}})
	if err := os.WriteFile(cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IDPDBG_CONFIG", cfg)
	t.Setenv("IDPDBG_ALLOWED_HOSTS", "")
	t.Setenv("IDPDBG_PROFILE", "")
}

// A client secret issued at registration with a stored initial access token
// never reaches the MCP caller: since the seventh review that registration is
// refused over MCP, and reading the client back with a stored registration
// access token withholds the secret.
func TestDCRClientSecretWithheldOverMCP(t *testing.T) {
	const iat, rat, sec = "DUMMY-IAT-aaaaaaaa", "DUMMY-RAT-bbbbbbbb", "DUMMY-CLIENT-SECRET-cccccccc"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(M{"client_id": "c1", "client_secret": sec, "registration_access_token": rat})
	}))
	defer srv.Close()
	reviewProfile(t, M{"registration_endpoint": srv.URL + "/reg", "initial_access_token": iat})
	raw := M{"profile": "p", "metadata": M{"client_name": "x", "grant_types": []any{"client_credentials"}}}
	// Over MCP a stored IAT no longer registers at all (TestSR7DCRStoredTokenWrites),
	// so nothing minted with it can reach the caller.
	res, err := runOp(context.Background(), findOp("oidc.register"), raw, false, nil)
	if err == nil {
		t.Fatalf("registration with a stored IAT over MCP was not refused: %v", res)
	}
	if strings.Contains(err.Error(), sec) || strings.Contains(err.Error(), rat) {
		t.Errorf("a credential reached the MCP caller in the refusal: %v", err)
	}
	cli, err := runOp(context.Background(), findOp("oidc.register"), raw, true, nil)
	if b, _ := json.Marshal(cli); err != nil || !strings.Contains(string(b), sec) {
		t.Errorf("CLI should show the client secret: %v %s", err, b)
	}
	// Reading the client back with a stored registration access token is
	// refused over MCP since the eighth review (TestSR8StoredRegistrationRead),
	// so the client secret cannot reach the caller that way either.
	reviewProfile(t, M{"registration_client_uri": srv.URL + "/reg/c1", "registration_access_token": rat})
	if _, err = runOp(context.Background(), findOp("oidc.register_manage"), M{"profile": "p"}, false, nil); err == nil {
		t.Error("register_manage read with a stored token over MCP was not refused")
	} else if strings.Contains(err.Error(), sec) || strings.Contains(err.Error(), rat) {
		t.Errorf("a credential reached the MCP caller in the refusal: %v", err)
	}
}

type reviewAgent struct{ *fakeSPIRE }

func (reviewAgent) CreateJoinToken(context.Context, *agentv1.CreateJoinTokenRequest) (*types.JoinToken, error) {
	return &types.JoinToken{Value: "DUMMY-JOIN-TOKEN-dddddddd", ExpiresAt: time.Now().Add(10 * time.Minute).Unix()}, nil
}

// A join token made with a stored client SVID key is created but not
// returned over MCP.
func TestSPIREJoinTokenWithheldOverMCP(t *testing.T) {
	f := newFakeSPIRE(t)
	sk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	stmpl := &x509.Certificate{SerialNumber: big.NewInt(40), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{{Scheme: "spiffe", Host: "spire.test", Path: "/spire/server"}}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	sder, _ := x509.CreateCertificate(rand.Reader, stmpl, f.ca, sk.Public(), f.caKey)
	tc := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{sder}, PrivateKey: sk}}, ClientAuth: tls.RequireAnyClientCert}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(tc)))
	agentv1.RegisterAgentServer(s, reviewAgent{f})
	go s.Serve(l)
	defer s.Stop()
	ck, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ctmpl := &x509.Certificate{SerialNumber: big.NewInt(41), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{{Scheme: "spiffe", Host: "spire.test", Path: "/admin"}}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	cder, _ := x509.CreateCertificate(rand.Reader, ctmpl, f.ca, ck.Public(), f.caKey)
	cc, _ := x509.ParseCertificate(cder)
	reviewProfile(t, M{"server": l.Addr().String(), "svid": certPEM(cc), "svid_key": keyPEM(ck), "bundle": certPEM(f.ca)})
	res, err := runOp(context.Background(), findOp("spire.join_token"), M{"profile": "p", "trace": true}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(res); strings.Contains(string(b), "DUMMY-JOIN-TOKEN") {
		t.Errorf("a join token made with the stored svid_key reached the MCP caller: %s", b)
	}
	wantStatus(t, res, "join token", "info")
	cli, err := runOp(context.Background(), findOp("spire.join_token"), M{"profile": "p"}, true, nil)
	if err != nil || cli["token"] != "DUMMY-JOIN-TOKEN-dddddddd" {
		t.Errorf("CLI should show the join token: %v %v", err, cli)
	}
}

// jwe.encrypt does not take a stored key over MCP: an oct key would let the
// caller mint JWEs that authenticate under it, which jwe.decrypt and jwt.sign
// already refuse.
func TestJWEEncryptRefusesProfileKeyOverMCP(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "oct.jwk")
	jwk := `{"kty":"oct","k":"QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE"}`
	if err := os.WriteFile(keyPath, []byte(jwk), 0o600); err != nil {
		t.Fatal(err)
	}
	reviewProfile(t, M{"key": keyPath})
	args := M{"profile": "p", "alg": "dir", "enc": "A256GCM", "claims": map[string]any{"sub": "admin"}}
	if res, err := runOp(context.Background(), findOp("jwe.encrypt"), args, false, nil); err == nil {
		t.Errorf("MCP jwe.encrypt used the profile's key: %v", res["token"])
	}
	if _, err := runOp(context.Background(), findOp("jwe.encrypt"), args, true, nil); err != nil {
		t.Errorf("CLI jwe.encrypt with the profile key: %v", err)
	}
	inline := M{"alg": "dir", "enc": "A256GCM", "key": jwk, "payload": "x"}
	if _, err := runOp(context.Background(), findOp("jwe.encrypt"), inline, false, nil); err != nil {
		t.Errorf("MCP jwe.encrypt with the key in the call: %v", err)
	}
}

// expected_aud, origin and expected_origin are identifiers: a localhost value
// must not let a token-named loopback URL past the public-address rule.
func TestIdentifierParamsKeepLoopbackRule(t *testing.T) {
	t.Setenv("IDPDBG_CONFIG", t.TempDir())
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(404)
	}))
	defer srv.Close()
	b := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	tok := b(`{"alg":"ES256","typ":"dc+sd-jwt"}`) + "." + b(`{"iss":"`+srv.URL+`","vct":"x"}`) + "." + b("sig") + "~"
	runOp(context.Background(), findOp("sdjwt.decode"), M{"token": tok, "expected_aud": "http://localhost:3000"}, false, nil)
	if n := hits.Load(); n != 0 {
		t.Errorf("expected_aud=localhost let %d request(s) reach the token's loopback iss", n)
	}
	u, _ := url.Parse("http://127.0.0.1:9999/jwks")
	for _, c := range []struct{ op, param string }{{"vp.dc_response", "origin"}, {"webauthn.decode", "expected_origin"}} {
		o := findOp(c.op)
		args := M{c.param: "http://localhost:8080"}
		if c.op == "vp.dc_response" {
			args["response"] = "{}"
		}
		full, _, _, err := prepareGuarded(o, args, false)
		if err != nil {
			t.Fatalf("%s: %v", c.op, err)
		}
		if p := serverNamedPolicy(&Ctx{Context: context.Background(), Op: o, Args: full}); p == nil || !p(u) {
			t.Errorf("%s %s=localhost lifted the loopback rule", c.op, c.param)
		}
	}
}
