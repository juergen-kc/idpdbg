package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"strings"
	"testing"
)

func TestTokenSize(t *testing.T) {
	sized := func(n int) string { // a token-shaped string of n bytes with a 100-byte signature
		return "eyJ." + strings.Repeat("a", n-4-101) + "." + strings.Repeat("s", 100)
	}
	for _, tc := range []struct {
		n    int
		want string
	}{{4096, ""}, {4097, "info"}, {8168, "info"}, {8169, "warn"}} {
		var cs Checks
		tokenSizeChecks(&cs, "size", sized(tc.n), "ES256")
		got := ""
		if len(cs) == 1 {
			got = cs[0].Status
		}
		if len(cs) > 1 || got != tc.want {
			t.Errorf("%d bytes: %v, want %q", tc.n, cs, tc.want)
		}
	}

	var pub []byte
	sign := func(t *testing.T, alg string, claims map[string]any) string {
		kp := run(t, "jwt.keygen", M{"alg": alg}, nil)
		priv, _ := json.Marshal(kp["private_jwk"])
		pub, _ = json.Marshal(kp["public_jwk"])
		return str(run(t, "jwt.sign", M{"claims": claims, "key": string(priv)}, nil)["token"])
	}
	small := map[string]any{"sub": "alice"}
	for _, alg := range []string{"ES256", "ML-DSA-44"} {
		if c := checkOf(run(t, "jwt.decode", M{"token": sign(t, alg, small)}, nil), "size"); c != nil {
			t.Errorf("%s: %+v", alg, c)
		}
	}
	// An ML-DSA-65 signature alone is 4412 characters: too much for a cookie.
	tok := sign(t, "ML-DSA-65", small)
	for _, args := range []M{{"op": "jwt.decode"}, {"op": "jwt.verify", "jwks": string(pub)}} {
		op := str(args["op"])
		delete(args, "op")
		args["token"] = tok
		c := checkOf(run(t, op, args, nil), "size")
		if c == nil || c.Status != "info" || !strings.Contains(c.Detail, "4412 of them the signature (ML-DSA-65)") || !strings.Contains(c.Detail, "cookie") {
			t.Errorf("%s: %+v", op, c)
		}
	}
	// ML-DSA-87 with a long group list: too much for a request header.
	groups := make([]string, 200)
	for i := range groups {
		groups[i] = "group-with-a-longish-name-" + strings.Repeat("x", 4)
	}
	c := checkOf(run(t, "jwt.decode", M{"token": sign(t, "ML-DSA-87", map[string]any{"sub": "alice", "groups": groups})}, nil), "size")
	if c == nil || c.Status != "warn" || !strings.Contains(c.Detail, "6170 of them the signature (ML-DSA-87)") || !strings.Contains(c.Detail, "Apache") {
		t.Errorf("ML-DSA-87: %+v", c)
	}
	// The OIDC flows check the ID token they receive.
	idt := signHS([]byte("s"), "HS256", M{"typ": "JWT"}, M{"iss": "https://op.example", "sub": "a", "exp": 4102444800, "groups": groups})
	var cs Checks
	ctx := &Ctx{Context: context.Background(), Args: M{"timeout": 5}}
	ctx.Rec = newRecorder(&tls.Config{})
	validateIDToken(ctx, &cs, M{"issuer": "https://op.example"}, idt, "", "", "")
	if c := checkOf(M{"checks": cs}, "id_token: size"); c == nil || c.Status != "warn" {
		t.Errorf("id_token: %+v", c)
	}
}
