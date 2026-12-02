package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// URLs a server supplies are held to public addresses unless the caller
// itself pointed idpdbg at a non-public one or allows private URLs.
func TestServerNamedURLPolicy(t *testing.T) {
	policy := func(op string, args M) func(*url.URL) bool {
		t.Helper()
		o := findOp(op)
		full, _, _, err := prepareGuarded(o, args, true)
		if err != nil {
			t.Fatal(err)
		}
		return serverNamedPolicy(&Ctx{Context: context.Background(), Op: o, Args: full})
	}
	u := func(s string) *url.URL { p, _ := url.Parse(s); return p }

	// A public issuer (a literal, so no DNS is needed): its own origin is the
	// caller's, everything else must be public.
	p := policy("oidc.discover", M{"issuer": "https://1.1.1.1/realms/x"})
	if p == nil {
		t.Fatal("no policy for a public issuer")
	}
	for s, want := range map[string]bool{
		"https://1.1.1.1/realms/x/protocol/openid-connect/certs": false, // the caller's origin
		"https://1.1.1.1:8443/jwks":                              true,  // another port is another origin
		"http://127.0.0.1:8080/jwks":                             true,
		"http://169.254.169.254/latest/meta-data/":               true,
	} {
		if got := p(u(s)); got != want {
			t.Errorf("server-named(%s) = %v, want %v", s, got, want)
		}
	}
	// An issuer on a private address lifts the rule for that host (any port)
	// and, being loopback, for loopback, but not for the rest of the network.
	lp := policy("oidc.discover", M{"issuer": "http://127.0.0.1:8080/realms/x"})
	ip := policy("oidc.discover", M{"issuer": "http://10.0.0.5/realms/x"})
	for _, tc := range []struct {
		p    func(*url.URL) bool
		url  string
		want bool
	}{
		{lp, "http://127.0.0.1:8443/jwks", false},
		{lp, "http://localhost:9000/jwks", false},
		{lp, "http://10.0.0.5/jwks", true},
		{lp, "http://169.254.169.254/latest/meta-data/", true},
		{ip, "https://10.0.0.5:8443/jwks", false},
		{ip, "http://10.0.0.6/jwks", true},
		{ip, "http://127.0.0.1/jwks", true},
	} {
		if tc.p == nil || tc.p(u(tc.url)) != tc.want {
			t.Errorf("server-named %s: public-only should be %v", tc.url, tc.want)
		}
	}
	// allow_private_urls lifts it; with no URL from the caller there is none.
	if policy("oidc.discover", M{"issuer": "https://1.1.1.1", "allow_private_urls": true}) != nil {
		t.Error("allow_private_urls did not lift the policy")
	}
	// With no URL from the caller, every URL came with content (a token, an
	// offer, inline metadata) and is held to public addresses.
	if p := policy("jwt.decode", M{"token": "a.b.c"}); p == nil || !p(u("http://127.0.0.1/jwks")) {
		t.Error("no policy without a caller URL")
	}
	// Over MCP a name counts as private only as a literal or a localhost
	// name: a name's own DNS must not lift the rule.
	for host, want := range map[string]bool{"127.0.0.1": true, "10.1.2.3": true, "localhost": true, "kc.localhost": true, "8.8.8.8": false} {
		if got := callerNamedPrivate(&Ctx{Context: context.Background()}, host); got != want {
			t.Errorf("over MCP, %s counted as private: %v", host, got)
		}
	}
	// Defaults and idpdbg's own listeners are not the caller's choice.
	if p := policy("oidc.login", M{"issuer": "https://1.1.1.1", "client_id": "c"}); p == nil || !p(u("http://localhost:8765/callback")) {
		t.Error("the default redirect_uri counted as a caller URL")
	}
}

func TestRecorderHoldsServerNamedURLsPublic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("{}")) }))
	defer srv.Close()
	c := &Ctx{Context: context.Background(), Args: M{"timeout": 5}}
	tc, err := baseTLSConfig(false, "")
	if err != nil {
		t.Fatal(err)
	}
	c.Rec = newRecorder(tc)
	c.Rec.serverNamed = func(u *url.URL) bool { return u.Path == "/from-metadata" }
	if _, err := c.do("GET", srv.URL+"/explicit", nil, nil); err != nil {
		t.Errorf("a caller URL was refused: %v", err)
	}
	_, err = c.do("GET", srv.URL+"/from-metadata", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "non-public") {
		t.Errorf("a server-named loopback URL was fetched: %v", err)
	}
}

// A name resolves once per operation, so it cannot rebind mid-operation.
func TestRecorderPinsDNS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("{}")) }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	lookups := 0
	saved := pinLookup
	t.Cleanup(func() { pinLookup = saved })
	pinLookup = func(_ context.Context, host string) ([]net.IPAddr, error) {
		lookups++
		if lookups > 1 {
			return []net.IPAddr{{IP: net.ParseIP("10.255.255.1")}}, nil // rebound
		}
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	t.Setenv("NO_PROXY", "*")
	tc, _ := baseTLSConfig(false, "")
	c := &Ctx{Context: context.Background(), Args: M{"timeout": 5}, Rec: newRecorder(tc)}
	c.Rec.base.(*http.Transport).DisableKeepAlives = true
	for i := 0; i < 2; i++ {
		if _, err := c.do("GET", "http://pin.test:"+port+"/x", nil, nil); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if lookups != 1 {
		t.Errorf("%d lookups for one name in one operation", lookups)
	}
}
