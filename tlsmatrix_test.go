package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func matrixCert(t *testing.T, key crypto.Signer) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: fmt.Sprintf("%T", key)},
		DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// matrixServer is a Go TLS server with the given groups and certificates,
// completing handshakes until the test ends. It records the SNI it saw.
func matrixServer(t *testing.T, cfg *tls.Config) (addr string, snis chan string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	snis = make(chan string, 256)
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		snis <- h.ServerName
		return nil, nil
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				tls.Server(conn, cfg).Handshake()
			}()
		}
	}()
	return l.Addr().String(), snis
}

func TestTLSMatrix(t *testing.T) {
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	mk, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	ecCert, rsaCert, mlCert := matrixCert(t, ek), matrixCert(t, rk), matrixCert(t, mk)

	t.Run("groups and signature schemes", func(t *testing.T) {
		addr, snis := matrixServer(t, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{ecCert, mlCert},
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024, tls.CurveP256}})
		dial := func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp", addr) }
		m, err := runTLSMatrix(context.Background(), dial, "localhost", 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"secp256r1", "MLKEM1024", "X25519MLKEM768", "SecP384r1MLKEM1024"}; !slices.Equal(m.Groups, want) {
			t.Errorf("groups %v, want %v (%v)", m.Groups, want, m.Out["groups"])
		}
		if want := []string{"MLKEM1024", "X25519MLKEM768", "SecP384r1MLKEM1024"}; !slices.Equal(m.PQGroups, want) {
			t.Errorf("post-quantum groups %v, want %v", m.PQGroups, want)
		}
		// x25519 is refused with an alert; x448 too, probed with an empty
		// key share.
		for _, e := range m.Out["groups"].([]M) {
			if (e["group"] == "x25519" || e["group"] == "x448") && e["refused_with"] != "handshake_failure" {
				t.Errorf("%v: %v", e["group"], e)
			}
		}
		if want := []string{"ecdsa_secp256r1_sha256", "mldsa65"}; !slices.Equal(m.Schemes, want) {
			t.Errorf("schemes %v, want %v (%v)", m.Schemes, want, m.Out["signature_algorithms"])
		}
		if k := keyDescription(certKey(m.Certs["mldsa65"])); k != "ML-DSA-65" {
			t.Errorf("mldsa65 certificate key %s", k)
		}
		if m.Out["probed_over"] != "secp256r1" {
			t.Errorf("probed over %v", m.Out["probed_over"])
		}
		if c := m.CNSA; c == nil || c.OK || !slices.Equal(c.Missing, []string{"ML-DSA-87 handshake signature"}) {
			t.Errorf("CNSA 2.0: %+v", c)
		}
		if sni := <-snis; sni != "localhost" {
			t.Errorf("SNI %q", sni)
		}
	})

	t.Run("every computable group completes the key schedule", func(t *testing.T) {
		// One handshake per group, decrypting the server's Certificate.
		for _, g := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024} {
			addr, _ := matrixServer(t, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{rsaCert}, CurvePreferences: []tls.CurveID{g},
				CipherSuites: nil})
			p := &tlsMatrixProbe{dial: func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp", addr) }, timeout: 5 * time.Second}
			chain, err := p.signature(context.Background(), uint16(g), 0x0805)
			if err != nil || len(chain) != 1 || keyDescription(certKey(chain[0])) != "RSA 2048" {
				t.Errorf("%v: %v %v", g, chain, err)
			}
		}
	})

	t.Run("TLS 1.2 only", func(t *testing.T) {
		addr, _ := matrixServer(t, &tls.Config{MaxVersion: tls.VersionTLS12, Certificates: []tls.Certificate{rsaCert}})
		m, err := runTLSMatrix(context.Background(), func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp", addr) }, "", 5*time.Second)
		if err != nil || !m.NoTLS13 {
			t.Fatalf("%v %v", m, err)
		}
	})

	t.Run("nothing listening", func(t *testing.T) {
		addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
		if _, err := runTLSMatrix(context.Background(), func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp", addr) }, "", time.Second); err == nil {
			t.Fatal("no error")
		}
	})

	t.Run("tls.probe", func(t *testing.T) {
		addr, _ := matrixServer(t, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{rsaCert}, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}})
		res := run(t, "tls.probe", M{"host": addr, "matrix": true, "versions": false, "timeout": 5}, nil)
		wantStatus(t, res, "TLS 1.3 key exchange groups", "warn")
		wantStatus(t, res, "TLS 1.3 signature algorithms", "info")
		if c := checkOf(res, "TLS 1.3 signature algorithms"); !strings.Contains(c.Detail, "rsa_pss_rsae_sha256") || strings.Contains(c.Detail, "ecdsa") {
			t.Errorf("detail: %s", c.Detail)
		}
		sup := res["tls13_support"].(M)
		if !slices.Equal(sup["supported_groups"].([]string), []string{"secp256r1", "x25519"}) {
			t.Errorf("supported groups %v", sup["supported_groups"])
		}

		// Without matrix: no extra handshakes.
		res = run(t, "tls.probe", M{"host": addr, "versions": false, "timeout": 5}, nil)
		if res["tls13_support"] != nil || checkOf(res, "TLS 1.3 key exchange groups") != nil {
			t.Error("matrix ran without matrix=true")
		}
	})

	t.Run("pqc.assess finds the ML-DSA certificate offered only on request", func(t *testing.T) {
		addr, _ := matrixServer(t, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{ecCert, mlCert},
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}})
		res := run(t, "pqc.assess", M{"hosts": addr, "matrix": true, "cbom": true, "timeout": 5}, nil)
		noFailures(t, res)
		wantStatus(t, res, "ML-DSA certificate", "pass")
		if c := checkOf(res, "ML-DSA certificate"); !strings.Contains(c.Detail, "mldsa65 (ML-DSA-65 key)") {
			t.Errorf("detail: %s", c.Detail)
		}
		ep := res["tls"].([]M)[0]
		if ep["tls13_support"] == nil || !slices.Equal(ep["post_quantum_groups"].([]string), []string{"X25519MLKEM768"}) {
			t.Errorf("endpoint: %v", ep)
		}
		var suite M
		for _, comp := range res["cbom"].(M)["components"].([]M) {
			if pp, ok := comp["cryptoProperties"].(M)["protocolProperties"].(M); ok {
				suite = pp["cipherSuites"].([]M)[0]
			}
		}
		if !slices.Equal(suite["tlsGroups"].([]string), []string{"secp256r1", "X25519MLKEM768"}) ||
			!slices.Equal(suite["tlsSignatureSchemes"].([]string), []string{"ecdsa_secp256r1_sha256", "mldsa65"}) {
			t.Errorf("CBOM cipher suite: %v", suite)
		}
	})
}

func TestTLSMatrixCNSA(t *testing.T) {
	k87, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	k65, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	self87 := matrixCert(t, k87)
	// An ML-DSA-87 key in a certificate an ML-DSA-65 CA signed.
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ML-DSA-65 CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, k65.Public(), k65)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, k87.Public(), k65)
	if err != nil {
		t.Fatal(err)
	}
	by65 := tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: k87}

	probe := func(t *testing.T, cert tls.Certificate, groups ...tls.CurveID) (*tlsMatrixResult, M) {
		t.Helper()
		addr, _ := matrixServer(t, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, CurvePreferences: groups})
		dial := func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp", addr) }
		m, err := runTLSMatrix(context.Background(), dial, "localhost", 5*time.Second)
		if err != nil || m.CNSA == nil {
			t.Fatalf("%v %v", m, err)
		}
		return m, run(t, "tls.probe", M{"host": addr, "matrix": true, "versions": false, "timeout": 5}, nil)
	}

	t.Run("ML-KEM-1024 and an ML-DSA-87 certificate", func(t *testing.T) {
		m, res := probe(t, self87, tls.MLKEM1024, tls.X25519)
		if !m.CNSA.OK || !slices.Equal(m.Out["cnsa2"].(M)["certificate_signatures"].([]string), []string{"ML-DSA-87"}) {
			t.Errorf("%+v %v", m.CNSA, m.Out["cnsa2"])
		}
		wantStatus(t, res, "CNSA 2.0 TLS", "pass")
	})

	t.Run("only the hybrid", func(t *testing.T) {
		m, res := probe(t, self87, tls.SecP384r1MLKEM1024)
		if m.CNSA.OK || len(m.CNSA.Missing) != 1 || !strings.Contains(m.CNSA.Missing[0], "SecP384r1MLKEM1024") {
			t.Errorf("%+v", m.CNSA)
		}
		wantStatus(t, res, "CNSA 2.0 TLS", "info")
	})

	t.Run("an ML-DSA-87 key signed with ML-DSA-65", func(t *testing.T) {
		m, _ := probe(t, by65, tls.MLKEM1024)
		if m.CNSA.OK || len(m.CNSA.Missing) != 1 || !strings.Contains(m.CNSA.Missing[0], "signed with ML-DSA-65") {
			t.Errorf("%+v", m.CNSA)
		}
	})

	t.Run("the CNSA handshake fails: the matrix's leaf is graded", func(t *testing.T) {
		// The matrix saw ML-KEM-1024 and an ML-DSA-87 leaf signed with
		// ML-DSA-65; the CNSA handshake itself fails (this server has no
		// ML-KEM-1024), as a server finding no chain for
		// signature_algorithms_cert would refuse it.
		addr, _ := matrixServer(t, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{by65}, CurvePreferences: []tls.CurveID{tls.X25519}})
		p := &tlsMatrixProbe{dial: func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp", addr) }, sni: "localhost", timeout: 5 * time.Second}
		leaf, _ := x509.ParseCertificate(leafDER)
		c, _ := p.cnsa(context.Background(), &tlsMatrixResult{Groups: []string{"MLKEM1024"}, Schemes: []string{"mldsa87"}, Certs: map[string]*x509.Certificate{"mldsa87": leaf}})
		if c.OK || c.Err == "" || len(c.Missing) != 1 || !strings.Contains(c.Missing[0], "signed with ML-DSA-65") {
			t.Errorf("%+v", c)
		}
	})

	t.Run("pqc.assess", func(t *testing.T) {
		addr, _ := matrixServer(t, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{self87}, CurvePreferences: []tls.CurveID{tls.MLKEM1024}})
		res := run(t, "pqc.assess", M{"hosts": addr, "matrix": true, "timeout": 5}, nil)
		noFailures(t, res)
		wantStatus(t, res, "TLS "+addr+": CNSA 2.0", "pass")
	})

	t.Run("the parts work, the handshake does not", func(t *testing.T) {
		var cs Checks
		cnsaTLSCheck(&cs, "c", &cnsaTLSResult{Err: "the server refused: handshake_failure"})
		if len(cs) != 1 || cs[0].Status != "info" || !strings.Contains(cs[0].Detail, "each work") {
			t.Errorf("%+v", cs)
		}
		cs = nil
		cnsaTLSCheck(&cs, "c", nil)
		if len(cs) != 0 {
			t.Errorf("%+v", cs)
		}
	})
}

func TestTLSHelloMarshal(t *testing.T) {
	// The ClientHello parses as one: Go's server reads it, and the
	// fields come out as built.
	h := tlsHello{sni: "a.example", group: 0x11ec, sigs: []uint16{0x0905}, sigsCert: tlsCertSchemes}
	msg, record, err := h.marshal()
	if err != nil {
		t.Fatal(err)
	}
	if record[0] != 22 || int(record[3])<<8|int(record[4]) != len(msg) || msg[0] != 1 {
		t.Fatalf("record header % x", record[:5])
	}
	if !strings.Contains(string(msg), "a.example") {
		t.Error("no SNI")
	}
}
