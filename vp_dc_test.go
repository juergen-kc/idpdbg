package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// The OpenID4VPDCAPIHandover example of OpenID4VP 1.0 Appendix B.2.6.2.
func TestDCAPIHandoverVector(t *testing.T) {
	thumb, _ := hex.DecodeString("4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047")
	info := cborEncode([]any{"https://example.com", "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA", thumb})
	if hex.EncodeToString(info) != "837368747470733a2f2f6578616d706c652e636f6d782b6578633767426b786a78317264633975645272766"+
		"54b7653734a4971383061766c58654c4868477771744158204283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047" {
		t.Fatalf("handover info: %x", info)
	}
	st := dcapiSessionTranscript("https://example.com", "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA", thumb)
	want := "82764f70656e4944345650444341504948616e646f7665725820fbece366f4212f9762c74cfdbf83b8c69e371d5d68cea09cb4c48ca6daab761a"
	if !strings.Contains(hex.EncodeToString(st), want) || !strings.HasPrefix(hex.EncodeToString(st), "83f6f6") {
		t.Fatalf("SessionTranscript: %x", st)
	}
}

// A round trip over the Digital Credentials API: the verifier builds the
// request, idpdbg's wallet answers it for the page's origin, and the
// verifier checks the answer.
func TestDCAPIRoundTrip(t *testing.T) {
	is := newMockIssuer(t)
	pid := run(t, "vci.issue", M{"offer": is.offer(), "tx_code": "1234", "allow_private_urls": true}, nil)
	pidCred := pid["credentials"].([]string)[0]
	pk, _ := json.Marshal(pid["holder_key"])
	mdl := run(t, "vci.issue", M{"offer": is.offer(), "tx_code": "1234", "configuration_id": "mdl", "allow_private_urls": true}, nil)
	mdlCred := mdl["credentials"].([]string)[0]
	mk, _ := json.Marshal(mdl["holder_key"])
	issuerPEM := publicKeyPEM(&is.key.PublicKey)
	iacaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: is.mdoc.iaca.Raw}))

	// The verifier's certificate for signed requests.
	vk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	vc := mkCert(t, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "verifier"}, DNSNames: []string{"verifier.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, nil, &vk.PublicKey, vk)
	vkDER, _ := x509.MarshalPKCS8PrivateKey(vk)
	vkPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: vkDER}))
	const origin = "https://verifier.example"

	for _, kind := range []string{"sd-jwt", "mdoc"} {
		for _, mode := range []string{"dc_api", "dc_api.jwt"} {
			for _, signed := range []bool{false, true} {
				name := kind + " " + mode + map[bool]string{true: " signed", false: " unsigned"}[signed]
				t.Run(name, func(t *testing.T) {
					req := M{"origin": origin, "response_mode": mode, "signed": signed}
					cred, holder := pidCred, string(pk)
					if kind == "mdoc" {
						req["doc_type"], req["claims"] = "org.iso.18013.5.1.mDL", "org.iso.18013.5.1/family_name"
						cred, holder = mdlCred, string(mk)
					} else {
						req["vct"], req["claims"] = "urn:eudi:pid:1", "given_name"
					}
					if signed {
						req["request_key"], req["request_cert"] = vkPEM, certPEM(vc)
					}
					dr := run(t, "vp.dc_request", req, nil)
					noFailures(t, dr)
					if !strings.Contains(str(dr["javascript"]), "navigator.credentials.get") {
						t.Errorf("no page code: %v", dr["javascript"])
					}
					rb, _ := json.Marshal(dr["dc_request"])

					present := M{"request": string(rb), "origin": origin, "credential": cred, "holder_key": holder, "trust_anchors": certPEM(vc)}
					wallet := run(t, "vp.present", present, nil)
					noFailures(t, wallet)
					if signed {
						wantStatus(t, wallet, "the origin is in expected_origins (no replay from another site)", "pass")
					}
					answer, _ := json.Marshal(wallet["dc_api_response"])
					if mode == "dc_api.jwt" && !strings.Contains(string(answer), `"response"`) {
						t.Fatalf("not encrypted: %s", answer)
					}

					check := M{"response": string(answer), "verifier_state": dr["verifier_state"], "pem": issuerPEM, "trust_anchors": iacaPEM}
					res := run(t, "vp.dc_response", check, nil)
					noFailures(t, res)
					wantStatus(t, res, "credential query credential answered", "pass")
					if kind == "mdoc" {
						wantStatus(t, res, "credential[0]: device signature", "pass")
						wantStatus(t, res, "credential[0]: docType is the one the query asked for", "pass")
					} else {
						wantStatus(t, res, "credential[0]: vct is one the query asked for", "pass")
						wantStatus(t, res, "credential[0]: KB-JWT aud", "pass")
						wantStatus(t, res, "credential[0]: issuer signature", "pass")
					}

					// The same answer held to a query for another credential type
					// fails: a wallet cannot substitute one from the same issuer.
					var vs M
					json.Unmarshal([]byte(str(dr["verifier_state"])), &vs)
					vs["credential_meta"] = M{"credential": M{"format": map[string]string{"mdoc": "mso_mdoc", "sd-jwt": "dc+sd-jwt"}[kind], "vct_values": []string{"urn:example:other:1"}, "doctype_value": "org.example.other"}}
					vb, _ := json.Marshal(vs)
					swapped := run(t, "vp.dc_response", merge(check, M{"verifier_state": string(vb)}), nil)
					if kind == "mdoc" {
						wantStatus(t, swapped, "credential[0]: docType is the one the query asked for", "fail")
					} else {
						wantStatus(t, swapped, "credential[0]: vct is one the query asked for", "fail")
					}

					// The same answer checked for another page fails the binding.
					check["origin"] = "https://evil.example"
					other := run(t, "vp.dc_response", check, nil)
					if !hasFailure(other) {
						t.Error("a presentation for another origin passed")
					}
				})
			}
		}
	}

	t.Run("signed request replayed from another origin", func(t *testing.T) {
		dr := run(t, "vp.dc_request", M{"origin": origin, "vct": "urn:eudi:pid:1", "signed": true, "request_key": vkPEM, "request_cert": certPEM(vc)}, nil)
		rb, _ := json.Marshal(dr["dc_request"])
		r := run(t, "vp.request", M{"request": string(rb), "origin": "https://evil.example", "trust_anchors": certPEM(vc)}, nil)
		wantStatus(t, r, "the origin is in expected_origins (no replay from another site)", "fail")
		// The wallet does not answer it.
		w := run(t, "vp.present", M{"request": string(rb), "origin": "https://evil.example", "credential": pidCred, "holder_key": string(pk), "trust_anchors": certPEM(vc)}, nil)
		if w["dc_api_response"] != nil {
			t.Error("the wallet answered a request replayed from another origin")
		}
	})

	t.Run("unsigned request details", func(t *testing.T) {
		dr := run(t, "vp.dc_request", M{"origin": origin, "vct": "urn:eudi:pid:1"}, nil)
		data := dr["dc_request"].(M)["data"].(M)
		if data["client_id"] != nil || data["expected_origins"] != nil {
			t.Errorf("unsigned request carries %v", data)
		}
		// A client_id in an unsigned request is ignored, with a warning.
		data["client_id"] = "x509_san_dns:verifier.example"
		rb, _ := json.Marshal(M{"protocol": "openid4vp-v1-unsigned", "data": data})
		wantStatus(t, run(t, "vp.request", M{"request": string(rb), "origin": origin}, nil), "client_id in an unsigned request", "warn")
		if _, err := tryOp(t, "vp.request", M{"request": string(rb)}); err == nil || !strings.Contains(err.Error(), "origin") {
			t.Errorf("no origin: %v", err)
		}
		if _, err := tryOp(t, "vp.request", M{"request": string(rb), "origin": "http://verifier.example"}); err == nil {
			t.Error("an insecure origin was accepted")
		}
	})

	t.Run("wallet error and wrong nonce", func(t *testing.T) {
		dr := run(t, "vp.dc_request", M{"origin": origin, "vct": "urn:eudi:pid:1"}, nil)
		wantStatus(t, run(t, "vp.dc_response", M{"response": `{"error":"access_denied"}`, "verifier_state": dr["verifier_state"]}, nil), "wallet answered with a presentation", "fail")
		rb, _ := json.Marshal(dr["dc_request"])
		wallet := run(t, "vp.present", M{"request": string(rb), "origin": origin, "credential": pidCred, "holder_key": string(pk)}, nil)
		answer, _ := json.Marshal(wallet["dc_api_response"])
		res := run(t, "vp.dc_response", M{"response": string(answer), "origin": origin, "nonce": "not-the-nonce", "pem": issuerPEM}, nil)
		wantStatus(t, res, "credential[0]: KB-JWT nonce", "fail")
	})
}

// A presentation without proof of possession is refused, not just noted.
func TestDCAPIRequiresBinding(t *testing.T) {
	is := newMockIssuer(t)
	pid := run(t, "vci.issue", M{"offer": is.offer(), "tx_code": "1234", "allow_private_urls": true}, nil)
	cred := pid["credentials"].([]string)[0]
	if !strings.HasSuffix(cred, "~") {
		cred = cred[:strings.LastIndex(cred, "~")+1]
	}
	dr := run(t, "vp.dc_request", M{"origin": "https://verifier.example", "vct": "urn:eudi:pid:1"}, nil)
	ans, _ := json.Marshal(M{"vp_token": M{"credential": []string{cred}}}) // no KB-JWT
	res := run(t, "vp.dc_response", M{"response": string(ans), "verifier_state": dr["verifier_state"], "pem": publicKeyPEM(&is.key.PublicKey)}, nil)
	wantStatus(t, res, "credential[0]: bound to this origin and nonce (KB-JWT by the holder key)", "fail")

	mdl := run(t, "vci.issue", M{"offer": is.offer(), "tx_code": "1234", "configuration_id": "mdl", "allow_private_urls": true}, nil)
	// An mdoc as issued (IssuerSigned) has no device authentication at all.
	ans, _ = json.Marshal(M{"vp_token": M{"credential": []string{mdl["credentials"].([]string)[0]}}})
	res = run(t, "vp.dc_response", M{"response": string(ans), "verifier_state": dr["verifier_state"]}, nil)
	wantStatus(t, res, "credential[0]: bound to this origin and nonce (device signature over the session)", "fail")
}
