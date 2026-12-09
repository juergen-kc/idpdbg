package main

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/beevik/etree"
)

// mldsaIdP makes an ML-DSA key and a self-signed certificate for it.
func mldsaIdP(t *testing.T, kind string) (crypto.Signer, *x509.Certificate, string, string) {
	t.Helper()
	key, err := generateKey(kind)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := caTemplate("idp.example "+kind, 1, -1)
	cert, err := sign(tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert, certPEM(cert), keyPEM(key)
}

// TestXMLMLDSA signs SAML messages with ML-DSA and verifies them through
// goxmldsig with the ML-DSA URIs of draft-eastlake-rfc9231bis-xmlsec-uris.
func TestXMLMLDSA(t *testing.T) {
	// The linkname reaches goxmldsig's own table, not an empty map.
	if goxmldsigSigAlgs["http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"] != x509.SHA256WithRSA || goxmldsigSigAlgs[xmldsigMore2026+"ml-dsa-65"] != x509.MLDSA65 {
		t.Fatal("goxmldsig's signature algorithm table is not the one idpdbg extends")
	}
	_, _, rsaPEM, _ := selfSigned(t)
	_, _, ml44PEM, _ := mldsaIdP(t, "ml-dsa-44")
	for _, kind := range []string{"ml-dsa-44", "ml-dsa-65", "ml-dsa-87"} {
		t.Run(kind, func(t *testing.T) {
			key, cert, certPEM, keyPEM := mldsaIdP(t, kind)
			xmlStr := samlResponse(t, key, cert, "_req1", acsURL, "idpdbg")
			uri := xmldsigMore2026 + kind
			if !strings.Contains(xmlStr, `Algorithm="`+uri+`"`) {
				t.Fatalf("SignatureMethod is not %s", uri)
			}
			args := M{"message": base64.StdEncoding.EncodeToString([]byte(xmlStr)), "idp_cert": certPEM,
				"sp_entity_id": "idpdbg", "acs_url": acsURL, "in_response_to": "_req1"}
			res := run(t, "saml.decode", args, nil)
			noFailures(t, res)
			wantStatus(t, res, "assertion: signature", "pass")
			wantStatus(t, res, "assertion: signature algorithm", "info")

			args["message"] = strings.Replace(xmlStr, ">user<", ">admin<", 1)
			wantStatus(t, run(t, "saml.decode", args, nil), "assertion: signature", "fail")
			args["message"] = xmlStr
			for _, other := range []string{rsaPEM, ml44PEM} {
				if other == ml44PEM && kind == "ml-dsa-44" {
					continue
				}
				args["idp_cert"] = other
				wantStatus(t, run(t, "saml.decode", args, nil), "assertion: signature", "fail")
			}
			args["idp_cert"] = certPEM

			// A signature context idpdbg cannot honour is reported, not
			// verified with the empty one.
			doc := etree.NewDocument()
			if err := doc.ReadFromString(xmlStr); err != nil {
				t.Fatal(err)
			}
			sig := doc.FindElement("//Signature")
			obj := sig.CreateElement("ds:Object")
			c := obj.CreateElement("dsig-more:SignatureContext")
			c.CreateAttr("xmlns:dsig-more", xmldsigMore2026)
			c.SetText(base64.StdEncoding.EncodeToString([]byte("saml")))
			withCtx, _ := doc.WriteToString()
			args["message"] = withCtx
			res = run(t, "saml.decode", args, nil)
			if ch := checkOf(res, "assertion: signature"); ch == nil || ch.Status != "fail" || !strings.Contains(ch.Detail, "empty context only") {
				t.Errorf("signature context: %+v", ch)
			}

			// AuthnRequests signed with the ML-DSA SP key, both bindings.
			for _, binding := range []string{"post", "redirect"} {
				req := run(t, "saml.authn_request", M{"sso_url": "https://idp.example/sso", "binding": binding, "sign": true,
					"sp_key": keyPEM, "sp_cert": certPEM, "acs_url": acsURL, "relay_state": "rs"}, nil)
				msg := str(req["encoded"])
				if binding == "redirect" {
					msg = str(req["redirect_url"])
					raw := msg[strings.Index(msg, "?")+1:]
					signed, sigPart, _ := strings.Cut(raw, "&Signature=")
					if !strings.Contains(signed, "SigAlg="+url.QueryEscape(uri)) {
						t.Errorf("SigAlg in %s", signed)
					}
					sigB64, _ := url.QueryUnescape(sigPart)
					s, _ := base64.StdEncoding.DecodeString(sigB64)
					if err := mldsa.Verify(key.Public().(*mldsa.PublicKey), []byte(signed), s, nil); err != nil {
						t.Errorf("redirect signature: %v", err)
					}
				}
				dec := run(t, "saml.decode", M{"message": msg, "idp_cert": certPEM}, nil)
				noFailures(t, dec)
				wantStatus(t, dec, map[string]string{"post": "request: signature", "redirect": "redirect binding signature"}[binding], "pass")
			}
		})
	}
	t.Run("keys idpdbg does not sign XML with", func(t *testing.T) {
		_, _, mlCertPEM, _ := mldsaIdP(t, "ml-dsa-65")
		ecKey, _ := generateKey("ecdsa-p256")
		ecTmpl := caTemplate("ec", 1, -1)
		ecCert, _ := sign(ecTmpl, ecTmpl, ecKey.Public(), ecKey)
		for name, args := range map[string]M{
			"ECDSA":      {"sp_key": keyPEM(ecKey), "sp_cert": certPEM(ecCert)},
			"mismatched": {"sp_key": keyPEM(ecKey), "sp_cert": mlCertPEM},
		} {
			args["sso_url"], args["sign"], args["acs_url"] = "https://idp.example/sso", true, acsURL
			_, err := tryOp(t, "saml.authn_request", args)
			want := map[string]string{"ECDSA": "RSA or ML-DSA", "mismatched": "does not belong"}[name]
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v", name, err)
			}
		}
	})
	if q := xmlAlgQuantum(xmldsigMore2026 + "ml-dsa-65"); q != qsPQ {
		t.Errorf("quantum safety %s", q)
	}
}
