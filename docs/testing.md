# Tested against real systems, and what isn't covered

idpdbg's unit tests run against mock servers. These checks ran against real
ones; the CI jobs repeat most of them on every push. How to run them locally
is in [development.md](development.md#interop-tests).

## Systems

- Active Directory on Windows Server 2022, with AD CS and only TLS 1.2
  enabled: `krb kinit`, `service_ticket` with PAC verification, `s4u`
  (classic and resource-based), `fast`, `pkinit` with a key file and with a
  YubiKey PIV key, KDC discovery through DNS SRV, `ldap` over LDAP, LDAPS and
  StartTLS including password change and reset, `spnego http` against IIS,
  and `pki crl` reading AD CS's base and delta CRLs from the directory
  (`scripts/smoke.sh adlab` repeats most of this).
  Behaviour idpdbg recognises and explains there:
  - S4U2Proxy accepts only forwardable S4U2Self evidence, for resource-based
    delegation too; sensitive accounts and Protected Users members are
    refused, which idpdbg reads from the PAC.
  - The KDC advertises FAST only when its policy is "Always provide claims".
  - PKINIT works in Diffie-Hellman mode; public-key encryption mode is
    refused with KDC_ERR_ETYPE_NOSUPP. The AS-REP returns the PKAuthenticator
    nonce, the KDC signs with SHA-1, and certificates need a strong mapping.
    It sends no PA_PKINIT_KX, and has no anonymous PKINIT.
  - AD CS publishes its CRLs at host-less `ldap:///` locations in the
    configuration partition, which anonymous reads may not see, and issues
    a base and a delta CRL with the same number. When the CA cannot publish
    (here: the VM was suspended for days), the delta CRL expires and the KDC
    refuses PKINIT with KDC_ERR_CLIENT_NOT_TRUSTED; `pki crl` reports the
    certificate as undetermined and says why.
- AD FS on the same Windows Server 2022 (by hand; idpdbg run on the domain
  controller, against relying parties with and without an encryption
  certificate): `wstrust issue` over WS-Trust 1.3 and 2005 usernamemixed,
  bearer SAML 2.0 and SAML 1.1 tokens checked against the federation
  metadata, tokens encrypted to the relying party (AES-256-CBC, which
  idpdbg warns about) and decrypted, and symmetric proof keys computed with
  PSHA1 and confirmed in the token; a wrong password gets
  FailedAuthentication. Asymmetric proof keys at certificatemixed, with
  alice's AD CS certificate as the credential and proof key: SAML 2.0, SAML
  1.1 and encrypted tokens whose holder-of-key confirmation is that
  certificate. Behaviour idpdbg recognises and explains there, as AD FS's
  faults are generic and the reason is only in its event log or WCF's
  trace:
  - AD FS issues symmetric proof keys only for relying parties with an
    encryption certificate (ID4007).
  - An asymmetric proof key needs proof of possession (ID3092): the request
    signed with it, over the Timestamp and the To header, and the
    certificate itself in UseKey (AD FS cannot read a token reference or
    match an RSAKeyValue there: ID3165, ID4065). usernamemixed accepts no
    certificate at all, certificatemixed only an rsa-sha1 signature
    (algorithm suite Basic256) and only from a certificate whose chain it
    trusts (ID4070 for a self-signed one).
  - It supports only Issue: Validate, Renew and Cancel are refused
    (ID3141). The 2005 endpoint takes SOAP 1.2 only (HTTP 415 for 1.1).
- Keycloak 26.8, in CI on every push (`interop_test.go`, realm in
  `testdata/keycloak`). The OIDC side covers:
  - discovery, JWKS, and browser login with PKCE (client secret, or
    private_key_jwt with PAR, signed request objects and DPoP);
  - the client credentials, password, refresh and device grants;
  - token exchange, introspection, UserInfo and revocation;
  - dynamic registration with read and delete, and RP-initiated logout;
  - the RFC 9700 probes and strict mode;
  - a FAPI 2.0 client (Keycloak's FAPI 2.0 DPoP client policy) with `--fapi`
    and its probes;
  - `pqc assess` of its discovery document, JWKS and SAML metadata, with
    a CBOM;
  - as the authorization server of an MCP server (a stand-in answering 401
    with RFC 9728 metadata), `oidc resource --mcp`: its path-inserted
    RFC 8414 metadata is found first, as MCP requires, and it passes the
    issuer, PKCE and `iss` checks. It offers Dynamic Client Registration
    but not Client ID Metadata Documents, which idpdbg warns about. With
    Keycloak's tokens, the stand-in (checking them with `jwt verify`)
    accepts one for its audience and refuses one for another with 401
    `invalid_token`.

  The SAML side covers metadata, SP-initiated login and Single Logout,
  both plain and with signed requests and encrypted assertions, and
  IdP-initiated logout through the browser, with Keycloak's session
  checked to be gone afterwards. As an OID4VCI issuer (its `oid4vc-vci`
  feature), Keycloak issues an SD-JWT VC through the authorization code
  flow, asked for by scope, and by scope with authorization_details, with
  PAR, a nonce and a proof of possession. It needs the credential's scope
  even when authorization_details names the credential, which OID4VCI does
  not require; idpdbg says so. It also signs credentials only with a
  CA-issued certificate (HAIP), so the test realm loads one from a keystore. Behaviour
  idpdbg explains there:
  - Introspection reports a token inactive when the asking client isn't in
    its audience.
  - The device grant needs PKCE (`--pkce`) when the client requires it.
- Keycloak with ML-DSA keys, in CI on every push from a pinned nightly
  build (`interop_pq_test.go`, `scripts/keycloak-pq.sh`, realm in
  `testdata/keycloak-pq`; quay.io deletes old nightlies, so CI skips the
  job with a warning once the pinned one is gone, and the weekly
  `keycloak-pin` workflow tries the current nightly against these tests
  and, if they pass, offers the new pin in an issue): a JWKS with ML-DSA-65 and ML-DSA-87 (`AKP`)
  keys next to an RSA key, RS256 ID tokens verified among them, and
  `pqc assess`. Keycloak's main branch publishes ML-DSA keys behind the
  experimental `oauth-ml-dsa` feature but cannot sign with them yet; the
  ML-DSA token tests skip there. Against a build of keycloak/keycloak#50358
  (ML-DSA signing, under review; `KC_PQ_IMAGE` selects the image) they
  pass: ML-DSA-65 ID and access tokens, an ML-DSA-87 access token, and
  `at_hash` computed with SHAKE256 as the OpenID Connect Token Hash
  Algorithm Implementer's Guide specifies. Before that guide, idpdbg used
  SHA-256 there and reported a mismatch. The same realm takes ML-DSA
  passkeys (experimental feature `webauthn-ml-dsa`, verified by
  WebAuthn4j): the software authenticator registers an ML-DSA-44, -65 and
  -87 passkey through the `webauthn-register` required action, with packed
  self attestation so that Keycloak verifies an ML-DSA signature, and a
  passkey with a broken attestation signature is refused. Each passkey then
  signs in at a client whose browser flow asks for it after the password
  (a copy of the default flow with its WebAuthn step turned on), so
  WebAuthn4j verifies an ML-DSA assertion too; an assertion with a broken
  signature is refused.
- Samba 4.22 as an AD domain controller (functional level 2016), in CI on
  every push (`interop_samba_test.go`, set up by `testdata/samba`). It covers:
  - kinit, keytabs, service tickets with PAC verification, and RC4 tickets
    flagged as Kerberoastable;
  - S4U classic and resource-based, and refusals for sensitive users;
  - FAST;
  - TLS on LDAPS, LDAP over LDAPS and StartTLS: binds, decoded attributes,
    password change, wrong-password and reset, and add, modify, compare,
    rename and delete;
  - CRLs read from the directory: a base and a delta CRL published where
    Active Directory Certificate Services puts them (`CN=CDP,CN=Public Key
    Services` in the configuration partition), found through a host-less
    `ldap:///` location and read as an ordinary user
    (`interop_samba_crl_test.go`).

  Where Samba differs from Active Directory:
  - It makes S4U2Self evidence forwardable only for accounts trusted for
    protocol transition, so resource-based delegation needs that too.
  - It advertises FAST by default.
  - It demands pre-authentication even for accounts with `DONT_REQ_PREAUTH`.
- i2scim 0.10.6, a SCIM 2.0 server, in CI on every push
  (`interop_scim_test.go`). It covers discovery, both lifecycle scenarios,
  filters, wrong credentials and bulk. Where it departs from RFC
  7643/7644, and idpdbg says so:
  - its responses carry no `Content-Type` header;
  - its ServiceProviderConfig has no `etag` member;
  - its error messages give `status` as a number, not a string;
  - it creates a User without `userName`;
  - it advertises bulk as unsupported, yet answers `/Bulk`.
- MIT Kerberos 1.21, in CI on every push (`interop_mit_test.go`, set up by
  `testdata/mitkdc`). It covers:
  - kinit, with a principal lacking pre-authentication flagged as AS-REP
    roastable;
  - service tickets with MIT's PAC;
  - S4U2Self, and S4U2Proxy refused by its db2 database and explained;
  - FAST, armored by a service account's TGT, by anonymous PKINIT and by
    a cross-realm TGT from a second realm (OTHER.TEST) that MIT.TEST trusts;
  - SPAKE pre-authentication (RFC 9588) in all four groups, a wrong
    password refused, and SPAKE inside FAST;
  - PKINIT in both Diffie-Hellman and public-key encryption mode, and
    anonymous PKINIT with the KDC's contribution to the session key.

  MIT signs the request's nonce in KDCDHKeyInfo, the mirror image of
  Active Directory's AS-REP nonce, and encrypts the public-key reply with
  3DES although AES was offered. It sends PA_PKINIT_KX only for anonymous
PKINIT, although RFC 8062 says it should with Diffie-Hellman too.
- FreeRADIUS 3.2.11, in CI on every push (`interop_radius_test.go`, set up
  by `scripts/freeradius.sh`, configured in `testdata/freeradius`): PAP,
  CHAP and MS-CHAPv2 accepted, with MS-CHAPv2's authenticator response
  matching and the MPPE keys hidden; the VLAN tunnel attributes, Class and
  Reply-Message decoded; an MS-CHAPv2 rejection with its error code 691; a
  wrong shared secret met with silence; Status-Server; and RadSec with a
  client certificate from idpdbg's test CA (refused without one). FreeRADIUS
  has the BlastRADIUS fixes: it puts Message-Authenticator first in every
  response and drops idpdbg's probe without one. Access-Challenge, and a
  server without those fixes, are tested against a mock server.

  EAP against the same server, over TLS 1.2 and 1.3: EAP-TLS with a client
  certificate, PEAP with MS-CHAPv2, and EAP-TTLS with PAP and with
  MS-CHAPv2, each after a Nak to FreeRADIUS's default of MD5, with the
  server certificate checked against the CA and name, and the MS-MPPE keys
  in the Access-Accept equal to the MSK idpdbg derives from the TLS session
  (RFC 5216, RFC 5281, RFC 9190 and RFC 9427). Wrong passwords are
  rejected; a server name that does not match stops the exchange before
  the inner credentials; and PEAP runs over RadSec with 200-byte fragments.
  TEAP with inner EAP-MSCHAPv2 runs over TLS 1.2, which FreeRADIUS 3.2
  forces for TEAP: idpdbg verifies the server's Crypto-Binding (the
  Compound MAC over keys chained from the tunnel and the MS-CHAPv2 keys)
  and finds the MS-MPPE keys equal to the MSK at the end of that chain.
  FreeRADIUS sends Identity-Type without the mandatory bit and refuses it
  with the bit set, so idpdbg answers as the server asked. TEAP with inner
  EAP-TLS (a machine, by its client certificate; TLS 1.3 inside the TLS 1.2
  tunnel) and with a machine's EAP-TLS chained to a user's EAP-MSCHAPv2,
  which a FreeRADIUS policy asks for by the outer identity: idpdbg checks
  the EMSK and MSK Compound MACs of the first method and the MSK Compound
  MAC of the second, and the MPPE keys against the MSK at the end of the
  chain.
  FreeRADIUS sends PEAP's inner Identity request with an EAP header but
  wants the answer without one, as Windows sends it. A mock EAP server
  (Go's TLS server behind the mock RADIUS server) covers the same methods
  on every platform, plus a client certificate from another CA, an
  untrusted server certificate, and MPPE keys that differ from the MSK;
  for TEAP also Basic-Password-Auth (whose all-zero inner key is a
  warning), inner EAP-TLS over TLS 1.2 and 1.3, a machine's EAP-TLS
  chained to a user's EAP-MSCHAPv2, a forged MSK Compound MAC (answered
  with Error 2006) and a forged EMSK Compound MAC (Error 2008), a server
  that sends only the MSK Compound MAC for EAP-TLS (an info check), and a
  missing Crypto-Binding (answered with a Result of failure).

  Accounting against the same server: a session's Start, Interim-Update
  and Stop, with a byte count over 4 GiB sent as gigawords, with and
  without Message-Authenticator, over UDP and RadSec; and CoA and
  Disconnect requests to its dynamic authorization listener, which acts as
  a NAS: acknowledged for a session it knows by User-Name or
  Acct-Session-Id, and refused with a NAK carrying Error-Cause 503 for one
  it does not. FreeRADIUS accepts the request authenticators and the
  Message-Authenticator computed with the authenticator zeroed (RFC 2866,
  RFC 5176). The mock server covers the same, and the decoding of signed
  requests.
- SSFgo 0.4.2's conformance transmitter, an independent SSF 1.0 and CAEP
  implementation, in CI on every push (`interop_ssf_test.go`, set up by
  `scripts/ssf.sh`, pinned in `testdata/ssf`). It covers discovery of an
  issuer with a path, poll and push streams, verification, the three CAEP
  events of the interoperability profile with `iss_sub`, `email` and
  `opaque` subjects, acknowledgement, stream status and subjects, a wrong
  audience, token and stream refused, and deletion. It requires an https
  push endpoint, as RFC 8935 does, which `ssf receive` had not offered, and
  verifies a new stream on its own with a verification event that has no
  `state`, which `ssf receive` had mistaken for a wrong answer to its own
  request.
- OpenSSL 3.5, in CI on every push (`interop_openssl_test.go`, set up by
  `scripts/openssl.sh`, configured in `testdata/openssl`): the TLS 1.3
  support matrix of two `s_server`s. One accepts only X448, ffdhe2048,
  ML-KEM-512, ML-KEM-768 and the two ML-KEM-768 hybrids, and has an
  ML-DSA-65 and an ECDSA certificate; the other has OpenSSL's default
  groups and an RSA and an Ed448 certificate. idpdbg finds exactly those
  groups, the ones it cannot compute a key share for through the server's
  HelloRetryRequest, and exactly those signature algorithms, each with its
  certificate (Ed448 named although Go cannot parse it); `pqc assess`
  reports the ML-DSA certificate that the server sends only to clients
  offering ML-DSA. Two more servers have an ML-DSA-87 certificate and only
  ML-KEM-1024: with TLS_AES_256_GCM_SHA384 the CNSA 2.0 handshake
  completes; with only TLS_AES_128_GCM_SHA256 the group and the signature
  each work, the CNSA 2.0 handshake is refused, and idpdbg says so. Go's
  own TLS server covers the same on every platform,
  with every group idpdbg computes taken through to the decrypted
  certificate.
- The public test transmitter ssf.caep.dev, by hand with a token from its
  website: discovery, a poll stream created, read, listed, paused,
  re-enabled and updated, verification with the state echoed, and polling
  with acknowledgement. Its verification and stream-updated events and a
  session-revoked event sent from its website pass the SET checks and,
  under `--caep-interop`, the profile, except where caep.dev departs from
  it: it announces implementer's draft `1_0-ID2` where the profile needs
  `1_0` or later, its session-revoked has no `reason_admin`, and it
  answers 404 instead of an empty list when asked for its streams before
  there are any (SSF 1.0 §8.1.1.2). It offers no subject endpoints. Found
  there and fixed in idpdbg: the profile check took stream-updated's
  opaque stream subject, which SSF 1.0 §8.1.5 requires, for a breach, and
  `ssf transmit` answered `null` instead of an empty list.
  The other way round, the same job runs SSFgo's receiver, held to the CAEP
  Interoperability Profile (`testdata/ssf/receiver`), against `ssf
  transmit`, by poll and by push: it accepts idpdbg's transmitter under the
  profile, handles the verification and three CAEP events, and refuses
  SETs with a bad signature, an unknown key, a wrong issuer or a wrong
  audience with the RFC 8935 error codes. SSFgo's transmitter passes
  `ssf discover --caep-interop`.
- SPIRE 1.16, a server with one agent attested by join token, in CI on
  every push (`interop_spire_test.go`, set up by `scripts/spire.sh`). It
  covers the server API over mTLS with an admin X509-SVID (server, CA and
  bundle state, agents, entries created, listed and deleted, X509- and
  JWT-SVIDs minted and checked, join tokens), administration (an X.509
  authority prepared, a JWT authority prepared, activated, tainted and
  revoked, a federation relationship created, updated and deleted, a
  federated bundle set and deleted, a refresh from an unreachable endpoint
  reported, and the agent banned and deleted), the server refused when its
  CA is not in the bundle, and a non-admin SVID refused; on Linux also the admin
  socket with the debug API. A node alias from a join token that no agent
  has used yet is an entry without an attested parent, which idpdbg warns
  about.
- YubiKey 5 (PIV): key generation on the card, certificate import with a
  PIN-protected management key, and PKINIT.
- Windows Server 2022 (by hand, the Parallels lab VM, with the YubiKey
  passed through): WebAuthn registration (attestation none and direct) and
  sign-in, including a tampered origin the server rejects, through the
  Windows WebAuthn API. Parallels' virtual USB hub can fail to start in the
  guest (CM_PROB_FAILED_START), hiding passed-through keys;
  `pnputil /restart-device "USB\VID_203A&PID_FFFE\PW3.0"` brings it back.
- Windows 11 26H2 on ARM64 (by hand, Parallels, YubiKey 5.1 passed
  through): as administrator, `fido devices` and `fido info` talk to the
  key over USB HID (getInfo, PIN attempts); as a standard user (medium
  integrity, limited token) `fido devices` lists the key without opening
  it, says that talking to it needs administrator rights, and reports the
  WebAuthn API (version 9); `fido credentials --device windows` lists the
  passkeys Windows keeps.
- OpenSSL 4.1 (by hand): idpdbg decodes and verifies OpenSSL's ML-DSA root,
  leaf and CSR (kept in `testdata/pq` and tested), and OpenSSL verifies an
  ML-DSA chain from `pki ca`. As a TLS server OpenSSL refuses idpdbg's
  handshake when the chain itself is signed with ML-DSA: Go 1.27's TLS
  client offers ML-DSA for the handshake signature but, as a deliberate
  workaround for TLS-inspecting middleboxes, not in
  `signature_algorithms_cert` ([golang/go#82536](https://github.com/golang/go/issues/82536)),
  and OpenSSL respects that. Go 1.28 stops sending the extension, which
  should end this. An ML-DSA leaf from a classical CA works, with
  X25519MLKEM768. The TLS 1.3 support matrix (`tls probe --matrix`) runs
  its own handshakes, which offer ML-DSA in `signature_algorithms_cert`,
  and reads such a server's ML-DSA chain.
  OpenSSL also verifies idpdbg's ML-DSA JWS, idpdbg verifies OpenSSL's,
  and idpdbg reads OpenSSL's ML-DSA private keys in all three forms
  (`testdata/pq`).
- The JOSE examples of draft-ietf-jose-pq-composite-sigs-07, made with
  Cloudflare CIRCL (`testdata/composite`): idpdbg derives the same public
  keys from the private JWKs, computes the same message representative
  and verifies the signatures, for all five composite algorithms, and
  rejects them with either component changed.
- Composite ML-DSA certificates from the IETF PQC hackathon (round 5):
  the trust anchors of Bouncy Castle, the RFC 10073 authors' reference
  implementation and a preliminary OpenSSL provider, all 18 algorithms
  each (`testdata/composite/x509`). idpdbg verifies the 15 that Go has the
  classical half for, and names the brainpool and Ed448 ones it cannot
  verify. idpdbg reads their 45 composite private keys (PKCS #8), finds
  each one's public key in its trust anchor, writes each back byte for
  byte, and issues leaves under the Bouncy Castle and OpenSSL anchors with
  them. A composite chain (root, intermediate, classical leaf) built in
  the tests checks the path verification and its failures, and `pki ca`
  builds and verifies a PKI for each of the 15 composite key types.
- YubiKey 5.1 (OpenPGP 2.1, RSA-2048 keys generated by GnuPG): signing,
  authentication and decryption, with the fingerprints, signatures, the
  signature counter and the decryption round trip checked. It sends `FF` as
  the PW1 signature policy byte.

## Not covered (yet)

The [roadmap](../ROADMAP.md) lists what would come next, and what is not
planned.

Compared with the upstream debugger, this version leaves out:

- SAML 1.1 browser profiles against a real IdP: Browser/POST and
  Browser/Artifact are tested against a mock Shibboleth-style IdP.
- WS-Trust validate, renew and cancel against a real STS: AD FS supports
  none of them, so they are tested against a mock STS.
- A browser calling the Digital Credentials API: requests from
  `vp dc_request` are answered by idpdbg's own wallet (`vp present` with
  `origin`) and checked with `vp dc_response`, and the mdoc handover is
  checked against the example in OpenID4VP 1.0 Appendix B.2.6.2, but no
  browser or third-party wallet takes part.
- For the software authenticator, its TPM, Android Key and Apple attestation is tested against go-webauthn (which
  verifies TPM attestation in full, and rejects Android Key and Apple for
  not chaining to Google's and Apple's roots) and idpdbg's own decoder,
  not against a relying party that trusts its CA for those two.
- On security keys: setting or changing the PIN, and Bluetooth. Credential
  management and NFC are tested against emulated keys only; Windows'
  passkey list only while it was empty.
- On smart cards: OpenPGP key generation and import, changing PIV PINs,
  PUKs or management keys, and secure messaging. OpenPGP PINs hashed with
  a KDF (GnuPG's kdf-setup) are tested against the emulated card, with the
  S2K checked against an independent implementation, not yet on a real
  card.
- SPAKE second factors other than SF-NONE (none is registered yet), and
  the KDC's optimistic SPAKE challenge against a real KDC (tested against
  the emulated one).
- For SPIRE: activating, tainting and revoking a new X.509 authority (only
  preparing one is tested against the real server, since activating would
  re-sign its SVID under a CA the test bundle lacks), and upstream
  authorities. Both are tested against an emulated server.
- XACML AttributeSelector beyond the XPath subset idpdbg evaluates
  (location paths with child and descendant steps, @attributes, text() and
  simple predicates; anything else is refused, not guessed), and ALFA
  beyond its common core (no custom functions, infix operators or
  categories). ALFA is tested by compiling policies and checking the
  decisions, not against another ALFA compiler.
- SLH-DSA certificates.
- Indirect CRLs against a real CA (none of the test servers issues them):
  they are tested against CRLs idpdbg's tests build, on which OpenSSL's
  `verify -extended_crl` reaches the same verdicts (good, revoked, and a
  certificate that does not name the CRL issuer out of scope).
