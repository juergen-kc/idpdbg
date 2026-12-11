# Roadmap

What idpdbg doesn't cover yet, and in which order it is planned. Items are
ordered by how useful they are when debugging real identity systems, how
much work they are, and whether CI can test them against a real server, as
it does for Keycloak, Samba AD, MIT Kerberos, a SCIM server and SPIRE today.

Every item lands as its own change: with tests, an interop test where a real
server can run in CI, a CHANGELOG entry, and the line removed from
[Not covered (yet)](docs/testing.md#not-covered-yet).

Suggestions and use cases are welcome as issues. A concrete need moves an
item up.

## Phase 1: done

CRL locations over LDAP and delta CRLs, encrypted WS-Trust and
WS-Federation tokens, FAST armored by anonymous PKINIT, IdP-initiated SAML
logout, certificate attestation for the software authenticator, and
server-supplied URLs held to public addresses. The
[CHANGELOG](CHANGELOG.md) has the details.

## Phase 2: done

The OpenID4VCI authorization code flow, mdoc credentials (decoding, device
authentication, and presentation over OpenID4VP), CTAP 2.1 credential
management, the SPIRE Server API, OpenPGP card signing and decryption, and
FIDO security keys on NFC readers. The [CHANGELOG](CHANGELOG.md) has the
details.

## Phase 3: post-quantum readiness

Post-quantum cryptography across the identity stack, as the standards
settle. Done: `pqc assess` (TLS, OAuth and OIDC metadata, JWKS, SAML and
WS-Federation metadata, CycloneDX CBOM); JWE with HPKE and ML-KEM
(draft-ietf-jose-hpke-encrypt, draft-ietf-jose-hpke-pq-pqt) in `jwe encrypt`,
`jwe decrypt` and `jwe keygen`; ML-DSA passkeys for the software
authenticator, registered at Keycloak; composite ML-DSA JWTs
(draft-ietf-jose-pq-composite-sigs) in `jwt sign`, `jwt verify` and
`jwt keygen`; composite ML-DSA certificates (RFC 10073) in `pki decode`,
`pki verify`, `pqc assess`, `pki ca` and `pki issue`; XML Signature with
ML-DSA (draft-eastlake-rfc9231bis-xmlsec-uris) for SAML and WS-Federation;
the TLS 1.3 support matrix (every key exchange group and signature
algorithm a server accepts, ML-KEM and ML-DSA included) in `tls probe` and
`pqc assess`, tested against OpenSSL 3.5, with a check for a handshake
with only the CNSA 2.0 algorithms.
Next, in this order:

- ML-DSA token signing against a real IdP in CI, once Keycloak merges it
  (keycloak/keycloak#50358): until then CI tests ML-DSA keys from a
  nightly, and the ML-DSA token tests pass against a local build of that
  pull request
- PKINIT with ML-KEM (draft-bokovoy-kitten-pkinit-pqc), once a KDC
  implements it

## Phase 4: RADIUS

Done: Access-Requests with PAP, CHAP and MS-CHAPv2 over UDP and RadSec,
Access-Challenge, Status-Server, packet decoding, the BlastRADIUS checks,
EAP (EAP-TLS, PEAP with MS-CHAPv2, EAP-TTLS with PAP or MS-CHAPv2,
over TLS 1.2 and 1.3; TEAP with EAP-MSCHAPv2, Basic-Password-Auth or
EAP-TLS, alone or chained machine then user, and its Crypto-Binding
checked over both key chains), accounting (Start, Interim-Update, Stop) and
Dynamic Authorization (CoA and Disconnect, RFC 5176), tested against
FreeRADIUS in CI. Next:

- EAP-FAST, PEAP's crypto binding, and TEAP's certificate provisioning
  (PKCS#10, PKCS#7), once there is a server in CI that needs them

## On request

Legacy or niche: planned when someone needs them.

- SLH-DSA certificates, once Go's standard library supports them

Waiting on hardware or an account, not on code:

- FIDO over NFC with a real reader (tested against an emulated reader)

## Not planned

- Setting or changing a security key's PIN, and changing PIV PINs, PUKs or
  management keys. These change a device's state, the vendors' own tools do
  it well, and idpdbg already reports the PIN status.
- Bluetooth security keys, and secure messaging for smart cards: a lot of
  work for very few users.
