# Assess an identity system's post-quantum readiness

A large enough quantum computer breaks RSA and elliptic-curve cryptography,
which nearly every identity system relies on today. NIST IR 8547 (final,
October 2026) deprecates those algorithms after 2030 and disallows them
after 2035, for signatures and key establishment alike. `pqc assess` shows
how far an identity provider is from that, using only what it publishes:
no credentials, no sign-in.

```bash
idpdbg pqc assess --issuer https://idp.example.com
idpdbg pqc assess --metadata https://idp.example.com/saml/metadata
idpdbg pqc assess --issuer https://idp.example.com --hosts ldaps://dc1.example.com,https://scim.example.com --cbom
```

## What is urgent and what can wait

Not every classical algorithm is equally urgent. The findings are sorted by
what an attacker can do **today**:

| Status | What | Why |
|---|---|---|
| `warn` | TLS without an ML-KEM key exchange; tokens or assertions encrypted with RSA or ECDH | Traffic and ciphertext recorded now can be decrypted once the computer exists ("harvest now, decrypt later"). |
| `info` | Classical certificates and token or assertion signatures | Forging a signature needs the computer at the time of the forgery. These must move before the deadlines, not today. |
| `pass` | ML-KEM key exchange (hybrid or pure), ML-DSA and composite ML-DSA certificates and signing keys, ML-KEM token encryption | Already post-quantum. |
| `fail` | An endpoint on plain http | Readable today, quantum computer or not. |

A final `PQC readiness` check sums it up: *not ready* (something is exposed
now), *partly ready* (confidentiality is post-quantum, authentication is
not yet) or *ready*.

Example, against Google's OpenID provider:

```text
info  id_token_signing_alg_values_supported   classical only (RS256): no ML-DSA yet; signatures need to move before the deadlines
info  JWKS signing keys                       2 classical key(s), no ML-DSA key: tokens are signed classically
pass  TLS accounts.google.com: key exchange   X25519MLKEM768: traffic recorded today stays confidential
pass  TLS oauth2.googleapis.com: key exchange X25519MLKEM768: traffic recorded today stays confidential
info  TLS certificates                        authentication is classical (accounts.google.com: ECDSA P-256 key, ECDSA-SHA256 signature; …)
info  PQC readiness                           partly ready: confidentiality is post-quantum; authentication (certificates, token and assertion signatures) is still classical
```

## What it looks at

- **TLS on every endpoint** the discovery document or metadata names
  (authorization, token, UserInfo, JWKS, introspection, logout, SAML single
  sign-on and logout, WS-Federation), one handshake per origin, plus any
  `--hosts` you add (LDAPS, LDAP with StartTLS, SCIM, an admin console).
  idpdbg offers the hybrid groups first, as browsers do (X25519MLKEM768,
  SecP256r1MLKEM768, SecP384r1MLKEM1024; RFC 10024). When the server picks
  a classical group anyway, a second handshake offering only ML-KEM groups
  tells *doesn't support it* from *supports it but prefers classical*.
- **OAuth and OpenID Connect metadata**: every `*_signing_alg_values_supported`
  list (ML-DSA-44/65/87 from RFC 9964, the composite ML-DSA algorithms of
  draft-ietf-jose-pq-composite-sigs, SLH-DSA) and every
  `*_encryption_alg_values_supported` list (RSA and ECDH-ES are exposed; the
  HPKE suites with ML-KEM, HPKE-8 to HPKE-13 of draft-ietf-jose-hpke-pq-pqt,
  and direct ML-KEM are not).
- **The JWKS**: each key's type and size, signing and encryption keys
  separately. When the set has ML-DSA (`kty` `AKP`) keys, it notes that
  relying parties whose JWT library rejects a whole set with an unknown key
  type break on it.
- **SAML and WS-Federation metadata**: signing and encryption certificates,
  `EncryptionMethod` and the algorithm-support extension's `SigningMethod`.
  XML Signature has no post-quantum algorithm in IANA's registry yet;
  draft-eastlake-rfc9231bis-xmlsec-uris defines them, and idpdbg recognises
  its names.
- **CNSA 2.0 signing**: which level of NSA's suite for US national
  security systems the signing keys reach. CNSA 2.0 allows ML-DSA-87
  alone; CNSA 1.0, until the CNSA 2.0 dates, ECDSA P-384 (or P-521) and
  RSA of 3072 bits or more with SHA-384. For OAuth the metadata must also
  list the algorithm (`id_token_signing_alg_values_supported` and the
  like), so an ML-DSA-87 key that is only published does not count, nor
  does RS256 on a 3072-bit key. ML-DSA-44 and -65, composites, EdDSA and
  P-256 reach neither. The check is `info` when a server falls short,
  since CNSA 2.0 binds only those systems. With `--matrix` the TLS
  handshake gets the same kind of check.

The handshakes are only inspected; nothing is sent over them, and whether a
chain verifies is `tls probe`'s job. Endpoints taken from a server's
document are held to public addresses like every other server-supplied URL
([security model](../security.md)).

## Everything a server accepts

What a server negotiates with idpdbg is its preference, not everything it
can do. `--matrix` asks each TLS 1.3 endpoint about every key exchange
group and handshake signature algorithm, one handshake each (about 28 per
endpoint):

```bash
idpdbg tls probe --host sts.example.com --matrix
idpdbg pqc assess --metadata https://sts.example.com/FederationMetadata/2007-06/FederationMetadata.xml --matrix
```

- **Groups**: secp256r1/384r1/521r1, x25519, x448, ffdhe2048/3072/4096,
  ML-KEM-512/768/1024 alone (draft-ietf-tls-mlkem), and the hybrids
  SecP256r1MLKEM768, X25519MLKEM768 and SecP384r1MLKEM1024. Groups idpdbg
  cannot compute (X448, ML-KEM-512, finite-field) are offered with an empty
  key share: a server that supports one asks for it in a
  HelloRetryRequest.
- **Signature algorithms**: RSA-PSS, ECDSA, Ed25519, Ed448 and
  ML-DSA-44/65/87, each offered alone for the handshake signature, with the
  certificate the server sends for it (key type and size, and what the
  certificate itself is signed with).

- **CNSA 2.0**: when the server accepts ML-KEM-1024 and signs with
  ML-DSA-87, one more handshake offering only what the CNSA 2.0 TLS
  profile allows (draft-becker-cnsa2-tls-profile): ML-KEM-1024,
  TLS_AES_256_GCM_SHA384 and ML-DSA-87, with every certificate sent
  signed with ML-DSA-87. Otherwise the check lists what is missing. The
  common X25519MLKEM768 protects recorded traffic, but CNSA 2.0 allows
  neither ML-KEM-768 nor a hybrid in its TLS profile. The check is `info`
  when a server falls short: CNSA 2.0 binds US national security systems
  only.

A server with an ML-DSA certificate next to a classical one usually sends
the classical one to clients that offer both. `pqc assess` reports that as
a pass of its own: clients that ask for ML-DSA get it. `--cbom` then lists
every accepted group and signature scheme in the TLS component's cipher
suite. The matrix needs direct TLS: for LDAP, give the `ldaps://` URL.

## A cryptographic bill of materials

`--cbom` adds a CycloneDX 1.7 CBOM: every algorithm, certificate, published
key and TLS connection found, as `cryptographic-asset` components with
their NIST quantum security level (0 for what Shor's algorithm breaks).
Compliance and inventory tools read that format directly:

```bash
idpdbg pqc assess --issuer https://idp.example.com --cbom | jq .cbom > idp.cbom.json
```

## Try post-quantum token signatures

To see whether a relying party or JWT library takes post-quantum
signatures, sign test tokens with ML-DSA (RFC 9964) or with a composite of
ML-DSA and ECDSA or Ed25519 (draft-ietf-jose-pq-composite-sigs, both
signatures must verify, so the token stays safe while either algorithm
holds):

```bash
idpdbg jwt keygen --alg ML-DSA-65-ES256 > kp.json
jq .public_jwk kp.json > pub.json; jq .private_jwk kp.json > priv.json
idpdbg jwt sign --key @priv.json --claims '{"sub":"alice"}' | jq -r .token > token.jwt
idpdbg jwt verify --token @token.jwt --jwks @pub.json
```

The composite algorithms are `ML-DSA-44-ES256`, `ML-DSA-65-ES256`,
`ML-DSA-65-ES384`, `ML-DSA-87-ES384` and `ML-DSA-44-Ed25519`; their keys are
`AKP` JWKs like ML-DSA's, with both public keys in `pub`. No hash is defined
for `at_hash` with them yet, so idpdbg doesn't check it there.

## Try post-quantum token encryption

To see whether a relying party or library handles JWEs encrypted with
ML-KEM, make a key and a token with the HPKE suites of
draft-ietf-jose-hpke-pq-pqt. `HPKE-9` is X-Wing (ML-KEM-768 with X25519);
`HPKE-8` and `HPKE-10` pair ML-KEM with P-256 and P-384, `HPKE-12` and
`HPKE-13` are ML-KEM alone, and a `-KE` suffix uses HPKE to encrypt a
content key instead of the content:

```bash
idpdbg jwe keygen --alg HPKE-9 > kp.json
jq .public_jwk kp.json > pub.json; jq .private_jwk kp.json > priv.json
idpdbg jwe encrypt --alg HPKE-9 --key @pub.json --claims '{"sub":"alice"}' | jq -r .token > token.jwe
idpdbg jwe decrypt --token @token.jwe --key @priv.json
```

`jwe decrypt` also takes tokens from other implementations, in the compact
or the JSON serialization, and checks the HPKE rules (no `enc` or `ek` with
integrated encryption, empty IV and tag, `ek` present with key encryption).
The keys are `AKP` JWKs; the public one is about 1.6 KB for `HPKE-9`.

## Try post-quantum passkeys

idpdbg's software authenticator makes ML-DSA passkeys (COSE key type `AKP`,
draft-ietf-cose-dilithium): `-48` ML-DSA-44, `-49` ML-DSA-65, `-50`
ML-DSA-87. Use them to see whether a relying party accepts them, verifies
their signatures, and refuses a broken one:

```bash
idpdbg webauthn register --server https://rp.example.com --alg -49 --attestation-format packed --out cred.txt
idpdbg webauthn register --server https://rp.example.com --alg -49 --attestation-format packed --tamper bad_attestation_signature
idpdbg webauthn login --server https://rp.example.com --credential @cred.txt
```

Without `--alg` idpdbg picks the relying party's first algorithm, and says
when the relying party offers ML-DSA. The public key is 1312 to 2592 bytes
and a signature 2420 to 4627, far more than ES256's 64: relying parties that
cap the size of a credential or of a form field reject them for that alone.

## Deadlines it measures against

| Source | What | When |
|---|---|---|
| NIST IR 8547 | Quantum-vulnerable signatures and key establishment | Deprecated after 2030, disallowed after 2035 |
| CNSA 2.0 (NSA, from CNSSP 15) | US national security systems: new acquisitions; equipment and services that cannot support CNSA 2.0; everything | 1 January 2027; phased out by 31 December 2030, when NSA expects encryption to be quantum-resistant by default; mandatory by 31 December 2031 |
| EU coordinated roadmap | Start; high-risk use cases; as many systems as feasible | End of 2026; end of 2030; 2035 |

## Composite certificates

`pki decode` and `pki verify` read composite ML-DSA certificates (RFC 10073:
an ML-DSA and a classical signature that must both verify), from 15 of its
18 algorithms; Go has no brainpool curves or Ed448 for the other three.

```bash
idpdbg pki verify --chain @chain.pem --roots @composite-root.pem --hostname idp.example.com
```

Go's own chain verifier rejects these certificates, so for a chain with a
composite key or signature idpdbg checks the path itself: each signature,
validity, CA constraints and path length, the host name and the extended
key usage, but not name constraints or certificate policies. Roots must be
passed: no trust store has composite roots yet.

`pki ca` and `pki issue` make composite keys and certificates too: pass a
key type named as in RFC 10073, in lower case.

```bash
idpdbg pki ca --ca-key-type mldsa87-ecdsa-p384-sha512 --key-type mldsa65-ecdsa-p256-sha512 --out-dir ./composite-pki
```

The keys are PKCS #8 with the composite OID (RFC 10073 §5.2). Composite
and classical keys mix: a composite CA can issue an ECDSA leaf, and an
ECDSA or ML-DSA CA a composite one. A key from `pki ca` whose algorithm
also has a JOSE name (`mldsa65-ecdsa-p384-sha512` is `ML-DSA-65-ES384`)
signs JWTs with `jwt sign` as well.

## ML-DSA XML signatures

idpdbg verifies SAML and WS-Federation messages, assertions and metadata
signed with ML-DSA, and signs its own SAML requests with an ML-DSA SP key,
using the URIs of draft-eastlake-rfc9231bis-xmlsec-uris-09 §3.3.15
(`http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44`, `-65`, `-87`): pure
ML-DSA over the canonical `SignedInfo`, and in the HTTP-Redirect binding
over the signed query string.

```bash
idpdbg pki ca --levels 1 --ca-key-type ml-dsa-65 --out-dir ./sp
idpdbg saml authn-request --sso-url https://idp.example.com/sso --sign \
  --sp-key @sp/root.key --sp-cert @sp/root.crt
```

A signature with a non-empty `SignatureContext` is reported, not verified:
idpdbg uses the empty context only. No IdP signs with ML-DSA yet, so this
is tested against idpdbg's own signatures. The SP key signs and does not
decrypt; encrypted assertions still need an RSA key.

## Not covered

- **Kerberos**: AES-256 tickets are fine against a quantum computer, but
  PKINIT's Diffie-Hellman exchange is not. ML-KEM for PKINIT is still a
  draft (draft-bokovoy-kitten-pkinit-pqc); `krb pkinit` shows which key
  exchange a KDC uses today.
- Anything that needs a sign-in: which algorithm an actual ID token or
  assertion was signed with is shown by `oidc login` and `saml login`.
