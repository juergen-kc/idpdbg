# Changelog

What changed in each release of idpdbg. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (before 1.0, a minor version may
change behaviour).

Versions before 0.24.0, the first public release, were developed in a
private repository; their tags are not part of this one.

Add notes under **Unreleased** as changes land. When tagging, rename that
heading to the version and date: the release workflow publishes that section
as the release notes, and refuses a tag without one.

## [Unreleased]

## [0.78.1] - 2027-01-01

### Security

- An HTTP response is read up to 32 MiB (it was 256 MiB for every
  request). Federation metadata, which may be an aggregate, still may be
  up to 256 MiB, and a CRL up to the 32 MiB idpdbg parses.
- A tool result larger than 8 MiB of JSON is not sent over MCP; the call
  returns an error saying so, and the CLI still shows the whole result.

## [0.78.0] - 2027-01-01

### Security

- Over MCP with a stored LDAP bind, more directory credential attributes
  are withheld and refused in filters: key distribution root keys, OTP
  token seeds, RADIUS shared secrets, password histories and replication
  or proxy-bind credentials. Password history values with a timestamp in
  front of the hash, reversible `{AES}` and `{DES}` values, and strings
  that embed `credentials=`, are withheld whatever attribute holds them.
  A filter or `ldap.compare` that tests an attribute by value is refused
  when that attribute holds such values in the searched scope (checked by
  reading them, up to 2,000 entries, and refused past that), so a value
  withheld only for its shape cannot be guessed one character at a time.
- `spiffe.bundle` (and every other bundle parse) refuses a JSON bundle
  larger than 16 MiB or with more than 1,024 keys (counted across
  duplicate and case-variant `keys` members) before decoding it: a
  bundle endpoint could send a body that cost hundreds of times its size in
  memory and ended the process.
- Over MCP with a stored credential, a response body that does not decode
  as JSON is withheld rather than echoed as text when it looks like JSON,
  when the request succeeded (a form-encoded token response, say) or when
  it names a token or credential field; a leading UTF-8 byte order mark is
  stripped before decoding. Such a body could carry a token minted with the
  stored secret past the withholding of minted credentials. Check details
  and error messages that quote a body (SCIM errors, the SSF stream list,
  WebAuthn server errors) follow the same rule.
- `oidc.register_manage` no longer reads with a stored registration access
  token over MCP either: a server may rotate the token on any response, and
  the replacement is withheld, so one read could leave the operator with a
  token that no longer works. Pass the token in the call, or use the CLI.
- Local listeners read a request body in full, within 30 seconds, before
  any handler runs: a slow body from any local process could hold
  `saml.idp_logout`'s (or `ssf.transmit`'s) handler lock, so the call could
  not be cancelled or time out and its port stayed bound.
- XACML AttributeSelectors are charged for every XML token they walk
  (comments and attributes included), and for the namespace lookups that
  scan an element's ancestors, so request Content padded with comments or
  attributes can no longer get around the work budget.
- PAC decoding refuses buffers that overlap (their sizes adding up to more
  than the PAC), which made decoding work grow with the square of the PAC's
  size, and bounds the memory NDR arrays may take at 16 times the buffer
  size. `krb.pac` takes a PAC no larger than 1 MiB, as from a KDC.

## [0.77.1] - 2026-12-31

### Security

- `saml.idp_logout` counts the XML of a Redirect or POST binding message
  before parsing it, as it already did for SOAP: a deflated Redirect of a
  few KiB, which any local process or a cross-site form post can send,
  could inflate to a document of millions of elements.
- A JWT larger than 16 MiB is not decoded: a UserInfo response in
  `application/jwt` form or a request object fetched by `vp.present` could
  otherwise get around the limit on decoding remote JSON.

## [0.77.0] - 2026-12-31

### Security

- Over MCP, a stored dynamic-registration token is used for reads only:
  `oidc.register_manage` with `action` `update` or `delete` needs
  `registration_access_token` passed in the call, and `oidc.register` needs
  an `initial_access_token` passed in the call. Before, a caller could use
  the stored token to install its own client key and redirect URI on the
  operator's registered client, delete it, or register a new client with
  metadata it chose. Reading the client back, and open registration, are
  unchanged; the CLI uses a stored token as before.
- Over MCP, `scim.scenario` with a stored SCIM credential refuses an
  `email_domain` other than the default, as it already refused `user_name`:
  it decides whose account is created with the operator's authority.
- More credentials read with a stored bind are withheld over MCP: TPM owner
  information, BitLocker key packages, SFU password hashes, `userPKCS12`,
  roaming credentials, and trust and LSA secret values, and any value in the
  crypt(3) `$id$` hash form or an RFC 2307 scheme such as `{MD4}`, `{NT}`,
  `{PKCS5S2}` or `{K5KEY}`.
- `saml.login` and `saml.logout` with `binding=post` serve the start page,
  which carries the run's RelayState and request ID, once and at a path with
  a random token, not at a fixed `/saml/start` or `/saml/slo-start` that any
  local process could fetch to forge the run's response.
- PAC buffers (from a KDC in `krb.s4u`, or passed to `krb.pac`) are checked
  before gokrb5 decodes them: an NDR array count larger than the buffer is
  refused. Before, a PAC of about 1 KiB could make the decoder ask for tens
  of GiB and crash the process. idpdbg carries a copy of the NDR decoder
  with this check in `internal/ndr`.
- The LDAP framer also bounds the decoded size of a reply (a value nested n
  deep is held n+1 times), per message and per connection, and no longer
  allocates a message's announced length before it arrives.
- `pki.decode` refuses a CSR whose RSA key is larger than 16384 bits before
  checking its signature, as the other verifiers do.
- WebAuthn relying-party responses and the SSF stream list are decoded as
  JSON only up to the 16 MiB limit, and check details repeat at most 300
  bytes of an error body (`ssf.stream`, `vp.present`) rather than all of it.
- XACML: each `Match` call is charged to the evaluation budget, checks for
  cancellation, and must return a boolean; AttributeSelector work (elements
  scanned, predicate text compared) is charged, the document index is built
  once per evaluation, and a parent step that leaves `Content` is charged
  for the text it builds.

## [0.76.0] - 2026-12-31

### Security

- Over MCP, credentials read with a stored credential are withheld from the
  result: LAPS and other password attributes from `ldap.search`, and other
  receivers' push `authorization_header` from `ssf.stream`. From the CLI, or
  with the credential passed in the call, they are shown as before.
- Over MCP, `oidc.userinfo` sends a stored `access_token` only to the
  UserInfo endpoint the profile names. Before, a `userinfo_endpoint` given in
  the call could pick any path on the profile's origin and read the response
  under the stored token.
- Over MCP, a stored SCIM credential is used for reads only: `scim.request`
  writes and `scim.bulk` need `scim_token` or `headers` passed in the call,
  as LDAP writes already do, and so do `scim.scenario`'s `keep` and
  `user_name`. A profile's SCIM credential stays under its `base_url`, and a
  GET with it takes no body. With a stored credential, headers from the
  call are limited to Accept, Accept-Language, If-Match, If-None-Match and
  Prefer, and paths with backslashes or double encoding are refused.
- Over MCP with a stored LDAP bind, a search filter or `ldap.compare` on a
  credential attribute is refused, and credential attributes named with an
  option or OID, or holding an RFC 2307 password hash, are withheld too.
  The filter is checked as compiled, and attributes named by numeric OID
  and extensible matches without an attribute are refused.
- Over MCP, bearer tokens kept in a profile under plain names
  (`subject_token`, `actor_token`, `token`, `pre_authorized_code`,
  `device_code`, `code_verifier`, `id_token_hint`) count as stored
  credentials, so they only go to the profile's origins. The trace also
  redacts the OID4VCI `pre-authorized_code` and `tx_code` form fields.
- Identifiers that are never fetched (`wreply`, `whr`, `relay_state`,
  `name_id` and the like) no longer widen the origins a stored secret may
  reach, or lift the loopback rule for server-named URLs.
- Over MCP with a stored Kerberos password or keytab, `etypes` from the
  call may only name AES types, and a `krb5_conf` from the call is refused
  (it names the KDCs and encryption types).
- Over MCP with a stored credential, a SAML message obtained through
  artifact resolution is withheld (`resolved_xml`), `scim.request` redacts
  credential-bearing response headers in `headers`, and every SSF endpoint
  from metadata is held to the allowed origins even when `ssf_token` is
  blanked.
- `pki.crl`: a delta CRL's removeFromCRL releases a certificate on hold to
  good only when the base CRL could vouch for it (an authoritative issuer,
  current, complete and in scope); otherwise the status is undetermined.
- `saml.login` sends a random per-run RelayState when `relay_state` is not
  set, and its listener accepts an artifact only with that RelayState, and
  a response only for this run's request (InResponseTo, or the run's own
  RelayState). A caller's fixed RelayState no longer vouches for a
  response, in `saml.logout` too.
- `saml.idp_logout` keeps waiting after a request that is not a
  LogoutRequest, instead of ending the run on it. With the IdP's
  certificate configured, it also keeps waiting after a LogoutRequest
  whose signature does not verify (answered with 403); if nothing better
  arrives, the run reports that request and why it did not count.
- RSA keys above 16384 bits are refused before any verification or
  encryption with them: JOSE, WebAuthn COSE keys, SAML XML and redirect
  signatures, certificate and CRL signatures, OCSP responses, CMS, HTTP
  message signatures and composite signatures. Certificates with such keys
  are left out of chain building. One crafted key could otherwise hold a
  CPU core for minutes in a call that cannot be cancelled.
- `saml.idp_logout` records a LogoutRequest ID as seen only after the
  request passes the signature check, and a replay never ends the wait.
- `krb.s4u` with `target_keytab` parses the delegated ticket's PAC through
  the bounded parser, like the other Kerberos operations; a PAC claiming
  billions of buffers no longer crashes the process.
- Every LDAP connection (the `ldap.*` operations, CRL directories and the
  `tls.probe` LDAP StartTLS) reads whole LDAPMessages and refuses one over
  64 MiB, nested more than 32 deep, or with more than 500,000 elements
  (4 million on one connection) before decoding it. The
  `ldap.*` connection as a whole is capped like an HTTP response. A small
  reply of empty elements could otherwise cost about a hundred times its
  size.
- A CRL over 32 MiB, from HTTP or LDAP, is refused before it is parsed.
- The SAML 2.0 ArtifactResolve reply and the SOAP logout request are parsed
  with the per-message XML bounds.
- HTTP response bodies above 16 MiB are not decoded as JSON, and a raw body
  a result echoes is cut at 1 MiB, with any secret across the cut redacted
  whole. A JSON body too large to decode, or one served as JSON, is not
  echoed at all.
- `ldap.*` operations refuse a URL without a host.
- `xacml.evaluate` charges work within a step (set functions, `is-in`,
  regexp-match by its compiled size, designators and Match) to a work
  budget, refuses regexp patterns over 4 KiB or 5000 instructions, and stops once the values it builds (selector
  results, function and `map` results, obligation and advice values)
  exceed 64 MiB. Either ends the decision as Indeterminate. A pattern's
  size is estimated before it is compiled, and a request, its Content or a
  policy nested more than 256 elements deep is refused.

## [0.75.0] - 2026-12-30

### Changed

- The `timeout` parameter must be between 1 and 600 seconds, from the CLI,
  a profile or MCP, and the MCP tool schemas say so. Before, any value was
  taken: `0` turned off the HTTP client's timeout entirely, and a large value
  let a slow server hold a many-request run (an EAP conversation, a TLS
  matrix) for hours.

### Fixed

- HTTP: a response body is held in memory once instead of twice. Before, a
  large answer (up to the 256 MiB bound) briefly cost about four times its
  size.
- RADIUS:
  - `radius.access` with MS-CHAPv2 warns when the MS-CHAP2-Success
    identifier is not the MS-CHAP2-Response's (RFC 2548 §2.3.3). `S=` still
    decides whether the server proved it knows the password.
  - TEAP reuses one read buffer for the inner EAP-TLS exchanges instead of
    allocating 64 KiB for each.
- `vp.dc_response`: the SD-JWT "bound to this origin and nonce" check also
  requires the KB-JWT's `sd_hash` to cover this presentation and its `iat`
  to be recent. Before, it could read pass for a KB-JWT over other
  disclosures, though the `sd_hash` check itself failed.
- WS-Trust: the holder-of-key confirmation is taken only from the token's
  own subject (`Subject` in SAML 2.0, a statement's `Subject` in SAML 1.1),
  not from a `SubjectConfirmation` nested elsewhere, such as in an Advice
  assertion.

## [0.74.0] - 2026-12-29

### Fixed

- RADIUS: a UDP reply with the right identifier but an authenticator that
  does not verify is silently discarded, as RFC 2865 §4.2 asks, and idpdbg
  keeps waiting for the server's own answer until the timeout, so a spoofed
  datagram can no longer hide it. A reply that does not authenticate no longer reports an
  outcome (`Access-Accept`, `Disconnect-ACK`, a recorded accounting
  record). It now fails the outcome check instead, and the BlastRADIUS
  probe does not judge such a reply.
- RADIUS EAP-TTLS with inner MS-CHAPv2: an Access-Accept without
  MS-CHAP2-Success (`S=`) now warns that the server never proved it knows
  the password.
- Kerberos:
  - An empty PA-ETYPE-INFO2 or PA-ETYPE-INFO from a KDC is refused with a
    clear error. Before, it caused a recovered panic inside the Kerberos
    library.
  - The local KDC relay serves at most 8 connections at once and reads
    frames as they arrive, instead of allocating the announced length up
    front.
  - `krbSend` stops when the call is cancelled.
- TLS matrix: a second Certificate message, or one after
  CertificateVerify, ends the handshake. Before, the reported chain could
  differ from the key that signed.
- Composite ML-DSA public keys are refused when the RSA component's size
  differs from the one the algorithm name fixes, as private keys already
  were.
- PQC assessment grades an AKP JWK by the key it carries. An entry whose
  `pub` does not parse no longer counts as post-quantum or CNSA 2.0.
- `vp.dc_response` checks each presented credential against its DCQL
  query's format and its `vct_values` or `doctype_value`, which
  `vp.dc_request` now keeps in `verifier_state`. Before, a wallet could
  answer with another credential type from the same issuer. A query
  answered with an empty array, or with no array, now fails, as does a
  response in which no presentation passed all its checks. A presentation
  counts as verified only from an issuer the caller trusts; an mdoc
  checked without `trust_anchors` makes that check a warning, not a pass.
- WS-Trust: `wstrust.validate` and `wstrust.cancel` read the status and
  RequestedTokenCancelled of the RequestSecurityTokenResponse itself, not
  any element of that name elsewhere in the message. After a cancel,
  `validate_after` passes only on an explicit status other than valid; an
  answer without a status now fails that check.
- SAML 1.1:
  - Artifact resolution requires HTTP 200.
  - `saml.login11` refuses an `acs_path` that is not a plain path starting
    with `/`.
- `nonce` and `expected_nonce` are identifiers, not destinations, for the
  stored-secret guard.
- `oidc.bcp_probe` compares origins case-insensitively when following
  same-origin redirects.

## [0.73.2] - 2026-12-29

### Fixed

- Over MCP with a stored client SVID key, every SPIFFE ID argument was
  refused as a destination the stored key could not go to, so
  `spire.entries` filters, `spire.entry_create`, `spire.agent_ban`,
  `spire.agent_delete`, `spire.join_token` with `agent_id` and `spire.mint`
  failed. A SPIFFE ID names a workload or agent and is never connected to,
  so it now passes; a URL of any other scheme the guard cannot place is
  still refused.

## [0.73.1] - 2026-12-29

### Security

- A node alias made with `spire.join_token` and `agent_id` is an entry whose
  parent ID carries the join token until an agent attests with it. Over MCP
  with a stored client SVID, `spire.join_token` withheld the token, but
  `spire.entries` (and `spire.entry_create`) returned it in that parent ID,
  the entry's selector and the orphaned-entries check. It is now withheld
  there too.

### Fixed

- When the MCP client closed stdin, calls still running went on until they
  ended (a RADIUS sign-in loop kept sending requests, a browser login kept
  waiting), and the server exited only then. They are now cancelled first.

## [0.73.0] - 2026-12-29

### Security

Fixes from the fifth security review, which covered SPIRE admin writes,
RADIUS, the OAuth BCP probes, WS-Trust and SAML 1.1, SPAKE and the KDC
proxy, DC API presentations, HPKE JWE, composite signatures and the PQC
assessment.

- Over MCP, `radius.decode` used a stored shared secret when the caller
  passed none, and reported how long the decrypted User-Password was. A
  caller holding a captured Access-Request could change it byte by byte and
  recover the whole password from those answers. Over MCP the shared secret
  must now be passed in the call.
- With a stored RADIUS password, an MCP caller could pass its own
  `shared_secret`, so the password crossed the network hidden under a key
  the caller knew, and could choose `radius.access`'s `method`. Both are now
  refused while the stored password is used.
- `radius.eap` reported `access: pass` for PEAP and TTLS when a RADIUS hop
  holding only the shared secret answered with EAP-Success after the TLS
  handshake, before the inner method ran. A pass now needs proof from the
  EAP server: the inner result (PEAP), a verified MS-CHAPv2 response, the
  EAP-TLS 1.3 commitment message, or MPPE keys equal to the MSK. Otherwise
  access is a warning.
- `radius.eap` and the other RADIUS operations ignored cancellation: a
  cancelled run kept sending Access-Requests until its round limit, and the
  MCP server could not exit until it ended. Cancellation and the call's
  deadline now stop the exchange at once.
- `oidc.bcp_probe` and `oidc.login` accepted any `redirect_host`, and
  `extra` could replace `redirect_uri` and `code_challenge`, so the person's
  browser could be sent with its authorization code to a host other than
  this machine. `redirect_host` is now loopback only, `redirect_path` must
  start with `/` (so it cannot turn the host into userinfo), and `extra` cannot set
  the parameters idpdbg uses to bind the response (`redirect_uri`, `state`,
  `nonce`, `client_id`, `response_type`, `code_challenge`,
  `code_challenge_method`, `dpop_jkt`, and `request` and `request_uri`, which
  only `jar` and `par` set), in any letter case, and an authorization endpoint whose own query
  carries one is refused.
- Responses were decompressed transparently, so the 256 MiB response limit
  counted decompressed bytes: about 256 KiB of gzip could become a wide,
  flat XML document that cost the MCP process many gigabytes to parse.
  idpdbg no longer asks for compressed responses, and a SOAP reply, SAML
  1.1 artifact response or posted SAML 1.1 response is parsed only up to
  16 MiB and about a million XML elements, attributes and text nodes,
  counted before the document is parsed; one the count cannot read to the
  end is refused.
- `wstrust.issue` with `key_type` symmetric computed a P_SHA-1 proof key of
  whatever `KeySize` the STS returned, so a hostile STS could make it
  allocate gigabytes. A KeySize outside 64 to 4096 bits is now a failed
  check.
- The TLS 1.3 matrix in `tls.probe` and `pqc.assess` graded a server as
  signing with ML-DSA when its certificate key could not be parsed, without
  checking its CertificateVerify. Only schemes whose key type Go cannot
  parse (Ed448, RSASSA-PSS keys) are now reported unverified, and an
  unverified scheme no longer counts as post-quantum support.
- `vp.dc_response` fetched SD-JWT issuer metadata with no HTTP timeout,
  whatever `timeout` the call set. Operations that run another operation
  internally now pass the caller's timeout on.

## [0.72.2] - 2026-12-29

### Security

- Over MCP with a stored credential in use, a token an operation minted was
  withheld only when the result held it in a plain object. The result is now
  turned into its JSON form once, before minted tokens are looked for and
  stored secrets scrubbed, so a token kept in a typed map or a struct is
  withheld too. No operation returned one that way; this keeps it so.

### Fixed

- Over MCP with a stored credential in use, a large integer in a typed result
  field (above 2^53) came back rounded. It now keeps its exact value.

## [0.72.1] - 2026-12-21

### Security

- The scheduled job that moves the Keycloak nightly pin checked the new image
  digest line by line, so a value with extra lines passed when one of them was
  a valid digest. The extra lines reached the step outputs and the `sed` that
  rewrites `scripts/keycloak-pq.sh`, which the job then runs. The check now
  matches the whole value.
- Over MCP, `krb.pkinit` with `pkinit_piv_slot` used the card's key without
  a PIN when the card still reported the PIN verified, for example from
  another session that left it so. It now presents the PIV PIN, from the
  call or the profile, in its own session first, as the slot-changing
  operations already did. The CLI is unchanged.

## [0.72.0] - 2026-12-18

### Security

- A name that any operation keeps as a stored secret is now a stored
  credential in every operation. A profile's `access_token` (kept for
  `oidc resource`) was sent by `oidc userinfo`, which takes `access_token`
  as a plain parameter, to whatever `userinfo_endpoint` the caller named,
  over MCP and from the CLI. It now goes only to the profile's origins or
  `IDPDBG_ALLOWED_HOSTS`, and is removed from what the server echoes.
- Over MCP, `ldap passwd` refuses a stored `old_password` or
  `new_password` (profile or `IDPDBG_OLD_PASSWORD` / `IDPDBG_NEW_PASSWORD`)
  as it already refused a stored `ldap_password`. A stored old password is
  itself the authority for a password change, so a caller with no
  credential of its own could change that account's password and read back
  the one the directory generated. A generated password is now also
  withheld as a minted credential.
- Over MCP with a stored credential in use, the result scrub now also
  covers structured values (such as `oidc resource`'s parsed challenges
  and `scim request`'s response headers), check names and references, JSON
  object keys, and a stored value that an operation sends trimmed. A
  server that echoed a stored token in one of those places got it to the
  caller.
- `oidc resource` sends a stored token over MCP only with GET, HEAD or the
  MCP initialize POST, and a profile's token only to the profile's
  `resource_url`. It was advertised as read-only although the caller could
  send a POST with the token to any path on the profile's origin; it is
  now listed among the operations that change data.
- `pki crl` no longer reports `good` from a CRL shard whose
  issuingDistributionPoint the certificate does not name (a supplied CRL
  was never matched), or from a CRL that covers only some revocation
  reasons, which also stopped the check before the next distribution
  point. `pki decode --check-serial` treats a distribution-point shard as
  incomplete.
- Bounded work in the MCP process: XACML `map` and the other higher-order
  functions count each call against the evaluation's step budget and
  cancellation; `oidc client_metadata` checks at most 100 keys, and
  redaction is now linear however many secrets are known; a paged
  `ldap search` stops reading a page at `limit` even when the directory
  ignores the page size.

## [0.71.1] - 2026-12-18

### Changed

Tuned against six public MCP servers and three published client documents:

- `oidc resource --mcp`: when a server refuses `initialize` with protocol
  version 2026-07-28 as a malformed request (HTTP 400 or 422 with a
  JSON-RPC error) but accepts 2025-11-25, idpdbg warns that it should have
  answered with a version it supports, and runs the authorization checks
  and token probes with 2025-11-25. Before, such a server only showed up
  as one that doesn't answer 401.
- `oidc resource --mcp`: when there is no protected resource metadata,
  idpdbg looks for authorization server metadata at the MCP server's own
  origin, the 2025-03-26 rule. If it's there, idpdbg warns that current
  clients won't find it and checks that authorization server.
- `oidc client_metadata`: a document with only
  `"token_endpoint_auth_method": "none"` is told the plural form to use.

## [0.71.0] - 2026-12-16

### Added

- `oidc client_metadata` checks an OAuth Client ID Metadata Document
  (draft-ietf-oauth-client-id-metadata-document-03), the way MCP clients
  sign in to servers they have never registered with, as an authorization
  server must check it: the Client Identifier URL (https, a path, no
  userinfo, dot segments or fragment, normalized), the document behind it
  (200 OK without a redirect, JSON, within 5 KB, `client_id` identical to
  the URL), no `client_secret`, shared-secret auth methods or private key
  members, `token_endpoint_auth_methods_supported` and its agreement with
  `token_endpoint_auth_method`, keys for `private_key_jwt` (inline or from
  `jwks_uri`, not both), and redirect URIs, with `redirect_uri` matched
  exactly (any port only on a loopback IP literal). With `--mcp` it also
  requires `client_name`, redirect URIs, and https or loopback for them.
  A secret or private key the document publishes by mistake is redacted
  from the result and the trace.

## [0.70.0] - 2026-12-16

### Added
- `oidc resource` tests a resource's audience checks when given tokens:
  `access_token`, one issued for the resource, must be accepted, and
  `other_audience_token`, one issued for another resource, refused with
  401 `invalid_token` (RFC 8707, RFC 9068 §4; with `--mcp`, MCP's rule that
  a server accepts only tokens issued for it, so no token passthrough).
  Each token's `aud` is shown, unverified, and a mismatch is noted. The
  tokens go only in the Authorization header, are redacted from the result
  and the trace, and, taken from a profile or the environment, only to the
  hosts the profile names. Tested against tokens Keycloak issues.

## [0.69.0] - 2026-12-16

### Added
- `oidc resource` (MCP tool `oidc_resource`): discover a protected resource,
  such as an API or an MCP server, the way a client first meets it. A
  request without a token, the 401 and its `WWW-Authenticate` challenge
  (RFC 6750, RFC 9728 §5.1, `resource_metadata` and `scope`), the
  protected resource metadata (RFC 9728) from the challenge or the
  well-known URLs with its `resource` held to the URL it was found from,
  and each authorization server it names, discovered in the order MCP
  clients must use and checked for an identical issuer, PKCE metadata,
  RFC 9207 `iss`, and how clients can register (Client ID Metadata
  Documents, Dynamic Client Registration or neither). `--mcp` also judges
  against the MCP authorization specification (2026-07-28) and probes with
  an MCP `initialize`. It sends no credentials, and authorization servers
  a resource names are held to public addresses like other server-supplied
  URLs. Tested against Keycloak in CI.

## [0.68.0] - 2026-12-16

### Security
Fixes from a third security audit, scoped to revocation and PKI, LDAP and
SCIM, security keys and smart cards, and GNAP, SSF, OID4VCI and XACML. Each
has a regression test.

- `pki ocsp` and `tls probe`: an answer from a delegated responder without
  id-kp-OCSPSigning, or whose certificate is not valid now, gives
  `cert_status: undetermined`; it was taken as good (or revoked) with a
  failing check beside it. An answer without nextUpdate counts as current
  for 24 hours after its thisUpdate only.
- `pki verify`: the composite path check requires every issuer below the
  root to be a CA, so a version 1 end-entity certificate is no longer
  accepted as an intermediate. Composite CRLs must be signed by a CA.
- `pki decode`: with `issuer_cert` a CRL is verified only against it and
  must name it as issuer, and failure is a fail; a certificate in the input
  only makes a CRL "self-consistent" (info). `check_serial` reports "not
  revoked" only for a CRL that is verified, current, complete (no delta,
  no partitioned scope) and without unknown critical extensions; otherwise
  the status is undetermined.
- `pki crl` with `bind_dn`: an LDAP distribution point from a certificate
  is read bound only at base scope, for a CRL attribute, with a fixed
  filter. Other URLs are refused before the bind.
- `webauthn decode` and `webauthn register`: fido-u2f attestation requires
  a zero AAGUID, since its signature does not cover it, and its metadata
  entry is chosen only by the attestation key ID. A rewritten AAGUID could
  claim another model's certification. User verification on fido-u2f is
  reported as info.
- Security-key sessions run one at a time in the process, so concurrent
  MCP calls with a wrong PIN can no longer get past the retry floor
  together and block the PIN.
- Over MCP, `webauthn login tamper=no_user_present` with a real security
  key is refused (the CLI is unchanged), and `fido credentials
  device=windows` withholds account names, user handles and credential IDs
  unless `confirm` is passed. Names from Windows are sanitized.
- Over MCP, `card piv_generate` and `card piv_import` present the PIN from
  the call even when the card still reports it verified (they reset the
  PIN status first), so a session left verified cannot stand in for it.
- SCIM `headers` from a profile are a stored credential: over MCP they only
  go to the profile's origins and are scrubbed from traces and results.
- Profile values that are never fetched (`endpoint_url`, `redirect_uri`,
  `audience`, `origin` and the like) no longer count as origins a stored
  secret may go to.
- SSF: `push_authorization` and `expected_authorization` are secrets (with
  `IDPDBG_PUSH_AUTHORIZATION` and `IDPDBG_EXPECTED_AUTHORIZATION`), and a
  stored `push_authorization` only goes with an `endpoint_url` from the
  profile or at one of its origins. With a stored credential over MCP, a
  stored value echoed anywhere in a result is removed.
- `ssf receive` requires an Authorization header by default: without
  `expected_authorization` it makes a per-run Bearer token, announces it
  before listening and returns it as `push_authorization`. It answers 405
  to anything but POST and, with the transmitter's keys, counts only SETs
  they verify (others are listed under `rejected`). Configure the token as
  the stream's authorization header.
- `vci issue` over MCP with a stored `tx_code` withholds the issued
  credential and the generated holder key; decoded claims are shown.
- Over MCP, a stored `ldap_password` binds for reads only: `ldap modify`,
  `ldap add`, `ldap delete`, `ldap rename` and `ldap passwd` need
  `ldap_password` in the call. `ldap passwd` handed the caller a password
  the server generated with the operator's authority, and writes could set
  a password, a key credential or a group membership. The CLI is unchanged.
- `ldap search` with paging stops at `limit` and abandons the paged
  search, and stops when the call is cancelled; without paging `limit` is
  enforced on the client too.
- `xacml evaluate`: ALFA nesting is limited to 256 levels and policy
  references to 100,000 inlined tokens (a deeply nested policy crashed the
  process); variables are evaluated once; evaluation has a 100,000-step
  budget, a 1 MiB string limit and a 10,000-entry trace, and stops when the
  call is cancelled. A cut-short evaluation is Indeterminate.
  AttributeSelector paths return node-sets without duplicates, in document
  order, with step and size limits.

## [0.67.0] - 2026-12-12

### Security
Fixes from a second security audit, scoped to signature and token
verification, binary protocol parsers, server-supplied URLs and secret
handling. Each has a regression test.

- `tls probe --matrix` (and `pqc assess --matrix`) verifies the server's
  CertificateVerify signature with its certificate's key, and its
  Finished. A server that sent a copied certificate without the key, such
  as an ML-DSA-87 one, was counted as signing with that scheme and could
  pass `CNSA 2.0 TLS`. Plaintext handshake records after the handshake keys
  are set are refused. A key Go cannot parse (Ed448, an RSASSA-PSS public
  key) is reported as supported with `signature_verified: false`.
- `spnego http` asks for mutual authentication and passes it only when the
  server's AP-REP decrypts with the session key and echoes this request's
  authenticator time. A made-up NegTokenResp passed before. Without an
  AP-REP it warns; a reject or an AP-REP that does not verify fails.
- `radius eap` no longer passes `access` on an Access-Accept with
  EAP-Success sent before the EAP method ran: the method must have
  completed its TLS handshake, and the inner method must have succeeded.
  MPPE keys with no MSK to compare them with warn.
- Over MCP, a client secret issued by `oidc register` (and
  `register_manage`) with a stored initial access token, and a SPIRE join
  token created with a stored client SVID, are withheld like other minted
  credentials.
- Over MCP, `jwe encrypt` takes `key` only from the call, as `jwe decrypt`
  and `jwt sign` do: a stored oct key could otherwise mint JWEs that
  authenticate under it.
- `expected_aud`, `origin` and `expected_origin` are identifiers: a
  localhost value no longer lets a token-named loopback URL past the
  public-address rule.
- `saml decode` fails `audience includes the SP entity ID` when the
  assertion has no Conditions (and so no AudienceRestriction), and warns
  without `sp_entity_id`.
- `sdjwt decode` ignores symmetric (oct) keys in inline `jwt-vc-issuer`
  metadata, as it does through `jwks_uri`, and a KB-JWT made with a
  symmetric `cnf.jwk` or an HMAC algorithm no longer counts as holder
  binding (also in `vp dc_response`).
- `sdjwt decode` and `vp present` refuse more than 1024 disclosures, and
  claims stop at 32 levels of nesting: a long chain of nested disclosures
  cost memory quadratic in its length.
- `mdoc decode` holds a Document or DeviceResponse without `docType` to
  the expected `doc_type` through its MSO, and fails the missing `docType`.
- `pki verify` uses Go's verifier first and its own composite path check
  only for a path with a composite certificate on it: an unrelated
  composite certificate in the input no longer swaps Go's verdict for the
  narrower check. The composite check now also refuses unhandled critical
  extensions, name constraints (which it does not evaluate) and a CA whose
  extended key usage does not allow the leaf's.
- `krb fast` with anonymous PKINIT armor warns that the armor does not
  authenticate the KDC when the KDC's certificate is neither a KDC
  certificate (id-pkinit-KPKdc) nor names krbtgt/REALM, even if it names
  the KDC's host.
- The PBKDF2 iteration count a KDC asks for in PA-ETYPE-INFO2 s2kparams is
  capped at 1,000,000 (0, which means 2^32, is refused), for `krb kinit`
  and every other exchange that derives a key from a password. A hostile
  KDC could stall idpdbg for hours per request.
- WS-Trust `issue` and `renew` judge proof of possession and renewal on
  the token the RSTR carries, not on a decoy RequestedSecurityToken
  elsewhere in the message, such as the SOAP header.

## [0.66.1] - 2026-12-11

### Fixed
- `pqc assess`'s `CNSA 2.0 signing` check pairs each key with an algorithm
  that fits it: an RSA 3072 key next to an advertised ES384 whose only EC
  key is P-256 no longer reads as CNSA 1.0. The detail names the pairs
  ("ES384 with EC P-384").
- For SAML and WS-Federation metadata it also takes the algorithm-support
  extension's `SigningMethod` into account: an RSA 3072 key that signs
  with rsa-sha256 is not CNSA 1.0.
- A JWKS key without `use` but with a JWE algorithm (RSA-OAEP-256, say)
  is an encryption key: it no longer counts as a signing key, and
  `JWKS encryption keys` warns about it like one marked `enc`.
- When the CNSA 2.0 TLS handshake fails, the check still grades the
  ML-DSA-87 certificate the support matrix got, so a chain not signed with
  ML-DSA-87 is named instead of only the failed handshake.

## [0.66.0] - 2026-12-11

### Added
- With `--matrix`, `tls probe` and `pqc assess` check whether a server can
  do TLS 1.3 the way the CNSA 2.0 TLS profile allows
  (draft-becker-cnsa2-tls-profile): when it accepts ML-KEM-1024 and signs
  with ML-DSA-87, one more handshake offers only those and
  TLS_AES_256_GCM_SHA384, and every certificate the server sends must be
  signed with ML-DSA-87. Otherwise the check lists what is missing,
  ML-KEM-1024 alone when the server has only the SecP384r1MLKEM1024
  hybrid. It is `info` when the server falls short, since CNSA 2.0 binds
  only US national security systems. Tested against Go's TLS server and
  OpenSSL 3.5 servers with and without AES-256.
- `pqc assess` reports which CNSA level an identity provider's signing
  keys reach (`CNSA 2.0 signing`): CNSA 2.0 for ML-DSA-87, CNSA 1.0 for
  ECDSA P-384 or P-521 and RSA of 3072 bits or more with SHA-384, or
  neither. For OAuth and OpenID Connect the metadata must also list the
  algorithm, so a published ML-DSA-87 key the server doesn't sign with
  does not count. SAML and WS-Federation metadata signing certificates are
  graded by their keys. Each JWKS and metadata signing key shows its
  level as `cnsa`.

## [0.65.0] - 2026-12-11

### Changed
- `pqc assess` measures against the CNSA 2.0 dates of CNSSP 15, as NSA's
  CNSA 2.0 FAQ (v2.2, October 2026) gives them: CNSA 2.0 in new
  acquisitions for US national security systems from 1 January 2027,
  equipment and services that cannot support it phased out by
  31 December 2030, and CNSA 2.0 mandatory by 31 December 2031. They
  replace the 2022 dates for web browsers, servers and cloud services
  (support and prefer by 2025, exclusively by 2033). NSA's advisory of
  2 December 2026 asks for the transition to be accelerated immediately,
  without setting new dates.
- The hybrid ML-KEM key exchange checks in `tls probe` and the TLS 1.3
  support matrix cite RFC 10024 (August 2026) instead of its draft,
  draft-ietf-tls-ecdhe-mlkem, as `pqc assess` already did.

### Added
- A size check on JWTs in `jwt decode`, `jwt verify` and the tokens the
  OIDC flows receive (`id_token: size`, `access_token: size`), as
  post-quantum signatures make tokens large: an ML-DSA-65 signature alone
  is 4412 base64url characters, an ML-DSA-87 one 6170. Over 4096 bytes a
  token no longer fits in one browser cookie (RFC 6265 §6.1), an info
  check; when its Authorization header would pass 8190 bytes, which Apache
  httpd and nginx refuse by default, a warning. The detail says how much
  of the token is the signature, and with which algorithm.

## [0.64.0] - 2026-12-10

### Added
- `radius eap` with TEAP runs inner EAP-TLS (`inner tls`, with `eap_cert`
  and `eap_key`), as a Windows machine authenticates with its certificate,
  and chains it to the user's method (`inner tls+mschapv2` or
  `tls+password`), as Windows chains machine and user. The inner identity
  of a machine is its certificate's common name. idpdbg keeps the MSK and
  EMSK key chains of RFC 9930 §6.2.2 apart, checks the EMSK Compound MAC
  of a method that exports an EMSK (Error 2008 when it fails), answers
  with both MACs, and derives the session keys from the chain its own
  MAC used. The inner handshake gets its own server certificate checks,
  named "inner EAP-TLS: …", and its TLS version and cipher suite are in
  `inner_tls`. Tested against FreeRADIUS, whose policy asks for a machine
  or a machine and then a user, and its inner EAP-TLS runs TLS 1.3 inside
  the TLS 1.2 tunnel.

### Changed
- `radius eap` allows 150 round trips instead of 60, as a chained TEAP
  exchange with small fragments needs more.

### Fixed
- The lifetime check on TLS server certificates in `pki decode`,
  `pki verify` and `tls probe` follows the
  CA/Browser Forum's schedule (Baseline Requirements §6.3.2, ballot
  SC-081) instead of a fixed 398 days: at most 200 days for certificates
  issued from 2026-03-15, 100 days from 2027-03-15 and 47 days from
  2029-03-15, chosen by the certificate's notBefore. Days are counted as
  the Baseline Requirements count them, notBefore through notAfter
  inclusive. A certificate that was within the limit when it was issued,
  but longer than a renewal issued today may be, gets an info check.

## [0.63.0] - 2026-12-10

### Added
- `radius eap --method teap`: TEAP (RFC 9930, which revises RFC 7170) as
  an 802.1X supplicant, with inner EAP-MSCHAPv2 (the default) or
  `--inner password` for Basic-Password-Auth. idpdbg answers Identity-Type,
  runs the inner method in EAP-Payload TLVs, and checks the server's
  Crypto-Binding before it believes any result: the MSK Compound MAC over
  keys chained from the TLS session key seed and the inner method's keys,
  which a man in the middle who terminates the tunnel cannot produce. A
  MAC that does not verify (answered with Error 2006, as RFC 9930
  defines), or an Intermediate-Result without a Crypto-Binding, fails the
  exchange.
  Basic-Password-Auth, whose inner key is all zeros, is a warning. The
  MSK comes from the last S-IMCK, and the MS-MPPE keys are checked
  against it. The Authority-ID in the Outer TLVs, the PRF hash, Error TLV
  codes and the inner result are reported. Tested against FreeRADIUS
  3.2 in CI, which runs TEAP over TLS 1.2 only.

### Security
- Built with Go 1.27.5 and golang.org/x/net v0.64.0, which fix
  vulnerabilities in net/http's HTTP/2 server, encoding/json and
  mime/multipart (GO-2026-7037, GO-2026-7038, GO-2026-7039, GO-2026-7049,
  GO-2026-7051, GO-2026-7052). idpdbg's local callback servers (OIDC and
  SAML sign-in, logout, SSF) reach the affected code.

## [0.62.0] - 2026-12-10

### Added
- `tls probe --matrix` lists every TLS 1.3 key exchange group and
  handshake signature algorithm a server accepts, one handshake each: the
  classical groups, X448 and finite-field, ML-KEM-512/768/1024 alone and
  the three ML-KEM hybrids; RSA-PSS, ECDSA, Ed25519, Ed448 and
  ML-DSA-44/65/87, each with the certificate the server sends for it.
  Groups idpdbg cannot compute are found through the server's
  HelloRetryRequest. The probes use their own minimal TLS 1.3 client, so
  they also read servers whose ML-DSA chain Go's TLS client is refused
  by.
- `pqc assess --matrix` runs the same on every TLS endpoint, reports an
  ML-DSA certificate that a server sends only to clients asking for it,
  and lists the accepted groups and signature schemes in the CBOM.
- CI runs the matrix against OpenSSL 3.5.

### Fixed
- Certificates with Ed448 or X448 keys, which Go cannot parse, are named
  instead of shown as `<nil>`.

## [0.61.0] - 2026-12-10

### Added
- `radius accounting` sends an Accounting-Request as a NAS would: the
  Start, Interim-Update or Stop of a session (with its time, byte and
  packet counts, gigawords above 4 GiB, and the terminate cause), or
  Accounting-On/Off, over UDP (port 1813) or RadSec. It returns the
  session's Acct-Session-Id for its later records and checks the
  Accounting-Response and its authenticators.
- `radius coa` and `radius disconnect` send a NAS a CoA-Request or
  Disconnect-Request (RFC 5176, port 3799) for a session named by
  `username`, `session_id` or attributes such as Calling-Station-Id, with
  the new authorization in `attributes` for CoA. They check the ACK or
  NAK and explain the NAK's Error-Cause.
- `radius decode` verifies the authenticators of Accounting-, CoA- and
  Disconnect-Requests and of their responses.

### Changed
- A profile's bare RADIUS `server` also covers that host's accounting
  (1813) and dynamic authorization (3799) ports for stored secrets.

## [0.60.0] - 2026-12-10

### Added
- `radius eap` authenticates over RADIUS with EAP as a Wi-Fi or VPN client
  (802.1X supplicant) would: EAP-TLS with a client certificate, PEAP with
  MS-CHAPv2, or EAP-TTLS with PAP or MS-CHAPv2, over TLS 1.2 or 1.3, over
  UDP or RadSec. It asks for its method with a Nak when the server proposes
  another, fragments and reassembles TLS in both directions, and checks the
  server's certificate against `ca_cert` and `server_name` before any
  credential leaves. Checks cover the TLS version, the TLS 1.3 commitment
  message (RFC 9190), MS-CHAPv2's authenticator response, TLS alerts, an
  outer identity that gives away the user name, and whether the
  MS-MPPE-Recv-Key and -Send-Key the access point receives equal the MSK
  derived from the TLS session. The output lists every round trip. Tested
  against FreeRADIUS 3.2.11 in CI.

## [0.59.0] - 2026-12-09

### Added
- A `radius` group. `radius access` sends an Access-Request with PAP, CHAP
  or MS-CHAPv2 over UDP or RadSec (RADIUS over TLS, RFC 6614, with a
  client certificate) and checks the answer: the response authenticator,
  Message-Authenticator and the BlastRADIUS fixes (CVE-2024-3596), with
  `probe_blastradius` to see whether the server drops requests without
  Message-Authenticator; MS-CHAPv2's authenticator response and error
  codes; the attributes returned, vendor attributes named and credentials
  hidden. It answers an Access-Challenge with `state`. `radius status`
  sends Status-Server (RFC 5997), and `radius decode` decodes a packet and,
  with the shared secret, verifies it. Tested against FreeRADIUS 3.2.11 in
  CI.

## [0.58.0] - 2026-12-09

### Added
- `ssf stream` with action get and no `stream_id` checks that the
  transmitter answers with a list of streams, empty if there are none (SSF
  1.0 §8.1.1.2).
- `ssf poll` takes `state`, as sent with `ssf stream --action verify`, and
  checks that the verification event echoes it.

### Changed
- `ssf stream` with add_subject or remove_subject at a transmitter without
  that endpoint says that the transmitter chooses the subjects itself.
- `ssf poll` returns empty lists, not null, when there are no events.

### Fixed
- `--caep-interop` no longer fails stream-updated events for their opaque
  subject, which SSF 1.0 §8.1.5 requires.
- `ssf transmit` answers a request for its streams with an empty list, not
  null, when it has none.

Tested against the public transmitter ssf.caep.dev: streams, verification,
polling and CAEP events work, and idpdbg reports where caep.dev departs
from the CAEP Interoperability Profile and SSF 1.0.

## [0.57.0] - 2026-12-09

### Added
- `wstrust issue` with `key_type` asymmetric proves possession of the proof
  key: the request carries a certificate for it and is signed with it
  (Timestamp and To), and UseKey is that certificate, as WIF-based STSs
  require. New parameters: `proof_cert` (default a self-signed
  certificate) and `signature_algorithm` (rsa-sha1 for AD FS, with a
  warning). Tested against AD FS on Windows Server 2022 at its
  certificatemixed endpoint; the fault hints say what AD FS needs.

## [0.56.0] - 2026-12-09

### Added
- The Keycloak interop tests sign in with each ML-DSA passkey they
  register, so WebAuthn4j verifies ML-DSA assertions as well as
  attestations, and refuses one with a broken signature.

### Changed
- `wstrust` explains AD FS's generic faults: symmetric proof keys need a
  relying party with an encryption certificate, an asymmetric proof key
  needs a request signed with it (which idpdbg does not send yet), and AD
  FS supports Issue only, not Validate, Renew or Cancel. Found by testing
  against AD FS on Windows Server 2022.

## [0.55.0] - 2026-12-09

### Added
- `fido` commands on Windows. As administrator they talk to security keys
  over USB HID like on Linux and macOS (until now Windows had no direct
  USB support at all). Without administrator rights `fido devices` lists
  the keys plugged in (found through SetupAPI, without opening them), says
  that talking to them needs administrator rights, and reports the Windows
  WebAuthn API: its version, whether Windows Hello is available and
  whether Windows can list its passkeys. `fido credentials --device
  windows` lists the passkeys Windows itself keeps (WebAuthn API version 4
  and later); a security key's own passkeys are out of the API's reach.

## [0.54.0] - 2026-12-09

### Added
- XML Signature with ML-DSA (draft-eastlake-rfc9231bis-xmlsec-uris-09
  §3.3.15): `saml decode`, `saml login`, `wsfed` and metadata checks verify
  ML-DSA-44/65/87 signatures on messages, assertions and metadata, and on
  HTTP-Redirect queries, and note them as post-quantum. `sp_key` may be an
  ML-DSA key: idpdbg signs AuthnRequests, LogoutRequests, LogoutResponses
  and ArtifactResolve with it. A signature with a non-empty
  `SignatureContext` is reported instead of verified.

### Changed
- `sp_key` must belong to `sp_cert` when both are given, and is read as
  any PEM private key; an ECDSA key is refused for signing, since
  goxmldsig's ECDSA signature values are not XML Signature's r || s.

## [0.53.0] - 2026-12-09

### Added
- `pki ca` and `pki issue` make composite ML-DSA keys and certificates
  (RFC 10073), for the 15 algorithms Go has the classical half of: key
  types named as in the RFC in lower case (`mldsa65-ecdsa-p384-sha512`).
  Composite and classical CAs and leaves mix in either direction. Keys are
  PKCS #8 with the composite OID; `pki issue` and `jwt sign` read them, and
  the issuing CA's key must match its certificate. Tested with the
  composite keys and trust anchors of Bouncy Castle, the RFC authors'
  reference implementation and an OpenSSL provider.

## [0.52.0] - 2026-12-08

### Added
- Composite ML-DSA certificates (RFC 10073): `pki decode` shows the key
  (both components) and the signature algorithm, checks signatures in a
  chain, CSR self-signatures and CRL signatures, and applies the
  signing-only key usage rule. `pki verify` verifies chains with composite
  keys or signatures, which Go's verifier rejects, with its own path check
  (signatures, validity, CA constraints, path length, host name, extended
  key usage; not name constraints or policies). `pqc assess` and the CBOM
  count composite certificates as hybrid. 15 of the 18 algorithms;
  brainpool and Ed448 are named but not verifiable in Go. Tested against
  the IETF PQC hackathon's certificates from Bouncy Castle, the reference
  implementation and an OpenSSL provider.

## [0.51.0] - 2026-12-08

### Added
- Composite ML-DSA JWTs (RFC 10073 in JOSE, draft-ietf-jose-pq-composite-sigs-07):
  `jwt sign` and `jwt verify` take `ML-DSA-44-ES256`, `ML-DSA-65-ES256`,
  `ML-DSA-65-ES384`, `ML-DSA-87-ES384` and `ML-DSA-44-Ed25519`, an ML-DSA
  and a classical signature that must both verify, with `AKP` keys. Tested
  against the draft's published examples.
- `jwt keygen`: test signing key pairs as JWKs for ES256/384/512, EdDSA,
  ML-DSA-44/65/87 and the composite algorithms.

### Changed
- `at_hash` and `c_hash` in an ID token signed with a composite algorithm
  are reported as not checkable (info): the OpenID Connect Token Hash
  Algorithm Implementer's Guide assigns those algorithms no hash yet.
  Before, idpdbg used ML-DSA's SHAKE256 for them.

## [0.50.0] - 2026-12-08

### Added
- Post-quantum passkeys: the software authenticator of `webauthn register`
  makes ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys (`--alg -48`, `-49`, `-50`;
  COSE key type `AKP`, draft-ietf-cose-dilithium), with attestation `none`,
  `packed` or `packed-x5c`, and `webauthn login` signs with them.
  `webauthn decode` verifies ML-DSA attestation and assertion signatures
  (with the credential's public key as PEM or JWK), and also takes the
  fully specified algorithms ESP256, ESP384, ESP512 and Ed25519 (RFC 9864).
  An info check says when a relying party offers ML-DSA.
- Interop: Keycloak's `webauthn-ml-dsa` feature (WebAuthn4j) accepts
  idpdbg's ML-DSA-44, -65 and -87 passkeys with packed self attestation,
  and refuses one with a broken attestation signature; in CI with the
  other post-quantum Keycloak tests.

### Fixed
- `webauthn decode` refused credentials with a `transports` list or a
  `publicKeyAlgorithm` in the response, including idpdbg's own
  `credential_response`.

## [0.49.0] - 2026-12-08

### Fixed
- `at_hash` and `c_hash` in ID tokens signed with ML-DSA, SLH-DSA, `Ed25519`
  or `Ed448` were checked with SHA-256, so valid tokens failed. They now
  use the hash the OpenID Connect Token Hash Algorithm Implementer's Guide
  assigns (SHAKE256 with 64 bytes for ML-DSA), checked against its
  examples; for an algorithm with no hash defined the check is `info`.
  Found by testing against a Keycloak build that signs with ML-DSA.

### Changed
- `pqc assess` no longer passes ML-DSA keys in a JWKS when the metadata
  lists no ML-DSA algorithm the server signs with: tokens are still signed
  classically, as with Keycloak's current main branch, which publishes the
  keys but cannot use them yet.

### Added
- Interop tests against Keycloak with ML-DSA keys (a pinned nightly in CI):
  JWKS with `AKP` keys, RS256 tokens verified among them, `pqc assess`,
  and ML-DSA ID and access tokens once the Keycloak under test signs with
  ML-DSA (`scripts/keycloak-pq.sh`, `KC_PQ_IMAGE`).

## [0.48.0] - 2026-12-08

### Added
- JWE with HPKE (draft-ietf-jose-hpke-encrypt), including the
  post-quantum ML-KEM suites of draft-ietf-jose-hpke-pq-pqt: `jwe encrypt`
  and `jwe decrypt` handle integrated encryption (`HPKE-0` to `HPKE-4`,
  `HPKE-7`, and with ML-KEM `HPKE-8` (MLKEM768-P256), `HPKE-9` (X-Wing),
  `HPKE-10` (MLKEM1024-P384), `HPKE-12` and `HPKE-13` (ML-KEM-768/1024))
  and key encryption (the `-KE` variants), and say whether the key
  encapsulation is post-quantum. Checked against the drafts' published
  examples. The X448 suites (`HPKE-5`, `HPKE-6`) and pre-shared keys are
  not supported: Go's crypto/hpke has neither.
- `jwe keygen`: a test key pair as JWKs for an HPKE algorithm (an `AKP`
  key with ML-KEM for `HPKE-8` to `HPKE-13`).
- `jwe decrypt` reads the JWE JSON serialization (flattened, or general
  with one recipient), including JWE AAD.

## [0.47.0] - 2026-12-08

### Added
- `pqc assess`: how ready an identity system is for post-quantum
  cryptography, from what it publishes. TLS key exchange and certificates
  on every endpoint its discovery document or SAML / WS-Federation metadata
  names (a second handshake tells "no ML-KEM" from "prefers classical"),
  the signing and encryption algorithms it advertises, its JWKS keys, and
  metadata certificates and algorithms. Findings are sorted by urgency:
  what can be recorded now and decrypted later is a warning, classical
  signatures are listed against the NIST IR 8547 deadlines. Recognises
  ML-DSA in JOSE (RFC 9964), composite ML-DSA, SLH-DSA, the HPKE ML-KEM
  suites for JWE and the proposed XML Signature URIs. `cbom` adds a
  CycloneDX 1.7 cryptographic bill of materials. New guide:
  [Assess post-quantum readiness](docs/howto/pqc-readiness.md).

## [0.46.0] - 2026-12-08

### Security
- Hardening from a security review (no critical or high findings):
  - Traces scrub secrets by offset at the 64 KiB cut, in response headers
    and errors too, and in JSON-escaped form; DPoP proofs are redacted.
    Terminal output drops control characters.
  - Over MCP, more inputs come only from the call: decrypting keytabs, the
    PIN for `fido.credentials`, a non-default SPIRE admin socket (else a
    profile), and a TCP Workload API address (else `unix://`). List-valued
    parameters are checked element by element against stored-secret
    destinations, and `tls_key` counts as a credential.
  - Logout, token refresh and exchange, `gnap.grant`, `ssf.transmit` and
    artifact resolution are annotated as not read-only.
  - Loopback listeners answer only localhost Host headers (DNS rebinding).
  - A non-public host the caller names lets server-supplied URLs reach that
    host (and loopback), no longer the whole private network; caller-named
    hosts resolve once per operation.
  - gokrb5's KDC exchanges are capped at 1 MiB per reply through a local
    relay, and PACs are bounds-checked before parsing. MCP messages are
    capped at 64 MiB, TLV and CMS nesting at 32 levels, and background
    goroutines recover from panics.
  - The release workflow tests and runs govulncheck in an unprivileged job
    before releasing; SPIRE interop images are pinned by digest.

### Changed
- JOSE: ES algorithms require their curve; a JWK's `use`, `key_ops` and
  `alg` are honoured; a `crit` header is rejected; a fetched JWKS's `oct`
  keys are never used; metadata that names another issuer supplies no keys
  or endpoints; keys looked up from a token's own `iss` are a fail, not a
  warn; a JWT-SVID with a disallowed alg is not verified further.
- PKI: a CRL with an unrecognized critical extension, or a direct CRL from
  another issuer name, decides nothing; an OCSP answer's CertID must name
  the issuer; an MDS BLOB older than the cached one, or with a revoked
  signer, is refused; duplicate CMS `contentType`/`messageDigest`
  attributes are rejected.
- SAML: a signature from a trusted certificate outside its validity period
  is a warn, not a pass. IdP-initiated logout refuses replayed request IDs,
  notes a missing NotOnOrAfter, and never signs an answer to a request
  whose signature did not verify.
- Kerberos FAST: an unreadable PA-FX-ERROR is a fail, and anonymous-PKINIT
  armor warns when the KDC's certificate does not name the realm's KDC or
  its DH reply does not bind the request.
- `card.piv_generate` refuses a slot holding a key without a certificate
  (where the card supports GET METADATA) unless `overwrite` is set.
- Origins are compared in serialized form (case, default port).

## [0.45.0] - 2026-12-02

### Added
- `xacml evaluate` evaluates AttributeSelector (XACML 3.0 §5.30) over the
  request's Content, in XML requests and the JSON Profile: an XPath subset
  of child and descendant steps, namespace prefixes declared in the policy,
  @attributes, text(), and position, attribute and text predicates.
  MustBePresent makes an empty selection Indeterminate; paths outside the
  subset are reported by the policy checks instead of guessed at.
- `xacml evaluate` takes policies in ALFA and compiles them to XACML 3.0
  (returned as `compiled_policy`): namespaces, attribute, obligation and
  advice declarations, policy sets with inline or referenced policies,
  rules, targets (clause, and, or), conditions (comparisons over bags,
  and, or, not, XACML functions by their ALFA names, function[...]
  arguments), and obligations and advice with attribute assignments.
  `alfa_root` picks the policy when the source defines several.
- `saml login11`: SAML 1.1 browser SSO, for Shibboleth 1.x and AD FS 1.x
  style IdPs. idpdbg sends the browser with a Shibboleth AuthnRequest
  (providerId, shire, target, time) and listens on a local assertion
  consumer, which only accepts this run's TARGET. Browser/POST: the signed
  Response's status, Recipient and signature, and bearer assertions.
  Browser/Artifact: the artifacts (type 0x0001, SourceID) are resolved
  with a SAML 1.1 Request over SOAP and the Response checked (InResponseTo,
  artifact confirmation). IdP metadata may list a SAML 1.1
  ArtifactResolutionService.
- `saml decode` reads SAML 1.1 Responses and assertions: status, Recipient,
  the Response and assertion signatures (an assertion covered by a signed
  Response needs none), conditions, audience and attributes.

## [0.44.0] - 2026-12-01

### Added
- `wstrust issue --key-type symmetric|asymmetric`: ask for a holder-of-key
  token. Symmetric: idpdbg sends its entropy, computes the proof key with
  PSHA1 from both sides' entropy (or takes the STS's), and with `rp_key`
  checks that the token's holder-of-key confirmation carries the same key.
  Asymmetric: idpdbg sends an RSA public key (`proof_key`, or a new one)
  and checks the token confirms it. Only a fingerprint of the proof key is
  shown.
- `wstrust renew` (RST Renew) checks the renewed token: signature, a new
  ID and a later expiry. `wstrust cancel` (RST Cancel) checks the STS
  cancelled the token, and with `validate_after` that it no longer
  validates.

### Changed
- An RSTR without AppliesTo is reported as info instead of failing: the
  element is optional, and the token's audience is still checked.

## [0.43.0] - 2026-12-01

### Added
- `card openpgp_sign` and `card openpgp_decrypt` work with OpenPGP cards
  that keep their PINs hashed (KDF-DO F9, as GnuPG's `kdf-setup` sets up):
  the PIN is sent as its iterated and salted S2K hash (SHA-256 or SHA-512,
  with the card's salt and count) instead of being refused. The result
  says when a PIN was hashed.

## [0.42.0] - 2026-12-01

### Added
- OpenID4VP over the browser's Digital Credentials API (OpenID4VP 1.0
  Appendix A):
  - `vp dc_request` builds a request for `navigator.credentials.get` as a
    verifier: `openid4vp-v1-unsigned`, or `openid4vp-v1-signed` with the
    verifier's certificate (x509_san_dns or x509_hash) and
    `expected_origins`; `dc_api`, or `dc_api.jwt` with a fresh encryption
    key. It returns the page's JavaScript call and a `verifier_state` for
    checking the answer.
  - `vp dc_response` checks what the page got back: decrypts a
    `dc_api.jwt` answer, checks the vp_token answers the request's
    credential queries, and verifies every presentation bound to the page's
    origin and the nonce (an SD-JWT VC's KB-JWT with aud `origin:<origin>`,
    an mdoc's device signature over the OpenID4VPDCAPIHandover
    SessionTranscript) and the issuer's signature. A presentation without
    that proof of possession fails, since it could have been copied from
    elsewhere.
  - `vp request` and `vp present` take a DC API request with `origin`: the
    wallet checks the protocol, `expected_origins` (a signed request
    replayed from another site is refused) and the response mode, binds the
    presentation to the origin, and returns the answer the page would get.

## [0.41.0] - 2026-12-01

### Added
- `pki crl` checks indirect CRLs, which a separate CRL issuer signs for
  several CAs (RFC 5280 §5.2.5, §5.3.3, §6.3.3): the certificate's
  distribution point must name that issuer as cRLIssuer, the CRL is
  verified with the CRL issuer's certificate (`--crl-issuer`, or from the
  chain), which must be issued by the certificate's issuer or a CA above it
  in the chain (otherwise the status is undetermined), and
  entries count only under the issuer the last certificateIssuer named. A
  delta CRL is verified with the same signer. Before, an indirect CRL was
  only flagged as "not evaluated", and an entry of another CA with the same
  serial number counted as a revocation.
- `pki crl` flags certificateIssuer entries on a CRL that is not marked
  indirect.

## [0.40.0] - 2026-12-01

### Added
- `krb spake`: get a TGT with SPAKE pre-authentication (RFC 9588), the
  password-authenticated key exchange MIT Kerberos offers. It checks that
  the KDC offers SPAKE, negotiates a group (edwards25519, P-256, P-384 or
  P-521, in the order given with `--groups`; the KDC's optimistic challenge
  is accepted when its group is offered), validates the KDC's public key,
  answers with SF-NONE, and verifies that the AS-REP is encrypted in the
  strengthened reply key. `--fast` runs it inside FAST, with the same armor
  options as `krb fast`. Checked against RFC 9588's test vectors (whose
  P-521 multiplier is 66 bytes, not the 48 its group registry lists) and
  against MIT Kerberos 1.21 in CI.
- `krb fast` and `krb spake`: armor from a principal in another realm
  (`--armor-principal host/client@OTHER.REALM`, with `--armor-kdc` for its
  KDCs): idpdbg gets its TGT there, exchanges it for a cross-realm TGT to
  the client's realm and armors with that. Tested against MIT Kerberos with
  a second, trusted realm.

## [0.39.0] - 2026-12-01

### Added
- `webauthn register`: the software authenticator attests in three more
  formats, issued by `--attestation-ca` or a throwaway CA:
  - `tpm`: a software TPM (FIDO's conformance-testing manufacturer ID,
    ES256 or RS256 credentials), with a TPMS_ATTEST certify statement and
    an AIK certificate as WebAuthn §8.3.1 requires. go-webauthn accepts it.
  - `android-key`: a software-backed Android Keystore key, with the key
    description bound to the client data hash.
  - `apple`: Apple anonymous attestation, with the nonce extension.

  Android Key and Apple attestation chains to that CA, not to Google's or
  Apple's roots, so a relying party that pins those must reject it; the
  result says so. The `bad_attestation_signature`,
  `bad_attestation_certificate` and `broken_attestation_chain` tampers
  work with all three.
- `webauthn decode` (and the registration checks) verify `tpm`,
  `android-key` and `apple` attestation statements instead of only
  decoding them: signatures, the certified key, extraData, the AIK
  certificate requirements, the Android key description (challenge,
  origin, purpose, scope, security level) and the Apple nonce. A verified
  statement now also counts for the FIDO metadata trust check. Checked
  against attestation recorded from real devices: a Windows Hello TPM
  (SHA-1), software and TEE Android keys, and Apple.

### Fixed
- `card openpgp_sign` and `openpgp_decrypt`: an Ed25519 or Curve25519 key
  whose public value begins with the byte 0x40 (one key in 256) was taken
  for a 0x40-prefixed point, shortened to 31 bytes and refused.

## [0.38.0] - 2026-12-01

### Added
- SPIRE server administration, each step checked against the server's
  state before and after:
  - `spire agent_ban` and `spire agent_delete`.
  - `spire authority`: rotate the X.509 or JWT authority step by step
    (prepare, activate, taint, revoke), or taint or revoke an upstream
    X.509 authority. idpdbg refuses an authority ID that is not the one
    the step acts on, and checks the effect on the bundle (published,
    tainted, removed).
  - `spire federation_set` (create or update a relationship, https_web or
    https_spiffe, optionally with a starting bundle), `federation_delete`
    and `federation_refresh`.
  - `spire federated_bundle_set` and `federated_bundle_delete` (restrict,
    dissociate or delete the entries that federate with it).

  Tested against SPIRE 1.16 in CI: an X.509 authority prepared, a full JWT
  rotation, federation relationships and bundles, and an agent banned and
  deleted.

## [0.37.1] - 2026-12-01

### Security
- `saml login`, `saml authn_request`, `saml logout` and `saml idp_logout`:
  a SingleSignOnService or SingleLogoutService location that is not an
  http(s) URL is refused. It becomes the action of a form that submits
  itself on localhost, so a `javascript:` or `data:` URL from metadata or
  an MCP caller could otherwise run there.

## [0.37.0] - 2026-12-01

### Security
Fixes from a security audit. Over MCP, the model's arguments may come from
untrusted content it read; these changes keep what the person stored from
being used or relayed on its behalf, and stop verification results from
passing input they have not established.

- `card piv_generate` and `card piv_import`: over MCP, the PIV PIN, the
  management key and `overwrite` must be passed in the call, never taken
  from the environment or a profile, so a stored PIN cannot replace a slot's
  key. `piv_generate` now checks the PIN before it generates a key, so no
  key is replaced when the PIN is missing or wrong.
- Over MCP, while a stored credential is in use, tokens it obtained (OAuth
  and GNAP tokens, and WS-Trust and SAML tokens shown as XML) are withheld
  from the result, and `http_trace` shows no response bodies or
  credential-bearing response headers; decoded claims and checks are still
  shown. Pass the credential in the call, or use the CLI, to see them.
- `oidc auth_url` and `oidc login` with `jar`: authorization parameters can
  no longer set the request object's `iss`, `sub`, `aud`, `jti`, `iat`,
  `nbf` or `exp`, and over MCP a request object is only signed with a
  `client_key` passed in the call. The signed `request` is redacted in PAR
  traces.
- `ssf transmit`: over MCP a receiver token from the environment or a
  profile is no longer echoed in the result.
- `saml login`, `saml logout`, `wsfed login`, `gnap grant` with `interact`
  and `oidc logout`: the local listener only accepts the answer to this
  run's request (InResponseTo or RelayState, wctx, the finish hash, state).
  A request from another local process or web page is refused and the
  listener keeps waiting.
- `mdoc decode`: nested embedded CBOR (tag 24) is decoded only to a bounded
  depth, so a small credential cannot use hundreds of MiB.

### Fixed
- `pki crl` and `pki ocsp`: a CRL or OCSP response that is past its
  nextUpdate, has a thisUpdate in the future, or (CRL) has no nextUpdate now
  gives `cert_status` undetermined instead of good.
- `webauthn` metadata checks: an attestation certificate only counts for
  the FIDO metadata trust check when it verifiably signed this
  registration; for `none`, unverified formats or a bad signature the chain
  check is not reported as passing.
- `jwt verify` with `secret`: the secret is always used, so a token that
  names another algorithm fails instead of being checked with keys looked up
  from its own `iss`.
- `krb decode` with a keytab: reports when the authenticator does not
  decrypt with the ticket's session key, and whether the ticket is within
  its validity period.
- `sdjwt decode`: a pinned `issuer` is compared with the credential's
  `iss`; a signature checked only against the token's own `x5c` certificate
  is a warning, not a pass; a credential with no `iss` and no pinned issuer
  is flagged.
- `spiffe svid`: without `trust_domain`, the bundle's trust domain is no
  longer taken from the SVID under test, so "SPIFFE ID is in the bundle's
  trust domain" is a warning instead of a pass.
- `vp request` and `vp present`: `trust_anchors` that hold no usable
  certificate fail the trust check instead of skipping it.

## [0.36.0] - 2026-11-30

### Added
- `ssf transmit`: idpdbg as a Shared Signals transmitter, to test a
  receiver. On https://localhost it serves the configuration (SSF 1.0),
  RS256 keys, stream management, status, subjects, verification and a
  poll endpoint, and pushes to the receiver's https endpoint. After the
  receiver verifies its stream it sends the CAEP events asked for, and
  with `--tamper` SETs with a bad signature, an unknown key, a wrong issuer
  or a wrong audience. It reports what the receiver did: configuration and
  keys fetched, the token only in the Authorization header, valid stream
  requests, verification requested, every good SET acknowledged, every
  broken one refused with the RFC 8935 error code that fits.
- `--caep-interop` on `ssf discover`, `poll`, `receive` and `set` judges a
  transmitter against the CAEP Interoperability Profile 1.0: `spec_version`
  1_0 or later, the status and verification endpoints, OAuth in
  `authorization_schemes`, RS256 with keys of 2048 bits or more, one event
  per SET, email or iss_sub subjects, and a non-empty `reason_admin`.
- CI runs SSFgo's receiver, held to the profile, against `ssf transmit` by
  poll and by push.

## [0.35.1] - 2026-11-30

### Changed
- Dependencies: github.com/spiffe/go-spiffe/v2 2.10.0 (with go-jose 4.1.9
  and go-winio 0.6.4).

## [0.35.0] - 2026-11-24

### Changed
- `ssf receive` serves its push endpoint over HTTPS, as RFC 8935 requires,
  with a throwaway certificate for localhost whose PEM the result returns
  for the transmitter to trust, or `--tls-cert`/`--tls-key`. `--tls off`
  keeps plain HTTP for lenient test transmitters, with a warning.

### Added
- `ssf discover` reports the transmitter's `spec_version`: SSF 1.0 final,
  an implementer's draft, or absent (draft 1_0-ID1).
- `ssf stream` warns before creating a push stream whose `endpoint_url` is
  not https.
- Interop tests in CI against SSFgo's conformance transmitter, an
  independent SSF 1.0 and CAEP implementation.

### Fixed
- `ssf receive` no longer fails a verification event the transmitter sent
  on its own (without a `state`); it checks that its own verification
  event arrived instead.

## [0.34.1] - 2026-11-24

### Changed
- Dependencies: golang.org/x/crypto 0.59.0, golang.org/x/net 0.63.0,
  google.golang.org/grpc 1.85.0.
- The README, development guide, MCP guide and the instructions the MCP
  server gives clients describe everything added since 0.25.0.

## [0.34.0] - 2026-11-24

### Added
- ML-DSA in JOSE (draft-ietf-cose-dilithium): `jwt sign` and `jwt verify`
  with ML-DSA-44, ML-DSA-65 and ML-DSA-87, keys as `AKP` JWKs (public `pub`,
  private `priv` seed) with their RFC 7638 thumbprint over `alg`, `kty` and
  `pub`, and `jwks fetch` naming post-quantum keys. Checked both ways
  against OpenSSL 4.1: each verifies the other's JWS. The draft may still
  change.
- ML-DSA private keys in all three PKCS #8 forms of RFC 9881: idpdbg takes
  the seed out of OpenSSL's default "seed and expanded key" form (which
  Go's own parser refuses) after checking that both halves belong
  together; a key with only the expanded half is refused with how to
  export the seed.

## [0.33.0] - 2026-11-24

### Added
- Security keys on Windows without administrator rights: `webauthn
  register` and `webauthn login` go through the Windows WebAuthn API
  (webauthn.dll) by default there, or with `--device windows`. Windows shows
  its own dialogs to choose the key, enter its PIN and touch it; idpdbg
  still builds the client data, so everything the key returns is checked
  and the tamper tests work as before. A named device keeps the direct
  path (which on Windows needs administrator rights); `--ctap u2f` and
  `--tamper no_user_present` need it. Without a desktop session to show
  Windows' dialog on, idpdbg refuses up front, and it gives up when Windows
  has not answered by the timeout. Called without cgo. Tested against an
  emulated API and by hand on Windows Server 2022 with a YubiKey.

### Changed
- The `tls probe` hint about ML-DSA-signed chains now says it is a
  deliberate Go 1.27 workaround for TLS-inspecting middleboxes
  (golang/go#82536) that Go 1.28 ends.

## [0.32.0] - 2026-11-24

### Added
- Post-quantum certificates with ML-DSA (FIPS 204, RFC 9881): `pki decode`,
  `pki verify` and `tls probe` name ML-DSA-44/65/87 keys and signatures and
  check that an ML-DSA key's usage only signs; `pki ca` and `pki issue`
  make ML-DSA keys (`--key-type`/`--ca-key-type ml-dsa-44`, `-65`, `-87`).
  Tested with idpdbg's own chains served over TLS 1.3, and with an ML-DSA
  chain and CSR made by OpenSSL 4.1.
- `tls probe` shows the negotiated key exchange and says whether it is
  post-quantum (X25519MLKEM768 and the other ML-KEM hybrids), and why an
  ML-DSA server offers no TLS 1.2.

### Changed
- When a TLS server ends the handshake without a reason, `tls probe` now
  also names an ML-DSA-signed chain as a cause: Go's TLS client does not
  list ML-DSA in `signature_algorithms_cert`, and OpenSSL then refuses.

## [0.31.0] - 2026-11-24

### Added
- FIDO security keys on an NFC (or any PC/SC) reader: `--device nfc`, or
  `nfc:<part of the reader name>`, for `fido info`, `fido credentials`,
  `fido credential_delete`, `webauthn register` and `webauthn login`.
  CTAP2 travels in NFCCTAP_MSG APDUs, with command chaining for long
  requests and status updates while the key waits; U2F requests are plain
  APDUs (CTAP 2.1 §11.3). `fido devices` lists keys on readers too, found
  by selecting the FIDO applet. Tested against an emulated key on an
  emulated reader; no NFC reader has been tried yet.

### Fixed
- A security key that speaks only U2F can register: idpdbg no longer asks
  it for CTAP2 authenticatorGetInfo first.

## [0.30.0] - 2026-11-24

### Added
- `card openpgp_sign` signs with an OpenPGP card's signature key (PSO:
  COMPUTE DIGITAL SIGNATURE) or authentication key (INTERNAL
  AUTHENTICATE), and `card openpgp_decrypt` decrypts with its decryption
  key (PSO: DECIPHER): RSA, ECDSA and ECDH on P-256, P-384 and P-521,
  Ed25519 and X25519. Each result is checked against the slot's public key,
  read from the card without a PIN; that key is checked against the
  fingerprint the card stores (recomputed as an OpenPGP v4 fingerprint),
  and a signature against the card's signature counter. Without a
  ciphertext, decryption is a round trip to the slot's own public key. The
  user PIN (`--openpgp-pin`, `IDPDBG_OPENPGP_PIN` or a prompt) is tried at
  most once and never with fewer than two attempts left; cards that hash
  PINs with a KDF are refused. A message or ciphertext of the caller's
  is only accepted from the CLI: over MCP the card signs and decrypts only
  idpdbg's own test values and the signature is not returned, so the card
  cannot be made to sign or decrypt anything else. Tested against an
  emulated card and a YubiKey 5.1 (OpenPGP 2.1, RSA-2048 keys).

### Fixed
- `card read` and `card openpgp` read the PW1 signature policy byte as
  GnuPG does: any non-zero value means one PIN entry allows several
  signatures. A YubiKey 5.1 sends `FF` (the specification has `00` or
  `01`), which was reported as a PIN for every signature; it is now noted.

## [0.29.0] - 2026-11-24

### Added
- `spire` commands for the SPIRE Server API, over the admin socket or over
  TCP with mTLS (an X509-SVID in the server's `admin_ids`, from files or a
  Workload API), the server verified as `spiffe://<td>/spire/server`:
  - `spire info`: health, uptime, counts, the server's SVID chain and its
    active, prepared and old X.509 and JWT authorities, and its bundle.
  - `spire bundles`: its bundle and the federated ones, with tainted and
    expired authorities flagged, and its federation relationships (an
    endpoint that is not https, or a relationship without a fetched
    bundle, fails).
  - `spire entries`: by ID, SPIFFE ID, parent, selectors or hint, checked
    for entries outside the trust domain, parents that are neither the
    server, an agent nor another entry, expired entries, X509-SVID TTLs
    above 24 hours and admin entries.
  - `spire agents`: attestation type, selectors, SVID expiry, banned,
    re-attestation, version; expired agent SVIDs are flagged.
  - `spire mint`: an X509-SVID (for a key idpdbg makes) or a JWT-SVID,
    checked against the SPIFFE specifications and the server's bundle.
  - `spire entry_create`, `spire entry_delete` and `spire join_token`.

  A client key from a profile is only used with the profile's server, and
  over MCP the caller cannot replace the bundle or trust domain it is
  verified with. Tested against SPIRE 1.16 (a server and a join-token agent) in CI, and
  against a fake server in the unit tests.
- `fido credentials` lists the passkeys a security key stores, by relying
  party (CTAP 2.1 credential management, or the pre-2.1 preview): credential
  ID, user handle and name, public key and credProtect level, and how many
  are stored and how much room is left. It checks that each rpIDHash is the
  SHA-256 of the RP ID and that the listed count matches the key's own.
  Needs the key's PIN, with a token limited to credential management.
- `fido credential_delete` deletes one passkey. Without `--confirm` it is a
  dry run that shows which account would go; with it, idpdbg lists again
  to see that the passkey is gone. `--rp-id` refuses a passkey of another
  relying party. Over MCP both `confirm` and the PIN must be passed in the
  call. Tested against an emulated key; the YubiKey here (5.1)
  predates credential management and is reported as not supporting it.

## [0.28.0] - 2026-11-24

### Added
- `mdoc decode` verifies device authentication when given the session
  transcript (`--session-transcript`): the device signature with the MSO's
  device key, or the device MAC with the reader's ephemeral key
  (`--reader-key`, derived as EMacKey). Tested with the ISO/IEC 18013-5
  Annex D session.
- `vp present` presents mdocs (mso_mdoc) too: it picks the DCQL query for
  the docType, sends only the requested data elements, and signs a
  DeviceResponse with the device key over the OID4VP SessionTranscript
  (OpenID4VPHandover with client_id, nonce, response URI and, for
  direct_post.jwt, the verifier's encryption key thumbprint), which it
  verifies itself before sending. Tested against a mock verifier; no real
  OID4VP verifier runs in CI for mdoc yet.

## [0.27.0] - 2026-11-23

### Added
- `vci issue`: the OID4VCI authorization code flow, for offers with an
  `authorization_code` grant and for wallet-initiated issuance (issuer and
  configuration_id, no offer). It asks the authorization server for the
  credential with authorization_details of type openid_credential (with
  `locations` whenever the issuer lists its authorization servers), the
  configuration's scope, or both (`--request-by`), passes the offer's
  issuer_state, uses PKCE and PAR when wanted, signs the person in through
  the browser, checks state, iss and that the token response names the
  credential, then requests and checks the credential as before.
  Tested against Keycloak's OID4VCI issuer in CI.
- `mdoc decode`: mdoc credentials (ISO/IEC 18013-5: the mDL, the EUDI PID
  in mso_mdoc format) as IssuerSigned, a Document or a DeviceResponse.
  Checks the issuer's COSE_Sign1 signature with the document signer
  certificate, its purpose and its chain to an IACA (`--trust-anchors`),
  the Mobile Security Object (version, docType, digest algorithm,
  validity, device key) and every data element against its digest, and
  shows the elements by namespace. `--at` judges validity at another time.
  Device authentication is decoded, not verified yet. Tested with the
  ISO/IEC 18013-5 Annex D sample.
- `vci issue` checks mso_mdoc credentials the same way, and that the MSO's
  device key is the holder key.

## [0.26.1] - 2026-11-23

### Added
- `scripts/smoke.sh`: a smoke test of what CI cannot reach (public
  services, the binary and its MCP handshake, the interop suites, an Active
  Directory lab, a security key), one line per check.

### Fixed
- `pki crl`: a delta CRL with the same number as its base CRL is applied;
  RFC 5280 §5.2.3 has the CA give both the same number when it issues them
  together, as AD CS does. Only an older delta, a replay, is refused.
- `pki crl`: when the CA publishes delta CRLs but no current one can be
  used (expired, unreachable, for another base), a certificate the base CRL
  clears is undetermined, not good. Windows treats this as revocation
  offline, and an Active Directory KDC then refuses PKINIT with
  KDC_ERR_CLIENT_NOT_TRUSTED; the check says so. Found against AD CS.
- A CRL location in a directory that refuses an anonymous read (Active
  Directory does) says how to read it as a user.
- The "subjectAltName present" check applies only to certificates that
  could serve TLS (serverAuth, or no extended key usage). `card read` no
  longer fails a PIV certificate mapped to its account another way, as an
  Active Directory smart card logon certificate can be.

## [0.26.0] - 2026-11-23

### Security
- URLs a server hands back are held to public addresses: a provider's
  `jwks_uri` and endpoints from discovery or metadata, SSF and OID4VCI
  endpoints, and any other origin the caller did not name. A hostile
  discovery document can no longer point idpdbg at loopback, private or
  link-local addresses (cloud metadata services among them). URLs that
  come inside content the caller passes (a credential offer, a
  presentation request) are held the same way when the caller names no
  server. If the URL the caller passed is itself on such an address (an
  internal IdP, Keycloak on localhost), server-supplied URLs may be too;
  over MCP only an address literal or a localhost name counts.
  `--allow-private-urls` is now available on every operation and lifts the
  rule; local OID4VCI issuers and OID4VP verifiers need it.

### Changed
- Public-only requests (the above, and URLs from certificates) try every
  resolved address, not only the first (an IPv6 address that refused the
  connection made them fail). They never use an HTTP proxy; when one is
  configured and the direct connection fails, the error says so.

### Added
- `krb pkinit --anonymous`: anonymous PKINIT (RFC 8062). A TGT for
  WELLKNOWN/ANONYMOUS with no client certificate; checks the KDC's
  signature and certificate, the anonymous name and ticket flag, and the
  KDC's contribution to the session key (PA_PKINIT_KX).
- `krb fast --armor-anonymous`: armor FAST with a TGT from anonymous
  PKINIT, the usual way to armor without a machine account. Tested
  against MIT krb5 in CI, through the encrypted challenge and a FAST
  service ticket.
- PKINIT in Diffie-Hellman mode also checks PA_PKINIT_KX when the KDC
  sends it, and says so when it does not.
- `saml idp_logout`: IdP-initiated Single Logout. idpdbg runs the local
  SingleLogoutService, receives the IdP's LogoutRequest (Redirect or POST
  binding through the browser, or SOAP), checks its signature (required on
  the front channel), issuer, Destination, timestamps and the NameID and
  SessionIndex it names (decrypting an EncryptedID with `--sp-key`), and
  answers with a LogoutResponse in the same binding: Success, partial, or
  an error, optionally signed. `--start-url` opens the IdP's logout page.
  CI signs in to Keycloak, logs out there, and checks the session is gone.
- SAML IdP metadata: a SingleLogoutService's ResponseLocation is used for
  logout responses.
- `webauthn register`: the software authenticator also attests with a
  certificate: `--attestation-format packed-x5c` (packed with an
  attestation certificate meeting WebAuthn §8.2.1, and idpdbg's AAGUID) or
  `fido-u2f`. `--attestation-ca` names the CA that issues the certificate,
  one the relying party trusts; without it a throwaway CA is used and its
  root shown. Two new tampers test the relying party's checks:
  `broken_attestation_chain` (a certificate from an impostor CA with the
  trusted CA's name; accepting it is a warning, since most relying parties
  rightly ignore attestation) and `bad_attestation_certificate` (a CA
  certificate with the wrong OU).

## [0.25.0] - 2026-11-23

### Added
- [ROADMAP.md](ROADMAP.md): what is planned next of the features not covered
  yet, in which order, and how each will be tested.
- `pki crl` reads CRLs from a directory: `ldap://` and `ldaps://`
  distribution points, including the host-less `ldap:///CN=…,CN=CDP,…`
  locations Active Directory Certificate Services writes by default. Such a
  location goes to `--ldap-url`, or to the domain named by the entry's DN;
  `--bind-dn` and `--ldap-password` read it as a user (only over ldaps:// or
  `--starttls`, and only from the directory in `--ldap-url`: a directory
  the certificate or CRL names is read anonymously). As for http
  locations, the directory must be on a public address unless
  `--allow-private-urls` is given, and its answer is capped like an HTTP
  response. `tls probe --crl` and the
  FIDO metadata signer check fetch these locations too.
- `pki crl` merges delta CRLs: it follows `freshestCRL` from the CRL or the
  certificate (or takes `--delta-crl`), checks the delta's issuer,
  signature, freshness, that it belongs to the base CRL and is newer than
  it, and applies it:
  certificates revoked since the base CRL, and certificates released from
  hold (removeFromCRL).
- CI publishes a base and a delta CRL in Samba AD's configuration partition
  and reads them back through an AD CS-style location.
- `wsfed login`, `wsfed decode` and `wstrust issue` decrypt tokens the STS
  encrypted to the relying party (`--rp-key`): a bare `xenc:EncryptedData`
  as AD FS sends it, or a SAML 2.0 `EncryptedAssertion`, then check the
  token inside as before. The key and data encryption algorithms are
  checked as for SAML (RSA PKCS#1 v1.5 and AES-CBC warn), and when the key
  does not fit, the error names the certificate the STS encrypted to.
- SAML decryption errors also name the certificate the IdP encrypted to,
  when the EncryptedKey says.

### Security
- Over MCP, `sp_key` and the new `rp_key` must be passed in the call, like
  the other keys that sign or decrypt what the caller supplies; they are no
  longer taken from a profile. Otherwise a tool call could decrypt any
  ciphertext encrypted to the person's SP key with `saml decode`, or sign
  SAML requests with it. On the command line nothing changes; MCP clients
  that relied on a profile's `sp_key` now pass the key inline.

## [0.24.0] - 2026-11-19

### Added
- [SECURITY.md](SECURITY.md): how to report vulnerabilities privately,
  what counts, and a note on the test fixtures.
- `.gitleaks.toml` and `.github/secret_scanning.yml` mark the test fixtures
  under `testdata/`, so secret scans come back clean and real findings
  stand out.

### Security
- Endpoints taken from a provider's metadata (token, introspection,
  revocation, PAR, UserInfo, registration, device authorization) now pass
  the stored-secret guard like explicit ones. A hostile or compromised
  discovery document could otherwise have named another host and received
  a client secret stored for the issuer.
- Over MCP, the relying party's answer to a real security key's signed
  response (which can hold a session for the person's account) is withheld
  like the response itself, in the result and in traces. A localhost relying
  party's response may not be sent to a remote host.
- SAML values are read as the signature covers them: an XML comment no longer
  truncates a NameID or other text (the CVE-2017-11427 class), and a NameID
  with a comment is flagged.

### Changed
- The README is a short front door now: what idpdbg is, a four-step
  getting-started path, the protocol map and pointers. Its longer material
  moved unchanged into
  [docs/security.md](docs/security.md) (secrets, profiles, MCP safety),
  [docs/testing.md](docs/testing.md) (real systems tested, what isn't
  covered) and [docs/development.md](docs/development.md) (building, tests,
  releases, layout).
- A test checks that every relative link in the README, the changelog and
  the docs points at a file that exists.

### Fixed
A review of the code added since v0.15.1 found these, all now covered by
tests:

- `oidc bcp_probe`:
  - `dpop_code_binding` failed falsely with a fixed `--dpop-key`: it now
    redeems with a fresh key.
  - The PAR probes counted any answer but 201 as a refusal. Now a request_uri
    means accepted, only a 4xx OAuth error is a refusal, and only when a
    valid pushed request from the client succeeds; anything else is
    inconclusive. Mutual-TLS clients aren't tested for unauthenticated PAR.
  - `pkce_downgrade` passed on any authorization error; only a PKCE error
    counts now.
  - The implicit and `par_required` probes follow through after sign-in
    instead of treating a sign-in page as acceptance.
  - The redirect URI probe waits the full time after sign-in, and tells a
    response at the registered URI from one at the altered one.
  - A `frame-ancestors` with a wildcard no longer counts as framing
    protection.
  - Probes that could not run are warnings, and a FAPI run with any of them
    no longer reports a clean summary.
- `scim scenario`:
  - A refusal probe could delete the scenario's own user when a server
    answered a duplicate with the existing user. Now only a fresh 201 is
    deleted, never the scenario's user, and the outcome is reported.
  - Relative `Location` headers are resolved.
  - Checks with nothing to judge are info, not pass.
  - Every error response is checked for the SCIM error format.
  - Media types compare case-insensitively.
- Kerberos:
  - The PAC fallback for MIT tickets only applies when the logon info alone
    is missing, and still requires the KDC signature and client info.
  - PAC signatures with RFC 8009 (SHA-2) and 3DES checksums verify.
  - "user can be delegated" is info when the PAC has no logon info.
  - PKINIT nonces are compared at full precision.
- `idpdbg docs <dir>` no longer deletes other Markdown files in the
  directory or writes through links; it only replaces pages it generated.
- `--report` writes a new 0600 file (not keeping an old file's mode or
  following a link), and rejects a missing file name instead of swallowing
  the next flag. Its parameter list is an allow list now: booleans, numbers
  and parameters that only say what was run (issuer, client ID, URLs, scope,
  principals). Everything else is hidden, including any parameter added
  later.
- Browser flows:
  - The callback only accepts the run's own `state`.
  - idpdbg refuses to start when another process holds the port on `::1`.
  - Redirect URIs must point at this machine, and one without a port uses
    the scheme's default.
- The interop containers listen on 127.0.0.1 only.

## [0.23.0] - 2026-11-19

### Added
- CI runs idpdbg against an MIT Kerberos 1.21 KDC on every push
  (`scripts/mitkdc.sh`, `interop_mit_test.go`). It covers kinit and AS-REP
  roasting detection, service tickets with MIT's PAC, S4U, FAST, and PKINIT in
  both modes.

### Fixed
- PAC verification failed on tickets from MIT krb5 1.20 and later ("does not
  contain a KerbValidationInfo"). Their PACs have no Windows logon-info
  buffer, and idpdbg now verifies the server signature without it.
- `krb s4u` explains MIT's `UNSUPPORTED_S4U2PROXY_REQUEST`: the db2 database
  can't hold delegation rights.
- `krb pkinit` names a KDCDHKeyInfo nonce that is the request's instead of
  the PKAuthenticator's (MIT does this) as a warning, not an unexplained
  failure, and a mismatch shows both values.

## [0.22.0] - 2026-11-19

### Added
- CI runs idpdbg against a real SCIM 2.0 server, i2scim 0.10.6, on every push
  (`scripts/scim.sh`, `interop_scim_test.go`). It covers discovery, both
  lifecycle scenarios, filters, wrong credentials and bulk.
- `scim scenario user_lifecycle` sends two creates the server must refuse: a
  duplicate `userName` (409, `scimType` "uniqueness") and a user without
  `userName` (400). It deletes anything wrongly created.
- `scim scenario` checks protocol details across all steps:
  - responses use `application/scim+json`;
  - creates return a `Location` header that matches `meta.location`;
  - `ETag` headers match `meta.version`;
  - a 404 is a SCIM error message with `status` as a string.

  Against i2scim these found:
  - no `Content-Type` header on any response;
  - a numeric `status` in error messages;
  - a User created without `userName`.

### Fixed
- Browser flows could cut off the "you can close this tab" page. The loopback
  listener closed while the answer was still being sent, and a browser then
  showed a connection error. It now shuts down gracefully, after the page is
  out. CI's race-detector run caught it.

## [0.21.0] - 2026-11-19

### Added
- `--report out.html` on every command writes a self-contained HTML page of
  the run:
  - what needs attention, then every check grouped by the step it came from;
  - the parameters (secrets and keys left out);
  - the full JSON result, and any `--trace` exchanges.

  It works in light and dark mode and on a phone. It is CLI-only (MCP
  callers can't write files), and readable only by you.

## [0.20.0] - 2026-11-19

### Added
- `--fapi` on every `oidc` operation judges the run against the FAPI 2.0
  Security Profile (and implies `--strict`):
  - discovery: PAR, PKCE S256, private_key_jwt or mutual TLS,
    sender-constrained tokens, the `iss` parameter, permitted signing
    algorithms, TLS;
  - login: PAR used, `iss` returned;
  - PAR: request URI lifetime;
  - tokens: a confidential client, PS256/ES256/EdDSA signatures;
  - refresh: no rotation.

  A "FAPI 2.0 Security Profile" check sums it up.
- `oidc bcp_probe --fapi` adds five probes:
  - a request without PAR refused;
  - PAR without client authentication refused;
  - PAR without `redirect_uri` refused;
  - a DPoP-bound code refused with another key;
  - a code refused after 61 seconds.
- Browser flows take an `https://localhost` redirect URI. idpdbg serves the
  callback with a throwaway self-signed certificate, since FAPI servers
  refuse `http` redirect URIs.
- CI tests a FAPI 2.0 client under Keycloak's FAPI 2.0 DPoP client policy.

### Fixed
- `oidc bcp_probe` keeps cookies while following the authorization server's
  own redirects, as a browser does (Keycloak answered `cookie_not_found`).
- `pkce_downgrade` counts a refusal at the PAR endpoint as PKCE being
  required.

## [0.19.0] - 2026-11-19

### Added
- CI runs idpdbg against a Samba 4.22 Active Directory domain controller on
  every push (`scripts/samba.sh`, `interop_samba_test.go`):
  - Kerberos: kinit, keytabs, service tickets and the PAC, S4U classic and
    resource-based, FAST;
  - LDAP: LDAPS and StartTLS, AD attribute decoding, password change and
    reset, and directory writes.
- `krb s4u` fails a new check, "KDC refuses to delegate this user", when the
  PAC says the user can't be delegated (sensitive, or in Protected Users)
  and the KDC issues the delegated ticket anyway.

### Changed
- The S4U explanations give both Active Directory's and Samba's rule for
  forwardable evidence. Samba makes S4U2Self tickets forwardable only for
  accounts trusted for protocol transition, also for resource-based
  delegation.
- The README and the Kerberos guide describe where Samba differs from Active
  Directory.

## [0.18.0] - 2026-11-19

### Added
- `--strict` on every `oidc` operation judges the run against the OAuth 2.0
  Security BCP (RFC 9700). Every recommendation that isn't met becomes a
  failure, and a summary check counts them, so CI can gate on it.
- New BCP checks, reported as warn or info without `--strict`:
  - discovery: asymmetric client authentication and sender-constrained
    tokens offered;
  - token responses: asymmetric client authentication used, access token
    sender-constrained, access token audience-restricted;
  - login: no access token in the front channel;
  - password grant: used at all;
  - refresh: a public client's refresh token rotated or sender-constrained.
- `oidc bcp_probe` sends requests a compliant server must refuse:
  - redirect URIs with an extra path, an extra query or another host;
  - the implicit grant, and a framable sign-in page;
  - a wrong `code_verifier`, and a PKCE downgrade;
  - a replayed authorization code (and whether its tokens get revoked);
  - a replayed refresh token after rotation.
- Guide: [Check an OAuth server against the Security
  BCP](docs/howto/oauth-security-bcp.md).

## [0.17.0] - 2026-11-19

### Added
- CI runs idpdbg against Keycloak 26.8 on every push (`scripts/keycloak.sh`,
  `interop_test.go`), with a scripted browser:
  - OIDC: discovery, login (also with private_key_jwt, PAR, JAR and DPoP),
    and every grant, token exchange, introspection, UserInfo, revocation,
    dynamic registration and logout;
  - SAML: login and logout, also with signed requests and encrypted
    assertions.
- `oidc device --pkce` and `oidc device_poll --code-verifier`, for servers
  that want PKCE on the device grant (Keycloak does for clients that require
  PKCE). The error that names `code_challenge` now suggests it.

### Changed
- `oidc introspect` explains an inactive JWT: it expired, or its audience
  leaves out the introspecting client (Keycloak 26 reports such tokens
  inactive).
- `saml logout` reports a signed LogoutRequest as a pass, not just an
  unsigned one as a warning.

## [0.16.0] - 2026-11-19

### Added
- `idpdbg docs` writes a Markdown [command reference](docs/reference/README.md)
  from the operation definitions. A test fails when the checked-in reference
  falls behind.
- Six [how-to guides](docs/howto/README.md): OpenID Connect login, SAML
  responses, SCIM servers, Kerberos and LDAP on Active Directory, and MCP
  clients. A test checks every `idpdbg` command in the guides and the README
  against the real operations and parameters.

### Changed
- `--help` lists each group once, with a title.
- The README is reorganised: one line per group linking to the reference,
  a "Tested against real systems" section, and outdated sections corrected.

## [0.15.1] - 2026-11-19

### Fixed
- `tls probe` says "not offered: the server stops at TLS 1.2" when TLS 1.3 is
  missing, instead of an `info` check with no detail.

## [0.15.0] - 2026-11-18

### Added
- `krb pkinit --pkinit-piv-slot`: PKINIT with a key on a smart card or
  YubiKey.
- `card piv_generate`: generates a key pair in a PIV slot (the private key
  never leaves the card), with a CSR the card signs, optionally with a UPN.
- `card piv_import`: writes a certificate into a slot, after a test
  signature proves it matches the key.
- A management key that ykman stored on the card behind the PIN
  (`--protect`) is read from there.
- PINs and management keys come from a no-echo prompt or the environment. A
  PIN is never retried, and not tried at all with fewer than 2 attempts
  left.

## [0.14.0] - 2026-11-18

### Added
- `krb pkinit`: a TGT from a certificate and its key (RFC 4556).
  - It sends the signed AuthPack with an RFC 8070 freshness token, and
    handles Diffie-Hellman (MODP 14 or 2) and public-key encryption replies.
  - It checks the KDC's signature, certificate chain, purpose and name, the
    nonce, and the reply key binding.
  - It explains refusals, including Active Directory's strong certificate
    mapping.
- Verified in Diffie-Hellman mode against Active Directory. Windows Server
  2022 returns the PKAuthenticator nonce, signs with SHA-1, and refuses
  public-key encryption mode.

## [0.13.0] - 2026-11-18

### Added
- Resource-based constrained delegation verified against Active Directory.
  `krb s4u` reads from its own S4U2Self ticket whether the user can be
  delegated (sensitive, Protected Users). It uses that, the forwardable flag
  and the RBCD request flag to explain a refusal.
- The PAC's SAMR user account flags are decoded, with NOT_DELEGATED.

### Fixed
- The hint about non-forwardable evidence: Active Directory refuses it for
  resource-based delegation too.

## [0.12.0] - 2026-11-18

### Added
- `--ca-cert` on every operation: extra CA certificates to trust, such as an
  internal or Active Directory CA. Over MCP a caller can't add one while a
  stored secret is in use.
- `ldap passwd` on Active Directory: `unicodePwd` change and reset, chosen
  from the root DSE. It is refused without TLS, and AD's error codes are
  explained.
- On macOS, KDCs are found through the system resolver, so `/etc/resolver`
  files and VPN split DNS work; the result says which resolver answered.

### Fixed
- StartTLS never set the server name to verify, so every verified StartTLS
  failed.

### Security
- Hostnames from SRV records are validated, and every discovered KDC passes
  the same check as one given by hand.

## [0.11.0] - 2026-11-18

### Added
- Kerberos and LDAP verified against Active Directory (Windows Server 2022).
- PAC decoding names every buffer and decodes the extended UPN/DNS info,
  attributes, requestor SID and the services a delegated ticket transited.
- `krb s4u --target-keytab` verifies the delegated ticket's PAC.
- `ldap search` decodes AD SIDs, GUIDs, userAccountControl, encryption types
  and FILETIME timestamps.

### Fixed
- S4U2Proxy sent a malformed evidence ticket, which Windows dropped without
  an answer. S4U2Proxy now works.
- `krb service_ticket` with `--service-keytab` and `--spnego-token` put the
  decrypted part into the AP-REQ.
- `krb fast`: Active Directory accepts armor without advertising FAST, which
  is now `info` rather than a warning.

## [0.10.0] - 2026-11-18

### Added
- `webauthn login --passkey`: passkey sign-in with a security key. The key
  offers its accounts for the site, and `--account` or a prompt picks one.

### Security
- Passkey requests without user presence are refused, and over MCP the
  accounts are listed by number only. Text from keys and relying parties has
  control characters removed before it is printed.

## [0.9.0] - 2026-11-18

### Added
- `fido metadata`: FIDO Metadata Service (MDS3) lookups by AAGUID, key ID,
  certificate or name. The BLOB is verified against the pinned FIDO roots
  and cached.
- `--metadata` on `fido info`, `webauthn decode` and `webauthn register`
  checks the attestation chain to the model's root.

## [0.8.0] - 2026-11-18

### Added
- User verification on security keys with the PIN (CTAP2 ClientPIN,
  protocols 1 and 2), or the key's fingerprint reader.
- Discoverable credentials (`--resident-key`).
- PINs are never retried, and not tried at all with fewer than 3 attempts
  left.

## [0.7.0] - 2026-11-18

### Added
- Real security keys over USB HID (IOKit on macOS, hidraw on Linux).
  - `fido devices` and `fido info`.
  - `webauthn register` and `webauthn login` with `--authenticator usb`,
    over CTAP2, or U2F where a browser would fall back to it.

### Security
- Over MCP, a security key signs only for the origin the response is sent
  to, with the site's own options. The signed response is withheld from the
  result.

## [0.6.0] - 2026-11-18

### Added
- `krb fast`: FAST armoring (RFC 6113), with the encrypted challenge, the
  KDC's challenge, the strengthened reply key and ticket checksums.

## [0.5.0] - 2026-11-18

### Added
- `krb s4u`: S4U2Self protocol transition and S4U2Proxy constrained
  delegation (MS-SFU).

### Fixed
- WebAuthn custom-API mode loads the site's page first, for its session
  cookie, as a browser does.

## [0.4.0] - 2026-11-17

### Added
- `webauthn register` and `webauthn login`: passkey ceremonies against a
  relying party with a software authenticator. `--tamper` sends broken
  responses that the server must reject.

## [0.3.0] - 2026-11-17

### Added
- `pki crl`, and `--crl` on `tls probe`: revocation status from CRLs, with
  delta CRLs and issuingDistributionPoint scope. For CAs without OCSP.

## [0.2.0] - 2026-11-16

### Added
- `pki ocsp`, and stapled and live OCSP in `tls probe`.

### Security
- URLs taken from certificates may not reach loopback, private or link-local
  addresses unless `--allow-private-urls` is given.

## [0.1.1] - 2026-11-16

### Fixed
- The release workflow attests build provenance only where GitHub supports
  it.

## [0.1.0] - 2026-11-16

### Added
- The first release: an identity protocol debugger that is both a CLI and an
  MCP server, generated from one definition per operation.
- Protocols:
  - OAuth 2.0 and OpenID Connect, with client authentication methods, DPoP,
    PAR, JAR, logout and dynamic registration;
  - JWT, JWKS, JWE and SD-JWT;
  - SAML 2.0, with Single Logout and the Artifact binding;
  - WS-Federation and WS-Trust;
  - SCIM 2.0, with bulk requests;
  - LDAP;
  - Kerberos and SPNEGO;
  - SPIFFE;
  - Shared Signals (CAEP, RISC);
  - GNAP;
  - OID4VCI and OID4VP;
  - XACML 3.0;
  - PKI and a TLS probe;
  - WebAuthn decoding;
  - OATH and Yubico OTP;
  - smart-card decoding over PC/SC.
- Profiles and environment variables for secrets, with stored secrets bound
  to the hosts they belong to. MCP callers can't read local files.

[Unreleased]: https://github.com/juergen-kc/idpdbg/compare/v0.78.1...HEAD
[0.78.1]: https://github.com/juergen-kc/idpdbg/compare/v0.78.0...v0.78.1
[0.78.0]: https://github.com/juergen-kc/idpdbg/compare/v0.77.1...v0.78.0
[0.77.1]: https://github.com/juergen-kc/idpdbg/compare/v0.77.0...v0.77.1
[0.77.0]: https://github.com/juergen-kc/idpdbg/compare/v0.76.0...v0.77.0
[0.76.0]: https://github.com/juergen-kc/idpdbg/compare/v0.75.0...v0.76.0
[0.75.0]: https://github.com/juergen-kc/idpdbg/compare/v0.74.0...v0.75.0
[0.74.0]: https://github.com/juergen-kc/idpdbg/compare/v0.73.2...v0.74.0
[0.73.2]: https://github.com/juergen-kc/idpdbg/compare/v0.73.1...v0.73.2
[0.73.1]: https://github.com/juergen-kc/idpdbg/compare/v0.73.0...v0.73.1
[0.73.0]: https://github.com/juergen-kc/idpdbg/compare/v0.72.2...v0.73.0
[0.72.2]: https://github.com/juergen-kc/idpdbg/compare/v0.72.1...v0.72.2
[0.72.1]: https://github.com/juergen-kc/idpdbg/compare/v0.72.0...v0.72.1
[0.72.0]: https://github.com/juergen-kc/idpdbg/compare/v0.71.1...v0.72.0
[0.71.1]: https://github.com/juergen-kc/idpdbg/compare/v0.71.0...v0.71.1
[0.71.0]: https://github.com/juergen-kc/idpdbg/compare/v0.70.0...v0.71.0
[0.70.0]: https://github.com/juergen-kc/idpdbg/compare/v0.69.0...v0.70.0
[0.69.0]: https://github.com/juergen-kc/idpdbg/compare/v0.68.0...v0.69.0
[0.68.0]: https://github.com/juergen-kc/idpdbg/compare/v0.67.0...v0.68.0
[0.67.0]: https://github.com/juergen-kc/idpdbg/compare/v0.66.1...v0.67.0
[0.66.1]: https://github.com/juergen-kc/idpdbg/compare/v0.66.0...v0.66.1
[0.66.0]: https://github.com/juergen-kc/idpdbg/compare/v0.65.0...v0.66.0
[0.65.0]: https://github.com/juergen-kc/idpdbg/compare/v0.64.0...v0.65.0
[0.64.0]: https://github.com/juergen-kc/idpdbg/compare/v0.63.0...v0.64.0
[0.63.0]: https://github.com/juergen-kc/idpdbg/compare/v0.62.0...v0.63.0
[0.62.0]: https://github.com/juergen-kc/idpdbg/compare/v0.61.0...v0.62.0
[0.61.0]: https://github.com/juergen-kc/idpdbg/compare/v0.60.0...v0.61.0
[0.60.0]: https://github.com/juergen-kc/idpdbg/compare/v0.59.0...v0.60.0
[0.59.0]: https://github.com/juergen-kc/idpdbg/compare/v0.58.0...v0.59.0
[0.58.0]: https://github.com/juergen-kc/idpdbg/compare/v0.57.0...v0.58.0
[0.57.0]: https://github.com/juergen-kc/idpdbg/compare/v0.56.0...v0.57.0
[0.56.0]: https://github.com/juergen-kc/idpdbg/compare/v0.55.0...v0.56.0
[0.55.0]: https://github.com/juergen-kc/idpdbg/compare/v0.54.0...v0.55.0
[0.54.0]: https://github.com/juergen-kc/idpdbg/compare/v0.53.0...v0.54.0
[0.53.0]: https://github.com/juergen-kc/idpdbg/compare/v0.52.0...v0.53.0
[0.52.0]: https://github.com/juergen-kc/idpdbg/compare/v0.51.0...v0.52.0
[0.51.0]: https://github.com/juergen-kc/idpdbg/compare/v0.50.0...v0.51.0
[0.50.0]: https://github.com/juergen-kc/idpdbg/compare/v0.49.0...v0.50.0
[0.49.0]: https://github.com/juergen-kc/idpdbg/compare/v0.48.0...v0.49.0
[0.48.0]: https://github.com/juergen-kc/idpdbg/compare/v0.47.0...v0.48.0
[0.47.0]: https://github.com/juergen-kc/idpdbg/compare/v0.46.0...v0.47.0
[0.46.0]: https://github.com/juergen-kc/idpdbg/compare/v0.45.0...v0.46.0
[0.45.0]: https://github.com/juergen-kc/idpdbg/compare/v0.44.0...v0.45.0
[0.44.0]: https://github.com/juergen-kc/idpdbg/compare/v0.43.0...v0.44.0
[0.43.0]: https://github.com/juergen-kc/idpdbg/compare/v0.42.0...v0.43.0
[0.42.0]: https://github.com/juergen-kc/idpdbg/compare/v0.41.0...v0.42.0
[0.41.0]: https://github.com/juergen-kc/idpdbg/compare/v0.40.0...v0.41.0
[0.40.0]: https://github.com/juergen-kc/idpdbg/compare/v0.39.0...v0.40.0
[0.39.0]: https://github.com/juergen-kc/idpdbg/compare/v0.38.0...v0.39.0
[0.38.0]: https://github.com/juergen-kc/idpdbg/compare/v0.37.1...v0.38.0
[0.37.1]: https://github.com/juergen-kc/idpdbg/compare/v0.37.0...v0.37.1
[0.37.0]: https://github.com/juergen-kc/idpdbg/compare/v0.36.0...v0.37.0
[0.36.0]: https://github.com/juergen-kc/idpdbg/compare/v0.35.1...v0.36.0
[0.35.1]: https://github.com/juergen-kc/idpdbg/compare/v0.35.0...v0.35.1
[0.35.0]: https://github.com/juergen-kc/idpdbg/compare/v0.34.1...v0.35.0
[0.34.1]: https://github.com/juergen-kc/idpdbg/compare/v0.34.0...v0.34.1
[0.34.0]: https://github.com/juergen-kc/idpdbg/compare/v0.33.0...v0.34.0
[0.33.0]: https://github.com/juergen-kc/idpdbg/compare/v0.32.0...v0.33.0
[0.32.0]: https://github.com/juergen-kc/idpdbg/compare/v0.31.0...v0.32.0
[0.31.0]: https://github.com/juergen-kc/idpdbg/compare/v0.30.0...v0.31.0
[0.30.0]: https://github.com/juergen-kc/idpdbg/compare/v0.29.0...v0.30.0
[0.29.0]: https://github.com/juergen-kc/idpdbg/compare/v0.28.0...v0.29.0
[0.28.0]: https://github.com/juergen-kc/idpdbg/compare/v0.27.0...v0.28.0
[0.27.0]: https://github.com/juergen-kc/idpdbg/compare/v0.26.1...v0.27.0
[0.26.1]: https://github.com/juergen-kc/idpdbg/compare/v0.26.0...v0.26.1
[0.26.0]: https://github.com/juergen-kc/idpdbg/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/juergen-kc/idpdbg/compare/v0.24.0...v0.25.0
[0.24.0]: https://github.com/juergen-kc/idpdbg/releases/tag/v0.24.0
