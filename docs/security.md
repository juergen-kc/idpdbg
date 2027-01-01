# Secrets, profiles and the MCP safety model

How idpdbg keeps credentials out of shell history and conversations, binds
stored secrets to where they belong, and limits what an MCP caller can do.
For setting up an MCP client, see [Use idpdbg from Claude and other MCP
clients](howto/mcp-clients.md).

## Secrets and profiles

Secret parameters (client secrets, passwords, tokens, PINs, management keys)
fall back to the environment variable `IDPDBG_` plus the parameter name in
capitals, such as `IDPDBG_CLIENT_SECRET` or `IDPDBG_LDAP_PASSWORD`, so they
stay out of shell history and out of an MCP client's tool arguments. The
[reference](reference/README.md#secrets) lists them all.

A profile supplies defaults for any parameter. Put them in
`~/.config/idpdbg/config.json` (or the file named by `IDPDBG_CONFIG`) and select
one with `--profile name` or `IDPDBG_PROFILE`:

```json
{
  "profiles": {
    "dev": {
      "issuer": "https://idp.example.com",
      "client_id": "my-client",
      "client_secret": "…",
      "base_url": "https://example.com/scim/v2",
      "scim_token": "…"
    }
  }
}
```

Precedence: explicit parameter, then profile, then environment, then default.

Stored secrets are bound to where they belong. A secret taken from a profile
is only used with the exact origins (scheme, host and port) that appear in that
profile or in the comma-separated `IDPDBG_ALLOWED_HOSTS`. Pointing `--base-url`,
`--issuer` or an endpoint override anywhere else while relying on the stored
secret is refused, including the same host over plain http or on another port.
An `IDPDBG_ALLOWED_HOSTS` entry is either a full origin (`https://host:8443`)
or a bare host, which means its default ports for https, ldaps, Kerberos,
SPIRE and RadSec only (RADIUS over UDP needs `radius://host:1812`). Over MCP
the same applies to secrets from environment variables, and neither `insecure`
nor a caller's `ca_cert` is accepted while a stored secret is in use, so set `IDPDBG_ALLOWED_HOSTS`
(or use a profile) when configuring the server that way. A secret passed
explicitly is always used as given.
`idpdbg profiles` lists the profiles and their keys (never the values).

## What an MCP caller can and can't do

- What a stored credential produces does not reach the caller either. Tokens
  minted with a stored secret (OAuth and GNAP tokens, a client secret issued
  at dynamic registration, security tokens shown as XML, and a password a
  directory generated) are withheld
  from the result, the trace shows no response bodies, a Kerberos Negotiate
  header and a SPIRE join token are not returned, `vci.issue`
  returns neither the credential issued for a stored `tx_code` nor its
  holder key, and `jar` only signs a request object with a `client_key`
  passed in the call. A stored value a server echoes back is removed from
  the whole result, check names and object keys included. Both rules work
  on the result in the JSON form the caller receives, so they hold however
  an operation stores a value. Decoded claims and checks are still shown.
- Credentials that already exist at the remote system and that a stored
  credential can read are withheld over MCP too: an LDAP entry's LAPS and
  other password attributes (`ms-Mcs-AdmPwd`, `msLAPS-Password`,
  `msDS-ManagedPassword`, `msFVE-RecoveryPassword`, `msFVE-KeyPackage`,
  `msTPM-OwnerInformation`, `msSFU30Password`, `userPKCS12`,
  `userPassword`, `unicodePwd`, trust and LSA secret values and the like)
  and a push stream's `authorization_header`. Attribute options (`;binary`)
  and numeric OIDs are matched too (an OID idpdbg does not know counts as a
  credential), and any value in the RFC 2307
  `{SCHEME}` password-hash form or the crypt(3) `$id$` form (also after a
  password history timestamp), or that embeds `credentials=`, is withheld.
  With a stored bind, a search filter or `ldap.compare` that tests one of
  these attributes is refused, since it would answer what the result
  withholds. The filter is checked as compiled; an attribute named by
  numeric OID (in a filter, a compare or the requested attributes) and an
  extensible match without an attribute are refused as well. Before a
  filter or compare tests any other attribute by value, idpdbg first reads
  that attribute's values in the same base and scope (a paged search, up to
  2,000 entries) and checks them itself. It refuses if one is shaped like
  those above, if an entry holds the attribute but its values cannot be
  read, or if more entries hold it than it checks (narrow the base or
  scope). Attributes whose syntax cannot hold such a value (`objectClass`,
  `userAccountControl`, timestamps, DN and SID attributes and the like) are
  not read. The refusal depends only on what the directory holds, not on
  the value tested.
  This matches field names, so it is a floor: other directory data read
  with a stored bind is returned as it is.
- A stored resource token (`oidc_resource`'s `access_token` and
  `other_audience_token`) goes out over MCP only with a safe request (GET,
  HEAD or an MCP initialize), and a profile's token only to the profile's
  own `resource_url`. Because the caller still picks the request,
  `oidc_resource` is not advertised as read-only. A stored `access_token`
  given to `oidc_userinfo` likewise goes only to the UserInfo endpoint the
  profile names (its `userinfo_endpoint`, or the one discovered from its
  `issuer`): a `userinfo_endpoint` or `issuer` given in the call needs the
  token in the call too.
- A stored LDAP password binds for reads only over MCP. Changing the
  directory (`ldap.modify`, `ldap.add`, `ldap.delete`, `ldap.rename`,
  `ldap.passwd`) with the operator's authority could hand the caller a
  password, a key mapped to an account or a group membership, so it needs
  `ldap_password` passed in the call; from the CLI a stored one is used.
  The same holds for `ldap.passwd`'s `old_password` and `new_password`: a
  stored old password is itself the authority for a password change.
- A stored SCIM credential (`scim_token` or `headers`) is used for reads
  only over MCP, for the same reason: `scim.request` with any method other
  than GET, and `scim.bulk`, need it passed in the call. `scim.scenario`
  still runs with it, since it only creates and removes its own temporary
  objects, but `keep`, a caller-chosen `user_name` and an `email_domain`
  other than the default need the credential in the call. A profile's SCIM credential also goes only under the profile's
  `base_url` (no `base_url` from the call, no dot segments, backslashes or
  leftover percent signs in the path), and a GET with it takes no body. A
  credential from the environment also keeps to a `base_url` the selected
  profile sets. Headers given in the call with a stored credential are
  limited to Accept, Accept-Language, If-Match, If-None-Match and Prefer.
- A stored dynamic-registration token is not used over MCP, for the same
  reason: with the operator's registration authority, an update could
  install a client key or redirect URI the caller chose, and a delete
  removes the operator's client. Even a read can cost the operator the
  token, since a server may rotate it on any response (RFC 7592 §3) and the
  replacement is withheld. `oidc.register_manage` needs
  `registration_access_token` passed in the call for every action, and
  `oidc.register` with an `initial_access_token` needs it in the call too
  (withholding the issued client secret does not help when the caller
  chose the key). Registering without an initial access token works as
  before; from the CLI a stored token is used.
- Changing a security key or smart card cannot be undone, so the secrets
  that authorize it must be in the call: `fido_credential_delete` needs the
  PIN and `confirm`, and `card_piv_generate` and `card_piv_import` need the
  PIV PIN, the management key (unless it is PIN-protected on the card) and,
  to replace a key, `overwrite`. The PIV PIN is presented even when the
  card still reports it verified from an earlier session.
- Using a smart card's key over MCP (`krb_pkinit` with `pkinit_piv_slot`)
  presents the PIV PIN in that session, from the call or the profile. A
  card that still reports the PIN verified from someone else's session
  does not sign or decrypt without it.
- One security-key session runs at a time, so concurrent calls cannot
  get past the PIN retry floor together. Over MCP, `webauthn_login` with
  `tamper=no_user_present` is refused with a real security key (it would
  make the key answer without a touch), and `fido_credentials
  device=windows` shows only how many passkeys there are and for which
  sites unless `confirm` is passed.

- `oidc_login` and `saml_login` open the browser on the machine running the
  server and block until sign-in completes (default 180 s). For a fully manual
  flow use `oidc_auth_url` + `oidc_exchange_code`, or `saml_authn_request` +
  `saml_decode`.
- Tools that change data (at the remote system, or on a smart card) are
  annotated as not read-only; the reference
  [lists them](reference/README.md#operations-that-change-data).
- With a real security key, `webauthn_register` and `webauthn_login` sign only
  for the origin the response is sent to (or offline for localhost), so a
  steered call cannot relay a real sign-in elsewhere.
- PINs (security keys, PIV) are asked for without echo on a terminal or taken
  from the environment, never retried, and not tried at all when too few
  attempts are left.
- An MCP caller cannot make the server read or write local files: the CLI's
  `@file` / `-` shorthand and `saml_sp_metadata`'s `out` are CLI-only, and the
  certificate and metadata parameters (`sp_cert`, `idp_cert`, `pem`, `jwks`,
  `idp_metadata`) accept a file path only from the CLI or from a profile.
  Over MCP, pass that content inline or put the path in a profile.
- URLs a server hands back rather than the caller (a provider's
  `jwks_uri` and endpoints from its discovery document or metadata, SSF and
  OID4VCI endpoints, OCSP responders and CRL locations from certificates)
  may only reach public addresses, checked when connecting, so a hostile
  document cannot point idpdbg at the network it runs in. The same holds
  for URLs that arrive inside content the caller passes (a token, a
  credential offer, a presentation request, inline metadata) when the
  caller names no server itself. When the URL the caller passed points at
  a loopback, private or link-local address (an internal IdP, a test server
  on localhost), server-supplied URLs may reach that same host (on any
  port), and loopback when it was a loopback address, but not the rest of
  the private network; over MCP only an address literal or a `localhost`
  name counts, since a name's DNS is its owner's to answer.
  Parameters that are only compared with what a token or ceremony names
  (`expected_aud`, `origin`, `expected_origin`, `audience` and the like)
  are never fetched, so they do not count as the URL the caller passed.
  `allow_private_urls` lifts the rule entirely, and is the only way for
  certificate URLs. These requests never go through an HTTP proxy, which
  would resolve the name again out of reach of the check. A host the
  caller names is resolved once per operation, so it cannot rebind to
  another address between requests.
- Over MCP, a private key that signs or decrypts what the caller supplies
  (`sp_key`, `rp_key`, JWT and JWE keys, a CA's or a holder's key) must be
  passed inline in the call; it is never taken from a profile or the
  environment. Keytabs that decrypt what the caller supplies
  (`service_keytab`, `target_keytab`, the `keytab` of `krb.decode` and
  `krb.pac`) count as such keys. Keys that authenticate idpdbg to a server
  (`client_key`, `mtls_key`, `dpop_key`, a client keytab) may come from a
  profile, and then only go to the profile's origins. SCIM `headers` from a
  profile (an `Authorization: Basic` header, say) count as such a
  credential. A profile's origins are those of the URLs it names as
  servers: parameters that are never fetched (`endpoint_url` and
  `redirect_uri` are this tool's own listeners, `audience` and `origin`
  identifiers) do not count. A stored SSF `push_authorization` is a secret
  too, and over MCP is only handed to an `endpoint_url` from the profile or
  at one of its origins.
- `pki.crl` with `bind_dn` reads an LDAP distribution point named in a
  certificate under the operator's identity, so it only reads a CRL
  attribute of the entry the URL names (base scope, a fixed filter);
  other URLs are refused before the bind.
- Credential management on a security key has no relying party to bind a
  stored PIN to. Over MCP, `fido.credentials` (every site's accounts) and
  `fido.credential_delete` take the key's PIN only from the call, never a
  stored `IDPDBG_PIN` or profile. Deleting cannot be undone: without
  `confirm` it is a dry run.
- `spire` operations with administrator access can mint an SVID for any
  identity in the trust domain. Over MCP the admin `socket` passed in a
  call may only be the default one; another comes from a profile. A
  Workload API address in a call (`spiffe.fetch`'s `socket`, `spire`'s
  `workload_socket`) must be a `unix://` socket. Over TCP idpdbg verifies the server against
  the trust domain's X.509 authorities and accepts only
  `spiffe://<trust domain>/spire/server`. The client key (`svid_key`) is
  treated like the other private keys: from a profile it only goes to the
  profile's `server` (or one in IDPDBG_ALLOWED_HOSTS), and over MCP neither
  TLS verification can be switched off nor `bundle` or `trust_domain`
  replaced while a stored one is in use. Minting, and creating and deleting
  entries and join tokens, are marked as changing data, so MCP clients ask
  before they run.
- A RADIUS shared secret or password from a profile or the environment
  only goes to the profile's `server` (a bare host there means RADIUS over
  UDP on that host's ports 1812, 1813 and 3799, for authentication,
  accounting and dynamic authorization) or one in IDPDBG_ALLOWED_HOSTS.
  The address is checked where idpdbg dials it, so a bare host or another
  port in an MCP call is refused too. `radius.access` and `radius.eap` are
  not advertised as read-only: a sign-in attempt can lock an account or
  start an MFA push. Nor are `radius.accounting`, which writes records, and
  `radius.disconnect`, which ends a user's session; `radius.coa`, which
  changes a session's authorization, is marked as changing data.
- `radius.eap` checks the EAP server's certificate as a supplicant
  should: against `ca_cert` alone when it is given (without it, against
  the system's public CAs, with a warning) and, with `server_name`, its
  name. If either fails it stops before the inner
  password or MS-CHAPv2 response is sent, so it can't be used to hand
  credentials to an impostor server. With a password or EAP-TLS key
  (`eap_key`) from a profile, `server_name` must be set (in the profile),
  and over MCP `username`, `anonymous_identity`, `server_name` and
  `attributes` must come from the profile too: RADIUS proxies route by the realm in them
  (eduroam does), so a caller's realm could otherwise send the stored
  credential to another organisation's server. Nor may an MCP caller set
  `shared_secret` (the key that hides User-Password over UDP) or, for
  `radius.access`, `method` while a stored password is used.
- `radius.decode` uses a shared secret only when an MCP caller passes it in
  the call: with a stored one, what it reports about a captured packet's
  User-Password would let a caller recover the password.
- `radius.eap` reports `access: pass` only when the EAP server proved, from
  inside the tunnel or through MPPE keys equal to the MSK, that it ran the
  method: an Access-Accept and EAP-Success alone are protected only by the
  RADIUS shared secret, which a proxy on the way also holds.
- Over MCP an OpenPGP card is never a signing or decryption oracle:
  `card.openpgp_sign` and `card.openpgp_decrypt` refuse a caller's message
  or ciphertext and only use idpdbg's own test values, and the test
  signature is not returned. From the CLI any data may be signed or
  decrypted.
- `ssf receive` accepts a pushed SET only with the expected `Authorization`
  header: without `expected_authorization` it makes a random Bearer token
  for the run, announces it before listening and returns it as
  `push_authorization`. Other methods than POST are refused, and with the
  transmitter's keys only SETs they verify count, so another local process
  can neither end the run nor plant a result.
- `ssf transmit` serves only on localhost. Over MCP it pushes events only to
  a loopback push endpoint, so a receiver cannot make idpdbg post to other
  hosts; it refuses push endpoints that are not https.
- `--report` is a command-line flag, not a tool parameter, so an MCP caller
  can't write an HTML report to disk. The CLI writes it to a new file readable
  only by you (replacing a link rather than writing through it), since it can
  hold tokens from the responses. Its parameter list only shows what says what
  was run (issuer, client ID, URLs, scope, principals, flags); every other
  parameter, including any added later, is left out.
- The loopback listener for browser flows only accepts the response that
  carries the run's own `state`. Another local process or a web page posting
  to localhost can neither end a run nor plant a result. If another process
  already holds the port on `::1` (where browsers try `localhost` first),
  idpdbg refuses to start rather than let it receive the redirect.
- `--trace` redacts credentials in requests (secrets, tokens, codes and
  credential-bearing headers). Responses are shown as received, so a trace of a
  token request still contains the issued tokens, except over MCP while a
  stored credential is in use: then response bodies and credential-bearing
  response headers are withheld (see below).

## Accepted by design

Notes from the security review that were weighed and left as they are:

- Over MCP, an SSF receiver that holds the bearer token may name any
  loopback address and port as its push endpoint. That is what a local
  receiver under test needs, and it never leaves the machine. A
  `*.localhost` name is not accepted, because the resolver need not answer
  it with a loopback address.
- A stored `mtls_key` is offered as a TLS client certificate to every host
  idpdbg connects to in that run. Only the certificate is presented; the
  key never leaves the process.
- CBC-encrypted SAML assertions are decrypted without authentication. They
  are flagged with a warning, and the signature-coverage rule already
  requires the response or the decrypted assertion to be signed.
- MCP results are not scrubbed of every secret the run used, as traces
  are: some operations return key material on purpose (`spire.mint`'s
  `key_pem`, for example), and blanket scrubbing would remove it.
