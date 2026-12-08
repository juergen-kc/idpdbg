# JWE HPKE test vectors

The examples published with the drafts idpdbg implements, used unchanged:

- `jose-vectors.json`: draft-ietf-jose-hpke-encrypt (HPKE-0 to HPKE-7 and
  their -KE variants), from
  https://github.com/ietf-wg-jose/draft-ietf-jose-hpke-encrypt/blob/main/examples/jose-vectors.json
- `pq-vectors.json`: draft-ietf-jose-hpke-pq-pqt (HPKE-8, 9, 10, 12, 13 with
  ML-KEM, and their -KE variants), from
  https://github.com/panva/draft-jose-hpke-pq-pqt/blob/main/examples/jose-vectors.json

Each entry has the recipient's private JWK and the same plaintext encrypted
in the compact and the flattened JSON serialization (the latter with JWE
AAD). The X448 suites (HPKE-5, HPKE-6) are not in Go's crypto/hpke, and
HPKE-4-KE is in the file but not registered by draft-22; the tests expect
those to be refused.

The keys are the drafts' published example keys: never use them for
anything else.
