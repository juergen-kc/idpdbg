# Composite ML-DSA JOSE examples

The JOSE examples published with draft-ietf-jose-pq-composite-sigs-07
(Appendix A.1), used unchanged, from
https://github.com/ietf-wg-jose/draft-ietf-jose-pq-composite-sigs/tree/953ec3e4a82f91d36e1356d8ee9ccbea85218d5b/examples/jose/examples
(made with Cloudflare CIRCL's ML-DSA and Go's ECDSA and Ed25519).

Each file has the component keys (`mldsa_seed`, and `ecdsa_d` or
`eddsa_seed`), the composite private JWK, a compact JWS, and the raw
signing input, message representative M', composite signature and
composite public key that RFC 10073 defines.

The keys are the draft's published example keys: never use them for
anything else.
