# Composite ML-DSA certificates from the IETF PQC hackathon

Self-signed trust anchors for all 18 composite ML-DSA algorithms of
RFC 10073 (OIDs 1.3.6.1.5.5.7.6.37 to .54), named by OID, from three
independent implementations, taken unchanged from the round 5 artifacts
(`artifacts_certs_r5.zip`) of
https://github.com/IETF-Hackathon/pqc-certificates at commit
9504311933997c3875f9c26616939a8693c28751:

- `bc`: Bouncy Castle
- `composite-sigs-ref-impl`: the draft authors' reference implementation
  (its trust anchors have no basicConstraints)
- `openssl-composite-preliminary-impl`: a preliminary OpenSSL provider

Go has no brainpool curves (.47, .50) or Ed448 (.51); idpdbg names those
and says it cannot verify them.

`<oid>_priv.der` are the same implementations' composite private keys
(PKCS #8, RFC 10073 §5.2) for the 15 algorithms idpdbg supports, from the
same artifacts, unchanged. They are published test keys.
