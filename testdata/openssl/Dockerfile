# OpenSSL 3.5 test servers for idpdbg's TLS support matrix interop tests
# (see scripts/openssl.sh). OpenSSL 3.5 implements ML-KEM (alone and in
# the hybrid groups), ML-DSA certificates, X448 and Ed448.
FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
RUN apk add --no-cache openssl
COPY servers.sh /servers.sh
EXPOSE 4433 4434
CMD ["sh", "/servers.sh"]
