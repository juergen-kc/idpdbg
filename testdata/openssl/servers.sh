#!/bin/sh
# Two TLS 1.3 servers with fresh self-signed certificates for localhost:
#   4433: ML-DSA-65 and ECDSA P-256 certificates; X448, ffdhe2048,
#         ML-KEM-512, ML-KEM-768 and the two ML-KEM-768 hybrids only
#   4434: RSA 3072 and Ed448 certificates; OpenSSL's default groups
#   4435: CNSA 2.0: an ML-DSA-87 certificate, ML-KEM-1024 and
#         TLS_AES_256_GCM_SHA384 only
#   4436: the same with TLS_AES_128_GCM_SHA256 only, which CNSA 2.0
#         does not allow
set -eu
cd /tmp
cert() {
  n=$1
  shift
  openssl req -x509 -newkey "$@" -keyout "$n.key" -out "$n.pem" -days 1 -nodes \
    -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null
}
cert ml mldsa65
cert ec EC -pkeyopt ec_paramgen_curve:P-256
cert rsa RSA -pkeyopt rsa_keygen_bits:3072
cert ed ED448
cert ml87 mldsa87
openssl version
openssl s_server -accept 4433 -www -tls1_3 -cert ml.pem -key ml.key -dcert ec.pem -dkey ec.key \
  -groups X448:ffdhe2048:MLKEM512:MLKEM768:SecP256r1MLKEM768:X25519MLKEM768 &
openssl s_server -accept 4434 -www -tls1_3 -cert rsa.pem -key rsa.key -dcert ed.pem -dkey ed.key &
openssl s_server -accept 4435 -www -tls1_3 -cert ml87.pem -key ml87.key -groups MLKEM1024 -ciphersuites TLS_AES_256_GCM_SHA384 &
openssl s_server -accept 4436 -www -tls1_3 -cert ml87.pem -key ml87.key -groups MLKEM1024 -ciphersuites TLS_AES_128_GCM_SHA256 &
wait # each prints ACCEPT once it listens
