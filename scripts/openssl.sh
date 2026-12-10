#!/bin/sh
# Start the OpenSSL 3.5 servers the TLS support matrix interop tests use
# (interop_openssl_test.go).
#
#   scripts/openssl.sh          build, start (replacing an earlier copy) and wait
#   scripts/openssl.sh stop     remove the container
#
# TLS 1.3 on localhost port 14433 (ML-DSA-65 and ECDSA certificates, X448,
# ffdhe2048, ML-KEM and the ML-KEM-768 hybrids) and 14434 (RSA and Ed448
# certificates, OpenSSL's default groups); see testdata/openssl/servers.sh.
# Then:
#   go test -tags interop -run OpenSSL -v .
set -eu

NAME="idpdbg-openssl"
IMAGE="idpdbg-openssl"
cd "$(dirname "$0")/.."

docker rm -f "$NAME" >/dev/null 2>&1 || true
[ "${1:-}" = stop ] && exit 0

docker build -q -t "$IMAGE" testdata/openssl >/dev/null
docker run -d --name "$NAME" -p 127.0.0.1:14433:4433 -p 127.0.0.1:14434:4434 "$IMAGE" >/dev/null

i=0
until [ "$(docker logs "$NAME" 2>&1 | grep -c "^ACCEPT")" -ge 2 ]; do
  i=$((i + 1))
  if [ "$i" -gt 60 ] || [ "$(docker inspect -f '{{.State.Running}}' "$NAME")" != true ]; then
    docker logs "$NAME" 2>&1 | tail -50
    echo "the OpenSSL servers did not start" >&2
    exit 1
  fi
  sleep 1
done
echo "OpenSSL is ready: $(docker logs "$NAME" 2>&1 | head -1); localhost:14433 and localhost:14434"
