#!/bin/sh
# Start a Keycloak with ML-DSA signing keys for the post-quantum interop
# tests (interop_pq_test.go), on port 8180 next to the one of keycloak.sh.
# The realm comes from testdata/keycloak-pq.
#
#   scripts/keycloak-pq.sh          start it (stops an earlier copy first)
#   scripts/keycloak-pq.sh stop     remove the container
#   scripts/keycloak-pq.sh image    print the image it would run
#
# Then: IDPDBG_KEYCLOAK_PQ_URL=http://localhost:8180 go test -tags interop -run PQKeycloak -v .
#
# ML-DSA keys are in Keycloak's main branch behind the experimental
# oauth-ml-dsa feature, so this uses a pinned nightly build. Signing tokens
# with them is not merged yet: until it is, set KC_PQ_IMAGE to an image
# built with it, and the tests check ML-DSA ID tokens too.
# quay.io deletes old nightlies: CI skips the job when the pinned one is
# gone, and .github/workflows/keycloak-pin.yml moves the pin each week.
set -eu

IMAGE="${KC_PQ_IMAGE:-quay.io/keycloak/keycloak:nightly@sha256:18a4fa705dc7e2002de30e90032c07138bfae04e02aa99e7c67acb27de7bb809}"
NAME="idpdbg-keycloak-pq"
[ "${1:-}" = image ] && { echo "$IMAGE"; exit 0; }
cd "$(dirname "$0")/.."

docker rm -f "$NAME" >/dev/null 2>&1 || true
[ "${1:-}" = stop ] && exit 0

docker run -d --name "$NAME" -p 127.0.0.1:8180:8080 -p 127.0.0.1:9100:9000 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  -e KC_HEALTH_ENABLED=true \
  -v "$PWD/testdata/keycloak-pq:/opt/keycloak/data/import:ro" \
  "$IMAGE" start-dev --import-realm --features=oauth-ml-dsa,webauthn-ml-dsa >/dev/null

i=0
until curl -sf http://localhost:9100/health/ready >/dev/null; do
  i=$((i + 1))
  if [ "$i" -gt 90 ]; then
    docker logs "$NAME" 2>&1 | tail -50
    echo "Keycloak did not become ready" >&2
    exit 1
  fi
  sleep 2
done
echo "Keycloak is ready at http://localhost:8180 (realm idpdbg-pq)"
