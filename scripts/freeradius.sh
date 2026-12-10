#!/bin/sh
# Start the FreeRADIUS server the interop tests use (interop_radius_test.go).
#
#   scripts/freeradius.sh          build, start (replacing an earlier copy) and wait
#   scripts/freeradius.sh stop     remove the container
#
# RADIUS over UDP on localhost port 11812 (shared secret testing123),
# accounting on 11813 and dynamic authorization (CoA) on 13799, RadSec
# on localhost port 12083 with certificates from idpdbg's test CA in
# testdata/freeradius/run (ca.pem, and client.pem and client.key for the
# client). The users are in testdata/freeradius/raddb. Then:
#   go test -tags interop -run RADIUS -v .
set -eu

NAME="idpdbg-freeradius"
IMAGE="idpdbg-freeradius"
cd "$(dirname "$0")/.."
RUN="$PWD/testdata/freeradius/run"

docker rm -f "$NAME" >/dev/null 2>&1 || true
[ "${1:-}" = stop ] && exit 0

rm -rf "$RUN"
mkdir -p "$RUN"
go run . pki ca --levels 1 --dns-names localhost --ip-addresses 127.0.0.1 --usage both >"$RUN/ca.json"
python3 - "$RUN" <<'PY'
import json, sys
d = sys.argv[1]
ca = json.load(open(d + "/ca.json"))
open(d + "/ca.pem", "w").write(ca["root"]["cert_pem"])
# One certificate, valid for server and client authentication, for both ends.
for name in ("server", "client"):
    open(d + "/" + name + ".pem", "w").write(ca["leaf"]["chain_pem"])
    open(d + "/" + name + ".key", "w").write(ca["leaf"]["key_pem"])
PY
chmod 0644 "$RUN"/*.key # a throwaway test key, readable by the container's radiusd

docker build -q -t "$IMAGE" testdata/freeradius >/dev/null
docker run -d --name "$NAME" -v "$RUN:/etc/raddb/certs/idpdbg:ro" \
  -p 127.0.0.1:11812:1812/udp -p 127.0.0.1:11813:1813/udp -p 127.0.0.1:13799:3799/udp -p 127.0.0.1:12083:2083/tcp "$IMAGE" >/dev/null

i=0
until docker logs "$NAME" 2>&1 | grep -q "Ready to process requests"; do
  i=$((i + 1))
  if [ "$i" -gt 60 ] || [ "$(docker inspect -f '{{.State.Running}}' "$NAME")" != true ]; then
    docker logs "$NAME" 2>&1 | tail -50
    echo "FreeRADIUS did not become ready" >&2
    exit 1
  fi
  sleep 1
done
echo "FreeRADIUS is ready: radius://localhost:11812 (secret testing123), radsec://localhost:12083"
