#!/usr/bin/env bash
# Run the test suites in containers.
#   tests/containers/run.sh            # Wolfi 3.6, 4.0 and EL10
#   tests/containers/run.sh 3.6        # one Wolfi line
#   tests/containers/run.sh el10       # AlmaLinux 10: default + fips backends, pkcs11
# Env: CONTAINER_RT=podman|docker (default: podman if present)
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
RT=${CONTAINER_RT:-$(command -v podman >/dev/null && echo podman || echo docker)}
LINES=${*:-"3.6 4.0 el10"}
rc=0
for v in $LINES; do
  if [ "$v" = el10 ]; then
    echo "################ AlmaLinux 10 (system OpenSSL, fips.so, pkcs11) ################"
    "$RT" build -q -f "$ROOT/tests/containers/el10/Containerfile" -t lexcipher-test:el10 "$ROOT/tests/containers/el10" >/dev/null || { echo "image build failed"; rc=1; continue; }
    "$RT" run --rm -v "$ROOT:/src:ro,z" -v "lexcipher-build-el10:/build" lexcipher-test:el10 || rc=1
    continue
  fi
  img="lexcipher-test:wolfi-openssl-$v"
  echo "################ Wolfi + OpenSSL $v ################"
  "$RT" build -q -f "$ROOT/tests/containers/wolfi/Containerfile" --build-arg "OPENSSL=openssl-$v" -t "$img" "$ROOT/tests/containers/wolfi" >/dev/null || { echo "image build failed"; rc=1; continue; }
  # :ro source, separate named volumes per line for target/ and the cargo registry cache.
  "$RT" run --rm \
    -v "$ROOT:/src:ro,z" \
    -v "lexcipher-build-$v:/build" \
    "$img" default || rc=1
done
exit $rc
