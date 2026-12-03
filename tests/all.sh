#!/usr/bin/env bash
# Core suite + every example policy against the local OpenSSL.
# Runnable on any host with OpenSSL >= 3.5 and a Rust toolchain.
#   tests/all.sh [default|fips]
ROOT=$(cd "$(dirname "$0")/.." && pwd)
rc=0
"$ROOT/tests/integration/core.sh" "${1:-default}" || rc=1
for p in "$ROOT"/examples/strict.yaml "$ROOT"/examples/transitional.yaml; do "$ROOT/tests/profiles/run.sh" "$p" || rc=1; done
exit $rc
