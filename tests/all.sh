#!/usr/bin/env bash
# Core suite + every example policy + the audit collector + the legacy-API guard +
# the scan accuracy corpus against the local OpenSSL.
# Runnable on any host with OpenSSL >= 3.5 and a Rust toolchain.
#   tests/all.sh [default|fips]
ROOT=$(cd "$(dirname "$0")/.." && pwd)
rc=0
"$ROOT/tests/integration/core.sh" "${1:-default}" || rc=1
for p in "$ROOT"/examples/strict.yaml "$ROOT"/examples/transitional.yaml; do "$ROOT/tests/profiles/run.sh" "$p" || rc=1; done
"$ROOT/tests/integration/auditd.sh" || rc=1
"$ROOT/tests/integration/guard.sh" || rc=1
"$ROOT/tests/integration/x509.sh" || rc=1
"$ROOT/tests/integration/check-load.sh" || rc=1
"$ROOT/tests/integration/scan.sh" || rc=1
exit $rc
