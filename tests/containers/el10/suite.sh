#!/usr/bin/env bash
# EL10 container suite: core suite + example policies (default backend), core suite (fips
# backend), pkcs11 coexistence, valgrind memcheck, and `lexcipherctl apply` on the system configuration.
ROOT=/src
rc=0
"$ROOT/tests/all.sh" default || rc=1
"$ROOT/tests/integration/core.sh" fips || rc=1
"$ROOT/tests/integration/pkcs11.sh" || rc=1
"$ROOT/tests/integration/memcheck.sh" || rc=1
"$ROOT/tests/integration/apply.sh" || rc=1   # last: rewrites the container's /etc
exit $rc
