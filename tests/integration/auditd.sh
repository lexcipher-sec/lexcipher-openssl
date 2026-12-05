#!/usr/bin/env bash
# lexcipher-auditd end to end: real openssl processes → provider events → collector.
#   tests/integration/auditd.sh
# Checks: kernel-verified sender pid, all four decisions arrive, hash chain verifies and
# detects modification / deletion, Prometheus metrics are written.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
export LEXCIPHER_TRUST_ANCHORS="$ROOT/tests/keys/TEST-ONLY-anchors.hex"
cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipher-provider --features dev -p lexcipherctl -p lexcipher-auditd || exit 1
LEXCIPHERCTL="$TARGET/debug/lexcipherctl"; AUDITD="$TARGET/debug/lexcipher-auditd"
PROFILE="$ROOT/examples/transitional.yaml"   # audit-mode rules → audit_pass events
"$LEXCIPHERCTL" build "$PROFILE" --out "$WORK/policy.bin" --sign-key "$ROOT/tests/keys/TEST-ONLY-policy-signing.pem" 2>/dev/null || exit 1
"$LEXCIPHERCTL" gen openssl-cnf "$PROFILE" --module "$TARGET/debug/liblexcipher_provider.so" > "$WORK/openssl.cnf" 2>/dev/null || exit 1

"$AUDITD" run --socket "$WORK/audit.sock" --log "$WORK/audit.log" --metrics "$WORK/lexcipher.prom" >"$WORK/stdout" 2>"$WORK/stderr" &
D=$!
trap 'kill $D 2>/dev/null; rm -rf "$WORK"' EXIT
for _ in $(seq 50); do [ -S "$WORK/audit.sock" ] && break; sleep 0.1; done

export OPENSSL_CONF="$WORK/openssl.cnf" LEXCIPHER_TEST_POLICY_PATH="$WORK/policy.bin" LEXCIPHER_TEST_AUDIT_SOCKET="$WORK/audit.sock"
echo x | openssl dgst -sha1 >/dev/null 2>&1                                   # audit_use (table audit)
openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt pass:p -kdfopt hexsalt:00112233445566778899aabbccddeeff -kdfopt iter:1000 PBKDF2 >/dev/null 2>&1 & P_KDF=$!   # audit_pass
wait $P_KDF
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 >/dev/null 2>&1   # enforce_deny
LEXCIPHER_TEST_POLICY_PATH="$WORK/nonexistent.bin" openssl dgst -sha256 </dev/null >/dev/null 2>&1   # init_failed
sleep 2.5   # one metrics flush interval
kill $D; wait $D 2>/dev/null
unset OPENSSL_CONF

pass=0 fail=0
check() { local desc=$1; shift; if "$@" >/dev/null 2>&1; then echo "PASS  $desc"; pass=$((pass+1)); else echo "FAIL  $desc"; fail=$((fail+1)); fi; }
has() { grep -q "$1" "$WORK/stdout"; }
echo "== lexcipher-auditd =="
check "loaded event (one per process)"                      has '"decision":"loaded"'
check "audit_use event: SHA1 (table mode audit)"            has '"decision":"audit_use".*"alg":"SHA1"\|"alg":"SHA1".*"decision":"audit_use"'
check "audit_pass event: PBKDF2 1000 iterations"            has '"IterationsTooLow"'
check "enforce_deny event: RSA-2048 keygen"                 has '"decision":"enforce_deny"'
check "init_failed event with loader reason"                has '"decision":"init_failed".*"cannot open '
check "metrics: init_failed counter written"                grep -q '^lexcipher_events_total{profile="",decision="init_failed",op="load",alg="policy"}' "$WORK/lexcipher.prom"
check "kernel-verified sender pid recorded"                 has '"peer_pid":'
check "claimed pid matches the kernel's (PBKDF2 process)"   has "\"peer_pid\":$P_KDF"
check "no pid mismatches"                                   sh -c "! grep -q pid_mismatch '$WORK/stdout'"
check "hash chain verifies"                                 "$AUDITD" verify "$WORK/audit.log"
check "metrics: Prometheus counters written"                grep -q '^lexcipher_events_total{profile="example-transitional",decision="enforce_deny"' "$WORK/lexcipher.prom"
cp "$WORK/audit.log" "$WORK/mod.log";  sed -i '2s/"op":"[a-z-]*"/"op":"forged"/' "$WORK/mod.log"
check "modified record detected"                            sh -c "! '$AUDITD' verify '$WORK/mod.log'"
sed '2d' "$WORK/audit.log" > "$WORK/del.log"
check "deleted record detected"                             sh -c "! '$AUDITD' verify '$WORK/del.log'"
echo "== lexcipher-auditd: $pass passed, $fail failed =="
[ $fail -eq 0 ]
