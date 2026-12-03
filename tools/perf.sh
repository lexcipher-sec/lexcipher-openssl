#!/usr/bin/env bash
# Overhead of lexcipher vs the plain backend, measured with `openssl speed` (release build).
#   tools/perf.sh [profile.yaml]     (default: examples/strict.yaml)
# Pass-through algorithms (digests, ciphers) should show ~0 %; wrapped operations
# (RSA / ECDSA sign+verify, ECDH) pay one side-table lookup + key get_params per op.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PROFILE=${1:-$ROOT/examples/strict.yaml}
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
export LEXCIPHER_TRUST_ANCHORS="$ROOT/tests/keys/TEST-ONLY-anchors.hex"
T="$ROOT/target/rel-test"
CARGO_TARGET_DIR="$T" cargo build -q --release --manifest-path "$ROOT/Cargo.toml" -p lexcipher-provider --features test-policy-path || exit 1
cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipherctl || exit 1
"$ROOT/target/debug/lexcipherctl" build "$PROFILE" --out "$WORK/p.bin" --sign-key "$ROOT/tests/keys/TEST-ONLY-policy-signing.pem" 2>/dev/null
"$ROOT/target/debug/lexcipherctl" gen openssl-cnf "$PROFILE" --module "$T/release/liblexcipher_provider.so" > "$WORK/lexcipher.cnf" 2>/dev/null
printf 'openssl_conf = i\n[i]\nproviders = p\n[p]\ndefault = d\n[d]\nactivate = 1\n' > "$WORK/plain.cnf"
SECS=${SECS:-3}
speed() { OPENSSL_CONF=$1 LEXCIPHER_TEST_POLICY_PATH="$WORK/p.bin" openssl speed -mr -seconds "$SECS" "${@:2}" 2>/dev/null | grep '^+F'; }
for c in plain lexcipher; do
  { speed "$WORK/$c.cnf" -evp sha256; speed "$WORK/$c.cnf" -evp aes-256-gcm
    speed "$WORK/$c.cnf" rsa3072; speed "$WORK/$c.cnf" ecdsap384; speed "$WORK/$c.cnf" ecdhp384; } > "$WORK/$c.txt"
done
python3 - "$WORK/plain.txt" "$WORK/lexcipher.txt" <<'PY'
import sys
# `openssl speed -mr`: +F:idx:name:<bytes/s per block size>, +F2 rsa bits:sign/s:verify/s:enc/s:dec/s,
# +F4 ecdsa bits:sign/s:verify/s, +F5 ecdh bits:ops/s:s/op. Every value used is a rate.
def load(p):
    r = {}
    for l in open(p):
        f = l.strip().split(':')
        if f[0] == '+F':
            r[f"{f[2]} (largest block, B/s)"] = float(f[-1])
        elif f[0] == '+F2':
            r[f"RSA-{f[2]} sign/s"] = float(f[3]); r[f"RSA-{f[2]} verify/s"] = float(f[4])
            if len(f) > 6:
                r[f"RSA-{f[2]} encrypt/s"] = float(f[5]); r[f"RSA-{f[2]} decrypt/s"] = float(f[6])
        elif f[0] == '+F4':
            r[f"ECDSA-{f[2]} sign/s"] = float(f[3]); r[f"ECDSA-{f[2]} verify/s"] = float(f[4])
        elif f[0] == '+F5':
            r[f"ECDH-{f[2]} derive/s"] = float(f[3])
    return r
a, b = load(sys.argv[1]), load(sys.argv[2])
print(f"{'operation':32} {'plain':>14} {'lexcipher':>14} {'overhead':>9}")
for k in a:
    if k in b and b[k] > 0:
        print(f"{k:32} {a[k]:14.6g} {b[k]:14.6g} {(a[k] / b[k] - 1) * 100:8.1f}%")
PY
