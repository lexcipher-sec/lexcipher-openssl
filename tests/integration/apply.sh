#!/usr/bin/env bash
# End to end on a real EL system configuration (root, disposable container only):
# `lexcipherctl apply` → the *system* openssl uses lexcipher; crypto-policies `LEXCIPHER.pmod` drives libssl
# (classic TLS sigalgs); epochs only go up; rollback; a policy that fails the smoke
# test is never installed; a broken installed policy means no crypto (fail closed).
#   tests/integration/apply.sh            (refuses to run outside a container)
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
if [ ! -f /run/.containerenv ] && [ ! -f /.dockerenv ]; then
  echo "SKIP  apply.sh rewrites /etc — run it in tests/containers/el10 only"; exit 0
fi
[ "$(id -u)" = 0 ] || { echo "SKIP  apply.sh needs root"; exit 0; }
command -v update-crypto-policies >/dev/null || { echo "SKIP  no crypto-policies"; exit 0; }
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
export LEXCIPHER_TRUST_ANCHORS="$ROOT/tests/keys/TEST-ONLY-anchors.hex"
# Release-like provider: real policy path, signed policies only, no test hooks.
CARGO_TARGET_DIR="$TARGET/release-like" cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipher-provider || exit 1
cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipherctl || exit 1
install -m 0755 "$TARGET/release-like/debug/liblexcipher_provider.so" /usr/lib64/ossl-modules/lexcipher.so
LEXCIPHERCTL="$TARGET/debug/lexcipherctl"; KEY="$ROOT/tests/keys/TEST-ONLY-policy-signing.pem"
unset OPENSSL_CONF

P1="$ROOT/examples/strict.yaml"
sed 's/^epoch: 1$/epoch: 2/' "$P1" > "$WORK/e2.yaml"
sed 's/^epoch: 1$/epoch: 3/' "$P1" > "$WORK/e3.yaml"
"$LEXCIPHERCTL" build "$P1"           --out "$WORK/e1.bin" --sign-key "$KEY" 2>/dev/null
"$LEXCIPHERCTL" build "$WORK/e2.yaml" --out "$WORK/e2.bin" --sign-key "$KEY" 2>/dev/null
"$LEXCIPHERCTL" build "$WORK/e3.yaml" --out "$WORK/e3-wrongkey.bin" --sign-key "$ROOT/tests/keys/TEST-ONLY-wrong-key.pem" 2>/dev/null

pass=0 fail=0
run() { "$@" >"$WORK/out" 2>&1; }
expect() {
  local want=$1 desc=$2; shift 2; run "$@"; local rc=$?
  if { [ $want = ok ] && [ $rc = 0 ]; } || { [ $want = fail ] && [ $rc != 0 ]; }; then
    echo "PASS  $desc"; pass=$((pass+1))
  else echo "FAIL  $desc (want $want, rc=$rc)"; sed 's/^/      /' "$WORK/out" | head -6; fail=$((fail+1)); fi
}
epoch_is() { "$LEXCIPHERCTL" status | grep -q "^epoch: *$1$"; }

echo "== lexcipherctl apply on the system configuration, $(openssl version) =="
expect ok   "before: system openssl uses the default provider" sh -c 'openssl list -providers | grep -qE "^  default$"'
expect ok   "apply strict epoch 1"                    "$LEXCIPHERCTL" apply "$P1" --policy "$WORK/e1.bin"
expect ok   "system openssl: lexcipher active"             sh -c 'openssl list -providers | grep -qE "^  lexcipher$"'
expect fail "system openssl: default no longer active" sh -c 'openssl list -providers | grep -qE "^  default$"'
expect ok   "system openssl: SHA-256 from lexcipher"       sh -c 'echo x | openssl dgst -sha256 -propquery provider=lexcipher'
expect fail "system openssl: MD5 denied"              sh -c 'echo x | openssl dgst -md5'
expect fail "system openssl: RSA-2048 keygen denied"  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048
expect ok   "crypto-policies now <base>:LEXCIPHER"         sh -c 'update-crypto-policies --show | grep -q ":LEXCIPHER$"'
expect fail "libssl config: secp521r1 not in Groups"  grep -qi 'Groups.*secp521r1' /etc/crypto-policies/back-ends/opensslcnf.config
expect fail "libssl config: ECDSA+SHA512 not in SignatureAlgorithms" grep -q 'SignatureAlgorithms.*ECDSA+SHA512' /etc/crypto-policies/back-ends/opensslcnf.config

# Classic sigalgs are now enforced by libssl (crypto-policies), not only by T1.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$WORK/ec384.pem" 2>/dev/null
expect ok   "P-384 cert"                               openssl req -x509 -new -key "$WORK/ec384.pem" -subj /CN=a -days 1 -sha384 -out "$WORK/ec384.crt"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out "$WORK/ec521.pem" 2>/dev/null
expect ok   "P-521 cert can be made (keygen + ECDSA-SHA512 allowed by the profile)" openssl req -x509 -new -key "$WORK/ec521.pem" -subj /CN=b -days 1 -sha512 -out "$WORK/ec521.crt"
PORT=44333; HEX=$(printf '%04X' $PORT)
tls() {
  local want=$1 desc=$2 key=$3 crt=$4
  openssl s_server -accept $PORT -naccept 1 -key "$key" -cert "$crt" -tls1_3 -quiet >"$WORK/srv" 2>&1 & local s=$!
  for _ in $(seq 50); do grep -q ":$HEX 00000000:0000 0A" /proc/net/tcp /proc/net/tcp6 2>/dev/null && break; sleep 0.1; done
  expect $want "$desc" sh -c "echo Q | timeout 10 openssl s_client -connect 127.0.0.1:$PORT -brief 2>&1 | grep -q 'Protocol version: TLSv1.3'"
  kill $s 2>/dev/null; wait $s 2>/dev/null
}
tls ok   "TLS 1.3 with ECDSA P-384 cert (ecdsa_secp384r1_sha384 listed)" "$WORK/ec384.pem" "$WORK/ec384.crt"
tls fail "TLS 1.3 with ECDSA P-521 cert (ecdsa_secp521r1_sha512 not listed)" "$WORK/ec521.pem" "$WORK/ec521.crt"

expect ok   "re-apply the same policy is a no-op"      "$LEXCIPHERCTL" apply "$P1" --policy "$WORK/e1.bin"
expect ok   "apply epoch 2"                            "$LEXCIPHERCTL" apply "$WORK/e2.yaml" --policy "$WORK/e2.bin"
expect ok   "  status: epoch 2"                        epoch_is 2
expect fail "apply epoch 1 again → refused (anti-rollback)" "$LEXCIPHERCTL" apply "$P1" --policy "$WORK/e1.bin"
expect fail "policy/profile mismatch → refused"        "$LEXCIPHERCTL" apply "$P1" --policy "$WORK/e2.bin"
expect ok   "rollback"                                 "$LEXCIPHERCTL" rollback
expect ok   "  status: epoch 1"                        epoch_is 1
expect fail "policy signed by an untrusted key fails the smoke test" "$LEXCIPHERCTL" apply "$WORK/e3.yaml" --policy "$WORK/e3-wrongkey.bin"
expect ok   "  … nothing installed: still epoch 1"     epoch_is 1
expect ok   "  … and the system still works"           sh -c 'echo x | openssl dgst -sha256'
printf 'X' | dd of=/etc/lexcipher/policy.bin bs=1 seek=0 conv=notrunc 2>/dev/null
expect fail "corrupted installed policy → no crypto at all (fail closed)" sh -c 'echo x | openssl dgst -sha256'
expect ok   "rollback restores the previous policy"   "$LEXCIPHERCTL" rollback
expect ok   "  … crypto works again"                   sh -c 'echo x | openssl dgst -sha256'

echo "== apply: $pass passed, $fail failed =="
[ $fail -eq 0 ]
