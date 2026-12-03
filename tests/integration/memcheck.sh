#!/usr/bin/env bash
# valgrind memcheck over the provider's main paths (init, pass-through, wrapped operations,
# denials, audit events, failed init, TLS). Any invalid read/write, use of uninitialised
# memory or *definite* leak fails the check.
#   tests/integration/memcheck.sh        (needs valgrind; runs in tests/containers/el10)
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
command -v valgrind >/dev/null || { echo "SKIP  memcheck: valgrind not installed"; exit 0; }
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
export LEXCIPHER_TRUST_ANCHORS="$ROOT/tests/keys/TEST-ONLY-anchors.hex"
cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipher-provider --features dev -p lexcipherctl || exit 1
PROFILE="$ROOT/examples/strict.yaml"
"$TARGET/debug/lexcipherctl" build "$PROFILE" --out "$WORK/p.bin" --sign-key "$ROOT/tests/keys/TEST-ONLY-policy-signing.pem" 2>/dev/null
"$TARGET/debug/lexcipherctl" gen openssl-cnf "$PROFILE" --module "$TARGET/debug/liblexcipher_provider.so" > "$WORK/openssl.cnf" 2>/dev/null
export OPENSSL_CONF="$WORK/openssl.cnf" LEXCIPHER_TEST_POLICY_PATH="$WORK/p.bin"
echo hello > "$WORK/msg"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$WORK/ec.pem" 2>/dev/null
openssl req -x509 -new -key "$WORK/ec.pem" -subj /CN=m -days 1 -sha384 -out "$WORK/ec.crt" 2>/dev/null

pass=0 fail=0
vg() { # vg "desc" cmd…   (exit status of the command itself is ignored; only memcheck counts)
  local desc=$1; shift
  valgrind -q --error-exitcode=99 --leak-check=full --errors-for-leak-kinds=definite \
    --show-leak-kinds=definite --track-origins=yes --log-file="$WORK/vg.log" "$@" >/dev/null 2>&1
  if [ $? = 99 ]; then echo "FAIL  $desc"; grep -E "Invalid|uninitialised|definitely lost|at 0x|by 0x" "$WORK/vg.log" | head -12 | sed 's/^/      /'; fail=$((fail+1))
  else echo "PASS  $desc"; pass=$((pass+1)); fi
}
echo "== memcheck (valgrind $(valgrind --version)) =="
vg "provider init + SHA-256 (pass-through)"       openssl dgst -sha256 "$WORK/msg"
vg "MD5 denied (table)"                            openssl dgst -md5 "$WORK/msg"
vg "EC P-384 keygen (keymgmt gate)"                openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384
vg "RSA-2048 keygen denied (enforce)"              openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048
vg "ECDSA sign + verify (side table)"              sh -c "openssl dgst -sha384 -sign '$WORK/ec.pem' -out '$WORK/s' '$WORK/msg' && openssl x509 -in '$WORK/ec.crt' -pubkey -noout > '$WORK/pub' && openssl dgst -sha384 -verify '$WORK/pub' -signature '$WORK/s' '$WORK/msg'"
vg "self-signed cert (encoders, signature)"        openssl req -x509 -new -key "$WORK/ec.pem" -subj /CN=x -days 1 -sha384
vg "PBKDF2 denied (1000 iterations)"               openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt pass:p -kdfopt hexsalt:00112233445566778899aabbccddeeff -kdfopt iter:1000 PBKDF2
vg "encrypted PEM denied (lexcipher-inner PBKDF2)"      openssl pkey -in "$WORK/ec.pem" -aes-256-cbc -passout pass:x
vg "audit_use event (SHA-1, table audit)"          openssl dgst -sha1 "$WORK/msg"
vg "failed init (missing policy) — fail closed"    env LEXCIPHER_TEST_POLICY_PATH=/nonexistent openssl dgst -sha256 "$WORK/msg"
PORT=44334; HEX=$(printf '%04X' $PORT)
openssl s_server -accept $PORT -naccept 1 -key "$WORK/ec.pem" -cert "$WORK/ec.crt" -tls1_3 -quiet >/dev/null 2>&1 & S=$!
for _ in $(seq 50); do grep -q ":$HEX 00000000:0000 0A" /proc/net/tcp /proc/net/tcp6 2>/dev/null && break; sleep 0.1; done
vg "TLS 1.3 client handshake (capability filter)"  sh -c "echo Q | timeout 60 openssl s_client -connect 127.0.0.1:$PORT -brief"
kill $S 2>/dev/null
echo "== memcheck: $pass passed, $fail failed =="
[ $fail -eq 0 ]
