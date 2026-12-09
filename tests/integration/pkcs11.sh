#!/usr/bin/env bash
# lexcipher next to the pkcs11 provider (SoftHSM token).
#   tests/integration/pkcs11.sh        (needs softhsm, opensc, pkcs11-provider; see tests/containers/el10)
# Raw pkcs11 next to lexcipher (what `lexcipher-pkcs11` replaces; see hsm.sh).
# Questions answered:
#   1. With pkcs11 active, do generic fetches still land on lexcipher (denied stays denied)?
#   2. Do operations on HSM keys still route to pkcs11 and work?
#   3. Which rules lexcipher can NOT apply to HSM keys (reported as GAP, not failures).
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
export LEXCIPHER_TRUST_ANCHORS="$ROOT/tests/keys/TEST-ONLY-anchors.hex"
cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipher-provider --features dev -p lexcipherctl || exit 1

P11MOD=$(ls /usr/lib64/pkcs11/libsofthsm2.so /usr/lib/softhsm/libsofthsm2.so 2>/dev/null | head -1)
P11PROV=$(ls /usr/lib64/ossl-modules/pkcs11.so /usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so 2>/dev/null | head -1)
if [ -z "$P11MOD" ] || [ -z "$P11PROV" ] || ! command -v pkcs11-tool >/dev/null; then
  echo "SKIP  pkcs11 coexistence: softhsm / pkcs11-provider / opensc not installed"; exit 0
fi

# ---- token with an EC P-384 key and a (policy-violating) RSA-2048 key, made without lexcipher
export SOFTHSM2_CONF="$WORK/softhsm2.conf"; mkdir "$WORK/tokens"
echo "directories.tokendir = $WORK/tokens" > "$SOFTHSM2_CONF"
softhsm2-util --init-token --free --label lexcipher --pin 1234 --so-pin 5678 >/dev/null || exit 1
p11() { OPENSSL_CONF=/dev/null pkcs11-tool --module "$P11MOD" --login --pin 1234 "$@" >/dev/null 2>&1; }
p11 --keypairgen --key-type EC:secp384r1 --label ec384 --id 01 || exit 1
p11 --keypairgen --key-type rsa:2048 --label rsa2048 --id 02 || exit 1

# ---- policy (dev profile) + config: lexcipher + guard + pkcs11
# dev profile + SHA2-224 denied: SoftHSM implements SHA-224 and nothing needs it, so a
# fallback to the token would show.
sed 's/deny: \[MD5, MD4, MD5-SHA1, MD2, MDC2\]/deny: [MD5, MD4, MD5-SHA1, MD2, MDC2, SHA2-224]/' "$ROOT/examples/dev.yaml" > "$WORK/profile.yaml"
grep -q 'MDC2, SHA2-224]' "$WORK/profile.yaml" || { echo "cannot derive test profile"; exit 1; }
"$TARGET/debug/lexcipherctl" build "$WORK/profile.yaml" --out "$WORK/policy.bin" --sign-key "$ROOT/tests/keys/TEST-ONLY-policy-signing.pem" 2>/dev/null || exit 1
sed 's/^guard = guard_sect$/guard = guard_sect\npkcs11 = pkcs11_sect/' "$ROOT/tests/integration/openssl.cnf" > "$WORK/openssl.cnf"
cat >> "$WORK/openssl.cnf" <<CNF

[pkcs11_sect]
module = $P11PROV
pkcs11-module-path = $P11MOD
pkcs11-module-token-pin = 1234
# pkcs11-provider also exports *digests* (SHA-1, SHA-2) whenever the token implements
# them; a digest lexcipher denies would silently fall back to the token. lexcipherctl must generate
# this line for every pkcs11 section (keys stay usable: signature/keymgmt are not blocked).
\$BLOCK
activate = 1
CNF
sed 's/^\$BLOCK$/pkcs11-module-block-operations = digest/' "$WORK/openssl.cnf" > "$WORK/blocked.cnf"
sed 's/^\$BLOCK$/pkcs11-module-load-behavior = early/' "$WORK/openssl.cnf" > "$WORK/unblocked.cnf"
export OPENSSL_CONF="$WORK/blocked.cnf" LEXCIPHER_MODULE="$TARGET/debug/liblexcipher_provider.so"
export LEXCIPHER_BACKEND=default LEXCIPHER_GUARD=null LEXCIPHER_PROPS="?provider=lexcipher" LEXCIPHER_TEST_POLICY_PATH="$WORK/policy.bin"

pass=0 fail=0 gap=0
run() { "$@" >"$WORK/out" 2>&1; }
expect() {
  local want=$1 desc=$2; shift 2; run "$@"; local rc=$?
  if { [ $want = ok ] && [ $rc = 0 ]; } || { [ $want = fail ] && [ $rc != 0 ]; }; then
    echo "PASS  $desc"; pass=$((pass+1))
  else echo "FAIL  $desc (want $want, rc=$rc)"; sed 's/^/      /' "$WORK/out" | grep -v lexcipher-audit | head -4; fail=$((fail+1)); fi
}
gap() { # gap "desc" cmd… — succeeds although the policy says otherwise: known, documented
  local desc=$1; shift; if run "$@"; then echo "GAP   $desc"; gap=$((gap+1)); else echo "PASS  $desc (refused)"; pass=$((pass+1)); fi
}
EC="pkcs11:token=lexcipher;object=ec384"
RSA="pkcs11:token=lexcipher;object=rsa2048"
echo hello > "$WORK/msg"

echo "== pkcs11 coexistence, $(openssl version) =="
expect ok   "without the digest block, the token offers the denied SHA-224 (the coexistence bypass)" sh -c "OPENSSL_CONF='$WORK/unblocked.cnf' openssl list -digest-algorithms | grep -q 'SHA2-224.*@ pkcs11'"
expect fail "with pkcs11-module-block-operations = digest it doesn't" sh -c "openssl list -digest-algorithms | grep -q '@ pkcs11'"
expect ok   "lexcipher and pkcs11 both active"           sh -c 'openssl list -providers | grep -q lexcipher && openssl list -providers | grep -q pkcs11'
expect ok   "SHA-256 works"                          sh -c "openssl dgst -sha256 '$WORK/msg'"
expect fail "MD5 still denied (no fallback to pkcs11 digests)"   sh -c "openssl dgst -md5 '$WORK/msg'"
expect fail "SHA-224 (denied by policy, implemented by the token) still denied" sh -c "openssl dgst -sha224 '$WORK/msg'"
expect fail "DES-EDE3-CBC still denied"              sh -c "echo x | openssl enc -des-ede3-cbc -pass pass:x -pbkdf2"
expect fail "software RSA-2048 keygen still denied"  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048
expect ok   "software EC P-384 keygen (lexcipher)"        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$WORK/sw.pem"
expect ok   "HSM EC public key readable via URI"     openssl pkey -pubin -in "$EC;type=public" -pubout -out "$WORK/hsm-ec.pub"
expect ok   "HSM ECDSA P-384 sign (routes to pkcs11)" openssl dgst -sha384 -sign "$EC;type=private" -out "$WORK/ec.sig" "$WORK/msg"
expect ok   "  … verified in software by lexcipher"       openssl dgst -sha384 -verify "$WORK/hsm-ec.pub" -signature "$WORK/ec.sig" "$WORK/msg"
expect ok   "self-signed cert with the HSM key"      openssl req -x509 -new -key "$EC;type=private" -subj /CN=hsm -days 1 -sha384 -out "$WORK/hsm.crt"
PORT=${LEXCIPHER_TLS_PORT:-44332}; HEX=$(printf '%04X' $PORT)
openssl s_server -accept $PORT -naccept 1 -key "$EC;type=private" -cert "$WORK/hsm.crt" -tls1_3 -quiet >"$WORK/srv" 2>&1 & S=$!
for _ in $(seq 50); do grep -q ":$HEX 00000000:0000 0A" /proc/net/tcp /proc/net/tcp6 2>/dev/null && break; sleep 0.1; done
expect ok   "TLS 1.3 server with HSM key"            sh -c "echo Q | timeout 10 openssl s_client -connect 127.0.0.1:$PORT -brief 2>&1 | grep -q 'Protocol version: TLSv1.3'"
kill $S 2>/dev/null; wait $S 2>/dev/null
# Operations on HSM keys run inside pkcs11, not lexcipher: lexcipher never sees them.
gap "RSA-2048 HSM key signs although rsa.sign.min_bits = 3072 (HSM keys are outside lexcipher)" \
    openssl dgst -sha256 -sign "$RSA;type=private" -out "$WORK/r.sig" "$WORK/msg"
gap "SHA-224 signature with an HSM key (the token hashes inside the signature op)" \
    openssl dgst -sha224 -sign "$EC;type=private" -out "$WORK/s1.sig" "$WORK/msg"

echo "== pkcs11: $pass passed, $fail failed, $gap known gaps =="
[ $fail -eq 0 ]
