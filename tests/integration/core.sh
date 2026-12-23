#!/usr/bin/env bash
# Core integration checks. Usage: tests/integration/core.sh [default|fips]
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BACKEND=${1:-default}
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
# Dev build trusts the TEST-ONLY anchor (tests/keys/README.md) so signed policies can be tested too.
export LEXCIPHER_TRUST_ANCHORS="$ROOT/tests/keys/TEST-ONLY-anchors.hex"
cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipher-provider --features dev -p lexcipherctl || exit 1
# Every rule comes from the YAML profile; only the backend is switched for the FIPS run.
sed "s/^backend: default /backend: $BACKEND /" "$ROOT/examples/dev.yaml" > "$WORK/profile.yaml"
"$TARGET/debug/lexcipherctl" build "$WORK/profile.yaml" --out "$WORK/policy.bin" --unsigned 2>/dev/null || exit 1

export OPENSSL_CONF="$ROOT/tests/integration/openssl.cnf"
export LEXCIPHER_MODULE="$TARGET/debug/liblexcipher_provider.so"
export LEXCIPHER_BACKEND="$BACKEND"
export LEXCIPHER_GUARD=$([ "$BACKEND" = fips ] && echo base || echo null)
export LEXCIPHER_PROPS=$([ "$BACKEND" = fips ] && echo "fips=yes,?provider=lexcipher" || echo "?provider=lexcipher")
export LEXCIPHER_TEST_POLICY_PATH="$WORK/policy.bin"

# Does the backend itself (without lexcipher) serve this cipher? OpenSSL 4.0 moved e.g.
# CAMELLIA / 3DES out of `default`; a test for "allowed" is meaningless then → SKIP.
served() { OPENSSL_CONF=/dev/null openssl list -cipher-algorithms -provider "$BACKEND" 2>/dev/null | grep -i "$1" | grep -q '@'; }
skip() { echo "SKIP  $1 (not served by this OpenSSL's $BACKEND provider)"; }
pass=0; fail=0
expect() { # expect <ok|fail> <description> <command...>
  local want=$1 desc=$2; shift 2
  local out; out=$(set -o pipefail; "$@" 2>&1 | tr -d '\0'); local rc=$?
  if { [ "$want" = ok ] && [ $rc -eq 0 ]; } || { [ "$want" = fail ] && [ $rc -ne 0 ]; }; then
    echo "PASS  $desc"; pass=$((pass+1))
  else
    echo "FAIL  $desc (rc=$rc)"; echo "$out" | sed 's/^/      /' | head -8; fail=$((fail+1))
  fi
}

echo "== backend: $BACKEND, $(openssl version) =="
# The registry must name every algorithm this OpenSSL build serves.
OPENSSL_CONF=/dev/null "$ROOT/tools/openssl-inventory.sh" > "$WORK/inventory.tsv"
expect ok   "registry covers every algorithm of this OpenSSL" "$TARGET/debug/lexcipherctl" registry check "$WORK/inventory.tsv"
expect fail "default provider NOT auto-loaded when lexcipher refuses init" env LEXCIPHER_TEST_POLICY_PATH=/nonexistent sh -c 'openssl list -providers | grep -q "default"'
expect ok   "provider loads and is the only active one"   sh -c 'openssl list -providers | grep -q lexcipher && ! openssl list -providers | grep -qE "^  (default|fips)$"'
expect ok   "SHA-256 works"                                sh -c 'echo hi | openssl dgst -sha256'
expect fail "MD5 denied (refused at use)"                  sh -c 'echo hi | openssl dgst -md5'
# A denied digest is exported and refused at use (#52): software that only probes for it
# (CPython's hashlib creates an empty MD5 at import) keeps working; hashing fails.
if [ "$BACKEND" = default ]; then
  expect ok   "denied MD5 still listed (probe finds it)"   sh -c 'openssl list -digest-algorithms | grep -q "MD5.*@ lexcipher"'
  PY=
  for c in /usr/bin/python3 python3; do
    if command -v "$c" >/dev/null && "$c" -c 'import _hashlib' 2>/dev/null \
       && ldd "$("$c" -c 'import _hashlib; print(_hashlib.__file__)')" 2>/dev/null | grep -q libcrypto; then PY=$c; break; fi
  done
  if [ -n "$PY" ]; then
    expect ok   "python: hashlib.md5 present when MD5 is denied" "$PY" -c 'from hashlib import md5'
    expect fail "python: md5(data) denied"                       "$PY" -c 'import hashlib; hashlib.md5(b"x")'
    expect fail "python: md5().hexdigest() denied"               "$PY" -c 'import hashlib; hashlib.md5().hexdigest()'
    expect fail "python: md5(usedforsecurity=False) denied"      "$PY" -c 'import hashlib; hashlib.md5(b"x", usedforsecurity=False)'
    expect ok   "python: sha256 unaffected"                      "$PY" -c 'import hashlib; hashlib.sha256(b"x").digest()'
  else
    echo "SKIP  python hashlib checks (no python3 with a dynamically linked _hashlib)"
  fi
fi
expect fail "DES-EDE3-CBC denied"                          sh -c 'echo hi | openssl enc -des-ede3-cbc -pass pass:x -pbkdf2'
expect ok   "AES-256-GCM listed"                           sh -c 'openssl list -cipher-algorithms | grep -qi "AES-256-GCM"'
if [ "$BACKEND" = default ]; then # ARIA/CAMELLIA are not in any FIPS provider
expect fail "ARIA-256-CBC denied by pattern ARIA-*"        sh -c "echo hi | openssl enc -aria-256-cbc -pass pass:x -pbkdf2"
expect fail "CAMELLIA-128-CBC denied by pattern CAMELLIA-*" sh -c 'echo hi | openssl enc -camellia-128-cbc -pass pass:x -pbkdf2'
if served CAMELLIA-256-CBC; then
expect ok   "CAMELLIA-256-CBC allowed (exact name beats pattern)" sh -c 'echo hi | openssl enc -camellia-256-cbc -pass pass:x -pbkdf2'
else skip "CAMELLIA-256-CBC allowed (exact name beats pattern)"; fi
fi
expect fail "RSA-2048 keygen denied (enforce)"             openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$WORK/k2048.pem"
expect fail "RSA keygen with no bits (OpenSSL default 2048) denied" openssl genpkey -algorithm RSA -out "$WORK/kdef.pem"
expect ok   "RSA-3072 keygen allowed"                      openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$WORK/k3072.pem"
expect fail "RSA-PSS 2048 keygen denied"                   openssl genpkey -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048 -out "$WORK/pss.pem"
# dh.keygen / dh.keyexch: 3072..8192 bits (examples/dev.yaml)
# Some builds serve no DH at all (OpenSSL 4.0 in the Wolfi container): nothing to police.
if OPENSSL_CONF=/dev/null openssl genpkey -algorithm DH -pkeyopt group:ffdhe3072 -out /dev/null 2>/dev/null; then
expect fail "DH ffdhe2048 keygen denied (dh.keygen min_bits)" openssl genpkey -algorithm DH -pkeyopt group:ffdhe2048 -out "$WORK/dh2048.pem"
expect ok   "DH ffdhe3072 keygen allowed"                  openssl genpkey -algorithm DH -pkeyopt group:ffdhe3072 -out "$WORK/dha.pem"
expect fail "DH 1024-bit parameter generation denied"      openssl genpkey -genparam -algorithm DH -pkeyopt dh_paramgen_prime_len:1024 -out "$WORK/dhp.pem"
OPENSSL_CONF=/dev/null openssl genpkey -algorithm DH -pkeyopt group:ffdhe3072 -out "$WORK/dhb.pem" 2>/dev/null
OPENSSL_CONF=/dev/null openssl pkey -in "$WORK/dhb.pem" -pubout -out "$WORK/dhb.pub" 2>/dev/null
expect ok   "DH ffdhe3072 derive allowed"                  openssl pkeyutl -derive -inkey "$WORK/dha.pem" -peerkey "$WORK/dhb.pub" -out "$WORK/dh.sec"
# A 2048-bit key made without lexcipher (an imported key): refused at derive.
OPENSSL_CONF=/dev/null openssl genpkey -algorithm DH -pkeyopt group:ffdhe2048 -out "$WORK/dhc.pem" 2>/dev/null
OPENSSL_CONF=/dev/null openssl genpkey -algorithm DH -pkeyopt group:ffdhe2048 -out "$WORK/dhd.pem" 2>/dev/null
OPENSSL_CONF=/dev/null openssl pkey -in "$WORK/dhd.pem" -pubout -out "$WORK/dhd.pub" 2>/dev/null
expect fail "DH ffdhe2048 derive with an imported key denied (dh.keyexch)" openssl pkeyutl -derive -inkey "$WORK/dhc.pem" -peerkey "$WORK/dhd.pub" -out "$WORK/dh2.sec"
expect ok   "same derive without lexcipher works (the check can fail)" env OPENSSL_CONF=/dev/null openssl pkeyutl -derive -inkey "$WORK/dhc.pem" -peerkey "$WORK/dhd.pub" -out "$WORK/dh3.sec"
else skip "DH key size rules (no DH in this OpenSSL's $BACKEND provider)"; fi
expect ok   "EC P-384 keygen allowed"                      openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$WORK/ec.pem"
expect ok   "RSA-3072 self-signed cert (RSA-PSS)"          openssl req -x509 -new -key "$WORK/k3072.pem" -sigopt rsa_padding_mode:pss -subj /CN=lexcipher -days 1 -out "$WORK/c.pem"
expect fail "RSA PKCS#1 v1.5 cert signature denied (rsa.sign paddings: [pss])" openssl req -x509 -new -key "$WORK/k3072.pem" -subj /CN=lexcipher -days 1 -out "$WORK/c-pkcs1.pem"
expect ok   "ML-KEM-768 keygen (3.5 PQC)"                  openssl genpkey -algorithm ML-KEM-768 -out "$WORK/mlkem.pem"
expect ok   "random bytes (RAND pass-through)"             openssl rand -hex 16
expect ok   "PEM private key re-read + cert/key match (decoders)" openssl x509 -in "$WORK/c.pem" -noout -checkend 0
expect ok   "PEM key decode + public key export"           openssl pkey -in "$WORK/k3072.pem" -pubout -out "$WORK/pub.pem"
# Key objects created by the backend must survive every libcrypto key path.
expect ok   "key self-check (keymgmt validate)"          openssl pkey -in "$WORK/k3072.pem" -check -noout
expect ok   "cert public key == key public key"          sh -c "openssl x509 -in '$WORK/c.pem' -noout -pubkey | cmp -s - '$WORK/pub.pem'"
P12OPT=$(openssl pkcs12 -help 2>&1 | grep -q pbmac1_pbkdf2 && echo -pbmac1_pbkdf2)
expect ok   "PKCS#12 export (X509_check_private_key → EVP_PKEY_eq)" openssl pkcs12 -export -in "$WORK/c.pem" -inkey "$WORK/k3072.pem" -passout pass:x -iter 600000 $P12OPT -out "$WORK/p.p12"
expect fail "  … refuses a key that doesn't match the cert"  openssl pkcs12 -export -in "$WORK/c.pem" -inkey "$WORK/ec.pem" -passout pass:x -iter 600000 $P12OPT -out "$WORK/bad.p12"
expect ok   "PKCS#12 read back (MAC + decrypt + key decode)" openssl pkcs12 -in "$WORK/p.p12" -passin pass:x -noenc -out "$WORK/p12.pem"
expect fail "SHA-1 not served by the guard provider"       sh -c "[ \"$BACKEND\" = default ] && openssl list -digest-algorithms | grep -q '@ base'"

# Local TLS 1.3 handshake through the provider (fixed port; no `ss` dependency).
PORT=${LEXCIPHER_TLS_PORT:-44330}
openssl s_server -accept "$PORT" -naccept 1 -key "$WORK/k3072.pem" -cert "$WORK/c.pem" -tls1_3 -quiet > "$WORK/srv.log" 2>&1 &
SRV=$!
HEXPORT=$(printf '%04X' "$PORT")
for _ in $(seq 50); do grep -q ":$HEXPORT 00000000:0000 0A" /proc/net/tcp /proc/net/tcp6 2>/dev/null && break; sleep 0.1; done
expect ok   "TLS 1.3 handshake (s_client ↔ s_server, both via lexcipher)" sh -c "echo Q | timeout 10 openssl s_client -connect 127.0.0.1:$PORT -tls1_3 -brief 2>&1 | grep -q 'Protocol version: TLSv1.3'"
kill $SRV 2>/dev/null

# Fail-closed paths.
cp "$WORK/policy.bin" "$WORK/bad.bin"; printf 'X' | dd of="$WORK/bad.bin" bs=1 seek=0 conv=notrunc 2>/dev/null
expect fail "corrupted policy → no crypto at all (fail closed)"  env LEXCIPHER_TEST_POLICY_PATH="$WORK/bad.bin" sh -c "echo hi | openssl dgst -sha256"
expect fail "missing policy → fail closed"                         env LEXCIPHER_TEST_POLICY_PATH="$WORK/nope.bin" sh -c "echo hi | openssl dgst -sha256"
chmod 0666 "$WORK/policy.bin"
expect fail "world-writable policy → fail closed"                  sh -c "echo hi | openssl dgst -sha256"
chmod 0644 "$WORK/policy.bin"
other=$([ "$BACKEND" = fips ] && echo default || echo fips)
expect fail "backend mismatch (policy=$BACKEND, cnf=$other) → fail closed" env LEXCIPHER_BACKEND="$other" sh -c "echo hi | openssl dgst -sha256"

# Signed policies with a release-like build: no unsigned policies accepted.
SIGNED_TARGET="$TARGET/signed-only"
# cargo embeds its own OpenSSL: under this config it gets no algorithms (#47).
OPENSSL_CONF=/dev/null CARGO_TARGET_DIR="$SIGNED_TARGET" cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipher-provider --features test-policy-path || exit 1
KEY="$ROOT/tests/keys/TEST-ONLY-policy-signing.pem"
"$TARGET/debug/lexcipherctl" build "$WORK/profile.yaml" --out "$WORK/signed.bin" --sign-key "$KEY" 2>/dev/null
"$TARGET/debug/lexcipherctl" build "$WORK/profile.yaml" --out "$WORK/wrongkey.bin" --sign-key "$ROOT/tests/keys/TEST-ONLY-wrong-key.pem" 2>/dev/null
cp "$WORK/signed.bin" "$WORK/tampered.bin"; printf '\x05' | dd of="$WORK/tampered.bin" bs=1 seek=200 conv=notrunc 2>/dev/null
REL="LEXCIPHER_MODULE=$SIGNED_TARGET/debug/liblexcipher_provider.so"
expect ok   "signed policy accepted by a release-like build"   env $REL LEXCIPHER_TEST_POLICY_PATH="$WORK/signed.bin" sh -c "echo hi | openssl dgst -sha256"
expect fail "  … and MD5 still denied under it"                  env $REL LEXCIPHER_TEST_POLICY_PATH="$WORK/signed.bin" sh -c "echo hi | openssl dgst -md5"
expect fail "unsigned policy rejected by a release-like build" env $REL LEXCIPHER_TEST_POLICY_PATH="$WORK/policy.bin" sh -c "echo hi | openssl dgst -sha256"
expect fail "policy signed by an untrusted key rejected"        env $REL LEXCIPHER_TEST_POLICY_PATH="$WORK/wrongkey.bin" sh -c "echo hi | openssl dgst -sha256"
expect fail "tampered signed policy rejected"                   env $REL LEXCIPHER_TEST_POLICY_PATH="$WORK/tampered.bin" sh -c "echo hi | openssl dgst -sha256"

# rustup embeds curl + a static OpenSSL that reads OPENSSL_CONF and loads the provider
# into its own core. Verifying a signed policy there used to mix two libcryptos and
# crash (#47); the provider now comes up inert in a foreign core.
if command -v rustup >/dev/null; then
expect ok   "static OpenSSL (rustup) loads this config: no crash (#47)" env $REL LEXCIPHER_TEST_POLICY_PATH="$WORK/signed.bin" rustup --version
else
  echo "SKIP  static OpenSSL check: no rustup"
fi

echo "== $pass passed, $fail failed =="
[ $fail -eq 0 ]
