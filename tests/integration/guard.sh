#!/usr/bin/env bash
# liblexcipher_guard.so: legacy APIs and provider bypasses (tests/integration/guard.c).
#   tests/integration/guard.sh
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
export LEXCIPHER_TRUST_ANCHORS="$ROOT/tests/keys/TEST-ONLY-anchors.hex"
cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipher-provider -p lexcipher-guard --features dev -p lexcipherctl || exit 1
GUARD="$TARGET/debug/liblexcipher_guard.so"
# Signed with the TEST-ONLY key: the guard verifies the signature itself.
"$TARGET/debug/lexcipherctl" build "$ROOT/tests/integration/guard.yaml" --out "$WORK/policy.bin" \
  --sign-key "$ROOT/tests/keys/TEST-ONLY-policy-signing.pem" 2>/dev/null || exit 1
cc -O1 -Wall -Werror -o "$WORK/guard" "$ROOT/tests/integration/guard.c" -lcrypto || exit 1

export LEXCIPHER_MODULE="$TARGET/debug/liblexcipher_provider.so" LEXCIPHER_BACKEND=default \
  LEXCIPHER_GUARD=null LEXCIPHER_PROPS="?provider=lexcipher" LEXCIPHER_TEST_POLICY_PATH="$WORK/policy.bin" \
  LEXCIPHER_TEST_GUARD_CONF="$ROOT/tests/integration/openssl.cnf"
printf 'openssl_conf = init\n[init]\nproviders = p\n[p]\nmine = d\n[d]\nidentity = default\nactivate = 1\n' > "$WORK/evil.cnf"
printf 'openssl_conf = init\n[init]\n' > "$WORK/benign.cnf"
export GUARD_TEST_EVIL_CONF="$WORK/evil.cnf"
export GUARD_TEST_LIBCRYPTO=$(ldd "$WORK/guard" | awk '/libcrypto/ {print $3}')

pass=0; fail=0
expect() { # expect <ok|fail> <description> <command...>
  local want=$1 desc=$2; shift 2
  local out; out=$("$@" 2>&1); local rc=$?
  if { [ "$want" = ok ] && [ $rc -eq 0 ]; } || { [ "$want" = fail ] && [ $rc -ne 0 ]; }; then
    echo "PASS  $desc"; pass=$((pass+1))
  else
    echo "FAIL  $desc (rc=$rc)"; echo "$out" | sed 's/^/      /' | head -40; fail=$((fail+1))
  fi
}
G() { env LD_PRELOAD="$GUARD" OPENSSL_CONF=/dev/null "$@"; }

echo "== lexcipher-guard, $(openssl version) =="
# Without the guard the same program gets through (proves the checks can fail).
expect fail "without the guard, legacy APIs and bypasses get through" env OPENSSL_CONF=/dev/null "$WORK/guard"
expect ok   "with the guard: every legacy / bypass check"            G "$WORK/guard"
expect fail "openssl -provider default refused"                      G sh -c 'echo hi | openssl dgst -md5 -provider default'
expect fail "OPENSSL_CONF=/dev/null: MD5 still denied"              G sh -c 'echo hi | openssl dgst -md5'
expect ok   "OPENSSL_CONF=/dev/null: lexcipher still active"         G sh -c 'openssl list -providers | grep -q lexcipher'
expect ok   "SHA-256 through the provider unaffected"                G sh -c 'echo hi | openssl dgst -sha256'
expect fail "no valid policy: legacy SHA256_Init fails closed"       G env LEXCIPHER_TEST_POLICY_PATH=/nonexistent "$WORK/guard"
expect ok   "non-OpenSSL program unaffected"                         G sh -c 'true'
# A host whose OpenSSL configuration does not load lexcipher: the guard must not
# break programs that read a configuration file.
expect ok   "lexcipher not configured: reading a config does not abort" \
  env -u LEXCIPHER_TEST_GUARD_CONF LD_PRELOAD="$GUARD" sh -c '"$1" conf "$2"; [ $? -ne 134 ]' _ "$WORK/guard" "$WORK/benign.cnf"
expect ok   "lexcipher not configured: openssl still works" \
  env -u LEXCIPHER_TEST_GUARD_CONF LD_PRELOAD="$GUARD" sh -c 'echo hi | openssl dgst -sha256'
# A Python whose _hashlib links the shared libcrypto (python-build-standalone and other
# builds with a static OpenSSL are out of the guard's reach — see docs).
PY=
for c in /usr/bin/python3 python3; do
  if command -v "$c" >/dev/null && "$c" -c 'import _hashlib,sys; sys.exit(0 if getattr(_hashlib,"__file__",None) else 1)' 2>/dev/null \
     && ldd "$("$c" -c 'import _hashlib; print(_hashlib.__file__)')" | grep -q libcrypto; then PY=$c; break; fi
done
if [ -n "$PY" ]; then
  echo "python: $PY ($("$PY" --version))"
  expect fail "python hmac with a 16-byte key refused" \
    G "$PY" -c 'import hmac; hmac.new(b"k"*16, b"m", "sha256").digest()'
  expect ok   "python hmac with a 32-byte key works" \
    G "$PY" -c 'import hmac; hmac.new(b"k"*32, b"m", "sha256").digest()'
  expect ok   "python ctypes OSSL_PROVIDER_load(default): null provider, default inactive" \
    G "$PY" -c 'import ctypes, sys
lib = ctypes.CDLL(sys.argv[1]); lib.OSSL_PROVIDER_load.restype = ctypes.c_void_p
lib.OSSL_PROVIDER_get0_name.restype = ctypes.c_char_p; lib.OSSL_PROVIDER_get0_name.argtypes = [ctypes.c_void_p]
p = lib.OSSL_PROVIDER_load(None, b"default")
sys.exit(0 if p and lib.OSSL_PROVIDER_get0_name(p) == b"null" and not lib.OSSL_PROVIDER_available(None, b"default") else 1)' "$GUARD_TEST_LIBCRYPTO"
  expect fail "python _hashlib md5 (OpenSSL) denied"  G "$PY" -c 'import _hashlib; _hashlib.new("md5", b"x")'
  # pyca/cryptography loads default and legacy at import and aborts if a load fails (#51).
  if "$PY" -c 'import cryptography.hazmat.bindings._rust' 2>/dev/null; then
    expect ok   "pyca/cryptography imports under the guard" \
      G "$PY" -c 'import cryptography.hazmat.bindings._rust'
    expect ok   "  … default / legacy stay inactive after the import" \
      G "$PY" -c 'import ctypes, sys, cryptography.hazmat.bindings._rust
lib = ctypes.CDLL(sys.argv[1])
sys.exit(1 if lib.OSSL_PROVIDER_available(None, b"default") or lib.OSSL_PROVIDER_available(None, b"legacy") else 0)' "$GUARD_TEST_LIBCRYPTO"
    expect ok   "  … AES-256-GCM through cryptography works" \
      G "$PY" -c 'from cryptography.hazmat.primitives.ciphers.aead import AESGCM; AESGCM(b"k"*32).encrypt(b"i"*12, b"x", None)'
    expect fail "  … AES-128-GCM (denied) is not served by default" \
      G "$PY" -c 'from cryptography.hazmat.primitives.ciphers.aead import AESGCM; AESGCM(b"k"*16).encrypt(b"i"*12, b"x", None)'
    expect fail "  … MD5 through cryptography denied" \
      G "$PY" -c 'from cryptography.hazmat.primitives import hashes; h = hashes.Hash(hashes.MD5()); h.update(b"x"); h.finalize()'
  else
    echo "SKIP  pyca/cryptography checks (not installed)"
  fi
else
  echo "SKIP  python checks (no python3 with a dynamically linked _hashlib)"
fi
echo "== $pass passed, $fail failed =="
[ $fail -eq 0 ]
