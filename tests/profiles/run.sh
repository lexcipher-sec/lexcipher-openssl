#!/usr/bin/env bash
# Run real OpenSSL operations through lexcipher under a example policy.
#   tests/profiles/run.sh examples/<name>.yaml
#
# Expected results are derived from the *compiled* policy (`lexcipherctl inspect`), so the same
# script checks every profile: a rule in `enforce` that the operation violates must make
# it fail; in `audit` it must succeed AND emit an audit event; otherwise it must succeed.
# SKIP = the OpenSSL build itself (without lexcipher) refuses or lacks the operation.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
PROFILE=$1; NAME=$(basename "$PROFILE" .yaml)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
export LEXCIPHER_TRUST_ANCHORS="$ROOT/tests/keys/TEST-ONLY-anchors.hex"
cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipher-provider --features dev -p lexcipherctl || exit 1
LEXCIPHERCTL="$TARGET/debug/lexcipherctl"
"$LEXCIPHERCTL" build "$PROFILE" --out "$WORK/policy.bin" --sign-key "$ROOT/tests/keys/TEST-ONLY-policy-signing.pem" 2>/dev/null || exit 1
INSPECT=$("$LEXCIPHERCTL" inspect "$WORK/policy.bin")
BACKEND=$(sed -n 's/^backend: *\([a-z]*\).*/\1/p' "$PROFILE")

# ---- material created WITHOUT lexcipher (weak keys the policy must not let us use)
plain() { OPENSSL_CONF=/dev/null "$@" >/dev/null 2>&1; }
plain openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$WORK/r2048.pem"
plain openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out "$WORK/r1024.pem"
plain openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out "$WORK/k1.pem"
plain openssl pkey -in "$WORK/k1.pem" -pubout -out "$WORK/k1.pub"
echo data > "$WORK/msg"
plain openssl dgst -sha256 -sign "$WORK/r1024.pem" -out "$WORK/r1024.sig" "$WORK/msg"
plain openssl pkey -in "$WORK/r1024.pem" -pubout -out "$WORK/r1024.pub"
plain openssl pkey -in "$WORK/k1.pem" -aes-256-cbc -passout pass:x -out "$WORK/weakenc.pem"   # encoder default: 2048 iter
host_refuses() { ! OPENSSL_CONF=/dev/null "$@" >/dev/null 2>&1; }

# The openssl.cnf is the one `lexcipherctl gen openssl-cnf` produces for this profile (provider
# activation, guard, default properties and the libssl TLS section), so the generator is
# tested on every platform; the dev build reads the policy from LEXCIPHER_TEST_POLICY_PATH.
LEXCIPHER_MODULE="$TARGET/debug/liblexcipher_provider.so"
"$LEXCIPHERCTL" gen openssl-cnf "$PROFILE" --module "$LEXCIPHER_MODULE" > "$WORK/openssl.cnf" 2>/dev/null || { echo "lexcipherctl gen failed"; exit 1; }
export OPENSSL_CONF="$WORK/openssl.cnf" LEXCIPHER_MODULE
export LEXCIPHER_BACKEND="$BACKEND" LEXCIPHER_TEST_POLICY_PATH="$WORK/policy.bin"
export LEXCIPHER_GUARD=$([ "$BACKEND" = fips ] && echo base || echo null)
export LEXCIPHER_PROPS=$([ "$BACKEND" = fips ] && echo "fips=yes,?provider=lexcipher" || echo "?provider=lexcipher")

# ---- policy introspection
line()   { echo "$INSPECT" | grep -E "^$1[ :]" | head -1; }
mode()   { line "$1" | grep -oE 'Enforce|Audit|Off' | head -1; }   # empty = rule absent
field()  { line "$1" | grep -oE "$2=[^ ]*" | cut -d= -f2; }
listed() { line "$1" | grep -qw -- "$2"; }

pass=0 fail=0 skip=0
run() { "$@" >"$WORK/out" 2>&1; }
show() { sed 's/^/      /' "$WORK/out" | grep -v '^      lexcipher-audit' | head -4; }
expect() { # expect ok|fail "desc" cmd...
  local want=$1 desc=$2; shift 2; run "$@"; local rc=$?
  if { [ $want = ok ] && [ $rc = 0 ]; } || { [ $want = fail ] && [ $rc != 0 ]; }; then
    echo "PASS  $desc"; pass=$((pass+1))
  else echo "FAIL  $desc (want $want, rc=$rc)"; show; fail=$((fail+1)); fi
}
# rule_case <rule> <violated:0|1> "desc" cmd...  — expectation from the rule's mode
rule_case() {
  local rule=$1 violated=$2 desc=$3; shift 3
  local m; m=$(mode "$rule")
  if [ "$violated" = 1 ] && [ "$m" = Enforce ]; then expect fail "$desc [$rule enforce]" "$@"; return; fi
  run "$@"; local rc=$?
  if [ $rc != 0 ]; then echo "FAIL  $desc [$rule ${m:-absent}] (rc=$rc)"; show; fail=$((fail+1)); return; fi
  if [ "$violated" = 1 ] && [ "$m" = Audit ] && ! grep -q '"decision":"audit_pass"' "$WORK/out"; then
    echo "FAIL  $desc [$rule audit] — allowed but no audit event"; fail=$((fail+1)); return
  fi
  echo "PASS  $desc [$rule ${m:-absent}${violated:+$([ "$violated" = 1 ] && [ "$m" = Audit ] && echo ', audited')}]"; pass=$((pass+1))
}
skip() { echo "SKIP  $1"; skip=$((skip+1)); }
lt() { [ "$1" -lt "$2" ]; }
pads() { echo $(( $(field "$1" pad_mask) )); }

echo "== $NAME (backend $BACKEND, $(openssl version | cut -d' ' -f1-2)) =="
# ---- table level (default deny) + audit-mode use events
expect ok   "SHA2-256"                         sh -c 'echo x | openssl dgst -sha256'
expect ok   "SHA3-256"                         sh -c 'echo x | openssl dgst -sha3-256'
expect fail "MD5 (not listed → default deny)"  sh -c 'echo x | openssl dgst -md5'
expect fail "BLAKE2b (not listed)"             sh -c 'echo x | openssl dgst -blake2b512'
expect ok   "SHA1 allowed (table mode audit)"  sh -c 'echo x | openssl dgst -sha1'
if grep -q '"decision":"audit_use"' "$WORK/out"; then echo "PASS    … and an audit_use event was emitted"; pass=$((pass+1))
else echo "FAIL    … no audit_use event for SHA1"; fail=$((fail+1)); fi
expect fail "CAMELLIA-256-CBC (not listed)"    sh -c 'echo x | openssl enc -camellia-256-cbc -pbkdf2 -pass pass:x'
expect fail "ARIA-128-CBC (not listed)"        sh -c 'echo x | openssl enc -aria-128-cbc -pbkdf2 -pass pass:x'
expect fail "SIPHASH (not listed)"             openssl mac -in /etc/hostname -macopt hexkey:00112233445566778899aabbccddeeff SIPHASH
expect fail "SCRYPT (not listed)"              openssl kdf -keylen 32 -kdfopt pass:p -kdfopt salt:s -kdfopt n:1024 -kdfopt r:8 -kdfopt p:1 SCRYPT
expect ok   "HKDF"                             openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt key:secret -kdfopt salt:salt HKDF
expect ok   "DRBG random bytes"                openssl rand -hex 16
expect fail "Ed448 keygen (not listed)"        openssl genpkey -algorithm ED448 -out "$WORK/ed448.pem"
expect fail "SLH-DSA keygen (not listed)"      openssl genpkey -algorithm SLH-DSA-SHA2-128s -out "$WORK/slh.pem"
expect ok   "ML-KEM-768 keygen"                openssl genpkey -algorithm ML-KEM-768 -out "$WORK/kem.pem"
expect ok   "ML-DSA-65 keygen"                 openssl genpkey -algorithm ML-DSA-65 -out "$WORK/mldsa.pem"
expect ok   "Ed25519 keygen"                   openssl genpkey -algorithm ED25519 -out "$WORK/ed.pem"

# ---- PBKDF2 / HMAC parameters
SALT=$(field pbkdf2 min_salt); ITER=$(field pbkdf2 min_iter)
rule_case pbkdf2 $([ "${SALT:-0}" -gt 8 ] && echo 1 || echo 0) "openssl enc -pbkdf2 (fixed 8-byte salt)" sh -c 'echo x | openssl enc -aes-256-cbc -pbkdf2 -pass pass:x'
expect ok   "PBKDF2 compliant (600000 iter, 16-byte salt, SHA2-256)" openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt pass:p -kdfopt hexsalt:00112233445566778899aabbccddeeff -kdfopt iter:600000 PBKDF2
rule_case pbkdf2 $([ -n "$ITER" ] && lt 1000 "$ITER" && echo 1 || echo 0) "PBKDF2 with 1000 iterations" openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt pass:p -kdfopt hexsalt:00112233445566778899aabbccddeeff -kdfopt iter:1000 PBKDF2
expect ok   "HMAC-SHA256, 16-byte key"         openssl mac -in /etc/hostname -digest SHA256 -macopt hexkey:00112233445566778899aabbccddeeff HMAC
HB=$(field hmac min_digest_bits)
rule_case hmac $([ -n "$HB" ] && lt 160 "$HB" && echo 1 || echo 0) "HMAC-SHA1" openssl mac -in /etc/hostname -digest SHA1 -macopt hexkey:00112233445566778899aabbccddeeff HMAC

# ---- key generation
expect fail "RSA-2048 keygen"                  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$WORK/x.pem"
expect ok   "RSA-3072 keygen"                  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$WORK/r3072.pem"
expect fail "RSA-3072 e=3 keygen (min_e)"      openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -pkeyopt rsa_keygen_pubexp:3 -out "$WORK/x.pem"
expect ok   "EC P-384 keygen"                  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$WORK/ec.pem"
rule_case ec.keygen 1 "EC secp256k1 keygen"   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out "$WORK/x.pem"
openssl pkey -in "$WORK/r3072.pem" -pubout -out "$WORK/r3072.pub" 2>/dev/null
openssl pkey -in "$WORK/ec.pem" -pubout -out "$WORK/ec.pub" 2>/dev/null

# ---- signatures (T1)
expect ok   "RSA-3072 PSS sign SHA2-256"       openssl dgst -sha256 -sign "$WORK/r3072.pem" -sigopt rsa_padding_mode:pss -out "$WORK/s" "$WORK/msg"
rule_case rsa.sign $(( ($(pads rsa.sign) & 2) == 0 && $(pads rsa.sign) != 0 )) "RSA-3072 PKCS#1 v1.5 sign SHA2-256" openssl dgst -sha256 -sign "$WORK/r3072.pem" -out "$WORK/s" "$WORK/msg"
if host_refuses openssl dgst -sha1 -sign "$WORK/r3072.pem" -out "$WORK/s" "$WORK/msg"; then skip "RSA sign with SHA-1 (this OpenSSL build refuses it by itself)"
else rule_case rsa.sign $( [ "$(field rsa.sign digests)" != "-" ] && ! listed rsa.sign SHA1 && echo 1 || echo 0) "RSA-3072 sign with SHA-1" openssl dgst -sha1 -sign "$WORK/r3072.pem" -sigopt rsa_padding_mode:pss -out "$WORK/s" "$WORK/msg"; fi
rule_case rsa.sign $(lt 2048 "$(field rsa.sign min_bits)" && echo 1 || echo 0) "RSA-2048 key sign (PSS)" openssl dgst -sha256 -sign "$WORK/r2048.pem" -sigopt rsa_padding_mode:pss -out "$WORK/s" "$WORK/msg"
rule_case rsa.verify $(lt 1024 "$(field rsa.verify min_bits)" && echo 1 || echo 0) "verify RSA-1024 signature" openssl dgst -sha256 -verify "$WORK/r1024.pub" -signature "$WORK/r1024.sig" "$WORK/msg"
expect ok   "ECDSA P-384 sign SHA2-384"        openssl dgst -sha384 -sign "$WORK/ec.pem" -out "$WORK/es" "$WORK/msg"
expect ok   "ECDSA P-384 verify"               openssl dgst -sha384 -verify "$WORK/ec.pub" -signature "$WORK/es" "$WORK/msg"
rule_case ec.sign 1 "ECDSA secp256k1 sign"     openssl dgst -sha256 -sign "$WORK/k1.pem" -out "$WORK/s" "$WORK/msg"

# ---- RSA encryption / ECDH
expect ok   "RSA-3072 OAEP encrypt"            openssl pkeyutl -encrypt -pubin -inkey "$WORK/r3072.pub" -pkeyopt rsa_padding_mode:oaep -in "$WORK/msg" -out "$WORK/ct"
rule_case rsa.asym_cipher $(( ($(pads rsa.asym_cipher) & 2) == 0 && $(pads rsa.asym_cipher) != 0 )) "RSA-3072 PKCS#1 v1.5 encrypt" openssl pkeyutl -encrypt -pubin -inkey "$WORK/r3072.pub" -in "$WORK/msg" -out "$WORK/ct"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$WORK/ec2.pem" 2>/dev/null; openssl pkey -in "$WORK/ec2.pem" -pubout -out "$WORK/ec2.pub" 2>/dev/null
expect ok   "ECDH P-384 derive"                openssl pkeyutl -derive -inkey "$WORK/ec.pem" -peerkey "$WORK/ec2.pub" -out "$WORK/z"
plain openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out "$WORK/k1b.pem"; plain openssl pkey -in "$WORK/k1b.pem" -pubout -out "$WORK/k1b.pub"
rule_case ec.keyexch 1 "ECDH secp256k1 derive" openssl pkeyutl -derive -inkey "$WORK/k1.pem" -peerkey "$WORK/k1b.pub" -out "$WORK/z"

# ---- certificates / PEM
expect ok   "RSA-3072 self-signed cert (PSS)"  openssl req -x509 -new -key "$WORK/r3072.pem" -sigopt rsa_padding_mode:pss -subj /CN=lexcipher -days 1 -out "$WORK/rc.pem"
expect ok   "ECDSA P-384 self-signed cert"     openssl req -x509 -new -key "$WORK/ec.pem" -subj /CN=lexcipher -days 1 -sha384 -out "$WORK/ec.crt"
expect ok   "ML-DSA-65 self-signed cert"       openssl req -x509 -new -key "$WORK/mldsa.pem" -subj /CN=lexcipher -days 1 -out "$WORK/ml.crt"
expect ok   "PKCS#8 encrypted key (600000 iter)" openssl pkcs8 -topk8 -in "$WORK/r3072.pem" -v2 aes-256-cbc -iter 600000 -passout pass:x -out "$WORK/enc.pem"
expect ok   "encrypted PEM read back"          openssl pkey -in "$WORK/enc.pem" -passin pass:x -noout
# The PBKDF2 inside the backend's PKCS#8 encoder / decoder (2048 iterations) is
# fetched from lexcipher's inner libctx and policed by `lexcipher-inner`.
W17=$([ -n "$ITER" ] && lt 2048 "$ITER" && echo 1 || echo 0)
rule_case pbkdf2 "$W17" "key encrypted by the PEM encoder (2048 iter, inner PBKDF2)" openssl pkey -in "$WORK/r3072.pem" -aes-256-cbc -passout pass:x -out "$WORK/enc2.pem"
rule_case pbkdf2 "$W17" "read 2048-iter encrypted key (inner PBKDF2)" openssl pkey -in "$WORK/weakenc.pem" -passin pass:x -noout

# ---- TLS (groups filtered by the provider when tls mode is enforce)
PORT=${LEXCIPHER_TLS_PORT:-44331}; HEX=$(printf '%04X' $PORT)
tls() { # tls ok|fail <desc> <server args> <client args>
  local want=$1 desc=$2 sargs=$3 cargs=$4
  openssl s_server -accept $PORT -naccept 1 $sargs -quiet >"$WORK/srv" 2>&1 & local s=$!
  for _ in $(seq 50); do grep -q ":$HEX 00000000:0000 0A" /proc/net/tcp /proc/net/tcp6 2>/dev/null && break; sleep 0.1; done
  expect $want "$desc" sh -c "echo Q | timeout 10 openssl s_client -connect 127.0.0.1:$PORT $cargs -brief 2>&1 | grep -q 'Protocol version'"
  kill $s 2>/dev/null; wait $s 2>/dev/null
}
tls ok "TLS 1.3, RSA-3072 cert, X25519MLKEM768" "-key $WORK/r3072.pem -cert $WORK/rc.pem -tls1_3" "-tls1_3 -groups X25519MLKEM768"
tls ok "TLS 1.2 ECDHE-ECDSA-AES256-GCM, P-384"  "-key $WORK/ec.pem -cert $WORK/ec.crt -tls1_2" "-tls1_2 -cipher ECDHE-ECDSA-AES256-GCM-SHA384"
# Classic sigalgs are a libssl setting (generated SignatureAlgorithms), not a provider
# capability. A P-521 cert needs ecdsa_secp521r1_sha512 in TLS 1.3.
if openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-521 -noenc -keyout "$WORK/e521.pem" -subj /CN=p521 -days 1 -sha512 -out "$WORK/e521.crt" >/dev/null 2>&1; then
  if grep -q ecdsa_secp521r1_sha512 "$PROFILE"; then W=ok; else W=fail; fi
  tls $W "TLS 1.3 with a P-521 cert (ecdsa_secp521r1_sha512 $([ $W = ok ] && echo listed || echo 'not listed → libssl refuses'))" "-key $WORK/e521.pem -cert $WORK/e521.crt -tls1_3" "-tls1_3"
fi
if listed tls mldsa65; then
  tls ok "TLS 1.3, ML-DSA-65 cert (provider sigalg kept by the filter)" "-key $WORK/mldsa.pem -cert $WORK/ml.crt -tls1_3" "-tls1_3"
fi
if [ "$(mode tls)" = Enforce ] && ! listed tls secp521r1; then
  tls fail "TLS group secp521r1 (not in tls.groups → filtered)" "-key $WORK/ec.pem -cert $WORK/ec.crt -tls1_3" "-tls1_3 -groups secp521r1"
fi

echo "== $NAME: $pass passed, $fail failed, $skip skipped =="
[ $fail = 0 ]
