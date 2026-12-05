#!/usr/bin/env bash
# Certificate-chain signature digest rules (`x509.chain_signature` via lexcipher-guard)
# and `ec.{sign,verify}.digests` (via lexcipher-provider).
#   tests/integration/x509.sh
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
export LEXCIPHER_TRUST_ANCHORS="$ROOT/tests/keys/TEST-ONLY-anchors.hex"
cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipher-provider -p lexcipher-guard --features dev -p lexcipherctl || exit 1

LEXCIPHERCTL="$TARGET/debug/lexcipherctl"
# Copy to $WORK (no spaces) because ld.so splits LD_PRELOAD on whitespace.
GUARD="$WORK/liblexcipher_guard.so"
cp "$TARGET/debug/liblexcipher_guard.so" "$GUARD" || exit 1
KEY="$ROOT/tests/keys/TEST-ONLY-policy-signing.pem"

# -------------------------------------------------------------------- test policies
write_x509_yaml() {
  local mode=$1 out=$2
  cat > "$out" <<EOF
schema_version: 1
profile_id: x509-$mode
epoch: 1
validity: { days: 30 }
backend: default
min_openssl: "3.0"
default_action: deny
x509:
  chain_signature: { digests: [SHA2-384, SHA2-512], mode: $mode }
crypto:
  algorithms:
    digests:      { allow: [SHA2-256, SHA2-384, SHA2-512] }
    ciphers:      { allow: ['AES-256-*', 'AES-128-*', ChaCha20-Poly1305] }
    macs:         { allow: [HMAC] }
    kdfs:         { allow: [HKDF, TLS13-KDF, TLS1-PRF] }
    rand:         { allow: [CTR-DRBG, HASH-DRBG, HMAC-DRBG, SEED-SRC, JITTER] }
    keymgmt:      { allow: [RSA, RSA-PSS, EC, X25519, ED25519, HKDF, TLS1-PRF, HMAC] }
    key_exchange: { allow: [ECDH, X25519, HKDF, TLS1-PRF] }
    signatures:   { allow: [RSA, 'RSA-SHA2-*', ECDSA, 'ECDSA-SHA2-*', ED25519, HMAC] }
    asym_ciphers: { allow: [RSA] }
    skeymgmt:     { allow: [AES, GENERIC-SECRET] }
  rsa:
    verify: { min_bits: 2048, paddings: [pss, pkcs1], digests: [SHA2-256, SHA2-384, SHA2-512], mode: enforce }
  ec:
    verify: { curves: [P-256, P-384, P-521], digests: [SHA2-256, SHA2-384, SHA2-512], mode: enforce }
audit:
  enabled: true
EOF
}

write_x509_yaml enforce "$WORK/enforce.yaml"
write_x509_yaml audit   "$WORK/audit.yaml"

cat > "$WORK/ec-digests.yaml" <<'EOF'
schema_version: 1
profile_id: ec-digests-test
epoch: 1
validity: { days: 30 }
backend: default
min_openssl: "3.0"
default_action: deny
crypto:
  algorithms:
    digests:      { allow: [SHA2-256, SHA2-384, SHA2-512] }
    ciphers:      { allow: ['AES-256-*'] }
    macs:         { allow: [HMAC] }
    kdfs:         { allow: [HKDF, TLS13-KDF, TLS1-PRF] }
    rand:         { allow: [CTR-DRBG, HASH-DRBG, HMAC-DRBG, SEED-SRC, JITTER] }
    keymgmt:      { allow: [EC, HMAC] }
    signatures:   { allow: [ECDSA, 'ECDSA-SHA2-*', HMAC] }
    skeymgmt:     { allow: [AES, GENERIC-SECRET] }
  ec:
    sign:   { curves: [P-256, P-384], digests: [SHA2-384, SHA2-512], mode: enforce }
    verify: { curves: [P-256, P-384], digests: [SHA2-384, SHA2-512], mode: enforce }
audit:
  enabled: true
EOF

"$LEXCIPHERCTL" build "$WORK/enforce.yaml"    --out "$WORK/enforce.bin"    --sign-key "$KEY" 2>/dev/null || exit 1
"$LEXCIPHERCTL" build "$WORK/audit.yaml"      --out "$WORK/audit.bin"      --sign-key "$KEY" 2>/dev/null || exit 1
"$LEXCIPHERCTL" build "$WORK/ec-digests.yaml" --out "$WORK/ec-digests.bin" --sign-key "$KEY" 2>/dev/null || exit 1

# -------------------------------------------------------------------- test CAs & chains
plain() {
  if ! OPENSSL_CONF=/dev/null "$@" >/dev/null 2>"$WORK/gen.err"; then
    echo "FAIL  test setup command failed: $*"
    cat "$WORK/gen.err"
    exit 1
  fi
}
cat > "$WORK/ca.ext"   <<'EOF'
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
EOF
cat > "$WORK/leaf.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1
EOF

# 1. RSA-3072 root (deliberately self-signed with SHA-256 to verify trust-anchor exclusion)
plain openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$WORK/rsa_ca.key"
plain openssl req -x509 -new -key "$WORK/rsa_ca.key" -sha256 -days 2 -subj /CN=RSA-Test-Root \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$WORK/rsa_ca.crt"

for dg in sha256 sha384; do
  plain openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$WORK/rsa_$dg.key"
  plain openssl req -new -key "$WORK/rsa_$dg.key" -subj /CN=127.0.0.1 -out "$WORK/rsa_$dg.csr"
  plain openssl x509 -req -in "$WORK/rsa_$dg.csr" -CA "$WORK/rsa_ca.crt" -CAkey "$WORK/rsa_ca.key" -CAcreateserial \
    -"$dg" -days 2 -extfile "$WORK/leaf.ext" -out "$WORK/rsa_$dg.crt"
done

# 3-tier RSA chain: root -> SHA-256 intermediate -> SHA-384 leaf
plain openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$WORK/rsa_inter.key"
plain openssl req -new -key "$WORK/rsa_inter.key" -subj /CN=RSA-SHA256-Inter -out "$WORK/rsa_inter.csr"
plain openssl x509 -req -in "$WORK/rsa_inter.csr" -CA "$WORK/rsa_ca.crt" -CAkey "$WORK/rsa_ca.key" -CAcreateserial \
  -sha256 -days 2 -extfile "$WORK/ca.ext" -out "$WORK/rsa_inter.crt"
plain openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$WORK/rsa_leaf3.key"
plain openssl req -new -key "$WORK/rsa_leaf3.key" -subj /CN=127.0.0.1 -out "$WORK/rsa_leaf3.csr"
plain openssl x509 -req -in "$WORK/rsa_leaf3.csr" -CA "$WORK/rsa_inter.crt" -CAkey "$WORK/rsa_inter.key" -CAcreateserial \
  -sha384 -days 2 -extfile "$WORK/leaf.ext" -out "$WORK/rsa_leaf3.crt"

# 2. ECDSA P-384 root (self-signed with SHA-256) + SHA-256 and SHA-384 leaves
plain openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$WORK/ec_ca.key"
plain openssl req -x509 -new -key "$WORK/ec_ca.key" -sha256 -days 2 -subj /CN=EC-Test-Root \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$WORK/ec_ca.crt"

for dg in sha256 sha384; do
  plain openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$WORK/ec_$dg.key"
  plain openssl req -new -key "$WORK/ec_$dg.key" -subj /CN=127.0.0.1 -out "$WORK/ec_$dg.csr"
  plain openssl x509 -req -in "$WORK/ec_$dg.csr" -CA "$WORK/ec_ca.crt" -CAkey "$WORK/ec_ca.key" -CAcreateserial \
    -"$dg" -days 2 -extfile "$WORK/leaf.ext" -out "$WORK/ec_$dg.crt"
done

# 3. Ed25519 root + leaf (digestless signature algorithm; must NOT be rejected by x509.chain_signature)
plain openssl genpkey -algorithm ED25519 -out "$WORK/ed_ca.key"
plain openssl req -x509 -new -key "$WORK/ed_ca.key" -days 2 -subj /CN=Ed25519-Test-Root \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$WORK/ed_ca.crt"
plain openssl genpkey -algorithm ED25519 -out "$WORK/ed_leaf.key"
plain openssl req -new -key "$WORK/ed_leaf.key" -subj /CN=127.0.0.1 -out "$WORK/ed_leaf.csr"
plain openssl x509 -req -in "$WORK/ed_leaf.csr" -CA "$WORK/ed_ca.crt" -CAkey "$WORK/ed_ca.key" -CAcreateserial \
  -days 2 -extfile "$WORK/leaf.ext" -out "$WORK/ed_leaf.crt"

# Plain ECDSA signatures for ec.{sign,verify}.digests tests
echo "hello-lexcipher" > "$WORK/msg"
plain openssl pkey -in "$WORK/ec_sha256.key" -pubout -out "$WORK/ec.pub"
plain openssl dgst -sha256 -sign "$WORK/ec_sha256.key" -out "$WORK/ec.sig256" "$WORK/msg"
plain openssl dgst -sha384 -sign "$WORK/ec_sha256.key" -out "$WORK/ec.sig384" "$WORK/msg"

# -------------------------------------------------------------------- harness
export LEXCIPHER_MODULE="$TARGET/debug/liblexcipher_provider.so" \
  LEXCIPHER_BACKEND=default \
  LEXCIPHER_GUARD=null \
  LEXCIPHER_PROPS="?provider=lexcipher" \
  LEXCIPHER_TEST_GUARD_CONF="$ROOT/tests/integration/openssl.cnf"

pass=0; fail=0
expect() { # expect <ok|fail> <description> <command...>
  local want=$1 desc=$2; shift 2
  OUT=$("$@" 2>&1); local rc=$?
  if { [ "$want" = ok ] && [ $rc -eq 0 ]; } || { [ "$want" = fail ] && [ $rc -ne 0 ]; }; then
    echo "PASS  $desc"; pass=$((pass+1))
  else
    echo "FAIL  $desc (rc=$rc)"; echo "$OUT" | sed 's/^/      /' | head -20; fail=$((fail+1))
  fi
}
assert_out() {
  local needle=$1 desc=$2
  if printf '%s' "$OUT" | grep -q -- "$needle"; then
    echo "PASS    $desc"; pass=$((pass+1))
  else
    echo "FAIL    $desc (missing '$needle')"; echo "$OUT" | sed 's/^/      /' | head -20; fail=$((fail+1))
  fi
}

GE() { env LD_PRELOAD="$GUARD" LEXCIPHER_TEST_POLICY_PATH="$WORK/enforce.bin" OPENSSL_CONF="$ROOT/tests/integration/openssl.cnf" "$@"; }
GA() { env LD_PRELOAD="$GUARD" LEXCIPHER_TEST_POLICY_PATH="$WORK/audit.bin"   OPENSSL_CONF="$ROOT/tests/integration/openssl.cnf" "$@"; }
ECP() { env LEXCIPHER_TEST_POLICY_PATH="$WORK/ec-digests.bin" OPENSSL_CONF="$ROOT/tests/integration/openssl.cnf" "$@"; }

PORT=${LEXCIPHER_X509_PORT:-44332}
HEX=$(printf '%04X' "$PORT")
run_tls() { # run_tls <want> <desc> <runner> <server args> <client cmd...>
  local want=$1 desc=$2; shift 2
  local sargs=$1; shift
  OPENSSL_CONF=/dev/null openssl s_server -accept "$PORT" -naccept 1 $sargs -quiet >"$WORK/srv.log" 2>&1 &
  local s=$!
  for _ in $(seq 50); do grep -q ":$HEX 00000000:0000 0A" /proc/net/tcp /proc/net/tcp6 2>/dev/null && break; sleep 0.1; done
  expect "$want" "$desc" "$@"
  kill "$s" 2>/dev/null; wait "$s" 2>/dev/null || true
}

echo "== x509.chain_signature & ec.verify.digests, $(openssl version) =="

# ---- 1. openssl verify (enforce)
expect fail "verify RSA SHA-256 chain refused (enforce)" \
  GE openssl verify -CAfile "$WORK/rsa_ca.crt" "$WORK/rsa_sha256.crt"
assert_out "CA signature digest algorithm too weak" "reported X509_V_ERR_CA_MD_TOO_WEAK"
assert_out '"op":"x509"' "audit event op is x509"
assert_out '"decision":"enforce_deny"' "audit event decision is enforce_deny"

expect ok   "verify RSA SHA-384 chain allowed (SHA-256 self-signed root anchor excluded)" \
  GE openssl verify -CAfile "$WORK/rsa_ca.crt" "$WORK/rsa_sha384.crt"

expect fail "verify 3-tier RSA chain (SHA-256 intermediate, SHA-384 leaf) refused at depth 1" \
  GE openssl verify -CAfile "$WORK/rsa_ca.crt" -untrusted "$WORK/rsa_inter.crt" "$WORK/rsa_leaf3.crt"
assert_out "at 1 depth lookup: CA signature digest algorithm too weak" "reported violation at depth 1"

expect fail "verify ECDSA SHA-256 chain refused (enforce)" \
  GE openssl verify -CAfile "$WORK/ec_ca.crt" "$WORK/ec_sha256.crt"
assert_out "CA signature digest algorithm too weak" "ECDSA reported X509_V_ERR_CA_MD_TOO_WEAK"

expect ok   "verify ECDSA SHA-384 chain allowed (enforce)" \
  GE openssl verify -CAfile "$WORK/ec_ca.crt" "$WORK/ec_sha384.crt"

expect ok   "verify Ed25519 chain allowed (digestless signature algorithm exempt)" \
  GE openssl verify -CAfile "$WORK/ed_ca.crt" "$WORK/ed_leaf.crt"

expect ok   "SHA-256 outside X.509 still allowed (dgst + ECDSA verify)" \
  GE openssl dgst -sha256 -verify "$WORK/ec.pub" -signature "$WORK/ec.sig256" "$WORK/msg"

expect fail "X509_verify_cert fails closed when policy is missing" \
  env LD_PRELOAD="$GUARD" LEXCIPHER_TEST_POLICY_PATH=/nonexistent OPENSSL_CONF="$ROOT/tests/integration/openssl.cnf" \
  openssl verify -CAfile "$WORK/rsa_ca.crt" "$WORK/rsa_sha384.crt"

# ---- 2. openssl verify (audit)
expect ok   "verify RSA SHA-256 chain allowed under audit" \
  GA openssl verify -CAfile "$WORK/rsa_ca.crt" "$WORK/rsa_sha256.crt"
assert_out '"op":"x509","alg":"SHA2-256","decision":"audit_pass","rule":"x509.chain_signature"' "emitted audit_pass event for RSA SHA-256"

expect ok   "verify ECDSA SHA-256 chain allowed under audit" \
  GA openssl verify -CAfile "$WORK/ec_ca.crt" "$WORK/ec_sha256.crt"
assert_out '"op":"x509","alg":"SHA2-256","decision":"audit_pass","rule":"x509.chain_signature"' "emitted audit_pass event for ECDSA SHA-256"

# ---- 3. TLS (openssl s_client)
run_tls fail "TLS s_client: RSA SHA-256 chain refused (enforce)" \
  "-key $WORK/rsa_sha256.key -cert $WORK/rsa_sha256.crt -tls1_3" \
  sh -c "echo Q | timeout 10 env LD_PRELOAD='$GUARD' LEXCIPHER_TEST_POLICY_PATH='$WORK/enforce.bin' OPENSSL_CONF='$ROOT/tests/integration/openssl.cnf' openssl s_client -connect 127.0.0.1:$PORT -CAfile '$WORK/rsa_ca.crt' -verify_return_error -tls1_3"
assert_out "CA signature digest algorithm too weak" "s_client saw X509_V_ERR_CA_MD_TOO_WEAK"

run_tls ok   "TLS s_client: RSA SHA-384 chain allowed (enforce)" \
  "-key $WORK/rsa_sha384.key -cert $WORK/rsa_sha384.crt -tls1_3" \
  sh -c "echo Q | timeout 10 env LD_PRELOAD='$GUARD' LEXCIPHER_TEST_POLICY_PATH='$WORK/enforce.bin' OPENSSL_CONF='$ROOT/tests/integration/openssl.cnf' openssl s_client -connect 127.0.0.1:$PORT -CAfile '$WORK/rsa_ca.crt' -verify_return_error -tls1_3"

run_tls ok   "TLS s_client: SHA-256 handshake signature still works with SHA-384 chain" \
  "-key $WORK/rsa_sha384.key -cert $WORK/rsa_sha384.crt -tls1_3 -sigalgs rsa_pss_rsae_sha256" \
  sh -c "echo Q | timeout 10 env LD_PRELOAD='$GUARD' LEXCIPHER_TEST_POLICY_PATH='$WORK/enforce.bin' OPENSSL_CONF='$ROOT/tests/integration/openssl.cnf' openssl s_client -connect 127.0.0.1:$PORT -CAfile '$WORK/rsa_ca.crt' -verify_return_error -tls1_3 -sigalgs rsa_pss_rsae_sha256"

run_tls fail "TLS s_client: ECDSA SHA-256 chain refused (enforce)" \
  "-key $WORK/ec_sha256.key -cert $WORK/ec_sha256.crt -tls1_3" \
  sh -c "echo Q | timeout 10 env LD_PRELOAD='$GUARD' LEXCIPHER_TEST_POLICY_PATH='$WORK/enforce.bin' OPENSSL_CONF='$ROOT/tests/integration/openssl.cnf' openssl s_client -connect 127.0.0.1:$PORT -CAfile '$WORK/ec_ca.crt' -verify_return_error -tls1_3"

run_tls ok   "TLS s_client: ECDSA SHA-384 chain allowed (enforce)" \
  "-key $WORK/ec_sha384.key -cert $WORK/ec_sha384.crt -tls1_3" \
  sh -c "echo Q | timeout 10 env LD_PRELOAD='$GUARD' LEXCIPHER_TEST_POLICY_PATH='$WORK/enforce.bin' OPENSSL_CONF='$ROOT/tests/integration/openssl.cnf' openssl s_client -connect 127.0.0.1:$PORT -CAfile '$WORK/ec_ca.crt' -verify_return_error -tls1_3"

run_tls ok   "TLS s_client: RSA SHA-256 chain allowed + audited under audit" \
  "-key $WORK/rsa_sha256.key -cert $WORK/rsa_sha256.crt -tls1_3" \
  sh -c "echo Q | timeout 10 env LD_PRELOAD='$GUARD' LEXCIPHER_TEST_POLICY_PATH='$WORK/audit.bin' OPENSSL_CONF='$ROOT/tests/integration/openssl.cnf' openssl s_client -connect 127.0.0.1:$PORT -CAfile '$WORK/rsa_ca.crt' -verify_return_error -tls1_3"
assert_out '"op":"x509","alg":"SHA2-256","decision":"audit_pass"' "TLS audit emitted audit_pass"

# ---- 4. Real HTTPS client (curl when dynamically linked against the same OpenSSL major)
OSSL_SSL=$(ldd "$(command -v openssl)" | awk '/libssl\.so/ {print $1; exit}')
if command -v curl >/dev/null && ldd "$(command -v curl)" 2>/dev/null | grep -q "$OSSL_SSL"; then
  run_tls fail "curl HTTPS: RSA SHA-256 chain refused (enforce)" \
    "-key $WORK/rsa_sha256.key -cert $WORK/rsa_sha256.crt -tls1_3 -www" \
    GE curl -fsS --cacert "$WORK/rsa_ca.crt" --max-time 5 "https://127.0.0.1:$PORT/"
  assert_out "CA signature digest algorithm too weak" "curl reported X509_V_ERR_CA_MD_TOO_WEAK"

  run_tls ok   "curl HTTPS: RSA SHA-384 chain succeeds (enforce)" \
    "-key $WORK/rsa_sha384.key -cert $WORK/rsa_sha384.crt -tls1_3 -www" \
    GE curl -fsS --cacert "$WORK/rsa_ca.crt" --max-time 5 "https://127.0.0.1:$PORT/"

  run_tls ok   "curl HTTPS: RSA SHA-256 chain allowed + audited (audit)" \
    "-key $WORK/rsa_sha256.key -cert $WORK/rsa_sha256.crt -tls1_3 -www" \
    GA curl -fsS --cacert "$WORK/rsa_ca.crt" --max-time 5 "https://127.0.0.1:$PORT/"
  assert_out '"op":"x509","alg":"SHA2-256","decision":"audit_pass"' "curl audit emitted audit_pass"
else
  echo "SKIP  curl HTTPS checks (curl not linked against $OSSL_SSL)"
fi

# ---- 4b. Real Python ssl client (when _ssl links the same OpenSSL major)
PY=
for c in /usr/bin/python3 python3; do
  if command -v "$c" >/dev/null && "$c" -c 'import _ssl,sys; sys.exit(0 if getattr(_ssl,"__file__",None) else 1)' 2>/dev/null \
     && ldd "$("$c" -c 'import _ssl; print(_ssl.__file__)')" 2>/dev/null | grep -q "$OSSL_SSL"; then PY=$c; break; fi
done
if [ -n "$PY" ]; then
  py_tls='import ssl, socket, sys
ctx = ssl.create_default_context(cafile=sys.argv[1])
with socket.create_connection(("127.0.0.1", int(sys.argv[2])), timeout=5) as s:
    with ctx.wrap_socket(s, server_hostname="127.0.0.1") as ss:
        ss.getpeercert()'
  run_tls fail "python3 ssl: RSA SHA-256 chain refused (enforce)" \
    "-key $WORK/rsa_sha256.key -cert $WORK/rsa_sha256.crt -tls1_3" \
    GE "$PY" -c "$py_tls" "$WORK/rsa_ca.crt" "$PORT"
  assert_out "CA signature digest algorithm too weak" "python3 reported X509_V_ERR_CA_MD_TOO_WEAK"

  run_tls ok   "python3 ssl: RSA SHA-384 chain succeeds (enforce)" \
    "-key $WORK/rsa_sha384.key -cert $WORK/rsa_sha384.crt -tls1_3" \
    GE "$PY" -c "$py_tls" "$WORK/rsa_ca.crt" "$PORT"
else
  echo "SKIP  python3 ssl checks (_ssl not linked against $OSSL_SSL)"
fi

# ---- 4c. Direct C verify_cb test: hostile callback mutating ctx + returning 1, and NULL callback
if command -v cc >/dev/null; then
  cat > "$WORK/verify_cb_test.c" <<'CEOF'
#include <stdio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

static int cb_saw_zero = 0, cb_err = -1, cb_depth = -1;
static X509 *cb_cert = NULL;

static int hostile_cb(int ok, X509_STORE_CTX *ctx) {
    if (!ok) {
        cb_saw_zero++;
        cb_err = X509_STORE_CTX_get_error(ctx);
        cb_depth = X509_STORE_CTX_get_error_depth(ctx);
        cb_cert = X509_STORE_CTX_get_current_cert(ctx);
        /* Attempt to clear error, corrupt depth/cert, and override to allow. */
        X509_STORE_CTX_set_error(ctx, X509_V_OK);
        X509_STORE_CTX_set_error_depth(ctx, 99);
        X509_STORE_CTX_set_current_cert(ctx, NULL);
        return 1;
    }
    return 1;
}

static X509 *load_cert(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    X509 *c = PEM_read_X509(f, NULL, NULL, NULL);
    fclose(f);
    return c;
}

static int run_case(X509 *ca, X509 *inter, X509 *leaf, X509_STORE_CTX_verify_cb cb, int expect_cb) {
    cb_saw_zero = 0; cb_err = -1; cb_depth = -1; cb_cert = NULL;
    ERR_clear_error();

    X509_STORE *st = X509_STORE_new();
    X509_STORE_add_cert(st, ca);
    STACK_OF(X509) *untrusted = sk_X509_new_null();
    sk_X509_push(untrusted, inter);

    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    X509_STORE_CTX_init(ctx, st, leaf, untrusted);
    if (cb) X509_STORE_CTX_set_verify_cb(ctx, cb);

    int r = X509_verify_cert(ctx);
    int err = X509_STORE_CTX_get_error(ctx);
    int depth = X509_STORE_CTX_get_error_depth(ctx);
    X509 *cur = X509_STORE_CTX_get_current_cert(ctx);
    unsigned long qerr = ERR_peek_error();

    int ok = 1;
    if (r != 0) { fprintf(stderr, "expected X509_verify_cert()==0, got %d\n", r); ok = 0; }
    if (err != X509_V_ERR_CA_MD_TOO_WEAK) { fprintf(stderr, "expected restored err=68, got %d\n", err); ok = 0; }
    if (depth != 1) { fprintf(stderr, "expected restored depth=1, got %d\n", depth); ok = 0; }
    if (!cur || X509_cmp(cur, inter) != 0) { fprintf(stderr, "expected restored current_cert==inter\n"); ok = 0; }
    if (qerr != 0) { fprintf(stderr, "expected clean ERR queue, got %lu\n", qerr); ok = 0; }
    if (expect_cb) {
        if (cb_saw_zero != 1 || cb_err != X509_V_ERR_CA_MD_TOO_WEAK || cb_depth != 1 || !cb_cert || X509_cmp(cb_cert, inter) != 0) {
            fprintf(stderr, "hostile_cb saw count=%d err=%d depth=%d\n", cb_saw_zero, cb_err, cb_depth);
            ok = 0;
        }
    }

    X509_STORE_CTX_free(ctx);
    sk_X509_free(untrusted);
    X509_STORE_free(st);
    return ok;
}

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    X509 *ca = load_cert(argv[1]), *inter = load_cert(argv[2]), *leaf = load_cert(argv[3]);
    if (!ca || !inter || !leaf) return 2;
    int ok = run_case(ca, inter, leaf, hostile_cb, 1)
          && run_case(ca, inter, leaf, NULL, 0);
    X509_free(ca); X509_free(inter); X509_free(leaf);
    return ok ? 0 : 1;
}
CEOF
  if cc -O1 -Wall -Werror -o "$WORK/verify_cb_test" "$WORK/verify_cb_test.c" -lcrypto; then
    expect ok "C verify_cb: hostile callback cannot bypass enforce, all 3 ctx fields restored, ERR queue clean, default cb safe" \
      GE "$WORK/verify_cb_test" "$WORK/rsa_ca.crt" "$WORK/rsa_inter.crt" "$WORK/rsa_leaf3.crt"
  else
    echo "FAIL  compile verify_cb_test.c"; fail=$((fail+1))
  fi
else
  echo "SKIP  C verify_cb test (no cc)"
fi

# ---- 5. ec.sign.digests & ec.verify.digests (lexcipher-provider only, no guard)
expect fail "ec.sign.digests: ECDSA SHA-256 sign denied" \
  ECP openssl dgst -sha256 -sign "$WORK/ec_sha256.key" -out "$WORK/out.sig" "$WORK/msg"
expect ok   "ec.sign.digests: ECDSA SHA-384 sign allowed" \
  ECP openssl dgst -sha384 -sign "$WORK/ec_sha256.key" -out "$WORK/out.sig" "$WORK/msg"
expect fail "ec.verify.digests: ECDSA SHA-256 dgst verify denied" \
  ECP openssl dgst -sha256 -verify "$WORK/ec.pub" -signature "$WORK/ec.sig256" "$WORK/msg"
expect ok   "ec.verify.digests: ECDSA SHA-384 dgst verify allowed" \
  ECP openssl dgst -sha384 -verify "$WORK/ec.pub" -signature "$WORK/ec.sig384" "$WORK/msg"
expect fail "ec.verify.digests: composite ECDSA-SHA2-256 cert verify denied (provider only)" \
  ECP openssl verify -CAfile "$WORK/ec_ca.crt" "$WORK/ec_sha256.crt"
expect ok   "ec.verify.digests: composite ECDSA-SHA2-384 cert verify allowed (provider only)" \
  ECP openssl verify -CAfile "$WORK/ec_ca.crt" "$WORK/ec_sha384.crt"

echo "== $pass passed, $fail failed =="
[ $fail -eq 0 ]
