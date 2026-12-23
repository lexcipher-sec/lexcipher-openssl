#!/usr/bin/env bash
# Token keys policed by lexcipher (`hsm = hsm:pkcs11`, provider `lexcipher-pkcs11`).
#   tests/integration/hsm.sh <softhsm|kryoptic|nss> [keys|tls|system|edge|rules|platform|all]
# Needs pkcs11-provider (OpenSSL >= 3.2) and the token: softhsm + opensc, kryoptic + opensc,
# or nss-softokn + nss-tools. Token keys are created through raw pkcs11 without lexcipher;
# every check after that runs with lexcipher + lexcipher-pkcs11 + guard and no raw pkcs11.
#   keys    sign / verify / decrypt / derive / keygen on token keys against the policy
#   tls     TLS 1.3 / 1.2 servers and mTLS clients whose keys live on the token
#   system  generated config, bad PIN / module, guard, policy signing with a token key
#   rules   the other rules on token keys: ECDH curves, RSA decryption size, keygen curve /
#           exponent, EdDSA through the signatures table
#   platform (root, disposable container) `lexcipherctl apply --pkcs11` on the real EL
#           system next to the pkcs11-provider package, lexcipher-auditd, valgrind
#   edge    threads, fork, many / recycled library contexts, sticky token sessions, other
#           policies (fips backend, audit mode, table denies, default deny), odd inputs
set -u
TOKEN=${1:?usage: hsm.sh <softhsm|kryoptic|nss> [keys|tls|system|edge|rules|platform|all]}
SUITE=${2:-all}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$WORK"' EXIT
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
export LEXCIPHER_TRUST_ANCHORS="$ROOT/tests/keys/TEST-ONLY-anchors.hex"
cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipher-provider -p lexcipher-guard --features dev -p lexcipherctl || exit 1
CTL="$TARGET/debug/lexcipherctl"
MODULE="$TARGET/debug/liblexcipher_provider.so"
GUARD="$TARGET/debug/liblexcipher_guard.so"

first() { for f in "$@"; do [ -e "$f" ] && { echo "$f"; return; }; done; }
P11PROV=$(first /usr/lib64/ossl-modules/pkcs11.so /usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so)
[ -n "$P11PROV" ] || { echo "FAIL  pkcs11-provider not installed"; exit 1; }

# ---------------------------------------------------------------- token
PIN=1234 SOPIN=5678 INITARGS=
case $TOKEN in
softhsm)
  P11MOD=$(first /usr/lib64/pkcs11/libsofthsm2.so /usr/lib/softhsm/libsofthsm2.so)
  export SOFTHSM2_CONF="$WORK/softhsm2.conf"; mkdir "$WORK/tokens"
  echo "directories.tokendir = $WORK/tokens" > "$SOFTHSM2_CONF"
  softhsm2-util --init-token --free --label lexcipher --pin $PIN --so-pin $SOPIN >/dev/null || exit 1
  # Debian's SoftHSM crashes in C_Finalize when pkcs11-provider unloads it (seen with
  # raw pkcs11, no lexcipher): pkcs11-provider's documented quirk for that.
  [ -f /etc/debian_version ] && QUIRKS=no-deinit
  TOK=lexcipher ;;
kryoptic)
  P11MOD=$(first /usr/lib64/pkcs11/libkryoptic_pkcs11.so /usr/lib64/libkryoptic_pkcs11.so \
                 $(rpm -ql kryoptic 2>/dev/null | grep 'libkryoptic_pkcs11.so$'))
  export KRYOPTIC_CONF="$WORK/kryoptic.conf"
  printf '[[slots]]\nslot = 42\ndbtype = "sqlite"\ndbargs = "%s/token.sql"\n' "$WORK" > "$KRYOPTIC_CONF"
  OPENSSL_CONF=/dev/null pkcs11-tool --module "$P11MOD" --slot 42 --init-token --label lexcipher --so-pin $SOPIN >/dev/null || exit 1
  OPENSSL_CONF=/dev/null pkcs11-tool --module "$P11MOD" --slot 42 --init-pin --login --login-type so \
    --so-pin $SOPIN --pin $PIN >/dev/null || exit 1
  TOK=lexcipher ;;
nss)
  P11MOD=$(first /usr/lib64/libsoftokn3.so /usr/lib/x86_64-linux-gnu/nss/libsoftokn3.so /usr/lib/x86_64-linux-gnu/libsoftokn3.so)
  mkdir "$WORK/nssdb"; echo $PIN > "$WORK/nsspw"
  certutil -N -d "sql:$WORK/nssdb" -f "$WORK/nsspw" || exit 1
  INITARGS="configDir=$WORK/nssdb"
  TOK="NSS%20Certificate%20DB" ;;
*) echo "unknown token '$TOKEN'"; exit 2 ;;
esac
[ -n "${P11MOD:-}" ] || { echo "FAIL  PKCS#11 module for $TOKEN not installed"; exit 1; }
echo "token: $TOKEN ($P11MOD)"

# Raw pkcs11 next to `default`, no lexcipher: used only to create keys and as the control.
cat > "$WORK/raw.cnf" <<CNF
openssl_conf = init
[init]
providers = p
[p]
default = d
pkcs11 = k
[d]
activate = 1
[k]
module = $P11PROV
pkcs11-module-path = $P11MOD
${INITARGS:+pkcs11-module-init-args = $INITARGS}
pkcs11-module-token-pin = $PIN
${QUIRKS:+pkcs11-module-quirks = $QUIRKS}
pkcs11-module-block-operations = digest
activate = 1
CNF
U="pkcs11:token=$TOK;object="
mk() { # mk <label> <genpkey args…>: key pair created on the token by raw pkcs11
  local l=$1; shift
  OPENSSL_CONF="$WORK/raw.cnf" openssl genpkey -propquery provider=pkcs11 "$@" \
    -pkeyopt "pkcs11_uri:${U}$l" -out /dev/null >/dev/null 2>&1
  OPENSSL_CONF="$WORK/raw.cnf" openssl pkey -pubin -in "${U}$l;type=public" -out "$WORK/$l.pub" 2>/dev/null \
    || { echo "FAIL  cannot create token key $l"; OPENSSL_CONF="$WORK/raw.cnf" openssl genpkey -propquery provider=pkcs11 "$@" \
           -pkeyopt "pkcs11_uri:${U}$l" -out /dev/null 2>&1 | sed 's/^/      /' | head -6; exit 1; }
}
mk ec384   -algorithm EC  -pkeyopt ec_paramgen_curve:P-384
mk ec256   -algorithm EC  -pkeyopt ec_paramgen_curve:P-256
mk ec521   -algorithm EC  -pkeyopt ec_paramgen_curve:P-521
mk rsa2048 -algorithm RSA -pkeyopt rsa_keygen_bits:2048
mk rsa3072 -algorithm RSA -pkeyopt rsa_keygen_bits:3072

# ---------------------------------------------------------------- policy + config
# dev profile + SHA2-224 denied + ec.sign limited to P-384/P-256 with SHA-384/SHA-256.
sed 's/deny: \[MD5, MD4, MD5-SHA1, MD2, MDC2\]/deny: [MD5, MD4, MD5-SHA1, MD2, MDC2, SHA2-224]/' "$ROOT/examples/dev.yaml" \
  | awk '/^audit:/ { print "  ec:"; print "    sign: { curves: [P-384, P-256], digests: [SHA2-384, SHA2-256], mode: enforce }"; print "" } { print }' \
  > "$WORK/profile.yaml"
grep -q 'MDC2, SHA2-224]' "$WORK/profile.yaml" && grep -q '^  ec:' "$WORK/profile.yaml" || { echo "cannot derive test profile"; exit 1; }
"$CTL" build "$WORK/profile.yaml" --out "$WORK/policy.bin" --sign-key "$ROOT/tests/keys/TEST-ONLY-policy-signing.pem" 2>/dev/null || exit 1
echo $PIN > "$WORK/pin"; chmod 600 "$WORK/pin"
gen() { "$CTL" gen openssl-cnf "$WORK/profile.yaml" --module "$MODULE" --pkcs11-module "$1" \
          ${INITARGS:+--pkcs11-init-args "$INITARGS"} ${QUIRKS:+--pkcs11-quirks "$QUIRKS"} --pkcs11-pin-file "$2" 2>/dev/null; }
gen "$P11MOD" "$WORK/pin" > "$WORK/lex.cnf" || exit 1
export OPENSSL_CONF="$WORK/lex.cnf" LEXCIPHER_TEST_POLICY_PATH="$WORK/policy.bin"

pass=0 fail=0
run() { "$@" >"$WORK/out" 2>&1; }
report() { # report <ok?> <desc>
  if [ "$1" = 1 ]; then echo "PASS  $2"; pass=$((pass+1))
  else echo "FAIL  $2"; grep -v '^lexcipher-audit: .*"decision":"\(loaded\|enforce_deny\)".*"tls-capability\|"op":"load"' "$WORK/out" | sed 's/^/      /' | head -6
    [ -s "$WORK/srv" ] && grep -v '^lexcipher-audit' "$WORK/srv" | sed 's/^/      server: /' | head -4; fail=$((fail+1)); fi
}
ok()   { local d=$1; shift; run "$@"; report "$([ $? = 0 ] && echo 1)" "$d"; }
no()   { local d=$1; shift; run "$@"; report "$([ $? != 0 ] && echo 1)" "$d"; }
deny() { # deny <Violation> <desc> cmd…: refused by lexcipher for that reason
  local v=$1 d=$2; shift 2; run "$@"; local rc=$?
  report "$([ $rc != 0 ] && grep -q "denied: $v" "$WORK/out" && echo 1)" "$d [$v]"
}
echo hello > "$WORK/msg"
SIGN() { openssl dgst "$@" -out "$WORK/sig" "$WORK/msg"; }
SWVERIFY() { OPENSSL_CONF=/dev/null openssl dgst "$@" -signature "$WORK/sig" "$WORK/msg"; }

suite_keys() {
  echo "-- keys"
  ok   "lexcipher-pkcs11 active"                         sh -c 'openssl list -providers | grep -q "lexcipher crypto policy provider (pkcs11 keys)"'
  no   "raw pkcs11 not active"                           sh -c 'openssl list -providers | grep -qx "  pkcs11"'
  no   "no digest served from the token"                 sh -c 'openssl list -digest-algorithms | grep -q "@ lexcipher-pkcs11"'
  no   "no RNG served from the token"                    sh -c 'openssl list -random-generators | grep -q "@ lexcipher-pkcs11"'
  ok   "signature algorithms offered by lexcipher-pkcs11" sh -c 'openssl list -signature-algorithms | grep -q "@ lexcipher-pkcs11"'
  ok   "EC P-384 + SHA-384 sign"                         SIGN -sha384 -sign "${U}ec384;type=private"
  ok   "  … verifies in plain OpenSSL"                   SWVERIFY -sha384 -verify "$WORK/ec384.pub"
  ok   "EC P-256 + SHA-256 sign"                         SIGN -sha256 -sign "${U}ec256;type=private"
  ok   "  … verifies in plain OpenSSL"                   SWVERIFY -sha256 -verify "$WORK/ec256.pub"
  deny DigestNotAllowed "EC P-384 + SHA-224 (token hashes inside the signature)" SIGN -sha224 -sign "${U}ec384;type=private"
  deny DigestNotAllowed "EC P-384 + SHA-512"             SIGN -sha512 -sign "${U}ec384;type=private"
  deny CurveNotAllowed  "EC P-521 token key"             SIGN -sha384 -sign "${U}ec521;type=private"
  deny KeyTooSmall      "RSA-2048 token key, PSS"        SIGN -sha256 -sign "${U}rsa2048;type=private" -sigopt rsa_padding_mode:pss
  deny KeyTooSmall      "RSA-2048 token key, PKCS#1"     SIGN -sha256 -sign "${U}rsa2048;type=private"
  ok   "RSA-3072 PSS sign"                               SIGN -sha256 -sign "${U}rsa3072;type=private" -sigopt rsa_padding_mode:pss
  ok   "  … verifies in plain OpenSSL"                   SWVERIFY -sha256 -verify "$WORK/rsa3072.pub" -sigopt rsa_padding_mode:pss
  deny PaddingNotAllowed "RSA-3072 PKCS#1 v1.5 sign"     SIGN -sha256 -sign "${U}rsa3072;type=private"
  ok   "pkeyutl sign (EC P-384, raw SHA-384 digest)"     sh -c "openssl dgst -sha384 -binary '$WORK/msg' > '$WORK/h' && openssl pkeyutl -sign -inkey '${U}ec384;type=private' -in '$WORK/h' -out '$WORK/s2'"
  # PKCS#1 v1.5: pkcs11-provider 1.0 rejects `rsa_padding_mode:oaep` from pkeyutl even
  # without lexcipher ("illegal or unsupported padding mode").
  ok   "RSA-3072 decrypt on the token"                   sh -c "echo secret | OPENSSL_CONF=/dev/null openssl pkeyutl -encrypt -pubin -inkey '$WORK/rsa3072.pub' -out '$WORK/ct' && openssl pkeyutl -decrypt -inkey '${U}rsa3072;type=private' -in '$WORK/ct' | grep -q secret"
  ok   "ECDH P-384 derive with the token key"            sh -c "OPENSSL_CONF=/dev/null openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out '$WORK/peer.pem' && OPENSSL_CONF=/dev/null openssl pkey -in '$WORK/peer.pem' -pubout -out '$WORK/peer.pub' && openssl pkeyutl -derive -inkey '${U}ec384;type=private' -peerkey '$WORK/peer.pub' -out '$WORK/z1' && OPENSSL_CONF=/dev/null openssl pkeyutl -derive -inkey '$WORK/peer.pem' -peerkey '$WORK/ec384.pub' -out '$WORK/z2' && cmp -s '$WORK/z1' '$WORK/z2'"
  deny KeyTooSmall "RSA-2048 keygen on the token"        openssl genpkey -propquery provider=lexcipher-pkcs11 -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -pkeyopt "pkcs11_uri:${U}new2048" -out /dev/null
  no   "  … and no key was created"                      openssl pkey -pubin -in "${U}new2048;type=public" -noout
  run openssl genpkey -propquery provider=lexcipher-pkcs11 -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt "pkcs11_uri:${U}new384" -out /dev/null
  ok   "EC P-384 keygen on the token"                    openssl pkey -pubin -in "${U}new384;type=public" -noout
  ok   "  … and the new key signs"                       SIGN -sha384 -sign "${U}new384;type=private"
  # Verify with the token's public key (through lexcipher-pkcs11).
  SIGN -sha384 -sign "${U}ec384;type=private" >/dev/null 2>&1
  ok   "verify with the token public key (P-384)"        openssl dgst -sha384 -verify "${U}ec384;type=public" -signature "$WORK/sig" "$WORK/msg"
  no   "  … tampered message fails"                      sh -c "echo bye > '$WORK/msg2' && openssl dgst -sha384 -verify '${U}ec384;type=public' -signature '$WORK/sig' '$WORK/msg2'"
  ok   "store lists the token keys"                      sh -c "openssl storeutl -keys '${U}ec384' | grep -q 'Pkey'"
  # pkeyutl paths (no digest object; the padding / size rules still apply).
  deny KeyTooSmall "pkeyutl sign with the RSA-2048 token key" sh -c "openssl dgst -sha256 -binary '$WORK/msg' > '$WORK/h256' && openssl pkeyutl -sign -inkey '${U}rsa2048;type=private' -pkeyopt rsa_padding_mode:pss -pkeyopt digest:SHA256 -in '$WORK/h256' -out '$WORK/p'"
  ok   "pkeyutl PSS sign with the RSA-3072 token key"    sh -c "openssl pkeyutl -sign -inkey '${U}rsa3072;type=private' -pkeyopt rsa_padding_mode:pss -pkeyopt digest:SHA256 -in '$WORK/h256' -out '$WORK/p'"
  deny PaddingNotAllowed "pkeyutl PKCS#1 sign with the RSA-3072 token key" sh -c "openssl pkeyutl -sign -inkey '${U}rsa3072;type=private' -pkeyopt digest:SHA256 -in '$WORK/h256' -out '$WORK/p'"
  # Certificates and CMS signed by token keys.
  ok   "CSR signed by the token key (SHA-384)"           openssl req -new -key "${U}ec384;type=private" -subj /CN=csr -sha384 -out "$WORK/x.csr"
  deny DigestNotAllowed "CSR with SHA-224"               openssl req -new -key "${U}ec384;type=private" -subj /CN=csr -sha224 -out "$WORK/x.csr"
  deny KeyTooSmall "self-signed cert with the RSA-2048 token key" openssl req -x509 -new -key "${U}rsa2048;type=private" -subj /CN=weak -days 1 -out "$WORK/w.crt"
  deny CurveNotAllowed "self-signed cert with the P-521 token key" openssl req -x509 -new -key "${U}ec521;type=private" -subj /CN=p521 -sha384 -days 1 -out "$WORK/w.crt"
  ok   "CMS signature with the token key"                sh -c "openssl req -x509 -new -key '${U}ec384;type=private' -subj /CN=cms -sha384 -days 1 -out '$WORK/cms.crt' && openssl cms -sign -signer '$WORK/cms.crt' -inkey '${U}ec384;type=private' -md sha384 -in '$WORK/msg' -out '$WORK/m.p7s' -outform DER -binary"
  ok   "  … verifies in plain OpenSSL"                   env OPENSSL_CONF=/dev/null openssl cms -verify -in "$WORK/m.p7s" -inform DER -content "$WORK/msg" -CAfile "$WORK/cms.crt" -binary -out /dev/null
  deny DigestNotAllowed "CMS signature with SHA-512"     openssl cms -sign -signer "$WORK/cms.crt" -inkey "${U}ec384;type=private" -md sha512 -in "$WORK/msg" -out "$WORK/m2.p7s" -outform DER -binary
  deny KeyTooSmall "RSA-2048 token key, SHA-384 PSS"     SIGN -sha384 -sign "${U}rsa2048;type=private" -sigopt rsa_padding_mode:pss
  ok   "RSA-3072 PSS + SHA-384"                          SIGN -sha384 -sign "${U}rsa3072;type=private" -sigopt rsa_padding_mode:pss
  ok   "repeated signing in one process stays allowed (10x)" sh -c "for i in 1 2 3 4 5 6 7 8 9 10; do openssl dgst -sha384 -sign '${U}ec384;type=private' -out '$WORK/r\$i' '$WORK/msg' || exit 1; done"
  ok   "software keys still work (SHA-256, EC P-384)"    sh -c "openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out '$WORK/sw.pem' && openssl dgst -sha384 -sign '$WORK/sw.pem' -out '$WORK/sw.sig' '$WORK/msg'"
  deny DigestNotAllowed "software key + SHA-224 (same rule as the token)" SIGN -sha224 -sign "$WORK/sw.pem"
  no   "denied digest still denied (SHA-224)"            openssl dgst -sha224 "$WORK/msg"
  run SIGN -sha256 -sign "${U}rsa2048;type=private"
  report "$(grep -q '"rule":"rsa.sign".*"prov":"lexcipher-pkcs11"' "$WORK/out" && echo 1)" "audit event marks token-key denials (prov=lexcipher-pkcs11)"
  run SIGN -sha224 -sign "$WORK/sw.pem"
  report "$(grep '"rule":"ec.sign"' "$WORK/out" | grep -qv '"prov"' && echo 1)" "  … and software-key events carry no prov"
}

PORT=$(( 40000 + RANDOM % 20000 ))
listen() { # listen <port>: wait until a server listens
  local hex; hex=$(printf '%04X' "$1")
  for _ in $(seq 100); do grep -q ":$hex 00000000:0000 0A" /proc/net/tcp /proc/net/tcp6 2>/dev/null && return; sleep 0.1; done
}
server() { # server <key> <cert> <extra s_server args…>: one connection, background
  local k=$1 c=$2; shift 2; PORT=$((PORT+1))
  openssl s_server -accept $PORT -naccept 1 -key "$k" -cert "$c" "$@" -quiet >"$WORK/srv" 2>&1 &
  SRV=$!
  listen $PORT
}
stop() { kill $SRV 2>/dev/null; wait $SRV 2>/dev/null; }
client() { echo Q | timeout 15 openssl s_client -connect 127.0.0.1:$PORT -CAfile "$WORK/ca.crt" -verify_return_error "$@" 2>&1; }
# shows <pattern> <s_client args…>: the handshake output contains the pattern
shows() { local pat=$1; shift; client "$@" > "$WORK/cli"; cat "$WORK/cli"; grep -q "$pat" "$WORK/cli"; }

suite_tls() {
  echo "-- tls"
  ok   "self-signed CA cert with the P-384 token key"   openssl req -x509 -new -key "${U}ec384;type=private" -subj /CN=hsm-ca -days 1 -sha384 \
         -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,digitalSignature -out "$WORK/ca.crt"
  ok   "RSA-3072 token key: server cert signed by the token CA" sh -c "openssl req -new -key '${U}rsa3072;type=private' -subj /CN=localhost -sigopt rsa_padding_mode:pss -out '$WORK/r.csr' && openssl x509 -req -in '$WORK/r.csr' -CA '$WORK/ca.crt' -CAkey '${U}ec384;type=private' -sha384 -days 1 -out '$WORK/rsa.crt'"
  server "${U}ec384;type=private" "$WORK/ca.crt" -tls1_3
  ok   "TLS 1.3, server key on the token (ECDSA P-384)" shows 'Cipher is TLS_AES' 
  stop
  server "${U}rsa3072;type=private" "$WORK/rsa.crt" -tls1_3
  ok   "TLS 1.3, server key on the token (RSA-3072 PSS)" shows 'Peer signature type: rsa_pss_rsae_sha' 
  stop
  server "${U}rsa3072;type=private" "$WORK/rsa.crt" -tls1_2
  ok   "TLS 1.2 ECDHE-RSA, server key on the token"     shows 'Cipher is ECDHE-RSA-AES256-GCM-SHA384' -tls1_2
  stop
  ok   "P-256 token key: client cert signed by the token CA" sh -c "openssl req -new -key '${U}ec256;type=private' -subj /CN=client -sha256 -out '$WORK/c.csr' && openssl x509 -req -in '$WORK/c.csr' -CA '$WORK/ca.crt' -CAkey '${U}ec384;type=private' -sha384 -days 1 -out '$WORK/cli.crt'"
  server "${U}ec384;type=private" "$WORK/ca.crt" -tls1_3 -Verify 1 -CAfile "$WORK/ca.crt"
  ok   "mTLS: client key on the token as well"           shows 'Cipher is TLS_' -key "${U}ec256;type=private" -cert "$WORK/cli.crt"
  stop
  OPENSSL_CONF="$WORK/raw.cnf" openssl req -x509 -new -key "${U}rsa2048;type=private" -subj /CN=weak -days 1 -out "$WORK/weak.crt" 2>/dev/null
  server "${U}rsa2048;type=private" "$WORK/weak.crt" -tls1_3
  no   "TLS 1.3 refused when the server's token key is RSA-2048" shows 'Peer signature type' -CAfile "$WORK/weak.crt"
  stop
}

suite_system() {
  echo "-- system"
  ok   "control: without lexcipher the RSA-2048 token key signs (raw pkcs11)" env OPENSSL_CONF="$WORK/raw.cnf" openssl dgst -sha256 -sign "${U}rsa2048;type=private" -out "$WORK/sig" "$WORK/msg"
  ok   "generated config carries the lexcipher-pkcs11 section"  grep -q '^hsm = hsm:pkcs11$' "$WORK/lex.cnf"
  no   "generated config never activates raw pkcs11"            grep -q '^pkcs11 = ' "$WORK/lex.cnf"
  ok   "el-dropin switches raw pkcs11 off"                       sh -c "'$CTL' gen el-dropin '$WORK/profile.yaml' --pkcs11 2>/dev/null | grep -A1 '^\[pkcs11_sect\]' | grep -q 'activate = 0'"
  ok   "exactly lexcipher, lexcipher-pkcs11 and the guard are active" sh -c "[ \$(openssl list -providers | grep -c 'status: active') = 3 ]"
  no   "unknown hsm kind refused"                        sh -c "sed 's/^hsm = hsm:pkcs11$/hsm = hsm:other/' '$WORK/lex.cnf' > '$WORK/badkind.cnf' && OPENSSL_CONF='$WORK/badkind.cnf' openssl list -providers | grep -q 'pkcs11 keys'"
  no   "unknown hsm kind: token key unreachable"         env OPENSSL_CONF="$WORK/badkind.cnf" openssl dgst -sha384 -sign "${U}ec384;type=private" -out "$WORK/sig" "$WORK/msg"
  ok   "gen --pkcs11 lists lexcipher-pkcs11 in provider_sect" sh -c "'$CTL' gen openssl-cnf '$WORK/profile.yaml' --pkcs11 2>/dev/null | grep -q '^lexcipher-pkcs11 = lexcipher_pkcs11_sect$'"
  echo 0000 > "$WORK/badpin"; gen "$P11MOD" "$WORK/badpin" > "$WORK/badpin.cnf"
  no   "wrong PIN: token key unusable"                   env OPENSSL_CONF="$WORK/badpin.cnf" openssl dgst -sha384 -sign "${U}ec384;type=private" -out "$WORK/sig" "$WORK/msg"
  ok   "wrong PIN: software crypto unaffected"           env OPENSSL_CONF="$WORK/badpin.cnf" openssl dgst -sha256 "$WORK/msg"
  gen /nonexistent/module.so "$WORK/pin" > "$WORK/badmod.cnf"
  no   "missing module: lexcipher-pkcs11 not active"     sh -c "OPENSSL_CONF='$WORK/badmod.cnf' openssl list -providers | grep -q 'pkcs11 keys'"
  no   "missing module: token key unreachable"           env OPENSSL_CONF="$WORK/badmod.cnf" openssl dgst -sha384 -sign "${U}ec384;type=private" -out "$WORK/sig" "$WORK/msg"
  ok   "missing module: software crypto unaffected"      env OPENSSL_CONF="$WORK/badmod.cnf" openssl dgst -sha256 "$WORK/msg"
  no   "missing module: denied digest still denied"      env OPENSSL_CONF="$WORK/badmod.cnf" openssl dgst -md5 "$WORK/msg"

  # Guard: pinned to the lexcipher config whatever the program asks for.
  cc -O1 -Wall -o "$WORK/guard" "$ROOT/tests/integration/guard.c" -lcrypto || { echo "FAIL  cannot build guard.c"; fail=$((fail+1)); return; }
  # timeout: a hang under the guard must fail this check, not the whole job.
  G() { timeout -k 5 120 env LD_PRELOAD="$GUARD" LEXCIPHER_TEST_GUARD_CONF="$WORK/lex.cnf" OPENSSL_CONF=/dev/null "$@"; }
  ok   "guard: token key signs through lexcipher-pkcs11" G openssl dgst -sha384 -sign "${U}ec384;type=private" -out "$WORK/sig" "$WORK/msg"
  deny KeyTooSmall "guard: RSA-2048 token key still denied" G openssl dgst -sha256 -sign "${U}rsa2048;type=private" -out "$WORK/sig" "$WORK/msg"
  run G openssl dgst -provider pkcs11 -sha256 -sign "${U}rsa2048;type=private" -out "$WORK/sig" "$WORK/msg"
  report "$([ $? != 0 ] && grep -q 'provider not allowed by lexcipher-guard' "$WORK/out" && echo 1)" "guard: -provider pkcs11 refused"
  run G openssl dgst -provider /usr/lib64/ossl-modules/pkcs11.so -sha256 "$WORK/msg"
  report "$([ $? != 0 ] && grep -q 'provider not allowed by lexcipher-guard' "$WORK/out" && echo 1)" "guard: pkcs11 by module path refused"
  # Raw pkcs11 alone (raw.cnf also activates `default`, which the guard would name first).
  grep -v '^default = d$' "$WORK/raw.cnf" > "$WORK/rawonly.cnf"
  timeout -k 5 120 env LD_PRELOAD="$GUARD" LEXCIPHER_TEST_GUARD_CONF="$WORK/lex.cnf" "$WORK/guard" conf "$WORK/rawonly.cnf" >"$WORK/out" 2>&1; local rc=$?
  report "$([ $rc = 134 ] && grep -q "activated 'PKCS#11 Provider'" "$WORK/out" && echo 1)" "guard: a config that activates raw pkcs11 stops the process"

  # Policy signing with a token key (lexcipherctl → openssl CLI with LEXCIPHERCTL_OPENSSL_CONF).
  ok   "lexcipherctl build --sign-key pkcs11:… (token key)" env LEXCIPHERCTL_OPENSSL_CONF="$WORK/raw.cnf" "$CTL" build "$WORK/profile.yaml" --out "$WORK/hsm-policy.bin" --sign-key "${U}ec384;type=private"
  ok   "  … verifies with the token's public key"        "$CTL" verify "$WORK/hsm-policy.bin" --key "$WORK/ec384.pub"
  no   "  … and not with the TEST key"                   "$CTL" verify "$WORK/hsm-policy.bin" --key "$ROOT/tests/keys/TEST-ONLY-policy-signing.pem"
  ok   "lexcipherctl anchor of a token key"              sh -c "LEXCIPHERCTL_OPENSSL_CONF='$WORK/raw.cnf' '$CTL' anchor '${U}ec384;type=private' | grep -Eq '^04[0-9a-f]{192}$'"
  no   "token keys are not visible to signing without the opt-in" env -u LEXCIPHERCTL_OPENSSL_CONF "$CTL" anchor "${U}ec384;type=private"
}

# policy <name> <filter>: profile.yaml | filter → $WORK/<name>.bin + <name>.cnf (generated)
policy() {
  local n=$1; shift
  "$@" < "$WORK/profile.yaml" > "$WORK/$n.yaml" || return 1
  "$CTL" build "$WORK/$n.yaml" --out "$WORK/$n.bin" --sign-key "$ROOT/tests/keys/TEST-ONLY-policy-signing.pem" >"$WORK/$n.log" 2>&1 \
    || { cat "$WORK/$n.log"; return 1; }
  "$CTL" gen openssl-cnf "$WORK/$n.yaml" --module "$MODULE" --pkcs11-module "$P11MOD" \
    ${INITARGS:+--pkcs11-init-args "$INITARGS"} ${QUIRKS:+--pkcs11-quirks "$QUIRKS"} --pkcs11-pin-file "$WORK/pin" ${GENX:-} > "$WORK/$n.cnf" 2>"$WORK/$n.gen"
}
with() { local n=$1; shift; env OPENSSL_CONF="$WORK/$n.cnf" LEXCIPHER_TEST_POLICY_PATH="$WORK/$n.bin" "$@"; }

suite_edge() {
  echo "-- edge"
  cc -O1 -Wall -Werror -o "$WORK/edge" "$ROOT/tests/integration/hsm_edge.c" -lcrypto -lpthread \
    || { echo "FAIL  cannot build hsm_edge.c"; fail=$((fail+1)); return; }
  local EC="${U}ec384;type=private" W="${U}rsa2048;type=private"
  # Concurrency and process / context lifecycle (hsm_edge.c).
  ok   "same key: allowed after denied stays allowed (no stuck token operation)" "$WORK/edge" sticky "$EC"
  ok   "8 threads x (allowed + 2 denied) signatures on token keys"              "$WORK/edge" threads "$EC" "$W" 8
  ok   "fork: parent and child sign, policy holds in both"                      "$WORK/edge" fork "$EC"
  ok   "40 x new libctx + config + sign + free"                                  "$WORK/edge" ctxloop "$WORK/lex.cnf" "$EC" "$W" 40
  ok   "40 x libctx cycles with the module unloaded in between"                  env OPENSSL_CONF=/dev/null "$WORK/edge" ctxloop "$WORK/lex.cnf" "$EC" "$W" 40
  ok   "12 libctxs at once: usable or failed closed, never a bypass"             "$WORK/edge" ctxmany "$WORK/lex.cnf" "$EC" "$W" 12
  # Rounds of 8 processes. A failure counts against lexcipher only if raw pkcs11 (no
  # lexcipher) never fails in the same conditions: some tokens (SoftHSM's file store) do
  # not always serve concurrent processes. One failure in 24 says little either way, so
  # a failing first pass is judged on 72 more processes per side (9 rounds each).
  # par <tag> <rounds> cmd…: prints how many processes failed; keeps the first error.
  par() { local tag=$1 rounds=$2 n=0 r i; shift 2; : > "$WORK/par-$tag.err"
          for r in $(seq "$rounds"); do
            local -a pid=()
            for i in 1 2 3 4 5 6 7 8; do "$@" -out "$WORK/par$r$i" "$WORK/msg" >/dev/null 2>"$WORK/par$r$i.err" & pid[i]=$!; done
            for i in 1 2 3 4 5 6 7 8; do wait "${pid[i]}" || { n=$((n+1))
              [ -s "$WORK/par-$tag.err" ] || cp "$WORK/par$r$i.err" "$WORK/par-$tag.err"; }; done
          done; echo $n; }
  local lexf rawf
  lexf=$(par lex 3 openssl dgst -sha384 -sign "$EC")
  if [ "$lexf" = 0 ]; then report 1 "24 processes in 3 parallel rounds sign through lexcipher-pkcs11"
  else
    lexf=$(par lex2 9 openssl dgst -sha384 -sign "$EC")
    rawf=$(par raw 9 env OPENSSL_CONF="$WORK/raw.cnf" openssl dgst -sha384 -sign "$EC")
    if [ "$lexf" = 0 ] || [ "$rawf" != 0 ]; then
      echo "SKIP  parallel processes: occasional token failures (lexcipher $lexf, raw pkcs11 $rawf of 72)"
      sed 's/^/      /' "$WORK/par-lex.err" "$WORK/par-raw.err" | grep -v '^      lexcipher-audit' | head -6
    else
      { echo "lexcipher: $lexf of 72 failed, raw pkcs11: 0"; cat "$WORK/par-lex2.err"; } > "$WORK/out"
      report "" "parallel processes: lexcipher fails where raw pkcs11 does not"
    fi
  fi
  # Denials are a security property: no concurrency excuse, none may ever succeed.
  local okd=0 i
  for i in 1 2 3 4 5 6 7 8; do openssl dgst -sha256 -sign "$W" -out "$WORK/d$i" "$WORK/msg" >/dev/null 2>&1 & done
  for i in $(jobs -p); do wait $i && okd=$((okd+1)); done
  report "$([ $okd = 0 ] && echo 1)" "8 parallel RSA-2048 token signatures: all denied ($okd succeeded)"
  rm -f "$WORK"/d[1-8]
  for i in 1 2 3 4; do openssl dgst -sha256 -sign "$W" -out "$WORK/d$i" "$WORK/msg" >/dev/null 2>&1 &
                       openssl dgst -sha384 -sign "$EC" -out "$WORK/a$i" "$WORK/msg" >/dev/null 2>&1 & done
  wait
  report "$(for i in 1 2 3 4; do [ -s "$WORK/d$i" ] && exit; done; echo 1)" "mixed parallel allowed/denied: no RSA-2048 signature written"
  # Inputs.
  ok   "URI without type= picks the private key"                                 SIGN -sha384 -sign "${U}ec384"
  : > "$WORK/empty"
  # pkcs11-provider 1.0 cannot sign an empty message with some tokens (final without
  # update): lexcipher must neither hide nor add a failure.
  env OPENSSL_CONF="$WORK/raw.cnf" openssl dgst -sha384 -sign "$EC" -out "$WORK/sig" "$WORK/empty" >/dev/null 2>&1; local raw=$?
  run openssl dgst -sha384 -sign "$EC" -out "$WORK/sig" "$WORK/empty"
  report "$([ $? = $raw ] && echo 1)" "empty message: same result as raw pkcs11 (rc $raw)"
  head -c 8388608 /dev/zero > "$WORK/big"
  ok   "8 MiB message (many updates)"                                            openssl dgst -sha384 -sign "$EC" -out "$WORK/sig" "$WORK/big"
  ok   "  … verifies in plain OpenSSL"                                           env OPENSSL_CONF=/dev/null openssl dgst -sha384 -verify "$WORK/ec384.pub" -signature "$WORK/sig" "$WORK/big"
  deny KeyTooSmall "8 MiB message with the RSA-2048 key"                         openssl dgst -sha256 -sign "$W" -out "$WORK/sig" "$WORK/big"
  run openssl pkey -in "$EC" -out "$WORK/priv.pem"
  report "$(! grep -q 'PRIVATE KEY' "$WORK/priv.pem" 2>/dev/null && echo 1)" "token private key is never written out as PEM"
  printf %s $PIN > "$WORK/pin-nonl"; gen "$P11MOD" "$WORK/pin-nonl" > "$WORK/nonl.cnf"
  ok   "PIN file without a trailing newline"                                     env OPENSSL_CONF="$WORK/nonl.cnf" openssl dgst -sha384 -sign "$EC" -out "$WORK/sig" "$WORK/msg"
  # Configuration shapes.
  awk '/^\[provider_sect\]/ { print; getline a; getline b; getline c; print c; print a; print b; next } { print }' "$WORK/lex.cnf" > "$WORK/order.cnf"
  ok   "lexcipher-pkcs11 listed before lexcipher"                                sh -c "grep -A1 '^\[provider_sect\]' '$WORK/order.cnf' | grep -q '^lexcipher-pkcs11'"
  ok   "  … token key still signs"                                               env OPENSSL_CONF="$WORK/order.cnf" openssl dgst -sha384 -sign "$EC" -out "$WORK/sig" "$WORK/msg"
  deny KeyTooSmall "  … RSA-2048 still denied"                                   env OPENSSL_CONF="$WORK/order.cnf" openssl dgst -sha256 -sign "$W" -out "$WORK/sig" "$WORK/msg"
  grep -v '^lexcipher = lexcipher_sect$' "$WORK/lex.cnf" > "$WORK/nomain.cnf"
  no   "lexcipher-pkcs11 without the main load: RSA-2048 never signs"            env OPENSSL_CONF="$WORK/nomain.cnf" openssl dgst -sha256 -sign "$W" -out "$WORK/sig" "$WORK/msg"
  no   "  … and no software digest appears from it"                              sh -c "OPENSSL_CONF='$WORK/nomain.cnf' openssl dgst -md5 '$WORK/msg'"
  # Other policies.
  policy audit sed 's/sign:   { min_bits: 3072, paddings: \[pss\], mode: enforce }/sign:   { min_bits: 3072, paddings: [pss], mode: audit }/' || fail=$((fail+1))
  run with audit openssl dgst -sha256 -sign "$W" -sigopt rsa_padding_mode:pss -out "$WORK/sig" "$WORK/msg"
  report "$([ $? = 0 ] && grep -q '"decision":"audit_pass","rule":"rsa.sign".*"prov":"lexcipher-pkcs11"' "$WORK/out" && echo 1)" "audit-mode rule: RSA-2048 token key signs and is logged with prov"
  policy noecdsa sed -e 's/^      deny: \[TEST-RAND\]$/      deny: [TEST-RAND]\n    signatures:\n      deny: [ECDSA]/' \
    -e 's/, ecdsa_secp384r1_sha384, ecdsa_secp256r1_sha256//' -e 's/ECDHE-ECDSA-AES256-GCM-SHA384, //' || fail=$((fail+1))
  no   "signatures table denies ECDSA: token EC key cannot sign"                 with noecdsa openssl dgst -sha384 -sign "$EC" -out "$WORK/sig" "$WORK/msg"
  ok   "  … RSA-3072 token key still signs"                                      with noecdsa openssl dgst -sha256 -sign "${U}rsa3072;type=private" -sigopt rsa_padding_mode:pss -out "$WORK/sig" "$WORK/msg"
  policy norsa sed 's/^      deny: \[TEST-RAND\]$/      deny: [TEST-RAND]\n    keymgmt:\n      deny: [RSA]/' || fail=$((fail+1))
  no   "keymgmt table denies RSA: token RSA key unusable"                        with norsa openssl dgst -sha256 -sign "${U}rsa3072;type=private" -sigopt rsa_padding_mode:pss -out "$WORK/sig" "$WORK/msg"
  ok   "  … token EC key unaffected"                                             with norsa openssl dgst -sha384 -sign "$EC" -out "$WORK/sig" "$WORK/msg"
  # Default deny (examples/strict.yaml): pkcs11's algorithm names must resolve in the registry.
  "$CTL" build "$ROOT/examples/strict.yaml" --out "$WORK/strict.bin" --sign-key "$ROOT/tests/keys/TEST-ONLY-policy-signing.pem" >/dev/null 2>&1 \
    && "$CTL" gen openssl-cnf "$ROOT/examples/strict.yaml" --module "$MODULE" --pkcs11-module "$P11MOD" \
         ${INITARGS:+--pkcs11-init-args "$INITARGS"} ${QUIRKS:+--pkcs11-quirks "$QUIRKS"} --pkcs11-pin-file "$WORK/pin" > "$WORK/strict.cnf" 2>/dev/null
  ok   "default deny (strict): token P-384 + SHA-384 signs"                      with strict openssl dgst -sha384 -sign "$EC" -out "$WORK/sig" "$WORK/msg"
  ok   "default deny (strict): token P-521 signs (allowed curve there)"          with strict openssl dgst -sha512 -sign "${U}ec521;type=private" -out "$WORK/sig" "$WORK/msg"
  deny KeyTooSmall "default deny (strict): RSA-2048 token key"                   with strict openssl dgst -sha256 -sign "$W" -out "$WORK/sig" "$WORK/msg"
  ok   "default deny (strict): token keys listed by the store"                   sh -c "OPENSSL_CONF='$WORK/strict.cnf' LEXCIPHER_TEST_POLICY_PATH='$WORK/strict.bin' openssl storeutl -keys '${U}ec384' | grep -q Pkey"
  run sh -c "echo s | OPENSSL_CONF=/dev/null openssl pkeyutl -encrypt -pubin -inkey '$WORK/rsa3072.pub' -out '$WORK/ct1'"
  deny PaddingNotAllowed "default deny (strict): PKCS#1 v1.5 decrypt on the token (oaep only)" with strict openssl pkeyutl -decrypt -inkey "${U}rsa3072;type=private" -in "$WORK/ct1"
  # FIPS backend (software side from fips.so; the token is unchanged).
  if [ -e "$(openssl version -m | sed 's/.*"\(.*\)"/\1/')/fips.so" ]; then
    policy fipsno sed 's/^backend: default /backend: fips    /' || fail=$((fail+1))
    ok   "fips backend without --pkcs11-assume-fips: gen warns"                  grep -q 'pkcs11-assume-fips' "$WORK/fipsno.gen"
    no   "  … and token keys are unreachable (fail closed)"                      with fipsno openssl dgst -sha256 -sign "$W" -out "$WORK/sig" "$WORK/msg"
    GENX=--pkcs11-assume-fips policy fips sed 's/^backend: default /backend: fips    /' || fail=$((fail+1))
    ok   "fips backend: generated config uses backend:fips for both loads"       sh -c "[ \$(grep -c '^backend = backend:fips$' '$WORK/fips.cnf') = 2 ]"
    ok   "  … and states assume-fips for the token"                              grep -q '^pkcs11-module-assume-fips = true$' "$WORK/fips.cnf"
    ok   "fips backend: token P-384 signs"                                       with fips openssl dgst -sha384 -sign "$EC" -out "$WORK/sig" "$WORK/msg"
    deny KeyTooSmall "fips backend: RSA-2048 token key"                          with fips openssl dgst -sha256 -sign "$W" -out "$WORK/sig" "$WORK/msg"
    ok   "fips backend: software SHA-256"                                        with fips openssl dgst -sha256 "$WORK/msg"
  else
    echo "SKIP  fips backend: fips.so not installed"
  fi
}

suite_rules() {
  echo "-- rules"
  # dev profile + ECDH and EC keygen limited to P-384, RSA decryption >= 3072 (PKCS#1 allowed:
  # pkcs11-provider 1.0 rejects OAEP from pkeyutl), EdDSA denied by the signatures table.
  policy rules awk '/^audit:/ {
      print "  ec:"
      print "    sign:    { curves: [P-384, P-256], digests: [SHA2-384, SHA2-256], mode: enforce }"
      print "    keyexch: { curves: [P-384], mode: enforce }"
      print "    keygen:  { curves: [P-384], mode: enforce }"
      print ""; skip = 0 }
    /^  ec:$/ { skip = 1; next } skip && /^    sign:/ { next }
    { sub(/, secp256r1\]/, "]") }
    /^    verify: \{ min_bits: 2048/ { print; print "    asym_cipher: { min_bits: 3072, paddings: [pkcs1, oaep], mode: enforce }"; next }
    { print }' || { fail=$((fail+1)); return; }
  grep -q 'keyexch: { curves: \[P-384\]' "$WORK/rules.yaml" && grep -q 'asym_cipher:' "$WORK/rules.yaml" \
    || { echo "FAIL  cannot derive the rules profile"; fail=$((fail+1)); return; }
  local R="env OPENSSL_CONF=$WORK/rules.cnf LEXCIPHER_TEST_POLICY_PATH=$WORK/rules.bin"
  OPENSSL_CONF=/dev/null openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$WORK/p384.pem" 2>/dev/null
  OPENSSL_CONF=/dev/null openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$WORK/p256.pem" 2>/dev/null
  OPENSSL_CONF=/dev/null openssl pkey -in "$WORK/p384.pem" -pubout -out "$WORK/p384.pub"
  OPENSSL_CONF=/dev/null openssl pkey -in "$WORK/p256.pem" -pubout -out "$WORK/p256.pub"
  ok   "ECDH P-384 with the token key"                    $R openssl pkeyutl -derive -inkey "${U}ec384;type=private" -peerkey "$WORK/p384.pub" -out "$WORK/z"
  deny CurveNotAllowed "ECDH P-256 with the token key"   $R openssl pkeyutl -derive -inkey "${U}ec256;type=private" -peerkey "$WORK/p256.pub" -out "$WORK/z"
  ok   "  … software P-384 ECDH still allowed"            $R openssl pkeyutl -derive -inkey "$WORK/p384.pem" -peerkey "$WORK/ec384.pub" -out "$WORK/z"
  deny CurveNotAllowed "  … software P-256 ECDH denied the same way" $R openssl pkeyutl -derive -inkey "$WORK/p256.pem" -peerkey "$WORK/ec256.pub" -out "$WORK/z"
  OPENSSL_CONF=/dev/null openssl pkeyutl -encrypt -pubin -inkey "$WORK/rsa3072.pub" -in "$WORK/msg" -out "$WORK/c3"
  OPENSSL_CONF=/dev/null openssl pkeyutl -encrypt -pubin -inkey "$WORK/rsa2048.pub" -in "$WORK/msg" -out "$WORK/c2"
  ok   "RSA-3072 token decryption"                        sh -c "$R openssl pkeyutl -decrypt -inkey '${U}rsa3072;type=private' -in '$WORK/c3' | grep -q hello"
  deny KeyTooSmall "RSA-2048 token decryption"           $R openssl pkeyutl -decrypt -inkey "${U}rsa2048;type=private" -in "$WORK/c2"
  ok   "public-key encryption with a token public key"    $R openssl pkeyutl -encrypt -pubin -inkey "${U}rsa3072;type=public" -in "$WORK/msg" -out "$WORK/c4"
  ok   "  … decrypts on the token"                        sh -c "$R openssl pkeyutl -decrypt -inkey '${U}rsa3072;type=private' -in '$WORK/c4' | grep -q hello"
  run $R openssl genpkey -propquery provider=lexcipher-pkcs11 -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt "pkcs11_uri:${U}kg256" -out /dev/null
  report "$(grep -q 'denied: CurveNotAllowed' "$WORK/out" && echo 1)" "EC P-256 keygen on the token [CurveNotAllowed]"
  no   "  … and no P-256 key was created"                 $R openssl pkey -pubin -in "${U}kg256;type=public" -noout
  run $R openssl genpkey -propquery provider=lexcipher-pkcs11 -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -pkeyopt rsa_keygen_pubexp:3 -pkeyopt "pkcs11_uri:${U}kge3" -out /dev/null
  report "$(grep -q 'denied: ExponentTooSmall' "$WORK/out" && echo 1)" "RSA-3072 keygen with e=3 on the token [ExponentTooSmall]"
  no   "  … and no e=3 key was created"                   $R openssl pkey -pubin -in "${U}kge3;type=public" -noout
  deny KeyTooLarge "RSA-32768 keygen on the token (max_bits 16384)" $R openssl genpkey -propquery provider=lexcipher-pkcs11 -algorithm RSA -pkeyopt rsa_keygen_bits:32768 -pkeyopt "pkcs11_uri:${U}kgbig" -out /dev/null
  # EdDSA: only where the token implements it.
  if OPENSSL_CONF="$WORK/raw.cnf" openssl genpkey -propquery provider=pkcs11 -algorithm ED25519 \
       -pkeyopt "pkcs11_uri:${U}ed" -out /dev/null >/dev/null 2>&1 \
     && OPENSSL_CONF="$WORK/raw.cnf" openssl pkey -pubin -in "${U}ed;type=public" -noout 2>/dev/null; then
    ok   "Ed25519 token key signs (dev profile)"          openssl pkeyutl -sign -rawin -inkey "${U}ed;type=private" -in "$WORK/msg" -out "$WORK/eds"
    policy noed sed -e 's/^      deny: \[TEST-RAND\]$/      deny: [TEST-RAND]\n    signatures:\n      deny: [ED25519]/' -e 's/, ed25519\]/]/' \
      || fail=$((fail+1))
    no   "signatures table denies ED25519: token key refused" with noed openssl pkeyutl -sign -rawin -inkey "${U}ed;type=private" -in "$WORK/msg" -out "$WORK/eds"
  else
    echo "SKIP  Ed25519: $TOKEN has no EdDSA"
  fi
}

suite_platform() {
  echo "-- platform"
  # lexcipher-auditd receives token-key events with prov (dev provider → test socket).
  # cargo embeds its own OpenSSL: under the config under test it gets no algorithms
  # (the provider is inert in a foreign core, #47), so build without it.
  OPENSSL_CONF=/dev/null cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipher-auditd || { fail=$((fail+1)); return; }
  "$TARGET/debug/lexcipher-auditd" run --socket "$WORK/audit.sock" --log "$WORK/audit.log" --metrics "$WORK/m.prom" >"$WORK/auditd.out" 2>&1 &
  local D=$!
  for _ in $(seq 50); do [ -S "$WORK/audit.sock" ] && break; sleep 0.1; done
  LEXCIPHER_TEST_AUDIT_SOCKET="$WORK/audit.sock" openssl dgst -sha256 -sign "${U}rsa2048;type=private" -out "$WORK/sig" "$WORK/msg" >/dev/null 2>&1
  LEXCIPHER_TEST_AUDIT_SOCKET="$WORK/audit.sock" openssl dgst -sha224 -sign "${U}ec384;type=private" -out "$WORK/sig" "$WORK/msg" >/dev/null 2>&1
  OPENSSL_CONF=/dev/null openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$WORK/soft2048.pem" 2>/dev/null
  LEXCIPHER_TEST_AUDIT_SOCKET="$WORK/audit.sock" openssl dgst -sha256 -sign "$WORK/soft2048.pem" -out "$WORK/sig" "$WORK/msg" >/dev/null 2>&1
  LEXCIPHER_TEST_AUDIT_SOCKET="$WORK/audit.sock" openssl dgst -sha384 -sign "${U}ec384;type=private" -out "$WORK/sig" "$WORK/msg" >/dev/null 2>&1
  sleep 1; kill $D; wait $D 2>/dev/null
  ok   "auditd: token-key denial arrives with prov=lexcipher-pkcs11" sh -c "grep '\"rule\":\"rsa.sign\"' '$WORK/auditd.out' | grep -q '\"prov\":\"lexcipher-pkcs11\"'"
  ok   "auditd: second token-key denial (ec.sign) arrives too"       sh -c "grep '\"rule\":\"ec.sign\"' '$WORK/auditd.out' | grep -q '\"prov\":\"lexcipher-pkcs11\"'"
  ok   "auditd: software-key denial of the same rule carries no prov" sh -c "grep '\"rule\":\"rsa.sign\"' '$WORK/auditd.out' | grep -vq '\"prov\"'"
  ok   "auditd: an allowed token-key signature adds no event (one ec.sign: the SHA-224 denial)" sh -c "[ \$(grep -c '\"rule\":\"ec.sign\"' '$WORK/auditd.out') = 1 ]"
  ok   "auditd: every event is one valid JSON object per line"        sh -c "grep '\"decision\"' '$WORK/auditd.out' | python3 -c 'import sys,json; assert len([json.loads(l) for l in sys.stdin]) >= 5'"
  ok   "auditd: both loads report loaded"                            sh -c "[ \$(grep -c '\"decision\":\"loaded\"' '$WORK/auditd.out') -ge 2 ]"
  ok   "auditd: hash chain verifies"                                 "$TARGET/debug/lexcipher-auditd" verify "$WORK/audit.log"

  # valgrind over the token paths.
  echo 0000 > "$WORK/badpin"; gen "$P11MOD" "$WORK/badpin" > "$WORK/badpin.cnf"
  gen /nonexistent/module.so "$WORK/pin" > "$WORK/badmod.cnf"
  if command -v valgrind >/dev/null; then
    vg() {
      local d=$1; shift
      valgrind -q --error-exitcode=99 --leak-check=full --errors-for-leak-kinds=definite \
        --show-leak-kinds=definite --log-file="$WORK/vg.log" "$@" >/dev/null 2>&1
      if [ $? = 99 ]; then echo "FAIL  memcheck: $d"; grep -E "Invalid|uninitialised|definitely lost|by 0x" "$WORK/vg.log" | head -10 | sed 's/^/      /'; fail=$((fail+1))
      else echo "PASS  memcheck: $d"; pass=$((pass+1)); fi
    }
    vg "token sign (allowed)"        openssl dgst -sha384 -sign "${U}ec384;type=private" -out "$WORK/sig" "$WORK/msg"
    vg "token sign (denied)"         openssl dgst -sha256 -sign "${U}rsa2048;type=private" -out "$WORK/sig" "$WORK/msg"
    vg "token keygen (denied)"       openssl genpkey -propquery provider=lexcipher-pkcs11 -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -pkeyopt "pkcs11_uri:${U}vg" -out /dev/null
    vg "wrong PIN"                   env OPENSSL_CONF="$WORK/badpin.cnf" openssl dgst -sha384 -sign "${U}ec384;type=private" -out "$WORK/sig" "$WORK/msg"
    vg "missing module"              env OPENSSL_CONF="$WORK/badmod.cnf" openssl dgst -sha256 "$WORK/msg"
    cc -O1 -o "$WORK/edge" "$ROOT/tests/integration/hsm_edge.c" -lcrypto -lpthread
    vg "libctx recycle x3"           "$WORK/edge" ctxloop "$WORK/lex.cnf" "${U}ec384;type=private" "${U}rsa2048;type=private" 3
  else
    echo "SKIP  memcheck: valgrind not installed"
  fi

  # The real system (EL, root, disposable container): the pkcs11-provider package
  # activates raw pkcs11; apply --pkcs11 must switch it off and police the token.
  if [ ! -f /run/.containerenv ] && [ ! -f /.dockerenv ] || [ "$(id -u)" != 0 ] || [ ! -f /etc/pki/tls/openssl.d/pkcs11-provider.conf ]; then
    echo "SKIP  system apply: needs root in a disposable EL container with pkcs11-provider"; return
  fi
  local SYS="env -u OPENSSL_CONF -u LEXCIPHER_TEST_POLICY_PATH" PKG=/etc/pki/tls/openssl.d/pkcs11-provider.conf
  local DROP=/etc/pki/tls/openssl.d/zz-thirdparty-pkcs11.conf
  # Raw pkcs11 is found by the name it reports, whatever its section is called.
  rawon() { $SYS openssl list -providers 2>/dev/null | grep -q 'name: PKCS#11 Provider'; }
  at()    { $SYS "$CTL" status 2>&1 | grep -Eq "^epoch: +$1\$"; }
  put()   { $SYS "$CTL" apply "$WORK/$1.yaml" --policy "$WORK/$1.bin" \
              --pkcs11-module "$P11MOD" ${INITARGS:+--pkcs11-init-args "$INITARGS"} ${QUIRKS:+--pkcs11-quirks "$QUIRKS"} --pkcs11-pin-file /etc/lexcipher/token.pin; }
  epoch() { sed "s/^epoch: 1\$/epoch: $1/" "$WORK/profile.yaml" > "$WORK/e$1.yaml"
            "$CTL" build "$WORK/e$1.yaml" --out "$WORK/e$1.bin" --sign-key "$ROOT/tests/keys/TEST-ONLY-policy-signing.pem" >/dev/null 2>&1; }
  t11()   { deny KeyTooSmall "$1" $SYS openssl dgst -sha256 -sign "${U}rsa2048;type=private" -out "$WORK/sig" "$WORK/msg"; }
  cp "$PKG" "$WORK/pkg.orig"
  ok   "before apply: the package activates raw pkcs11 (the bypass)" rawon
  OPENSSL_CONF=/dev/null CARGO_TARGET_DIR="$TARGET/release-like" cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipher-provider || { fail=$((fail+1)); return; }
  install -m 0755 "$TARGET/release-like/debug/liblexcipher_provider.so" /usr/lib64/ossl-modules/lexcipher.so
  install -d -m 0755 /etc/lexcipher; install -m 0600 "$WORK/pin" /etc/lexcipher/token.pin
  epoch 1; epoch 2; epoch 3
  put1()  { put e1 2>"$WORK/apply1.err"; }
  ok   "apply --pkcs11 on the real system"                put1
  # crypto-policies builds suites from parts: apply names what OpenSSL really offers
  # beyond or short of the profile's lists (#68).
  ok   "  … and reports the TLS suite drift crypto-policies causes" grep -q "TLS suites" "$WORK/apply1.err"
  no   "after: raw pkcs11 is no longer active"            rawon
  ok   "after: lexcipher-pkcs11 is active"                sh -c "$SYS openssl list -providers | grep -q 'pkcs11 keys'"
  ok   "after: the package file is taken over (activate = 0, no provider entry)" sh -c "grep -qx 'activate = 0' $PKG && ! grep -q '^pkcs11 = ' $PKG"
  ok   "  … its original is kept as .prev"                cmp "$WORK/pkg.orig" "$PKG.prev"
  ok   "after: system openssl signs with the P-384 token key" $SYS openssl dgst -sha384 -sign "${U}ec384;type=private" -out "$WORK/sig" "$WORK/msg"
  t11  "after: system openssl refuses the RSA-2048 token key"
  no   "after: openssl -provider pkcs11 does not bring the bypass back" $SYS openssl dgst -provider pkcs11 -sha256 -sign "${U}rsa2048;type=private" -out "$WORK/sig" "$WORK/msg"
  # Drift: a package reinstall or an admin puts the original file back. OpenSSL reads
  # openssl.d/ in directory order, so a drop-in alone loses half the time (#66); the
  # crypto-policies local.d file is read after it and keeps raw pkcs11 off in any order.
  ok   "apply wrote the crypto-policies local.d backstop" grep -qx 'activate = 0' /etc/crypto-policies/local.d/opensslcnf-lexcipher.config
  ok   "  … and the OpenSSL back-end carries it"         grep -q '^\[pkcs11_sect\]' /etc/crypto-policies/back-ends/opensslcnf.config
  cp "$WORK/pkg.orig" "$PKG"
  no   "drift: the reverted package file does not re-activate raw pkcs11" rawon
  # The worst case in any directory order: openssl.d's last word activates raw pkcs11
  # (the package file appended to the end of our drop-in). Only local.d turns it off.
  OD=$(dirname "$PKG"); CPL=/etc/crypto-policies/local.d/opensslcnf-lexcipher.config
  cp "$OD/lexcipher.conf" "$WORK/lx.keep"; cat "$WORK/pkg.orig" >> "$OD/lexcipher.conf"
  no   "  … not even when openssl.d ends with activate = 1 (local.d is read after it)" rawon
  mv "$CPL" "$WORK/cpl.keep"; update-crypto-policies >/dev/null 2>&1
  ok   "  … (without the local.d file it would be on)"      rawon
  mv "$WORK/cpl.keep" "$CPL"; update-crypto-policies >/dev/null 2>&1
  cp "$WORK/lx.keep" "$OD/lexcipher.conf"
  no   "  … and off again with it back"                     rawon
  ok   "apply epoch 2 takes the package file over again"  put e2
  no   "  … raw pkcs11 off"                               rawon
  # Rollback swaps every file with its .prev; the package's .prev is now the original.
  ok   "rollback to epoch 1"                              $SYS "$CTL" rollback
  ok   "  … status reports epoch 1"                       at 1
  no   "  … raw pkcs11 stays off (the package original is not put back)" rawon
  ok   "  … the original is still kept as .prev"          cmp "$WORK/pkg.orig" "$PKG.prev"
  t11  "  … RSA-2048 token key still denied"
  ok   "second rollback swaps back to epoch 2"            $SYS "$CTL" rollback
  ok   "  … status reports epoch 2"                       at 2
  no   "  … raw pkcs11 still off"                         rawon
  # A third-party drop-in activates raw pkcs11 under another section name.
  printf '[provider_sect]\nrawp11 = rawp11_sect\n[rawp11_sect]\nmodule = %s\npkcs11-module-path = %s\nactivate = 1\n' "$P11PROV" "$P11MOD" > "$DROP"
  ok   "third-party drop-in: raw pkcs11 active under another name" rawon
  run put e3
  report "$([ $? != 0 ] && grep -q 'raw pkcs11-provider is still active' "$WORK/out" && echo 1)" "apply epoch 3 fails its post-check because of it"
  ok   "  … and rolled back: still epoch 2"               at 2
  # The failed apply put the backups back: rollback returns to epoch 1, never to the
  # rejected epoch 3, and with the drop-in still there it reports the bypass.
  no   "rollback with the drop-in present reports the bypass" $SYS "$CTL" rollback
  ok   "  … it returned to epoch 1, not to the rejected epoch 3" at 1
  rm -f "$DROP"
  ok   "without the drop-in: apply epoch 3"               put e3
  ok   "  … status reports epoch 3"                       at 3
  no   "  … raw pkcs11 off"                               rawon
  t11  "  … RSA-2048 token key denied"
}

echo "== lexcipher-pkcs11 on $TOKEN, $(openssl version) =="
case $SUITE in
  keys) suite_keys ;; tls) suite_tls ;; system) suite_system ;; edge) suite_edge ;;
  rules) suite_rules ;; platform) suite_platform ;;
  all) suite_keys; suite_tls; suite_system; suite_edge; suite_rules; suite_platform ;;
  *) echo "unknown suite '$SUITE'"; exit 2 ;;
esac
echo "== hsm $TOKEN/$SUITE: $pass passed, $fail failed =="
[ $fail -eq 0 ] && [ $pass -gt 0 ]
