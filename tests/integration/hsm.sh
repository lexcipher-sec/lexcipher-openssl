#!/usr/bin/env bash
# Token keys policed by lexcipher (`hsm = hsm:pkcs11`, provider `lexcipher-pkcs11`).
#   tests/integration/hsm.sh <softhsm|kryoptic|nss> [keys|tls|system|all]
# Needs pkcs11-provider (OpenSSL >= 3.2) and the token: softhsm + opensc, kryoptic + opensc,
# or nss-softokn + nss-tools. Token keys are created through raw pkcs11 without lexcipher;
# every check after that runs with lexcipher + lexcipher-pkcs11 + guard and no raw pkcs11.
#   keys    sign / verify / decrypt / derive / keygen on token keys against the policy
#   tls     TLS 1.3 / 1.2 servers and mTLS clients whose keys live on the token
#   system  generated config, bad PIN / module, guard, policy signing with a token key
set -u
TOKEN=${1:?usage: hsm.sh <softhsm|kryoptic|nss> [keys|tls|system|all]}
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
  P11MOD=$(first /usr/lib64/libsoftokn3.so /usr/lib/x86_64-linux-gnu/libsoftokn3.so)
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
pkcs11-module-block-operations = digest
activate = 1
CNF
U="pkcs11:token=$TOK;object="
mk() { # mk <label> <genpkey args…>: key pair created on the token by raw pkcs11
  local l=$1; shift
  OPENSSL_CONF="$WORK/raw.cnf" openssl genpkey -propquery provider=pkcs11 "$@" \
    -pkeyopt "pkcs11_uri:${U}$l" -out /dev/null >/dev/null 2>&1
  OPENSSL_CONF="$WORK/raw.cnf" openssl pkey -pubin -in "${U}$l;type=public" -out "$WORK/$l.pub" 2>/dev/null \
    || { echo "FAIL  cannot create token key $l"; exit 1; }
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
          ${INITARGS:+--pkcs11-init-args "$INITARGS"} --pkcs11-pin-file "$2" 2>/dev/null; }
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
  G() { env LD_PRELOAD="$GUARD" LEXCIPHER_TEST_GUARD_CONF="$WORK/lex.cnf" OPENSSL_CONF=/dev/null "$@"; }
  ok   "guard: token key signs through lexcipher-pkcs11" G openssl dgst -sha384 -sign "${U}ec384;type=private" -out "$WORK/sig" "$WORK/msg"
  deny KeyTooSmall "guard: RSA-2048 token key still denied" G openssl dgst -sha256 -sign "${U}rsa2048;type=private" -out "$WORK/sig" "$WORK/msg"
  run G openssl dgst -provider pkcs11 -sha256 -sign "${U}rsa2048;type=private" -out "$WORK/sig" "$WORK/msg"
  report "$([ $? != 0 ] && grep -q 'provider not allowed by lexcipher-guard' "$WORK/out" && echo 1)" "guard: -provider pkcs11 refused"
  run G openssl dgst -provider /usr/lib64/ossl-modules/pkcs11.so -sha256 "$WORK/msg"
  report "$([ $? != 0 ] && grep -q 'provider not allowed by lexcipher-guard' "$WORK/out" && echo 1)" "guard: pkcs11 by module path refused"
  # Raw pkcs11 alone (raw.cnf also activates `default`, which the guard would name first).
  grep -v '^default = d$' "$WORK/raw.cnf" > "$WORK/rawonly.cnf"
  env LD_PRELOAD="$GUARD" LEXCIPHER_TEST_GUARD_CONF="$WORK/lex.cnf" "$WORK/guard" conf "$WORK/rawonly.cnf" >"$WORK/out" 2>&1; local rc=$?
  report "$([ $rc = 134 ] && grep -q "activated 'PKCS#11 Provider'" "$WORK/out" && echo 1)" "guard: a config that activates raw pkcs11 stops the process"

  # Policy signing with a token key (lexcipherctl → openssl CLI with LEXCIPHERCTL_OPENSSL_CONF).
  ok   "lexcipherctl build --sign-key pkcs11:… (token key)" env LEXCIPHERCTL_OPENSSL_CONF="$WORK/raw.cnf" "$CTL" build "$WORK/profile.yaml" --out "$WORK/hsm-policy.bin" --sign-key "${U}ec384;type=private"
  ok   "  … verifies with the token's public key"        "$CTL" verify "$WORK/hsm-policy.bin" --key "$WORK/ec384.pub"
  no   "  … and not with the TEST key"                   "$CTL" verify "$WORK/hsm-policy.bin" --key "$ROOT/tests/keys/TEST-ONLY-policy-signing.pem"
  ok   "lexcipherctl anchor of a token key"              sh -c "LEXCIPHERCTL_OPENSSL_CONF='$WORK/raw.cnf' '$CTL' anchor '${U}ec384;type=private' | grep -Eq '^04[0-9a-f]{192}$'"
  no   "token keys are not visible to signing without the opt-in" env -u LEXCIPHERCTL_OPENSSL_CONF "$CTL" anchor "${U}ec384;type=private"
}

echo "== lexcipher-pkcs11 on $TOKEN, $(openssl version) =="
case $SUITE in
  keys) suite_keys ;; tls) suite_tls ;; system) suite_system ;;
  all) suite_keys; suite_tls; suite_system ;;
  *) echo "unknown suite '$SUITE'"; exit 2 ;;
esac
echo "== hsm $TOKEN/$SUITE: $pass passed, $fail failed =="
[ $fail -eq 0 ] && [ $pass -gt 0 ]
