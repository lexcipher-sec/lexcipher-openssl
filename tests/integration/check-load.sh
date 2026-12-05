#!/usr/bin/env bash
# `lexcipherctl check-load`: verifies every loader refusal reason (missing, symlink,
# non-regular file, non-root owner, group/world writable mode, bad/wrong signature,
# unsigned) and a valid policy load.
#   tests/integration/check-load.sh
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
export LEXCIPHER_TRUST_ANCHORS="$ROOT/tests/keys/TEST-ONLY-anchors.hex"
cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipherctl || exit 1

CTL="$TARGET/debug/lexcipherctl"
KEY="$ROOT/tests/keys/TEST-ONLY-policy-signing.pem"
WRONG_KEY="$ROOT/tests/keys/TEST-ONLY-wrong-key.pem"

"$CTL" build "$ROOT/examples/dev.yaml" --out "$WORK/good.bin" --sign-key "$KEY" 2>/dev/null || exit 1
"$CTL" build "$ROOT/examples/dev.yaml" --out "$WORK/wrong.bin" --sign-key "$WRONG_KEY" 2>/dev/null || exit 1
"$CTL" build "$ROOT/examples/dev.yaml" --out "$WORK/unsigned.bin" --unsigned 2>/dev/null || exit 1
cp "$WORK/good.bin" "$WORK/tampered.bin"
printf '\xff' | dd of="$WORK/tampered.bin" bs=1 seek=200 conv=notrunc 2>/dev/null
ln -s "$WORK/good.bin" "$WORK/link.bin"

pass=0; fail=0
expect_msg() { # expect_msg <ok|fail> <needle> <description> <cmd...>
  local want=$1 needle=$2 desc=$3; shift 3
  local out; out=$("$@" 2>&1); local rc=$?
  if { [ "$want" = ok ] && [ $rc -eq 0 ]; } || { [ "$want" = fail ] && [ $rc -ne 0 ]; }; then
    if printf '%s' "$out" | grep -qF -- "$needle"; then
      echo "PASS  $desc"; pass=$((pass+1)); return
    fi
  fi
  echo "FAIL  $desc (rc=$rc, want $want with '$needle')"
  echo "$out" | sed 's/^/      /' | head -10
  fail=$((fail+1))
}

echo "== lexcipherctl check-load =="
expect_msg fail "cannot open" "missing file reports cannot open" \
  "$CTL" check-load "$WORK/nope.bin"
expect_msg fail "Too many levels of symbolic links" "symlink refused with ELOOP message" \
  "$CTL" check-load "$WORK/link.bin"
expect_msg fail "not a regular file" "directory refused as non-regular file" \
  "$CTL" check-load "$WORK"

if [ "$(id -u)" -eq 0 ]; then
  cp "$WORK/good.bin" "$WORK/nonroot.bin"
  chown 1001:1001 "$WORK/nonroot.bin" && chmod 0644 "$WORK/nonroot.bin"
  expect_msg fail "must be owned by root (uid 1001)" "non-root owner refused" \
    "$CTL" check-load "$WORK/nonroot.bin"

  cp "$WORK/good.bin" "$WORK/mode666.bin"
  chown 0:0 "$WORK/mode666.bin" && chmod 0666 "$WORK/mode666.bin"
  expect_msg fail "group/world writable (mode 666)" "mode 0666 refused" \
    "$CTL" check-load "$WORK/mode666.bin"

  cp "$WORK/good.bin" "$WORK/mode664.bin"
  chown 0:0 "$WORK/mode664.bin" && chmod 0664 "$WORK/mode664.bin"
  expect_msg fail "group/world writable (mode 664)" "mode 0664 refused" \
    "$CTL" check-load "$WORK/mode664.bin"

  for f in good.bin wrong.bin tampered.bin unsigned.bin; do
    chown 0:0 "$WORK/$f" && chmod 0644 "$WORK/$f"
  done
  expect_msg fail "signature verification failed" "wrong signing key refused" \
    "$CTL" check-load "$WORK/wrong.bin"
  expect_msg fail "signature verification failed" "tampered payload refused" \
    "$CTL" check-load "$WORK/tampered.bin"
  expect_msg fail "not accepted" "unsigned policy refused by default" \
    "$CTL" check-load "$WORK/unsigned.bin"
  expect_msg ok ": OK (profile example-dev," "valid root-owned signed policy accepted" \
    "$CTL" check-load "$WORK/good.bin"
  expect_msg ok ": OK (profile example-dev," "explicit --key override works" \
    "$CTL" check-load "$WORK/wrong.bin" --key "$WRONG_KEY"
else
  expect_msg fail "must be owned by root" "non-root owner refused" \
    "$CTL" check-load "$WORK/good.bin"
  echo "SKIP  root-owned mode/signature CLI checks (run as root in container CI; unit-tested in lexcipherctl)"
fi

echo "== check-load: $pass passed, $fail failed =="
[ $fail -eq 0 ]
