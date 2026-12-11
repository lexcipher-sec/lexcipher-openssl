#!/usr/bin/env bash
# `lexcipherctl guard apply --root DIR`: plan, dry run, state, idempotency, drift and an
# exact rollback over a staged root. No systemd or fapolicyd needed (commands are skipped
# when --root is not /), so it runs in any container.
#   tests/integration/guard-apply-root.sh
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipherctl || exit 1
CTL="$TARGET/debug/lexcipherctl"
R="$WORK/root"
pass=0; fail=0
ok()  { echo "PASS  $1"; pass=$((pass+1)); }
bad() { echo "FAIL  $1"; fail=$((fail+1)); }
expect() { # expect <ok|fail> <description> <command...>
  local want=$1 desc=$2; shift 2
  local out; out=$("$@" 2>&1); local rc=$?
  if { [ "$want" = ok ] && [ $rc -eq 0 ]; } || { [ "$want" = fail ] && [ $rc -ne 0 ]; }; then
    ok "$desc"
  else
    bad "$desc (rc=$rc)"; echo "$out" | sed 's/^/      /' | head -40
  fi
}
snap() { (cd "$R" && find . -type f -print0 | sort -z | xargs -0 sha256sum); }

mkdir -p "$R/etc/fapolicyd/rules.d" "$R/usr/sbin" "$R/usr/lib/lexcipher" "$R/etc/lexcipher" \
  "$R/opt/app/bin" "$R/etc/systemd/system"
: > "$R/usr/sbin/fapolicyd"
echo 'allow perm=any all : all' > "$R/etc/fapolicyd/rules.d/90-site.rules"
cp "$TARGET/debug/lexcipherctl" "$R/usr/lib/lexcipher/liblexcipher_guard.so" # any file: only its path is used
printf 'not a real policy\n' > "$R/etc/lexcipher/policy.bin"
echo 'int main(void) { return 0; }' > "$WORK/t.c"
cc -o "$R/opt/app/bin/legacy-tool" "$WORK/t.c" || exit 1
cp "$R/opt/app/bin/legacy-tool" "$R/opt/app/bin/old-daemon"
printf '#!/bin/sh\nexit 0\n' > "$R/opt/app/bin/wrapper.sh"
cat > "$WORK/plan.json" <<'EOF'
{"version":1,"generated_at":"test","root":"/","policy":null,"findings":[
 {"path":"/opt/app/bin/old-daemon","kind":"legacy_import","symbols":["MD5_Init"],"algorithms":["MD5"],
  "decision":"deny","owner":"none","unit":"old-daemon.service","action":"guard"},
 {"path":"/opt/app/bin/legacy-tool","kind":"legacy_import","symbols":["DES_ecb_encrypt"],"algorithms":["DES"],
  "decision":"deny","owner":"none","unit":null,"action":"block"},
 {"path":"/usr/bin/tool","kind":"static_crypto","symbols":[],"algorithms":[],
  "decision":"allow","owner":"rpm","unit":null,"action":"audit"}
]}
EOF
snap > "$WORK/before"

out=$("$CTL" guard plan "$WORK/plan.json" --set /opt/app/bin/legacy-tool=relink 2>&1); echo "$out" | sed 's/^/      /'
grep -q 'relink' <<<"$out" && ! grep -q '35-lexcipher.rules' <<<"$out" \
  && ok "--set turns block into relink" || bad "--set override"
expect ok   "dry run"                     "$CTL" guard apply "$WORK/plan.json" --root "$R" --dry-run
snap > "$WORK/dry"
expect ok   "dry run wrote nothing"       cmp "$WORK/before" "$WORK/dry"
expect ok   "apply"                       "$CTL" guard apply "$WORK/plan.json" --root "$R"
expect ok   "rules file"                  grep -qx 'deny_audit perm=any all : path=/opt/app/bin/legacy-tool' "$R/etc/fapolicyd/rules.d/35-lexcipher.rules"
expect ok   "drop-in"                     grep -qx 'Environment=LD_PRELOAD=/usr/lib/lexcipher/liblexcipher_guard.so' "$R/etc/systemd/system/old-daemon.service.d/50-lexcipher-guard.conf"
expect ok   "state file"                  python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); assert len(s["written"])==2 and all(len(w["sha256"])==64 for w in s["written"]), s' "$R/var/lib/lexcipher/guard/state.json"
expect ok   "status: no drift"            "$CTL" guard status --root "$R"
expect ok   "apply again: nothing to do"  sh -c '"$1" guard apply "$2" --root "$3" | grep -q "nothing to do"' _ "$CTL" "$WORK/plan.json" "$R"
rm "$R/etc/fapolicyd/rules.d/35-lexcipher.rules"
expect fail "status: a removed file is drift" "$CTL" guard status --root "$R"
expect ok   "rollback"                    "$CTL" guard rollback --root "$R"
snap > "$WORK/after"
if cmp -s "$WORK/before" "$WORK/after"; then ok "rollback: byte-identical"
else bad "rollback: files differ"; diff "$WORK/before" "$WORK/after" | sed 's/^/      /'; fi
expect ok   "no state left"               test ! -e "$R/var/lib/lexcipher/guard/state.json"
sed 's|"path":"/opt/app/bin/legacy-tool"|"path":"/opt/app/bin/wrapper.sh"|; s/"action":"block"/"action":"relink"/' "$WORK/plan.json" > "$WORK/script.json"
expect fail "relink of a script is refused"  "$CTL" guard apply "$WORK/script.json" --root "$R"
snap > "$WORK/after-script"
expect ok   "refused relink wrote nothing"   cmp "$WORK/before" "$WORK/after-script"
if command -v patchelf >/dev/null; then
  sed 's/"action":"block"/"action":"relink"/' "$WORK/plan.json" > "$WORK/relink.json"
  expect ok   "relink apply"              "$CTL" guard apply "$WORK/relink.json" --root "$R"
  expect ok   "relink: DT_NEEDED added"   sh -c 'readelf -d "$1" | grep -q liblexcipher_guard' _ "$R/opt/app/bin/legacy-tool"
  expect ok   "relink: status clean"      "$CTL" guard status --root "$R"
  cp "$R/var/lib/lexcipher/guard/backup/"* "$WORK/orig"
  cp "$WORK/orig" "$R/opt/app/bin/legacy-tool"
  expect fail "relink: a replaced binary is drift" "$CTL" guard status --root "$R"
  expect ok   "relink rollback"           "$CTL" guard rollback --root "$R"
  snap > "$WORK/after2"
  expect ok   "relink rollback: byte-identical" cmp "$WORK/before" "$WORK/after2"
else
  bad "patchelf not installed"
fi
echo "== $pass passed, $fail failed =="
[ "$fail" -eq 0 ]
