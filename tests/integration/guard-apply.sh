#!/usr/bin/env bash
# `lexcipherctl guard apply | status | rollback` on a real host (ADR 0039): systemd,
# fapolicyd and patchelf. Run as a user with passwordless sudo on a throwaway machine
# (CI: a GitHub-hosted ubuntu-24.04 runner). It changes /etc and restarts services.
#   tests/integration/guard-apply.sh
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
export LEXCIPHER_TRUST_ANCHORS="$ROOT/tests/keys/TEST-ONLY-anchors.hex"
# A production-like guard (no dev features): it reads /etc/lexcipher/policy.bin and trusts
# only the compiled-in anchors, here the TEST-ONLY ones.
cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipher-guard -p lexcipherctl || exit 1
CTL="$TARGET/debug/lexcipherctl"
LIB=/usr/lib/lexcipher/liblexcipher_guard.so
BIN=/opt/lexcipher-test/bin
pass=0; fail=0
ok()   { echo "PASS  $1"; pass=$((pass+1)); }
bad()  { echo "FAIL  $1"; fail=$((fail+1)); }
expect() { # expect <ok|fail> <description> <command...>
  local want=$1 desc=$2; shift 2
  local out; out=$("$@" 2>&1); local rc=$?
  if { [ "$want" = ok ] && [ $rc -eq 0 ]; } || { [ "$want" = fail ] && [ $rc -ne 0 ]; }; then
    ok "$desc"
  else
    bad "$desc (rc=$rc)"; echo "$out" | sed 's/^/      /' | head -40
  fi
}
# Runs the oneshot service once; succeeds when its MD5_Init call went through.
svc() { sudo systemctl reset-failed md5d.service 2>/dev/null; sudo systemctl start md5d.service; }

echo "== guard apply on $(. /etc/os-release; echo "$PRETTY_NAME"), $(openssl version), $(systemctl --version | head -1) =="

# --- host setup -------------------------------------------------------------------------
"$CTL" build "$ROOT/tests/integration/guard.yaml" --out "$WORK/policy.bin" \
  --sign-key "$ROOT/tests/keys/TEST-ONLY-policy-signing.pem" 2>/dev/null || exit 1
cc -O1 -Wall -Werror -I"$ROOT/tests/scan-corpus/src" -o "$WORK/md5" "$ROOT/tests/scan-corpus/src/md5.c" -lcrypto || exit 1
sudo install -D -m 0644 "$WORK/policy.bin" /etc/lexcipher/policy.bin
sudo install -D -m 0755 "$TARGET/debug/liblexcipher_guard.so" "$LIB"
for b in md5d md5-block md5-relink md5-plain; do sudo install -D -m 0755 "$WORK/md5" "$BIN/$b"; done
sudo tee /etc/systemd/system/md5d.service >/dev/null <<EOF
[Unit]
Description=lexcipher test: one MD5_Init call
[Service]
Type=oneshot
ExecStart=$BIN/md5d
EOF
sudo systemctl daemon-reload

# fapolicyd for the test only: the distribution's rules are moved aside and replaced by a
# single allow-all rule, so that only lexcipher's 35-lexcipher.rules denies anything.
# Trust is the (empty) file database: the deb database takes minutes to load and is not
# needed with allow-all.
sudo systemctl stop fapolicyd 2>/dev/null
sudo mkdir -p /etc/fapolicyd/rules.d "$WORK/rules.orig"
sudo sh -c 'mv /etc/fapolicyd/rules.d/* "$1"/ 2>/dev/null; true' _ "$WORK/rules.orig"
echo 'allow perm=any all : all' | sudo tee /etc/fapolicyd/rules.d/99-allow-all.rules >/dev/null
sudo sed -i 's/^trust *=.*/trust = file/' /etc/fapolicyd/fapolicyd.conf
sudo fagenrules --load 2>&1 | sed 's/^/      setup: /'
sudo systemctl restart fapolicyd || { sudo journalctl -u fapolicyd --no-pager | tail -30; exit 1; }
sleep 2
echo "      fapolicyd $(dpkg-query -W -f '${Version}' fapolicyd), $(systemctl is-active fapolicyd)"

# Byte-level snapshot of everything apply may touch.
# compiled.rules.prev is fagenrules' own backup of the previous compiled.rules, written
# whenever the rules change; compiled.rules itself is compared.
snap() {
  sudo find /etc/fapolicyd /etc/systemd/system "$BIN" /etc/ld.so.preload /var/lib/lexcipher \
    -type f ! -name compiled.rules.prev -print0 2>/dev/null | sort -z | sudo xargs -0 sha256sum
}
snap > "$WORK/before"

cat > "$WORK/plan.json" <<EOF
{"version":1,"generated_at":"test","root":"/","policy":null,"findings":[
 {"path":"$BIN/md5d","kind":"legacy_import","symbols":["MD5_Init"],"algorithms":["MD5"],
  "decision":"deny","owner":"none","unit":"md5d.service","action":"guard"},
 {"path":"$BIN/md5-block","kind":"legacy_import","symbols":["MD5_Init"],"algorithms":["MD5"],
  "decision":"deny","owner":"none","unit":null,"action":"block"},
 {"path":"$BIN/md5-relink","kind":"legacy_import","symbols":["MD5_Init"],"algorithms":["MD5"],
  "decision":"deny","owner":"none","unit":null,"action":"relink"},
 {"path":"$BIN/md5-plain","kind":"legacy_import","symbols":["MD5_Init"],"algorithms":["MD5"],
  "decision":"deny","owner":"none","unit":null,"action":"audit"},
 {"path":"/usr/bin/openssl","kind":"legacy_import","symbols":["MD5_Init"],"algorithms":["MD5"],
  "decision":"deny","owner":"deb","unit":null,"action":"relink"}
]}
EOF

# --- before -----------------------------------------------------------------------------
expect ok   "before apply: the service's MD5_Init succeeds"   svc
expect ok   "before apply: the block target runs"             "$BIN/md5-block"
expect ok   "before apply: the relink target runs"            "$BIN/md5-relink"
expect ok   "guard status with nothing applied"               sudo "$CTL" guard status

# --- plan / dry run ---------------------------------------------------------------------
out=$("$CTL" guard plan "$WORK/plan.json" 2>&1); echo "$out" | sed 's/^/      /'
grep -q '35-lexcipher.rules' <<<"$out" && grep -q 'md5d.service.d/50-lexcipher-guard.conf' <<<"$out" \
  && grep -q 'deb package' <<<"$out" && ok "guard plan lists the files and refuses the deb relink" \
  || bad "guard plan output"
expect fail "apply without root is refused"                   "$CTL" guard apply "$WORK/plan.json"
expect ok   "apply --dry-run as a user"                       "$CTL" guard apply "$WORK/plan.json" --dry-run
snap > "$WORK/after-dry"
expect ok   "dry run changed nothing"                         cmp "$WORK/before" "$WORK/after-dry"

# --- apply ------------------------------------------------------------------------------
expect ok   "guard apply"                                     sudo "$CTL" guard apply "$WORK/plan.json"
sudo cat /etc/fapolicyd/rules.d/35-lexcipher.rules /etc/systemd/system/md5d.service.d/50-lexcipher-guard.conf | sed 's/^/      /'
expect ok   "the unit sees LD_PRELOAD"                        sh -c 'systemctl show -p Environment md5d.service | grep -q liblexcipher_guard'
expect fail "guard: the service's MD5_Init is refused"        svc
journalctl -u md5d.service --no-pager -n 5 | sed 's/^/      /'
expect fail "block: fapolicyd refuses to execute the program" "$BIN/md5-block"
"$BIN/md5-block" 2>&1 | sed 's/^/      /'
{ echo "fapolicyd: $(systemctl is-active fapolicyd)"; sudo grep -n . /etc/fapolicyd/compiled.rules
  sleep 2; "$BIN/md5-block" >/dev/null 2>&1; echo "diag: second try after 2 s: rc=$?"
  sudo systemctl restart fapolicyd; sleep 3; "$BIN/md5-block" >/dev/null 2>&1; echo "diag: after restart: rc=$?"
  sudo cp "$BIN/md5-block" /tmp/md5-fresh; echo "deny_audit perm=any all : path=/tmp/md5-fresh" | sudo tee /etc/fapolicyd/rules.d/36-diag.rules >/dev/null
  sudo fagenrules --load; sleep 2; /tmp/md5-fresh >/dev/null 2>&1; echo "diag: never-run file after HUP: rc=$?"
  sudo rm -f /etc/fapolicyd/rules.d/36-diag.rules /tmp/md5-fresh; sudo fagenrules --load
  grep -E '^(watch_fs|permissive|integrity|trust|do_stat_report)' /etc/fapolicyd/fapolicyd.conf; findmnt -no FSTYPE /opt
  sudo journalctl -u fapolicyd --no-pager -n 25; } 2>&1 | sed 's/^/      /'
expect ok   "block: other programs still run"                 "$BIN/md5-plain"
expect ok   "relink: the guard is DT_NEEDED"                  sh -c "readelf -d '$BIN/md5-relink' | grep -q liblexcipher_guard"
expect fail "relink: MD5_Init refused without LD_PRELOAD"     "$BIN/md5-relink"
expect ok   "audit: untouched"                                "$BIN/md5-plain"
expect ok   "package-owned file left alone"                   sh -c "! readelf -d /usr/bin/openssl | grep -q liblexcipher_guard"
expect ok   "state recorded"                                  sudo test -s /var/lib/lexcipher/guard/state.json
expect ok   "guard status: no drift"                          sudo "$CTL" guard status
expect ok   "apply again: idempotent"                         sh -c "sudo '$CTL' guard apply '$WORK/plan.json' | grep -q 'nothing to do'"

# --- drift ------------------------------------------------------------------------------
D=/etc/systemd/system/md5d.service.d/50-lexcipher-guard.conf
sudo cp "$D" "$WORK/dropin"
echo '# edited' | sudo tee -a "$D" >/dev/null
expect fail "guard status reports an edited drop-in"          sudo "$CTL" guard status
sudo cp "$WORK/dropin" "$D"
expect ok   "guard status clean again"                        sudo "$CTL" guard status
sed 's/"action":"audit"/"action":"block"/' "$WORK/plan.json" > "$WORK/plan2.json"
expect fail "a different plan needs a rollback first"         sudo "$CTL" guard apply "$WORK/plan2.json"

# --- rollback ---------------------------------------------------------------------------
expect ok   "guard rollback"                                  sudo "$CTL" guard rollback
sudo systemctl daemon-reload
snap > "$WORK/after"
if cmp -s "$WORK/before" "$WORK/after"; then ok "rollback: every file byte-identical"
else bad "rollback: files differ"; diff "$WORK/before" "$WORK/after" | sed 's/^/      /'; fi
expect ok   "after rollback: the service's MD5_Init succeeds" svc
expect ok   "after rollback: the block target runs"           "$BIN/md5-block"
expect ok   "after rollback: the relink target runs"          "$BIN/md5-relink"
expect ok   "guard status after rollback"                     sudo "$CTL" guard status

# --- all or nothing ---------------------------------------------------------------------
# A drop-in lexcipher does not manage blocks the run: the rules file written before it
# must be gone again.
sudo install -D -m 0644 /dev/null /etc/systemd/system/md5d.service.d/50-lexcipher-guard.conf
snap > "$WORK/before-fail"
expect fail "apply over an unmanaged file fails"              sudo "$CTL" guard apply "$WORK/plan.json"
snap > "$WORK/after-fail"
expect ok   "failed apply left everything as it was"          cmp "$WORK/before-fail" "$WORK/after-fail"
sudo rm -rf /etc/systemd/system/md5d.service.d

echo "== $pass passed, $fail failed =="
[ "$fail" -eq 0 ]
