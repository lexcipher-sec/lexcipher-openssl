#!/usr/bin/env bash
# `lexcipherctl scan`: the ground-truth corpus (tests/scan-corpus), --root, --fail-on,
# owner / unit / action, and a run of every positive under the provider to show that
# each finding is a real bypass of the policy.
#   tests/integration/scan.sh
set -u
# The corpus driver and the plan.json checks need python3 (EL10 and Debian CI jobs have it).
command -v python3 >/dev/null || { echo "SKIP  scan.sh: python3 not installed"; exit 0; }
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
export LEXCIPHER_TRUST_ANCHORS="$ROOT/tests/keys/TEST-ONLY-anchors.hex"
cargo build -q --manifest-path "$ROOT/Cargo.toml" -p lexcipher-provider --features dev -p lexcipherctl || exit 1
CTL="$TARGET/debug/lexcipherctl"
"$CTL" build "$ROOT/examples/strict.yaml" --out "$WORK/strict.bin" \
  --sign-key "$ROOT/tests/keys/TEST-ONLY-policy-signing.pem" 2>/dev/null || exit 1
"$CTL" build "$ROOT/examples/strict.yaml" --out "$WORK/unsigned.bin" --unsigned 2>/dev/null || exit 1

pass=0; fail=0
expect() { # expect <ok|fail|rc=N> <description> <command...>
  local want=$1 desc=$2; shift 2
  local out; out=$("$@" 2>&1); local rc=$?
  if { [ "$want" = ok ] && [ $rc -eq 0 ]; } || { [ "$want" = fail ] && [ $rc -ne 0 ]; } \
     || [ "$want" = "rc=$rc" ]; then
    echo "PASS  $desc"; pass=$((pass+1))
  else
    echo "FAIL  $desc (rc=$rc, want $want)"; echo "$out" | sed 's/^/      /' | head -30; fail=$((fail+1))
  fi
}

echo "== lexcipherctl scan, $(openssl version) =="
R="$WORK/rootfs"
python3 "$ROOT/tests/scan-corpus/run.py" build "$R" || exit 1
# A systemd unit for one program, a symlink out of the root (never followed), /proc.
mkdir -p "$R/etc/systemd/system" "$R/proc"
printf '[Service]\nExecStart=-/usr/bin/md5 --serve\n' > "$R/etc/systemd/system/md5d.service"
ln -s "$(command -v openssl)" "$R/usr/bin/escape"
ln -s / "$R/opt/up"
cp "$R/usr/bin/md5" "$R/proc/md5"

"$CTL" scan --root "$R" --policy "$WORK/strict.bin" --format json --out "$WORK/plan.json" \
  --fail-on never > "$WORK/scan.json" || { echo "FAIL  scan run"; exit 1; }
"$CTL" scan --root "$R" --policy "$WORK/strict.bin" --fail-on never > "$WORK/scan.txt"
cat "$WORK/scan.txt"
mkdir -p "${SCAN_RESULTS_DIR:-$WORK/results}"
cp "$WORK/plan.json" "$WORK/scan.txt" "${SCAN_RESULTS_DIR:-$WORK/results}/"

expect ok "accuracy against tests/scan-corpus/expected.json" \
  python3 "$ROOT/tests/scan-corpus/run.py" compare "$R" "$WORK/scan.json"
expect ok "--out writes the same plan as --format json" cmp "$WORK/plan.json" "$WORK/scan.json"
J() { python3 -c "import json,sys; p=json.load(open(sys.argv[1])); sys.exit(0 if ($1) else 1)" "$WORK/plan.json"; }
F() { echo "next(f for f in p['findings'] if f['path']=='$1' and f['kind']=='$2')"; }
expect ok "plan.json: version 1, policy profile and epoch" \
  J "p['version']==1 and p['policy']['profile_id'] and p['policy']['epoch']>=0 and p['root'] and p['generated_at'].endswith('Z')"
expect ok "md5 has a systemd unit: action guard" \
  J "$(F /usr/bin/md5 legacy_import)['unit']=='md5d.service' and $(F /usr/bin/md5 legacy_import)['action']=='guard'"
expect ok "no owner, no unit, deny: action relink" \
  J "$(F /usr/bin/dsa legacy_import)['owner']=='none' and $(F /usr/bin/dsa legacy_import)['unit'] is None and $(F /usr/bin/dsa legacy_import)['action']=='relink'"
expect ok "audit decision: action audit" J "$(F /usr/bin/sha1 legacy_import)['action']=='audit'"
expect ok "symlinks and /proc are not followed" \
  J "not any(f['path'].startswith(('/usr/bin/escape','/opt/up','/proc')) for f in p['findings'])"

expect ok "scanning the whole root skips /proc" sh -c \
  "'$CTL' scan --root '$R' / --no-owner --format json | python3 -c 'import json,sys; p=json.load(sys.stdin); sys.exit(1 if any(f[\"path\"].startswith(\"/proc/\") for f in p[\"findings\"]) or not p[\"findings\"] else 0)'"

# Without a policy: decisions unknown, nothing fails by default.
expect ok   "no policy: exit 0 (fail-on never)"          "$CTL" scan --root "$R" --no-owner
expect ok   "no policy: every decision is unknown" sh -c \
  "'$CTL' scan --root '$R' --no-owner --format json | python3 -c 'import json,sys; p=json.load(sys.stdin); sys.exit(0 if p[\"policy\"] is None and {f[\"decision\"] for f in p[\"findings\"]}=={\"unknown\"} else 1)'"
# --fail-on: deny is the default with a policy.
expect rc=1 "policy: deny findings fail by default"     "$CTL" scan --root "$R" --policy "$WORK/strict.bin" --no-owner
expect rc=0 "--fail-on never"                            "$CTL" scan --root "$R" --policy "$WORK/strict.bin" --no-owner --fail-on never
expect rc=1 "--fail-on audit (sha1 alone is audit)"      "$CTL" scan --root "$R" /usr/bin/sha1 --policy "$WORK/strict.bin" --fail-on audit
expect rc=0 "--fail-on deny (sha1 alone is audit)"       "$CTL" scan --root "$R" /usr/bin/sha1 --policy "$WORK/strict.bin" --fail-on deny
expect rc=1 "--fail-on any (no policy)"                  "$CTL" scan --root "$R" /usr/bin/provider_load --fail-on any
expect rc=0 "--fail-on any, clean file"                  "$CTL" scan --root "$R" /usr/bin/evp_digest --fail-on any
expect rc=2 "unknown option: usage error"                "$CTL" scan --bogus
expect rc=2 "unsigned policy refused"                    "$CTL" scan --root "$R" --policy "$WORK/unsigned.bin"
expect rc=1 "--allow-unsigned accepts it"                "$CTL" scan --root "$R" --policy "$WORK/unsigned.bin" --allow-unsigned
expect rc=2 "wrong key refused"                          "$CTL" scan --root "$R" --policy "$WORK/strict.bin" --key "$ROOT/tests/keys/TEST-ONLY-wrong-key.pem"
expect ok   "a missing path is a warning, not an error"  "$CTL" scan --root "$R" /does/not/exist

# A Debian-style package database inside the root: the owner is deb, the action block.
mkdir -p "$R/var/lib/dpkg/info"
echo /usr/bin/dh > "$R/var/lib/dpkg/info/fake.list"
expect ok "dpkg owner: action block" sh -c \
  "'$CTL' scan --root '$R' /usr/bin/dh --policy '$WORK/strict.bin' --format json --fail-on never | python3 -c 'import json,sys; f=json.load(sys.stdin)[\"findings\"][0]; sys.exit(0 if f[\"owner\"]==\"deb\" and f[\"action\"]==\"block\" else 1)'"
expect ok "--no-owner: owner none" sh -c \
  "'$CTL' scan --root '$R' /usr/bin/dh --policy '$WORK/strict.bin' --format json --fail-on never --no-owner | python3 -c 'import json,sys; f=json.load(sys.stdin)[\"findings\"][0]; sys.exit(0 if f[\"owner\"]==\"none\" else 1)'"

# Each positive under the provider with the same policy, no guard: the legacy call runs.
export OPENSSL_CONF="$ROOT/tests/integration/openssl.cnf"
export LEXCIPHER_MODULE="$TARGET/debug/liblexcipher_provider.so" LEXCIPHER_BACKEND=default \
  LEXCIPHER_GUARD=null LEXCIPHER_PROPS="?provider=lexcipher" LEXCIPHER_TEST_POLICY_PATH="$WORK/strict.bin"
expect ok   "provider active with strict.yaml"            sh -c 'openssl list -providers | grep -q lexcipher'
expect fail "MD5 through the provider is denied"           sh -c 'echo hi | openssl dgst -md5'
expect ok   "every positive's legacy call runs (bypass)"   python3 "$ROOT/tests/scan-corpus/run.py" bypass "$R"

echo "scan: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
