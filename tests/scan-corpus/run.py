#!/usr/bin/env python3
"""Ground-truth accuracy test for `lexcipherctl scan` (driven by tests/integration/scan.sh).

  run.py build    ROOTFS              compile every case of expected.json into ROOTFS
  run.py compare  ROOTFS SCAN.json    compare a scan of ROOTFS with expected.json
  run.py bypass   ROOTFS              run each positive under the provider (env set by
                                      the caller) and record whether its legacy call ran

`compare` prints a results table (TP / FN / FP / known misses / recall / precision),
appends it to $GITHUB_STEP_SUMMARY when set, writes it to $SCAN_RESULTS_DIR when set,
and exits 1 on any unexpected false negative, false positive or wrong decision.
"""
import json
import os
import shlex
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "src")
CASES = json.load(open(os.path.join(HERE, "expected.json")))["cases"]
STATE = "corpus-state.json"  # written into ROOTFS/.. by build


def state_path(rootfs):
    return os.path.join(os.path.dirname(os.path.abspath(rootfs)), STATE)


def static_libs():
    try:
        out = subprocess.run(["pkg-config", "--static", "--libs", "libcrypto"],
                             capture_output=True, text=True, check=True).stdout.split()
        return [l for l in out if l != "-lcrypto" and not l.startswith("-L")]
    except (OSError, subprocess.CalledProcessError):
        return ["-ldl", "-lpthread"]


def find_static_libcrypto(cc):
    r = subprocess.run([cc, "-print-file-name=libcrypto.a"], capture_output=True, text=True)
    p = r.stdout.strip()
    return p if os.path.isabs(p) and os.path.exists(p) else None


def build(rootfs):
    cc = os.environ.get("CC", "cc")
    libdir = os.path.join(rootfs, "usr/lib64")
    state = {}
    for c in CASES:
        out = os.path.join(rootfs, c["path"].lstrip("/"))
        os.makedirs(os.path.dirname(out), exist_ok=True)
        if "script" in c:
            with open(out, "w") as f:
                f.write(c["script"])
            os.chmod(out, 0o755)
            state[c["name"]] = "built"
            continue
        cmd = [cc, "-O1", "-Wall", "-Wno-deprecated-declarations", "-I", SRC, "-o", out,
               os.path.join(SRC, c["src"])]
        libs = c.get("libs", ["-lcrypto"])
        if c.get("shared"):
            cmd[1:1] = ["-shared", "-fPIC"]
        if c.get("links_md5lib"):
            libs = [f"-L{libdir}", "-lmd5lib", f"-Wl,-rpath,{libdir}"]
        if c.get("static"):
            a = find_static_libcrypto(cc)
            if not a:
                state[c["name"]] = "skipped: no libcrypto.a on this system"
                print(f"SKIP  {c['name']}: no libcrypto.a on this system")
                continue
            libs = [a] + static_libs()
        r = subprocess.run(cmd + libs, capture_output=True, text=True)
        if r.returncode != 0:
            # libcrypto.a is there: a static link that fails is a test bug, not a skip.
            if c.get("optional") and not c.get("static"):
                lines = [l for l in r.stderr.strip().splitlines()
                         if "error" in l or "cannot find" in l or "undefined" in l] or ["?"]
                why = " / ".join(dict.fromkeys(l.strip()[:120] for l in lines[:3]))
                print(r.stderr[-1500:])
                state[c["name"]] = f"skipped: not in this OpenSSL build ({why})"
                print(f"SKIP  {c['name']}: {why}")
                continue
            print(f"BUILD FAIL {c['name']}: {shlex.join(cmd + libs)}\n{r.stderr}")
            sys.exit(1)
        if c.get("strip"):
            subprocess.run(["strip", out], check=True)
        state[c["name"]] = "built"
    json.dump(state, open(state_path(rootfs), "w"), indent=2)


def norm(f):
    return (f["kind"], tuple(sorted(f["symbols"])) if f["symbols"] != "*" else "*",
            tuple(sorted(f["algorithms"])))


def compare(rootfs, scan_json):
    state = json.load(open(state_path(rootfs)))
    scan = json.load(open(scan_json))
    got = {}
    for f in scan["findings"]:
        got.setdefault(f["path"], []).append(f)
    rows, tp, fn, fp, km, wrong, skipped = [], 0, 0, 0, 0, 0, 0
    paths = set()
    for c in CASES:
        name, path = c["name"], c["path"]
        paths.add(path)
        st = state.get(name, "missing")
        if st != "built":
            skipped += 1
            rows.append((name, path, "skipped", st))
            continue
        found = list(got.get(path, []))
        for e in c["expect"]:
            hit = next((f for f in found if f["kind"] == e["kind"]), None)
            if hit is None:
                fn += 1
                rows.append((name, path, "FN", f"{e['kind']} not reported"))
                continue
            found.remove(hit)
            problems = []
            want = norm(e)
            have = norm({**hit, "symbols": "*" if e["symbols"] == "*" else hit["symbols"]})
            if want != have:
                problems.append(f"expected {want[1:]}, got {have[1:]}")
            if c.get("decision") and hit["decision"] != c["decision"]:
                problems.append(f"decision {hit['decision']}, expected {c['decision']}")
            if problems:
                wrong += 1
                rows.append((name, path, "WRONG", "; ".join(problems)))
            else:
                tp += 1
                rows.append((name, path, "TP", f"{hit['kind']} {' '.join(hit['algorithms'])} -> {hit['decision']}/{hit['action']}"))
        for f in found:
            fp += 1
            rows.append((name, path, "FP", f"{f['kind']} {' '.join(f['symbols'])}"))
        if not c["expect"]:
            if c.get("known_miss"):
                km += 1
                rows.append((name, path, "known miss", c["known_miss"]))
            elif not got.get(path):
                rows.append((name, path, "TN", c.get("note", "no finding, as expected")))
    for path, fs in sorted(got.items()):
        if path not in paths:
            for f in fs:
                fp += 1
                rows.append(("(not in corpus)", path, "FP", f["kind"]))
    recall = tp / (tp + fn) if tp + fn else 1.0
    recall_all = tp / (tp + fn + km) if tp + fn + km else 1.0
    precision = tp / (tp + fp) if tp + fp else 1.0
    md = ["## lexcipherctl scan: accuracy on the ground-truth corpus", "",
          f"OpenSSL: `{subprocess.run(['openssl', 'version'], capture_output=True, text=True).stdout.strip()}`", "",
          "| TP | FN | FP | wrong | known misses | skipped | recall | recall incl. known misses | precision |",
          "|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
          f"| {tp} | {fn} | {fp} | {wrong} | {km} | {skipped} | {recall:.0%} | {recall_all:.0%} | {precision:.0%} |",
          "", "| case | path | result | detail |", "|---|---|---|---|"]
    md += [f"| {n} | `{p}` | {r} | {d.replace('|', '/')} |" for n, p, r, d in rows]
    text = "\n".join(md) + "\n"
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        open(summary, "a").write(text)
    out = os.environ.get("SCAN_RESULTS_DIR")
    if out:
        os.makedirs(out, exist_ok=True)
        open(os.path.join(out, "accuracy.md"), "w").write(text)
        json.dump({"tp": tp, "fn": fn, "fp": fp, "wrong": wrong, "known_misses": km,
                   "skipped": skipped, "recall": recall, "recall_incl_known_misses": recall_all,
                   "precision": precision, "rows": rows},
                  open(os.path.join(out, "accuracy.json"), "w"), indent=2)
    sys.exit(1 if fn or fp or wrong else 0)


def bypass(rootfs):
    state = json.load(open(state_path(rootfs)))
    md = ["## Positives run under the provider (examples/strict.yaml, no guard)", "",
          "Each program makes its legacy call while the policy is loaded. `ran` means the call "
          "succeeded: a real bypass of the policy, which is what the scan reports.", "",
          "| case | result |", "|---|---|"]
    bad = 0
    for c in CASES:
        if c["run"] == "none" or state.get(c["name"]) != "built":
            continue
        exe = os.path.join(rootfs, c["path"].lstrip("/"))
        r = subprocess.run([exe], capture_output=True, text=True, timeout=120)
        ran = r.returncode == 0 and "bypass ok" in r.stdout
        if ran:
            res = "ran (bypass)"
        elif c["run"] == "may_fail":
            res = "call refused by the library: " + (r.stderr.strip().splitlines() or [f"rc={r.returncode}"])[-1][:120]
        else:
            res = f"FAILED rc={r.returncode}: {r.stderr.strip()[:200]}"
            bad += 1
        if c.get("known_miss"):
            res += " (not detected by scan: known miss)"
        md.append(f"| {c['name']} | {res} |")
    text = "\n".join(md) + "\n"
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        open(summary, "a").write(text)
    out = os.environ.get("SCAN_RESULTS_DIR")
    if out:
        os.makedirs(out, exist_ok=True)
        open(os.path.join(out, "bypass.md"), "w").write(text)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "build" and len(sys.argv) == 3:
        build(sys.argv[2])
    elif cmd == "compare" and len(sys.argv) == 4:
        compare(sys.argv[2], sys.argv[3])
    elif cmd == "bypass" and len(sys.argv) == 3:
        bypass(sys.argv[2])
    else:
        sys.exit(__doc__)
