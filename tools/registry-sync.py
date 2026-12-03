#!/usr/bin/env python3
"""Merge OpenSSL inventories into the lexcipher algorithm registry.

    tools/registry-sync.py [--seed-from-rs FILE] REGISTRY.tsv INVENTORY.tsv...

Rules (the registry is append-only — indices are part of the signed policy format):
  * an inventory implementation whose names intersect an existing entry of the same
    class adds its missing aliases to that entry (never reorders, never removes);
  * otherwise it becomes a new entry with the next free index in its class;
  * an implementation intersecting two entries is a hard error (ambiguous registry).
"""
import re, sys

CLASSES = ["digest", "cipher", "mac", "kdf", "rand", "keymgmt", "keyexch", "signature",
           "asym_cipher", "kem", "skeymgmt", "curve", "tls_group", "tls_sigalg"]
RS_CLASS = {"Digest": "digest", "Cipher": "cipher", "Mac": "mac", "Kdf": "kdf", "Rand": "rand",
            "Keymgmt": "keymgmt", "KeyExch": "keyexch", "Signature": "signature",
            "AsymCipher": "asym_cipher", "Kem": "kem", "Curve": "curve"}
OID = re.compile(r"^[0-9]+(\.[0-9]+)+$")

# Canonical-name preference for *new* entries: real names over OIDs, upper-case
# OpenSSL-style names over ASN.1 identifiers, no "-old"/size-alias suffixes, then the
# most explicit (longest) name. Explicit overrides win (OpenSSL's own primary names).
PREFERRED = {"RC2-CBC", "DSA-SHA1", "IDEA-OFB", "WHIRLPOOL"}

def canonical_score(n):
    return (n.upper() in PREFERRED, not OID.match(n), not n.lower().startswith("id-"),
            not n.lower().endswith("-old"), n[:1].isupper(), len(n))

def load(path):
    reg = {c: [] for c in CLASSES}  # class -> list of [idx, names]
    try:
        for line in open(path):
            if not line.strip() or line.startswith("#"):
                continue
            c, idx, names = line.rstrip("\n").split("\t")
            reg[c].append([int(idx), names.split(":")])
    except FileNotFoundError:
        pass
    return reg

def seed_from_rs(reg, rs):
    ent = re.findall(r'^\s*(\d+)\s+(\w+)\s+\[([^\]]*)\]', open(rs).read(), re.M)
    for _old, cls, names in sorted(ent, key=lambda e: int(e[0])):
        add(reg, RS_CLASS[cls], re.findall(r'"([^"]+)"', names), seed=True)

def add(reg, c, names, seed=False):
    names = [n for n in names if n]
    low = {n.lower() for n in names}
    hits = [e for e in reg[c] if low & {n.lower() for n in e[1]}]
    if len(hits) > 1:
        sys.exit(f"ambiguous: {c} {names} matches {[h[1][0] for h in hits]}")
    if hits:
        e = hits[0]
        have = {n.lower() for n in e[1]}
        e[1] += [n for n in names if n.lower() not in have]
        return
    if not seed:
        if low & PENDING_NAMES.setdefault(c, set()):
            for p in PENDING[c]:
                if low & {n.lower() for n in p}:
                    p += [n for n in names if n.lower() not in {x.lower() for x in p}]
            PENDING_NAMES[c] |= low
            return
        PENDING[c].append(names)
        PENDING_NAMES[c] |= low
        return
    append(reg, c, names)

PENDING = {c: [] for c in CLASSES}
PENDING_NAMES = {}

def flush(reg):
    """New entries of one inventory run get indices in canonical-name order."""
    for c in CLASSES:
        ready = []
        for names in PENDING[c]:
            names = sorted(names, key=canonical_score, reverse=True)
            ready.append(names[:1] + sorted(names[1:], key=lambda n: (bool(OID.match(n)), n.lower())))
        for names in sorted(ready, key=lambda n: n[0].lower()):
            append(reg, c, names)
        PENDING[c] = []
    PENDING_NAMES.clear()

def append(reg, c, names):
    if False:
        names = sorted(names, key=canonical_score, reverse=True)
        names = names[:1] + sorted(names[1:], key=lambda n: (bool(OID.match(n)), n.lower()))
    idx = max([e[0] for e in reg[c]], default=0) + 1
    if idx > 255:
        sys.exit(f"class {c} is full (255 entries) — needs a format revision")
    reg[c].append([idx, names])

def main(argv):
    seed = None
    if argv[:1] == ["--seed-from-rs"]:
        seed, argv = argv[1], argv[2:]
    out, invs = argv[0], argv[1:]
    reg = load(out)
    if seed:
        seed_from_rs(reg, seed)
    for inv in invs:
        for line in open(inv):
            c, _prov, names = line.rstrip("\n").split("\t")
            add(reg, c, names.split(":"))
    flush(reg)
    with open(out, "w") as f:
        f.write("# lexcipher algorithm registry — APPEND-ONLY.\n"
                "# class<TAB>index<TAB>canonical:alias:...   index 0 is reserved per class.\n"
                "# Regenerate with tools/registry-sync.py; never renumber or delete a line.\n")
        for c in CLASSES:
            for idx, names in sorted(reg[c]):
                f.write(f"{c}\t{idx}\t{':'.join(names)}\n")
    for c in CLASSES:
        print(f"{c:12} {len(reg[c]):4}", file=sys.stderr)

main(sys.argv[1:])
