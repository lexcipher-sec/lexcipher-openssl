//! Generates the algorithm registry from `registry/algorithms.tsv` and
//! validates it: a malformed or ambiguous registry is a compile error.
use std::collections::{HashMap, HashSet};
use std::fmt::Write;

const CLASSES: &[(&str, &str)] = &[
    ("digest", "Digest"),
    ("cipher", "Cipher"),
    ("mac", "Mac"),
    ("kdf", "Kdf"),
    ("rand", "Rand"),
    ("keymgmt", "Keymgmt"),
    ("keyexch", "KeyExch"),
    ("signature", "Signature"),
    ("asym_cipher", "AsymCipher"),
    ("kem", "Kem"),
    ("skeymgmt", "Skeymgmt"),
    ("curve", "Curve"),
    ("tls_group", "TlsGroup"),
    ("tls_sigalg", "TlsSigalg"),
];

fn main() {
    let src = "registry/algorithms.tsv";
    println!("cargo:rerun-if-changed={src}");
    let text = std::fs::read_to_string(src).expect("read registry");
    let variant: HashMap<_, _> = CLASSES.iter().copied().collect();
    let mut seen_idx = HashSet::new();
    let mut seen_name = HashSet::new();
    let mut out = String::from("pub const REGISTRY: &[AlgDef] = &[\n");
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        assert!(
            f.len() == 3,
            "{src}:{}: expected 3 tab-separated fields",
            n + 1
        );
        let v = variant
            .get(f[0])
            .unwrap_or_else(|| panic!("{src}:{}: unknown class {}", n + 1, f[0]));
        let idx: u16 = f[1].parse().expect("index");
        assert!(
            (1..=255).contains(&idx),
            "{src}:{}: index {idx} out of 1..=255",
            n + 1
        );
        assert!(
            seen_idx.insert((f[0], idx)),
            "{src}:{}: duplicate index {} {idx}",
            n + 1,
            f[0]
        );
        let names: Vec<&str> = f[2].split(':').collect();
        for nm in &names {
            assert!(
                !nm.is_empty() && !nm.contains('"') && !nm.contains('\\'),
                "{src}:{}: bad name",
                n + 1
            );
            assert!(
                seen_name.insert((f[0], nm.to_ascii_lowercase())),
                "{src}:{}: name {nm} ambiguous in {}",
                n + 1,
                f[0]
            );
        }
        let list: Vec<String> = names.iter().map(|s| format!("{s:?}")).collect();
        writeln!(
            out,
            "    AlgDef {{ class: AlgClass::{v}, idx: {idx}, names: &[{}] }},",
            list.join(", ")
        )
        .unwrap();
    }
    out.push_str("];\n");
    let dst = std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("registry_gen.rs");
    std::fs::write(dst, out).unwrap();
}
