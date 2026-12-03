//! Embeds the policy-signing trust anchors.
//!
//! `LEXCIPHER_TRUST_ANCHORS=<file>`: one hex line per anchor = uncompressed P-384 public point
//! (97 bytes, `04 || X || Y`), as printed by `lexcipherctl anchor <key.pem>`. Without it the
//! provider trusts no key and every signed policy fails closed — only `dev` builds can
//! then run at all (unsigned policies).
use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=LEXCIPHER_TRUST_ANCHORS");
    let mut anchors = Vec::new();
    if let Ok(path) = env::var("LEXCIPHER_TRUST_ANCHORS")
        && !path.is_empty()
    {
        println!("cargo:rerun-if-changed={path}");
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("LEXCIPHER_TRUST_ANCHORS {path}: {e}"));
        for (n, line) in text.lines().map(str::trim).enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            assert!(
                line.len() == 194 && line.starts_with("04"),
                "{path}:{}: expected 97-byte uncompressed P-384 point in hex",
                n + 1
            );
            let bytes: Vec<u8> = (0..97)
                .map(|i| u8::from_str_radix(&line[2 * i..2 * i + 2], 16).expect("hex"))
                .collect();
            anchors.push(bytes);
        }
        assert!(
            !anchors.is_empty() && anchors.len() <= 4,
            "{path}: 1..=4 anchors expected"
        );
    }
    let mut out = String::from("pub(crate) const TRUST_ANCHORS: &[[u8; 97]] = &[\n");
    for a in &anchors {
        out += &format!("    {a:?},\n");
    }
    out += "];\n";
    let dst = PathBuf::from(env::var("OUT_DIR").unwrap()).join("anchors.rs");
    fs::write(dst, out).unwrap();
}
