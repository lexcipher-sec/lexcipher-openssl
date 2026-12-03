//! Policy signing: ECDSA P-384 / SHA-384 over the payload bytes.
//!
//! `lexcipherctl` links no crypto library: the private key is used through the `openssl` CLI
//! (`OPENSSL_PROVIDER`/engine/pkcs11 URIs work the same way, so the key can live in an
//! HSM). The CLI always runs with `OPENSSL_CONF=/dev/null`, so a host that already
//! loads the lexcipher provider cannot influence how its own policy is signed.

use std::path::{Path, PathBuf};
use std::process::Command;

/// DER prefix of a P-384 SubjectPublicKeyInfo; the 97-byte uncompressed point follows.
const P384_SPKI_PREFIX: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

fn openssl(args: &[&str]) -> Result<Vec<u8>, String> {
    let o =
        Command::new(std::env::var("LEXCIPHERCTL_OPENSSL").unwrap_or_else(|_| "openssl".into()))
            .args(args)
            .env("OPENSSL_CONF", "/dev/null")
            .output()
            .map_err(|e| format!("running openssl: {e}"))?;
    if !o.status.success() {
        return Err(format!(
            "openssl {}: {}",
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&o.stderr).trim()
        ));
    }
    Ok(o.stdout)
}

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
fn tmp(tag: &str, data: &[u8]) -> Result<Tmp, String> {
    let p = std::env::temp_dir().join(format!("lexcipherctl-{}-{tag}", std::process::id()));
    std::fs::write(&p, data).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(Tmp(p))
}

/// The 97-byte public point of a P-384 key (private or public PEM).
pub fn anchor(key: &Path) -> Result<[u8; 97], String> {
    let k = key.to_string_lossy();
    let der = openssl(&["pkey", "-in", &k, "-pubout", "-outform", "DER"])
        .or_else(|_| openssl(&["pkey", "-pubin", "-in", &k, "-pubout", "-outform", "DER"]))?;
    if der.len() != 120 || der[..23] != P384_SPKI_PREFIX {
        return Err(format!("{k}: not an EC P-384 key (P-384 required)"));
    }
    let mut p = [0u8; 97];
    p.copy_from_slice(&der[23..]);
    Ok(p)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Sign `payload` with a P-384 private key; the signature is self-checked before return.
pub fn sign(key: &Path, payload: &[u8]) -> Result<Vec<u8>, String> {
    anchor(key)?; // refuse non-P-384 keys up front
    let msg = tmp("payload", payload)?;
    let k = key.to_string_lossy();
    let m = msg.0.to_string_lossy();
    let sig = openssl(&["dgst", "-sha384", "-sign", &k, "-binary", &m])?;
    verify_with_key(key, payload, &sig)?;
    Ok(sig)
}

/// Verify with a key file (private or public PEM).
pub fn verify_with_key(key: &Path, payload: &[u8], sig: &[u8]) -> Result<(), String> {
    let k = key.to_string_lossy();
    let pubder = openssl(&["pkey", "-in", &k, "-pubout"])
        .or_else(|_| openssl(&["pkey", "-pubin", "-in", &k, "-pubout"]))?;
    let pubf = tmp("pub", &pubder)?;
    let msg = tmp("msg", payload)?;
    let sigf = tmp("sig", sig)?;
    openssl(&[
        "dgst",
        "-sha384",
        "-verify",
        &pubf.0.to_string_lossy(),
        "-signature",
        &sigf.0.to_string_lossy(),
        &msg.0.to_string_lossy(),
    ])
    .map(|_| ())
    .map_err(|_| "signature does not verify with this key".to_string())
}
