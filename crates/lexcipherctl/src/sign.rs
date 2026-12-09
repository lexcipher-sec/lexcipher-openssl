//! Policy signing: ECDSA P-384 / SHA-384 over the payload bytes.
//!
//! `lexcipherctl` links no crypto library: the private key is used through the `openssl` CLI.
//! The CLI runs with `OPENSSL_CONF=/dev/null`, so a host that already loads the lexcipher
//! provider cannot influence how its own policy is signed.
//!
//! Keys in an HSM: set `LEXCIPHERCTL_OPENSSL_CONF` to a configuration that activates
//! `default` plus pkcs11-provider for the token, and pass the key as a `pkcs11:` URI
//! (`--sign-key 'pkcs11:object=policy-signing;type=private'`). That configuration is
//! used only for signing and must not load lexcipher.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// DER prefix of a P-384 SubjectPublicKeyInfo; the 97-byte uncompressed point follows.
const P384_SPKI_PREFIX: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

fn openssl(args: &[&str]) -> Result<Vec<u8>, String> {
    let o =
        Command::new(std::env::var("LEXCIPHERCTL_OPENSSL").unwrap_or_else(|_| "openssl".into()))
            .args(args)
            .env(
                "OPENSSL_CONF",
                std::env::var_os("LEXCIPHERCTL_OPENSSL_CONF").unwrap_or_else(|| "/dev/null".into()),
            )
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

/// Encode a raw 97-byte uncompressed P-384 public point as a PEM SubjectPublicKeyInfo.
pub fn anchor_pem(point: &[u8; 97]) -> String {
    let mut der = [0u8; 120];
    der[..23].copy_from_slice(&P384_SPKI_PREFIX);
    der[23..].copy_from_slice(point);
    let b64 = base64(&der);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(core::str::from_utf8(chunk).expect("ascii base64"));
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    pem
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 0x3f) as usize] as char);
        out.push(T[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Parse a `LEXCIPHER_TRUST_ANCHORS` file (1..=4 hex-encoded 97-byte P-384 points).
pub fn parse_anchors_file(path: &Path) -> Result<Vec<[u8; 97]>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (n, line) in text.lines().map(str::trim).enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() != 194 || !line.starts_with("04") {
            return Err(format!(
                "{}:{}: expected 97-byte uncompressed P-384 point in hex",
                path.display(),
                n + 1
            ));
        }
        let mut pt = [0u8; 97];
        for (i, slot) in pt.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&line[2 * i..2 * i + 2], 16)
                .map_err(|_| format!("{}:{}: invalid hex", path.display(), n + 1))?;
        }
        out.push(pt);
    }
    if out.is_empty() || out.len() > 4 {
        return Err(format!("{}: 1..=4 anchors expected", path.display()));
    }
    Ok(out)
}

/// `(major, minor)` of the `openssl` CLI in `PATH` (or `LEXCIPHERCTL_OPENSSL`).
pub fn openssl_version() -> Result<(u8, u8), String> {
    let raw = openssl(&["version"])?;
    let text = String::from_utf8_lossy(&raw);
    let ver = text
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("unexpected `openssl version` output: {}", text.trim()))?;
    let mut parts = ver.split('.');
    let maj: u8 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("cannot parse OpenSSL version '{ver}'"))?;
    let min: u8 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("cannot parse OpenSSL version '{ver}'"))?;
    Ok((maj, min))
}

/// Verify `sig` over `payload` using PEM public key bytes via anonymous pipes (zero temp
/// files on disk, so `check-load` works inside `readOnlyRootFilesystem: true` Pods).
#[allow(unsafe_code)]
pub fn verify_with_pem(pub_pem: &[u8], payload: &[u8], sig: &[u8]) -> Result<(), String> {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;

    fn pipe_with(data: &[u8]) -> Result<OwnedFd, String> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-int buffer; O_CLOEXEC avoids leaking fds to unrelated children.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(format!("pipe2: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: `fds[0]` was just created by pipe2 and is owned here.
        let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: `fds[1]` was just created by pipe2 and is owned here.
        let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        // Both PEM (~220 B) and sig (<= 4096 B) fit well inside the Linux pipe buffer (64 KiB).
        let mut wf = std::fs::File::from(w);
        wf.write_all(data).map_err(|e| format!("pipe write: {e}"))?;
        drop(wf);
        Ok(r)
    }

    use std::os::fd::AsRawFd;
    let r_pub = pipe_with(pub_pem)?;
    let r_sig = pipe_with(sig)?;
    let pub_fd = r_pub.as_raw_fd();
    let sig_fd = r_sig.as_raw_fd();

    let bin = std::env::var("LEXCIPHERCTL_OPENSSL").unwrap_or_else(|_| "openssl".into());
    let mut cmd = Command::new(bin);
    cmd.args([
        "dgst",
        "-sha384",
        "-verify",
        &format!("/proc/self/fd/{pub_fd}"),
        "-signature",
        &format!("/proc/self/fd/{sig_fd}"),
    ])
    .env("OPENSSL_CONF", "/dev/null")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    // SAFETY: only calls async-signal-safe `fcntl(fd, F_SETFD, 0)` on the two pipe read ends.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(pub_fd, libc::F_SETFD, 0) < 0
                || libc::fcntl(sig_fd, libc::F_SETFD, 0) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|e| format!("running openssl: {e}"))?;
    drop(r_pub);
    drop(r_sig);
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload);
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("waiting for openssl: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err("signature does not verify with this key".to_string())
    }
}

/// Verify `sig` over `payload` against a 97-byte uncompressed P-384 trust anchor.
pub fn verify_with_anchor(point: &[u8; 97], payload: &[u8], sig: &[u8]) -> bool {
    verify_with_pem(anchor_pem(point).as_bytes(), payload, sig).is_ok()
}

/// Verify with a key file (private or public PEM).
pub fn verify_with_key(key: &Path, payload: &[u8], sig: &[u8]) -> Result<(), String> {
    let k = key.to_string_lossy();
    let pubpem = openssl(&["pkey", "-in", &k, "-pubout"])
        .or_else(|_| openssl(&["pkey", "-pubin", "-in", &k, "-pubout"]))?;
    verify_with_pem(&pubpem, payload, sig)
}
