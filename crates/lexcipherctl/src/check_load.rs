//! `lexcipherctl check-load [path] [--anchors FILE | --key PEM] [--allow-unsigned]`
//!
//! Runs the exact same file-loader checks as the release provider (`O_NOFOLLOW`, regular
//! file, owner root, not group/world writable, bounded read) plus framing, signature
//! verification (against the compiled-in trust anchors by default) and semantic checks
//! (validity window, `min_openssl`). Works inside `readOnlyRootFilesystem: true` Pods.

use crate::{loader, sign};
use lexcipher_format::model::SigAlg;
use lexcipher_format::parse::{self, Context, SigVerifier};
use lexcipher_format::{Backend, Payload};
use std::ffi::CString;
use std::path::Path;

include!(concat!(env!("OUT_DIR"), "/anchors.rs"));

const SIGNED_ONLY: &[SigAlg] = &[SigAlg::EcdsaP384Sha384];
const ALLOW_UNSIGNED: &[SigAlg] = &[SigAlg::None, SigAlg::EcdsaP384Sha384];

struct AnchorVerifier<'a> {
    anchors: &'a [[u8; 97]],
}

impl SigVerifier for AnchorVerifier<'_> {
    fn verify(&self, alg: SigAlg, msg: &[u8], sig: &[u8]) -> bool {
        alg == SigAlg::EcdsaP384Sha384
            && self
                .anchors
                .iter()
                .any(|a| sign::verify_with_anchor(a, msg, sig))
    }
}

struct Opts {
    path: String,
    anchors_file: Option<String>,
    key_file: Option<String>,
    allow_unsigned: bool,
}

fn parse_args(args: &[String]) -> Result<Opts, String> {
    let mut path: Option<String> = None;
    let mut anchors_file: Option<String> = None;
    let mut key_file: Option<String> = None;
    let mut allow_unsigned = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--anchors" => {
                i += 1;
                anchors_file = Some(
                    args.get(i)
                        .ok_or("check-load: --anchors requires a file path")?
                        .clone(),
                );
            }
            "--key" => {
                i += 1;
                key_file = Some(
                    args.get(i)
                        .ok_or("check-load: --key requires a PEM key path")?
                        .clone(),
                );
            }
            "--allow-unsigned" => allow_unsigned = true,
            a if a.starts_with('-') => return Err(format!("check-load: unknown option '{a}'")),
            a => {
                if path.is_some() {
                    return Err(format!("check-load: unexpected argument '{a}'"));
                }
                path = Some(a.to_owned());
            }
        }
        i += 1;
    }
    if anchors_file.is_some() && key_file.is_some() {
        return Err("check-load: pass at most one of --anchors / --key".into());
    }
    Ok(Opts {
        path: path.unwrap_or_else(|| loader::POLICY_PATH.to_string_lossy().into_owned()),
        anchors_file,
        key_file,
        allow_unsigned,
    })
}

fn verify_loaded<'a>(
    bytes: &'a [u8],
    path: &str,
    anchors: &[[u8; 97]],
    allow_unsigned: bool,
    now_unix: i64,
    openssl_version: u8,
) -> Result<&'a Payload, String> {
    let unverified = parse::parse_unverified(bytes).map_err(|e| format!("{path}: {e}"))?;
    let backend = Backend::from_u8(unverified.payload_unauthenticated().header.backend)
        .ok_or_else(|| format!("{path}: policy names an unknown backend"))?;
    if unverified.sig_alg != SigAlg::None && anchors.is_empty() {
        return Err(format!(
            "{path}: no trust anchors compiled into lexcipherctl (pass --anchors <file> or --key <p384.pem>, or build with LEXCIPHER_TRUST_ANCHORS)"
        ));
    }
    let cx = Context {
        now_unix,
        loaded_backend: backend,
        openssl_version,
        accepted_sig_algs: if allow_unsigned {
            ALLOW_UNSIGNED
        } else {
            SIGNED_ONLY
        },
    };
    unverified
        .verify(&AnchorVerifier { anchors }, &cx)
        .map_err(|e| format!("{path}: {e}"))
}

pub fn run(args: &[String]) -> Result<(), String> {
    let o = parse_args(args)?;
    let cpath =
        CString::new(o.path.as_str()).map_err(|_| format!("invalid policy path {:?}", o.path))?;
    let (buf, len) = loader::read_policy(&cpath)?;

    let anchors: Vec<[u8; 97]> = if let Some(ref f) = o.anchors_file {
        sign::parse_anchors_file(Path::new(f))?
    } else if let Some(ref k) = o.key_file {
        vec![sign::anchor(Path::new(k))?]
    } else {
        TRUST_ANCHORS.to_vec()
    };

    let (maj, min) = sign::openssl_version()?;
    let ossl_ver = (maj << 4) | min.min(15);
    let p = verify_loaded(
        &buf[..len],
        &o.path,
        &anchors,
        o.allow_unsigned,
        crate::now(),
        ossl_ver,
    )?;
    let backend = Backend::from_u8(p.header.backend).map_or("?", Backend::name);
    println!(
        "{}: OK (profile {}, epoch {}, backend {}, format v{})",
        o.path,
        p.profile_id(),
        p.header.epoch.get(),
        backend,
        p.header.format_version.get(),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{compile, schema};
    use lexcipher_format::builder;
    use lexcipher_format::layout::MAX_FILE_LEN;
    use std::path::PathBuf;
    use zerocopy::IntoBytes;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap()
    }

    fn signed_policy(key: &Path, now: i64, days: u32) -> Vec<u8> {
        let yaml = format!(
            "schema_version: 1
profile_id: check-load-test
epoch: 1
validity: {{ days: {days} }}
backend: default
default_action: allow
crypto: {{}}
"
        );
        let prof = schema::parse(&yaml).unwrap();
        let compiled = compile::compile(&prof, now).unwrap();
        let sig = sign::sign(key, compiled.payload.as_bytes()).unwrap();
        let mut buf = vec![0u8; MAX_FILE_LEN];
        let n =
            builder::encode(&compiled.payload, SigAlg::EcdsaP384Sha384, &sig, &mut buf).unwrap();
        buf.truncate(n);
        buf
    }

    #[test]
    fn verify_loaded_catches_bad_sig_wrong_key_unsigned_and_expired() {
        let root = repo_root();
        let good_key = root.join("tests/keys/TEST-ONLY-policy-signing.pem");
        let wrong_key = root.join("tests/keys/TEST-ONLY-wrong-key.pem");
        let anchor_file = root.join("tests/keys/TEST-ONLY-anchors.hex");
        let anchors = sign::parse_anchors_file(&anchor_file).unwrap();
        assert_eq!(anchors.len(), 1);
        assert_eq!(anchors[0], sign::anchor(&good_key).unwrap());

        let now = 1_800_000_000;
        let bytes = signed_policy(&good_key, now, 30);

        // Valid signed policy passes.
        let p = verify_loaded(&bytes, "/p.bin", &anchors, false, now, 0x35).unwrap();
        assert_eq!(p.profile_id(), "check-load-test");

        // Wrong signing key → signature verification failed.
        let wrong = signed_policy(&wrong_key, now, 30);
        let e = verify_loaded(&wrong, "/p.bin", &anchors, false, now, 0x35).unwrap_err();
        assert!(e.contains("signature verification failed"), "{e}");

        // Tampered payload byte → signature verification failed.
        let mut tampered = bytes.clone();
        tampered[200] ^= 0xff;
        let e = verify_loaded(&tampered, "/p.bin", &anchors, false, now, 0x35).unwrap_err();
        assert!(e.contains("signature verification failed"), "{e}");

        // Expired → policy expired.
        let e =
            verify_loaded(&bytes, "/p.bin", &anchors, false, now + 31 * 86_400, 0x35).unwrap_err();
        assert!(e.contains("policy expired"), "{e}");

        // Empty anchors → clear message.
        let e = verify_loaded(&bytes, "/p.bin", &[], false, now, 0x35).unwrap_err();
        assert!(e.contains("no trust anchors"), "{e}");

        // Unsigned refused by default, accepted with --allow-unsigned.
        let prof = schema::parse(
            "schema_version: 1\nprofile_id: u\nepoch: 1\nvalidity: { days: 10 }\nbackend: default\ndefault_action: allow\ncrypto: {}\n",
        )
        .unwrap();
        let c = compile::compile(&prof, now).unwrap();
        let mut ubuf = vec![0u8; MAX_FILE_LEN];
        let un = builder::encode(&c.payload, SigAlg::None, b"", &mut ubuf).unwrap();
        let e = verify_loaded(&ubuf[..un], "/u.bin", &anchors, false, now, 0x35).unwrap_err();
        assert!(e.contains("not accepted"), "{e}");
        assert!(verify_loaded(&ubuf[..un], "/u.bin", &anchors, true, now, 0x35).is_ok());
    }

    #[test]
    fn loader_refuses_symlink_and_directory() {
        let dir = std::env::temp_dir().join(format!("lexcipher-check-load-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let target = dir.join("real.bin");
        std::fs::write(&target, b"x").unwrap();
        let link = dir.join("link.bin");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let e = run(&[link.to_string_lossy().into_owned()]).unwrap_err();
        assert!(e.contains("Too many levels of symbolic links"), "{e}");

        let e = run(&[dir.to_string_lossy().into_owned()]).unwrap_err();
        assert!(e.contains("not a regular file"), "{e}");

        let missing = dir.join("nope.bin");
        let e = run(&[missing.to_string_lossy().into_owned()]).unwrap_err();
        assert!(e.contains("cannot open"), "{e}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
