//! Certificate-chain signature digest enforcement (`x509.chain_signature`).
//!
//! Interposes `X509_verify_cert`: after libcrypto builds and validates the chain, each
//! verified certificate (excluding the trust anchor, which is trusted by configuration
//! per RFC 5280 §6.1) is checked against `policy.x509`.
//!
//! * `libssl` calls `X509_verify_cert` across the ELF object boundary, so TLS handshakes
//!   and direct `X509_verify_cert` callers (`openssl verify`, curl, Python `ssl`, …) are
//!   interposed. Internal calls inside `libcrypto` (`CMS_verify`, `PKCS7_verify`,
//!   `OCSP_basic_verify`) bind locally and are not interposed.
//! * Digestless / intrinsic signature algorithms (`ED25519`, `ED448`, `ML-DSA-*`,
//!   `SLH-DSA-*`) report `mdnid = NID_undef` and are exempt from the digest rule (they
//!   are governed by `crypto.algorithms.signatures`).

use crate::audit::{self, Decision};
use crate::ossl::{self, P};
use crate::policy;
use crate::sym::real;
use core::ffi::{c_int, c_uint};
use lexcipher_format::Verdict;
use lexcipher_format::model::RuleMode;
use lexcipher_format::registry::{self, AlgClass};

/// Header-stable OpenSSL ABI constants (`x509_vfy.h`, `obj_mac.h`).
const X509_V_ERR_APPLICATION_VERIFICATION: c_int = 50;
const X509_V_ERR_CA_MD_TOO_WEAK: c_int = 68;
const NID_UNDEF: c_int = 0;

type VerifyCb = unsafe extern "C" fn(c_int, P) -> c_int;

/// Explicit allowlist of signature algorithms that have no external digest (`mdnid == 0`).
///
/// Never matches `RSA`, `ECDSA`, `DSA`, `SM2`, or unknown names: if a malformed
/// certificate reports `mdnid == 0` with one of those, it fails closed.
fn is_digestless_signature(pk_name: &str) -> bool {
    let Some(def) = registry::lookup(AlgClass::Signature, pk_name) else {
        return false;
    };
    let canon = def.canonical();
    matches!(canon, "ED25519" | "ED448")
        || canon.starts_with("ML-DSA-")
        || canon.starts_with("SLH-DSA-")
}

/// Number of certificates in `chain[0..n]` to inspect (from leaf `0` up toward the top).
///
/// When `untrusted < n`, `chain[n - 1]` came from the trust store (the trust anchor —
/// self-signed root or partial-chain anchor), so we inspect `0..n - 1` (leaf plus every
/// intermediate, including any intermediate also present in the trust store).
/// When `untrusted >= n` (no trust anchor in the chain, e.g. overridden by a permissive
/// callback), every certificate in `0..n` is inspected.
fn check_limit(n: c_int, untrusted: c_int) -> usize {
    if n <= 0 {
        return 0;
    }
    if untrusted >= 0 && untrusted < n {
        (n - 1) as usize
    } else {
        n as usize
    }
}

fn set_ctx_state(ctx: P, err: c_int, depth: Option<c_int>, cert: Option<P>) {
    if let Some(f) = real!("X509_STORE_CTX_set_error"; fn(P, c_int)) {
        // SAFETY: caller's X509_STORE_CTX.
        unsafe { f(ctx, err) };
    }
    if let (Some(d), Some(f)) = (depth, real!("X509_STORE_CTX_set_error_depth"; fn(P, c_int))) {
        // SAFETY: caller's X509_STORE_CTX.
        unsafe { f(ctx, d) };
    }
    if let (Some(c), Some(f)) = (cert, real!("X509_STORE_CTX_set_current_cert"; fn(P, P))) {
        // SAFETY: caller's X509_STORE_CTX and chain-owned X509*.
        unsafe { f(ctx, c) };
    }
}

fn notify_verify_cb(ctx: P, err: c_int, depth: c_int, cert: P) {
    set_ctx_state(ctx, err, Some(depth), Some(cert));
    if let Some(get_cb) = real!("X509_STORE_CTX_get_verify_cb"; fn(P) -> Option<VerifyCb>) {
        // SAFETY: caller's X509_STORE_CTX; callback is null-checked via Option.
        if let Some(cb) = unsafe { get_cb(ctx) } {
            // SAFETY: non-null verify callback registered on `ctx` by the caller.
            // Invoked for diagnostics only: ignore any `1` return so a permissive
            // callback cannot bypass `enforce`, and restore all three context fields.
            unsafe {
                let _ = cb(0, ctx);
            }
        }
    }
    set_ctx_state(ctx, err, Some(depth), Some(cert));
}

fn enforce_chain(ctx: P) -> c_int {
    let p = match policy::get() {
        Ok(p) => p,
        Err(e) => {
            set_ctx_state(ctx, X509_V_ERR_APPLICATION_VERIFICATION, None, None);
            ossl::raise(
                c"X509_verify_cert",
                &format!("X509_verify_cert: no valid lexcipher policy ({e})"),
            );
            return 0;
        }
    };
    if p.x509.mode == RuleMode::Off as u8 || p.x509.chain_digests.is_empty() {
        return 1;
    }

    let (Some(get0_chain), Some(sk_num), Some(sk_value), Some(sig_info)) = (
        real!("X509_STORE_CTX_get0_chain"; fn(P) -> P),
        real!("OPENSSL_sk_num"; fn(P) -> c_int),
        real!("OPENSSL_sk_value"; fn(P, c_int) -> P),
        real!("X509_get_signature_info"; fn(P, *mut c_int, *mut c_int, *mut c_int, *mut c_uint) -> c_int),
    ) else {
        set_ctx_state(ctx, X509_V_ERR_APPLICATION_VERIFICATION, None, None);
        ossl::raise(
            c"X509_verify_cert",
            "X509_verify_cert: required libcrypto X.509 symbols unavailable",
        );
        return 0;
    };

    // SAFETY: `ctx` just succeeded in `X509_verify_cert`; `chain` is owned by `ctx`.
    let chain = unsafe { get0_chain(ctx) };
    if chain.is_null() {
        return 1;
    }
    // SAFETY: non-null STACK_OF(X509) owned by `ctx`.
    let n = unsafe { sk_num(chain) };
    if n <= 0 {
        return 1;
    }

    let untrusted = real!("X509_STORE_CTX_get_num_untrusted"; fn(P) -> c_int)
        // SAFETY: `ctx` is a valid X509_STORE_CTX.
        .map_or(n - 1, |f| unsafe { f(ctx) });
    let limit = check_limit(n, untrusted);
    if limit == 0 {
        return 1;
    }

    // Iterate top-down (intermediate → leaf), matching OpenSSL's `internal_verify`.
    for i in (0..limit).rev() {
        // SAFETY: `i < limit <= n`, so index is within `chain`.
        let cert = unsafe { sk_value(chain, i as c_int) };
        if cert.is_null() {
            continue;
        }
        let (mut md_nid, mut pk_nid, mut sec_bits, mut flags): (c_int, c_int, c_int, c_uint) =
            (0, 0, 0, 0);
        // SAFETY: valid X509* and live out-pointers.
        let ok = unsafe { sig_info(cert, &mut md_nid, &mut pk_nid, &mut sec_bits, &mut flags) };

        let (idx, alg): (Option<u8>, &str) = if ok != 1 {
            (None, "unknown-signature")
        } else if md_nid == NID_UNDEF {
            let pk_name = ossl::nid_name(pk_nid);
            if pk_name.is_some_and(is_digestless_signature) {
                continue;
            }
            (None, pk_name.unwrap_or("unknown-digest"))
        } else {
            let md_name = ossl::nid_name(md_nid);
            let idx = md_name.and_then(policy::digest_idx);
            let canon = idx
                .and_then(|id| registry::by_idx(AlgClass::Digest, id))
                .map_or(md_name.unwrap_or("unknown-digest"), |d| d.canonical());
            (idx, canon)
        };

        match p.eval_x509_chain(idx) {
            Verdict::Allow => {}
            Verdict::Audit(v) => {
                audit::event(
                    p,
                    false,
                    "x509",
                    alg,
                    Decision::AuditPass,
                    "x509.chain_signature",
                    Some(&v),
                );
            }
            Verdict::Deny(v) => {
                audit::event(
                    p,
                    false,
                    "x509",
                    alg,
                    Decision::EnforceDeny,
                    "x509.chain_signature",
                    Some(&v),
                );
                // Match libcrypto's own X509_verify_cert: report via X509_STORE_CTX +
                // verify_cb and leave the ERR queue clean so libssl's
                // SSL_R_CERTIFICATE_VERIFY_FAILED stays first for TLS clients like curl.
                notify_verify_cb(ctx, X509_V_ERR_CA_MD_TOO_WEAK, i as c_int, cert);
                return 0;
            }
        }
    }
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_verify_cert(ctx: P) -> c_int {
    let Some(real_verify) = real!("X509_verify_cert"; fn(P) -> c_int) else {
        return 0;
    };
    // SAFETY: caller's X509_STORE_CTX forwarded unchanged.
    let r = unsafe { real_verify(ctx) };
    if r != 1 || crate::busy() {
        return r;
    }
    crate::shield(0, || enforce_chain(ctx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digestless_allowlist_is_strict() {
        for ok in [
            "ED25519",
            "ED448",
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87",
            "id-ml-dsa-65",
            "SLH-DSA-SHA2-128s",
            "SLH-DSA-SHAKE-256f",
        ] {
            assert!(is_digestless_signature(ok), "{ok} should be exempt");
        }
        for bad in [
            "RSA",
            "rsaEncryption",
            "RSASSA-PSS",
            "ECDSA",
            "id-ecPublicKey",
            "DSA",
            "SM2",
            "RSA-SHA2-256",
            "ECDSA-SHA2-256",
            "UNDEF",
            "",
        ] {
            assert!(!is_digestless_signature(bad), "{bad} must NOT be exempt");
        }
    }

    #[test]
    fn chain_check_limit_cases() {
        assert_eq!(check_limit(-1, 0), 0); // error / empty
        assert_eq!(check_limit(0, 0), 0); // empty chain
        assert_eq!(check_limit(2, 1), 1); // [leaf, root] or [leaf, trusted_partial_inter] -> skip anchor
        assert_eq!(check_limit(3, 2), 2); // [leaf, inter, root] -> skip root
        assert_eq!(check_limit(3, 1), 2); // [leaf, inter_in_store, root] -> still check inter
        assert_eq!(check_limit(4, 2), 3); // [leaf, inter1, inter2_in_store, root] -> skip root
        assert_eq!(check_limit(1, 0), 0); // [pinned_self_signed] -> skip anchor
        assert_eq!(check_limit(1, 1), 1); // [untrusted_self_signed] -> check it
        assert_eq!(check_limit(2, 2), 2); // [untrusted_leaf, untrusted_inter] -> check both
    }
}
