//! Building our filtered `OSSL_ALGORITHM` tables from the inner backend.

use crate::{keymgmt, ops};
use core::ffi::{CStr, c_int};
use lexcipher_format::registry::{self, AlgClass};
use lexcipher_format::{AlgMode, Backend, Payload};
use lexcipher_ossl_sys::*;
use std::ffi::CString;

pub(crate) struct OpTable {
    pub op: c_int,
    /// Terminated with `OSSL_ALGORITHM::END`.
    pub algs: Vec<OSSL_ALGORITHM>,
    /// Owns the rewritten property strings referenced by `algs`.
    _props: Vec<CString>,
    /// Owns wrapped dispatch tables referenced by `algs`.
    _dispatch: Vec<Box<[OSSL_DISPATCH]>>,
    inner_algs: *const OSSL_ALGORITHM,
}

impl OpTable {
    pub(crate) fn release(&self, inner_prov: *mut OSSL_PROVIDER) {
        if !self.inner_algs.is_null() {
            // SAFETY: returned by query_operation on the same provider and op.
            unsafe { OSSL_PROVIDER_unquery_operation(inner_prov, self.op, self.inner_algs) };
        }
    }
}

fn class_of(op: c_int) -> Option<AlgClass> {
    Some(match op {
        x if x == OSSL_OP_DIGEST => AlgClass::Digest,
        x if x == OSSL_OP_CIPHER => AlgClass::Cipher,
        x if x == OSSL_OP_MAC => AlgClass::Mac,
        x if x == OSSL_OP_KDF => AlgClass::Kdf,
        x if x == OSSL_OP_RAND => AlgClass::Rand,
        x if x == OSSL_OP_KEYMGMT => AlgClass::Keymgmt,
        x if x == OSSL_OP_KEYEXCH => AlgClass::KeyExch,
        x if x == OSSL_OP_SIGNATURE => AlgClass::Signature,
        x if x == OSSL_OP_ASYM_CIPHER => AlgClass::AsymCipher,
        x if x == OSSL_OP_KEM => AlgClass::Kem,
        x if Some(x) == OSSL_OP_SKEYMGMT => AlgClass::Skeymgmt,
        _ => return None,
    })
}

/// Operations we re-export.
///
/// With the `default` backend we also export ENCODER/DECODER/STORE from it, so
/// the parent context needs no `base` (which exports MD5/SHA-1 from OpenSSL 3.6 on).
/// With `fips` (no encoders in fips.so) the parent still activates `base` until the
/// inner-`base` trampolines exist.
///
/// An `hsm` load (pkcs11-provider) exports everything a token key needs, including its
/// STORE (`pkcs11:` URIs) and its URI-PEM encoder/decoder, but never DIGEST (a digest the
/// policy denies must not come from the token, ADR-0027) or RAND (nothing needs the token's
/// RNG, and it would compete with the backend's DRBG chain).
fn exported_ops(backend: Backend, hsm: bool) -> Vec<c_int> {
    if hsm {
        let mut v = vec![
            OSSL_OP_CIPHER,
            OSSL_OP_MAC,
            OSSL_OP_KDF,
            OSSL_OP_KEYMGMT,
            OSSL_OP_KEYEXCH,
            OSSL_OP_SIGNATURE,
            OSSL_OP_ASYM_CIPHER,
            OSSL_OP_KEM,
            OSSL_OP_ENCODER,
            OSSL_OP_DECODER,
            OSSL_OP_STORE,
        ];
        v.extend(OSSL_OP_SKEYMGMT);
        return v;
    }
    let mut v = vec![
        OSSL_OP_DIGEST,
        OSSL_OP_CIPHER,
        OSSL_OP_MAC,
        OSSL_OP_KDF,
        OSSL_OP_RAND,
        OSSL_OP_KEYMGMT,
        OSSL_OP_KEYEXCH,
        OSSL_OP_SIGNATURE,
        OSSL_OP_ASYM_CIPHER,
        OSSL_OP_KEM,
    ];
    if let Some(sk) = OSSL_OP_SKEYMGMT {
        v.push(sk); // 3.5+: opaque symmetric keys, policed via AlgClass::Skeymgmt
    }
    if backend == Backend::Default {
        v.extend([OSSL_OP_ENCODER, OSSL_OP_DECODER, OSSL_OP_STORE]);
    }
    v
}

pub(crate) fn build_all(
    inner_prov: *mut OSSL_PROVIDER,
    policy: &Payload,
    backend: Backend,
    hsm: bool,
) -> Result<Vec<OpTable>, String> {
    let keys = key_inspectors(inner_prov);
    let prov = if hsm { HSM_NAME } else { NAME };
    exported_ops(backend, hsm)
        .into_iter()
        .map(|op| build_one(inner_prov, op, policy, keys, prov))
        .collect()
}

/// `get_params` of the backend's RSA and EC keymgmt: used to read key size / curve of
/// the keydata handed to signature, keyexch and asym-cipher `init`.
pub(crate) fn key_inspectors(inner_prov: *mut OSSL_PROVIDER) -> ops::KeyInspectors {
    let mut k = ops::KeyInspectors::default();
    let mut no_cache = 0;
    // SAFETY: loaded provider; terminated array or NULL; released below.
    unsafe {
        let algs = OSSL_PROVIDER_query_operation(inner_prov, OSSL_OP_KEYMGMT, &mut no_cache);
        if algs.is_null() {
            return k;
        }
        let mut a = algs;
        while !(*a).algorithm_names.is_null() {
            let names = CStr::from_ptr((*a).algorithm_names).to_string_lossy();
            let which = registry::lookup_names(AlgClass::Keymgmt, &names).map(|d| d.canonical());
            let mut d = (*a).implementation;
            while (*d).function_id != 0 {
                if (*d).function_id == OSSL_FUNC_KEYMGMT_GET_PARAMS
                    && let Some(f) = (*d).function
                {
                    let f = core::mem::transmute::<unsafe extern "C" fn(), ops::GetParams>(f);
                    match which {
                        Some("RSA") => k.rsa = Some(f),
                        Some("EC") => k.ec = Some(f),
                        Some("DH") => k.dh = Some(f),
                        _ => {}
                    }
                }
                d = d.add(1);
            }
            a = a.add(1);
        }
        OSSL_PROVIDER_unquery_operation(inner_prov, OSSL_OP_KEYMGMT, algs);
    }
    k
}

fn build_one(
    inner_prov: *mut OSSL_PROVIDER,
    op: c_int,
    policy: &Payload,
    keys: ops::KeyInspectors,
    prov: &str,
) -> Result<OpTable, String> {
    let mut no_cache = 0;
    // SAFETY: inner_prov is loaded; returns a static/terminated array or NULL.
    let inner_algs = unsafe { OSSL_PROVIDER_query_operation(inner_prov, op, &mut no_cache) };
    let mut t = OpTable {
        op,
        algs: Vec::new(),
        _props: Vec::new(),
        _dispatch: Vec::new(),
        inner_algs,
    };
    if inner_algs.is_null() {
        t.algs.push(OSSL_ALGORITHM::END);
        return Ok(t);
    }
    let class = class_of(op);
    let mut a = inner_algs;
    // SAFETY: walk until the terminating entry with NULL names.
    unsafe {
        while !(*a).algorithm_names.is_null() {
            let alg = *a;
            a = a.add(1);
            let names = CStr::from_ptr(alg.algorithm_names).to_string_lossy();
            let def = class.and_then(|c| registry::lookup_names(c, &names));
            let mode = match class {
                Some(c) => policy.alg_mode(c, def.map(|d| d.idx)),
                // ENCODER / DECODER / STORE only (de)serialise; every primitive they use
                // is fetched through the policed classes above.
                None => AlgMode::Allow,
            };
            // Denied algorithms are left out, except digests: those are exported and
            // refused at use (ops::Kind::DeniedDigest), so a probe for MD5 still finds it.
            if mode == AlgMode::Deny && op != OSSL_OP_DIGEST {
                continue;
            }
            let props = rewrite_props_as(
                if alg.property_definition.is_null() {
                    ""
                } else {
                    CStr::from_ptr(alg.property_definition)
                        .to_str()
                        .unwrap_or("")
                },
                prov,
            );
            let mut out = alg;
            out.property_definition = props.as_ptr();
            t._props.push(props);

            let canonical = def.map(|d| d.canonical());
            let wrapped = if op == OSSL_OP_KEYMGMT
                && let Some(kind) = canonical.and_then(keymgmt::RsaKind::from_name)
            {
                Some(keymgmt::wrap_gen(alg.implementation, kind)?)
            } else if let (Some(c), Some(kind)) = (class, ops::kind_for(op, canonical, mode)) {
                // Unregistered names (only reachable with a default of `audit`) keep
                // their first OpenSSL name for audit events; bounded by the backend's
                // algorithm count, so leaking is fine.
                let name: &'static str = canonical.unwrap_or_else(|| {
                    Box::leak(
                        names
                            .split(':')
                            .next()
                            .unwrap_or("?")
                            .to_owned()
                            .into_boxed_str(),
                    )
                });
                Some(ops::wrap(
                    alg.implementation,
                    op,
                    c,
                    def.map(|d| d.idx),
                    name,
                    kind,
                    keys,
                )?)
            } else {
                None
            };
            if let Some(w) = wrapped {
                out.implementation = w.as_ptr();
                t._dispatch.push(w);
            }
            t.algs.push(out);
        }
    }
    t.algs.push(OSSL_ALGORITHM::END);
    Ok(t)
}

/// `provider=` of what we export from a software backend.
pub(crate) const NAME: &str = "lexcipher";
/// `provider=` of what we export from pkcs11-provider. Distinct from [`NAME`], so the
/// generated `default_properties = ?provider=lexcipher` never prefers a token algorithm for
/// a software key or a fetch by name (e.g. generating a key in the token by accident).
pub(crate) const HSM_NAME: &str = "lexcipher-pkcs11";

/// `provider=default,fips=no` → `provider=lexcipher,fips=no`. Other properties (incl.
/// `fips=yes`) are preserved so FIPS-mode property queries still match.
#[cfg(test)]
fn rewrite_props(inner: &str) -> CString {
    rewrite_props_as(inner, NAME)
}

/// Same, for any provider name (`lexcipher-inner`).
pub(crate) fn rewrite_props_as(inner: &str, prov: &str) -> CString {
    let mut parts: Vec<&str> = inner
        .split(',')
        .filter(|p| !p.is_empty() && !p.trim_start().starts_with("provider="))
        .collect();
    let me = format!("provider={prov}");
    parts.insert(0, &me);
    CString::new(parts.join(",")).unwrap_or_else(|_| CString::new(me.clone()).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkcs11_load_exports_no_digest_or_rand() {
        for b in [Backend::Default, Backend::Fips] {
            let ops = exported_ops(b, true);
            assert!(!ops.contains(&OSSL_OP_DIGEST) && !ops.contains(&OSSL_OP_RAND));
            for op in [
                OSSL_OP_SIGNATURE,
                OSSL_OP_KEYMGMT,
                OSSL_OP_STORE,
                OSSL_OP_ASYM_CIPHER,
                OSSL_OP_KEYEXCH,
            ] {
                assert!(ops.contains(&op), "{op}");
            }
            let soft = exported_ops(b, false);
            assert!(soft.contains(&OSSL_OP_DIGEST) && soft.contains(&OSSL_OP_RAND));
        }
        assert_eq!(
            rewrite_props_as("provider=pkcs11", HSM_NAME)
                .to_str()
                .unwrap(),
            "provider=lexcipher-pkcs11"
        );
    }

    #[test]
    fn props() {
        assert_eq!(
            rewrite_props("provider=default").to_str().unwrap(),
            "provider=lexcipher"
        );
        assert_eq!(
            rewrite_props("provider=fips,fips=yes").to_str().unwrap(),
            "provider=lexcipher,fips=yes"
        );
        assert_eq!(rewrite_props("").to_str().unwrap(), "provider=lexcipher");
        assert_eq!(
            rewrite_props("fips=no,provider=default,input=der")
                .to_str()
                .unwrap(),
            "provider=lexcipher,fips=no,input=der"
        );
    }
}
