//! Per-load provider state and the provctx → state registry.
//!
//! Our provctx *is* the inner provider's provctx, so libcrypto hands it straight to the
//! backend's functions. Our own provider-level functions find their state by scanning a
//! small fixed array keyed by that pointer (lock-free reads).

use crate::{inner, loader, tables};
use core::ffi::{CStr, c_char, c_int, c_void};
use lexcipher_format::model::SigAlg;
use lexcipher_format::parse::{self, Context, SigVerifier};
use lexcipher_format::{Backend, Payload};
use lexcipher_ossl_sys::*;
use std::sync::atomic::{AtomicPtr, Ordering};

const MAX_LOADS: usize = 16;
static STATES: [AtomicPtr<ProvState>; MAX_LOADS] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_LOADS];

pub(crate) struct ProvState {
    pub inner_ctx: *mut OSSL_LIB_CTX,
    /// The provider whose algorithms we re-export: the software backend, or
    /// pkcs11-provider for an `hsm = hsm:pkcs11` load.
    pub inner_prov: *mut OSSL_PROVIDER,
    pub inner_provctx: *mut c_void,
    /// The software backend (`default` / `fips`). Same as `inner_prov` unless `hsm`.
    pub soft_prov: *mut OSSL_PROVIDER,
    /// This load wraps pkcs11-provider (HSM keys) instead of a software backend.
    pub hsm: bool,
    pub policy: Payload,
    pub tables: Vec<tables::OpTable>,
    /// Wrapped PBKDF2 served inside the inner libctx (from the software backend).
    pub inner_police: Box<inner::InnerTable>,
    /// pkcs11-provider configuration handed to `OSSL_PROVIDER_load_ex`; kept for the
    /// lifetime of the load.
    _hsm_params: Vec<std::ffi::CString>,
}

// SAFETY: immutable after init; raw pointers refer to libcrypto objects that are
// themselves thread-safe and outlive the state (freed only in teardown).
unsafe impl Send for ProvState {}
// SAFETY: see above.
unsafe impl Sync for ProvState {}

#[cfg(feature = "dev-unsigned-policy")]
const ACCEPTED_SIG_ALGS: &[SigAlg] = &[SigAlg::None, SigAlg::EcdsaP384Sha384];
#[cfg(not(feature = "dev-unsigned-policy"))]
const ACCEPTED_SIG_ALGS: &[SigAlg] = &[SigAlg::EcdsaP384Sha384];

include!(concat!(env!("OUT_DIR"), "/anchors.rs"));

/// ECDSA P-384 / SHA-384 over the payload, verified by the *backend* inside
/// our inner library context (so a `fips` backend verifies with the FIPS module). The
/// public keys are compiled in (`TRUST_ANCHORS`); keys are built from the raw point via
/// keymgmt only, so no decoder provider is needed.
struct InnerVerifier {
    ctx: *mut OSSL_LIB_CTX,
}

impl SigVerifier for InnerVerifier {
    fn verify(&self, alg: SigAlg, msg: &[u8], sig: &[u8]) -> bool {
        alg == SigAlg::EcdsaP384Sha384
            && TRUST_ANCHORS
                .iter()
                .any(|a| verify_p384(self.ctx, a, msg, sig))
    }
}

fn verify_p384(ctx: *mut OSSL_LIB_CTX, point: &[u8; 97], msg: &[u8], sig: &[u8]) -> bool {
    let mut pt = *point;
    let mut group = *b"P-384\0";
    let mut params = [
        param(
            OSSL_PKEY_PARAM_GROUP_NAME,
            OSSL_PARAM_UTF8_STRING,
            group.as_mut_ptr().cast(),
            5,
        ),
        param(
            OSSL_PKEY_PARAM_PUB_KEY,
            OSSL_PARAM_OCTET_STRING,
            pt.as_mut_ptr().cast(),
            97,
        ),
        PARAM_END,
    ];
    // SAFETY: plain libcrypto calls on objects created and freed here; every pointer
    // passed is valid for the duration of its call. Errors from a non-matching anchor
    // are popped so they don't leak into the application's error queue.
    unsafe {
        ERR_set_mark();
        let mut ok = false;
        let pctx = EVP_PKEY_CTX_new_from_name(ctx, c"EC".as_ptr(), core::ptr::null());
        let mut pkey: *mut EVP_PKEY = core::ptr::null_mut();
        if !pctx.is_null()
            && EVP_PKEY_fromdata_init(pctx) == 1
            && EVP_PKEY_fromdata(pctx, &mut pkey, EVP_PKEY_PUBLIC_KEY, params.as_mut_ptr()) == 1
        {
            let md = EVP_MD_CTX_new();
            ok = !md.is_null()
                && EVP_DigestVerifyInit_ex(
                    md,
                    core::ptr::null_mut(),
                    c"SHA2-384".as_ptr(),
                    ctx,
                    core::ptr::null(),
                    pkey,
                    core::ptr::null(),
                ) == 1
                && EVP_DigestVerify(md, sig.as_ptr(), sig.len(), msg.as_ptr(), msg.len()) == 1;
            EVP_MD_CTX_free(md);
        }
        EVP_PKEY_free(pkey);
        EVP_PKEY_CTX_free(pctx);
        ERR_pop_to_mark();
        ok
    }
}

impl ProvState {
    /// Provider initialisation. Returns the provctx to hand to the core.
    pub(crate) fn init(
        handle: *const OSSL_CORE_HANDLE,
        in_: *const OSSL_DISPATCH,
    ) -> Result<*mut c_void, String> {
        let Config {
            backend,
            policy: cfg_path,
            hsm,
        } = read_config(handle, in_)?;
        let (major, minor) = runtime_version();
        // The runtime libcrypto must have the major version whose headers we
        // were compiled against (3.x tier 1; 4.x experimental, tested in Wolfi).
        let built_major = ((OPENSSL_HEADER_VERSION_NUMBER >> 28) & 0xf) as u8;
        if major != built_major || !(3..=4).contains(&major) {
            return Err(format!(
                "built for OpenSSL {built_major}.x, running on {major}.{minor}"
            ));
        }

        let path = loader::policy_path(cfg_path.as_deref())?;
        let (buf, len) = loader::read_policy(&path)?;
        let unverified = parse::parse_unverified(&buf[..len]).map_err(|e| e.to_string())?;

        // SAFETY: handle/in_ come straight from OSSL_provider_init.
        let inner_ctx = unsafe { OSSL_LIB_CTX_new_from_dispatch(handle, in_) };
        if inner_ctx.is_null() {
            return Err("OSSL_LIB_CTX_new_from_dispatch failed".into());
        }
        let name: &core::ffi::CStr = match backend {
            Backend::Fips => c"fips",
            Backend::Default => c"default",
        };
        // SAFETY: valid ctx and NUL-terminated name.
        let soft_prov = unsafe { OSSL_PROVIDER_load(inner_ctx, name.as_ptr()) };
        if soft_prov.is_null() {
            // SAFETY: ctx created above, not shared yet.
            unsafe { OSSL_LIB_CTX_free(inner_ctx) };
            return Err(format!("cannot load backend provider '{}'", backend.name()));
        }
        // pkcs11-provider, loaded only after the policy is verified (below). Null otherwise.
        let mut hsm_prov: *mut OSSL_PROVIDER = core::ptr::null_mut();
        let cleanup = |hsm_prov: *mut OSSL_PROVIDER| {
            // SAFETY: all created above and not shared yet.
            unsafe {
                if !hsm_prov.is_null() {
                    OSSL_PROVIDER_unload(hsm_prov);
                }
                OSSL_PROVIDER_unload(soft_prov);
                OSSL_LIB_CTX_free(inner_ctx);
            }
        };

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let cx = Context {
            now_unix: now,
            loaded_backend: backend,
            openssl_version: (major << 4) | (minor.min(15)),
            accepted_sig_algs: ACCEPTED_SIG_ALGS,
        };
        // Verified while only the software backend is in the inner libctx, so the anchor
        // check can never be served by a token.
        let policy = match unverified.verify(&InnerVerifier { ctx: inner_ctx }, &cx) {
            Ok(p) => *p,
            Err(e) => {
                cleanup(hsm_prov);
                return Err(format!("{}: {e}", path.to_string_lossy()));
            }
        };

        let mut hsm_params = Vec::new();
        if let Some(h) = &hsm {
            match load_pkcs11(inner_ctx, h) {
                Ok((p, strings)) => {
                    hsm_prov = p;
                    hsm_params = strings;
                }
                Err(e) => {
                    cleanup(hsm_prov);
                    return Err(e);
                }
            }
        }
        let inner_prov = if hsm_prov.is_null() {
            soft_prov
        } else {
            hsm_prov
        };

        // SAFETY: both providers are loaded.
        let (inner_provctx, soft_provctx) = unsafe {
            (
                OSSL_PROVIDER_get0_provider_ctx(inner_prov),
                OSSL_PROVIDER_get0_provider_ctx(soft_prov),
            )
        };
        let tables = match tables::build_all(inner_prov, &policy, backend, hsm.is_some()) {
            Ok(t) => t,
            Err(e) => {
                cleanup(hsm_prov);
                return Err(e);
            }
        };
        let release_tables = |t: &[tables::OpTable]| t.iter().for_each(|t| t.release(inner_prov));
        // Backend-internal PBKDF2 (PKCS#8 en/decoders) is always the software backend's.
        let inner_police = match inner::install(inner_ctx, soft_prov, soft_provctx, &policy) {
            Ok(t) => t,
            Err(e) => {
                release_tables(&tables);
                cleanup(hsm_prov);
                return Err(e);
            }
        };
        let st = Box::into_raw(Box::new(ProvState {
            inner_ctx,
            inner_prov,
            inner_provctx,
            soft_prov,
            hsm: hsm.is_some(),
            policy,
            tables,
            inner_police,
            _hsm_params: hsm_params,
        }));
        for slot in &STATES {
            if slot
                .compare_exchange(
                    core::ptr::null_mut(),
                    st,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return Ok(inner_provctx);
            }
        }
        // SAFETY: `st` was never published.
        let mut st = unsafe { Box::from_raw(st) };
        st.inner_police.release(soft_prov);
        release_tables(&st.tables);
        cleanup(hsm_prov);
        Err(format!("more than {MAX_LOADS} concurrent provider loads"))
    }

    pub(crate) fn teardown(provctx: *mut c_void) {
        for slot in &STATES {
            let p = slot.load(Ordering::Acquire);
            // SAFETY: non-null entries are live states published by `init`.
            let owner = !p.is_null() && unsafe { (*p).inner_provctx } == provctx;
            if owner
                && slot
                    .compare_exchange(
                        p,
                        core::ptr::null_mut(),
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
            {
                // SAFETY: we just unpublished it; teardown is the last call for this load.
                let mut st = unsafe { Box::from_raw(p) };
                st.inner_police.release(st.soft_prov);
                for t in &st.tables {
                    t.release(st.inner_prov);
                }
                // SAFETY: owned by this state; pkcs11 (if any) before the backend it uses.
                unsafe {
                    if st.inner_prov != st.soft_prov {
                        OSSL_PROVIDER_unload(st.inner_prov);
                    }
                    OSSL_PROVIDER_unload(st.soft_prov);
                    OSSL_LIB_CTX_free(st.inner_ctx);
                }
                return;
            }
        }
    }

    pub(crate) fn query(&self, op: c_int) -> *const OSSL_ALGORITHM {
        self.tables
            .iter()
            .find(|t| t.op == op)
            .map_or(core::ptr::null(), |t| t.algs.as_ptr())
    }
}

/// Run `f` with the state that owns `provctx`.
pub(crate) fn with_state<R>(provctx: *mut c_void, f: impl FnOnce(&ProvState) -> R) -> Option<R> {
    for slot in &STATES {
        let p = slot.load(Ordering::Acquire);
        // SAFETY: published states stay alive until teardown of their own load.
        if !p.is_null() && unsafe { (*p).inner_provctx } == provctx {
            // SAFETY: as above.
            return Some(f(unsafe { &*p }));
        }
    }
    None
}

/// Our provider section.
struct Config {
    backend: Backend,
    policy: Option<String>,
    hsm: Option<HsmConfig>,
}

/// `hsm = hsm:pkcs11`: this load wraps pkcs11-provider instead of a software backend.
struct HsmConfig {
    /// pkcs11-provider module: `pkcs11` (the default modules directory) or a full path.
    module: String,
    /// `pkcs11-module-*` settings passed through to pkcs11-provider.
    params: Vec<(&'static CStr, String)>,
}

/// pkcs11-provider settings we pass through from our section (docs/provider-pkcs11.7.md).
/// `pkcs11-module-load-behavior` is not here: we always load early (our tables are built at
/// init). `pkcs11-module-block-operations` is merged with our own `digest`.
const PKCS11_KEYS: &[&CStr] = &[
    c"pkcs11-module-path",
    c"pkcs11-module-init-args",
    c"pkcs11-module-token-pin",
    c"pkcs11-module-allow-export",
    c"pkcs11-module-login-behavior",
    c"pkcs11-module-cache-pins",
    c"pkcs11-module-cache-keys",
    c"pkcs11-module-quirks",
    c"pkcs11-module-cache-sessions",
    c"pkcs11-module-encode-provider-uri-to-pem",
    c"pkcs11-module-assume-fips",
    c"pkcs11-module-default-slot-id",
    c"pkcs11-max-pin-length",
    c"pkcs11-module-block-operations",
];

/// Settings handed to pkcs11-provider: the section's ones, with two forced on top.
/// * `pkcs11-module-load-behavior = early`: pkcs11 registers its signature, asym-cipher,
///   keyexch, … tables only once the PKCS#11 module is initialised; our tables are built at
///   init, so anything registered later would be missing (and refused).
/// * `pkcs11-module-block-operations = digest` (plus any configured operations): a digest
///   the policy denies must never come from the token (ADR-0027), and SoftHSM re-enters
///   itself through a token digest (pkcs11-provider#845).
fn pkcs11_settings(params: &[(&'static CStr, String)]) -> Vec<(&'static CStr, String)> {
    let mut block = String::from("digest");
    let mut kv = Vec::new();
    for (k, v) in params {
        if *k == c"pkcs11-module-block-operations" {
            if !v.trim().is_empty() {
                block.push(' ');
                block.push_str(v.trim());
            }
        } else {
            kv.push((*k, v.clone()));
        }
    }
    kv.push((c"pkcs11-module-load-behavior", "early".into()));
    kv.push((c"pkcs11-module-block-operations", block));
    kv
}

/// Load pkcs11-provider into the inner libctx with [`pkcs11_settings`].
fn load_pkcs11(
    ctx: *mut OSSL_LIB_CTX,
    h: &HsmConfig,
) -> Result<(*mut OSSL_PROVIDER, Vec<std::ffi::CString>), String> {
    use std::ffi::CString;
    type LoadEx = unsafe extern "C" fn(
        *mut OSSL_LIB_CTX,
        *const c_char,
        *mut OSSL_PARAM,
    ) -> *mut OSSL_PROVIDER;
    // OpenSSL 3.2+: resolved at runtime (lexcipher-ossl-sys declares only the 3.0 ABI).
    // SAFETY: plain symbol lookup in the already loaded libcrypto.
    let sym = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"OSSL_PROVIDER_load_ex".as_ptr()) };
    if sym.is_null() {
        return Err("hsm:pkcs11 needs OpenSSL 3.2 or later (OSSL_PROVIDER_load_ex)".into());
    }
    // SAFETY: the documented signature of OSSL_PROVIDER_load_ex.
    let load_ex = unsafe { core::mem::transmute::<*mut c_void, LoadEx>(sym) };

    let kv = pkcs11_settings(&h.params);
    let mut strings = Vec::with_capacity(kv.len());
    for (_, v) in &kv {
        strings.push(CString::new(v.as_str()).map_err(|_| "NUL in a pkcs11 setting")?);
    }
    let mut params: Vec<OSSL_PARAM> = kv
        .iter()
        .zip(&strings)
        .map(|((k, _), v)| OSSL_PARAM {
            key: k.as_ptr(),
            data_type: OSSL_PARAM_UTF8_STRING as core::ffi::c_uint,
            data: v.as_ptr().cast_mut().cast(),
            data_size: v.as_bytes().len(),
            return_size: usize::MAX,
        })
        .collect();
    params.push(PARAM_END);
    let module = CString::new(h.module.as_str()).map_err(|_| "NUL in the pkcs11 module name")?;
    // SAFETY: valid ctx, NUL-terminated name, terminated param array whose strings live
    // in `strings` (returned to the caller and kept for the lifetime of the load).
    let p = unsafe { load_ex(ctx, module.as_ptr(), params.as_mut_ptr()) };
    if p.is_null() {
        return Err(format!(
            "cannot load pkcs11-provider '{}' (check pkcs11-module-path and the token)",
            h.module
        ));
    }
    Ok((p, strings))
}

/// `backend = backend:fips|backend:default` (required), `policy = <path>` (optional,
/// used by `lexcipherctl apply` to smoke-test a staged policy), and `hsm = hsm:pkcs11` with
/// pkcs11-provider settings (optional) from our openssl.cnf section via core get_params.
fn read_config(
    handle: *const OSSL_CORE_HANDLE,
    in_: *const OSSL_DISPATCH,
) -> Result<Config, String> {
    let mut get_params: Option<OSSL_core_get_params_fn> = None;
    let mut d = in_;
    // SAFETY: `in_` is a dispatch table terminated by function_id == 0.
    unsafe {
        while (*d).function_id != 0 {
            if (*d).function_id == OSSL_FUNC_CORE_GET_PARAMS {
                get_params = (*d).function.map(|f| {
                    core::mem::transmute::<unsafe extern "C" fn(), OSSL_core_get_params_fn>(f)
                });
            }
            d = d.add(1);
        }
    }
    let get_params = get_params.ok_or("core did not provide get_params")?;
    let mut val: *const c_char = core::ptr::null();
    let mut pol: *const c_char = core::ptr::null();
    let mut hsm: *const c_char = core::ptr::null();
    let mut module: *const c_char = core::ptr::null();
    let mut p11 = [core::ptr::null::<c_char>(); PKCS11_KEYS.len()];
    let mut params = vec![
        param_utf8_ptr(c"backend", &mut val),
        param_utf8_ptr(c"policy", &mut pol),
        param_utf8_ptr(c"hsm", &mut hsm),
        param_utf8_ptr(c"hsm-module", &mut module),
    ];
    for (k, dst) in PKCS11_KEYS.iter().zip(p11.iter_mut()) {
        params.push(param_utf8_ptr(k, dst));
    }
    params.push(PARAM_END);
    // SAFETY: valid handle and terminated param array with live destinations.
    if unsafe { get_params(handle, params.as_mut_ptr()) } == 0 || val.is_null() {
        return Err("missing 'backend = backend:fips|backend:default' in the provider's openssl.cnf section".into());
    }
    let owned = |p: *const c_char| {
        (!p.is_null()).then(|| {
            // SAFETY: core returns NUL-terminated strings owned by the config.
            unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
        })
    };
    let s = owned(val).unwrap_or_default();
    let policy = owned(pol);
    let hsm = match owned(hsm).as_deref() {
        None => None,
        Some("hsm:pkcs11") => Some(HsmConfig {
            module: owned(module).unwrap_or_else(|| "pkcs11".into()),
            params: PKCS11_KEYS
                .iter()
                .zip(p11)
                .filter_map(|(k, v)| owned(v).map(|v| (*k, v)))
                .collect(),
        }),
        Some(other) => return Err(format!("invalid hsm '{other}' (expected hsm:pkcs11)")),
    };
    // Values are prefixed because OpenSSL treats a bare value that
    // matches a section name (e.g. the global section "default") as a section reference.
    let backend = s
        .strip_prefix("backend:")
        .and_then(Backend::from_name)
        .ok_or_else(|| {
            format!("invalid backend '{s}' (expected backend:fips | backend:default)")
        })?;
    Ok(Config {
        backend,
        policy,
        hsm,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkcs11_settings_force_digest_block_and_early_load() {
        let kv = pkcs11_settings(&[]);
        assert_eq!(
            kv,
            vec![
                (c"pkcs11-module-load-behavior", "early".to_string()),
                (c"pkcs11-module-block-operations", "digest".to_string()),
            ]
        );
        let kv = pkcs11_settings(&[
            (c"pkcs11-module-path", "/usr/lib64/libsofthsm2.so".into()),
            (c"pkcs11-module-block-operations", " rand ".into()),
        ]);
        assert_eq!(
            kv[0],
            (c"pkcs11-module-path", "/usr/lib64/libsofthsm2.so".into())
        );
        assert_eq!(kv.last().unwrap().1, "digest rand");
        assert_eq!(kv.len(), 3);
    }

    #[test]
    fn load_behavior_is_not_configurable() {
        assert!(!PKCS11_KEYS.contains(&c"pkcs11-module-load-behavior"));
    }
}
