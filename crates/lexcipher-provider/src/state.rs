//! Per-load provider state and the provctx → state registry.
//!
//! Our provctx *is* the inner provider's provctx, so libcrypto hands it straight to the
//! backend's functions. Our own provider-level functions find their state by scanning a
//! small fixed array keyed by that pointer (lock-free reads).

use crate::{inner, loader, tables};
use core::ffi::{c_char, c_int, c_void};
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
    pub inner_prov: *mut OSSL_PROVIDER,
    pub inner_provctx: *mut c_void,
    pub policy: Payload,
    pub tables: Vec<tables::OpTable>,
    /// Wrapped PBKDF2 served inside the inner libctx.
    pub inner_police: Box<inner::InnerTable>,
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
        let (backend, cfg_path) = read_config(handle, in_)?;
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
        let inner_prov = unsafe { OSSL_PROVIDER_load(inner_ctx, name.as_ptr()) };
        if inner_prov.is_null() {
            // SAFETY: ctx created above, not shared yet.
            unsafe { OSSL_LIB_CTX_free(inner_ctx) };
            return Err(format!("cannot load backend provider '{}'", backend.name()));
        }
        let cleanup = || {
            // SAFETY: both created above and not shared yet.
            unsafe {
                OSSL_PROVIDER_unload(inner_prov);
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
        let policy = match unverified.verify(&InnerVerifier { ctx: inner_ctx }, &cx) {
            Ok(p) => *p,
            Err(e) => {
                cleanup();
                return Err(format!("{}: {e}", path.to_string_lossy()));
            }
        };

        // SAFETY: inner_prov is loaded.
        let inner_provctx = unsafe { OSSL_PROVIDER_get0_provider_ctx(inner_prov) };
        let tables = match tables::build_all(inner_prov, &policy, backend) {
            Ok(t) => t,
            Err(e) => {
                cleanup();
                return Err(e);
            }
        };
        let release_tables = |t: &[tables::OpTable]| t.iter().for_each(|t| t.release(inner_prov));
        let inner_police = match inner::install(inner_ctx, inner_prov, inner_provctx, &policy) {
            Ok(t) => t,
            Err(e) => {
                release_tables(&tables);
                cleanup();
                return Err(e);
            }
        };
        let st = Box::into_raw(Box::new(ProvState {
            inner_ctx,
            inner_prov,
            inner_provctx,
            policy,
            tables,
            inner_police,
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
        st.inner_police.release(inner_prov);
        release_tables(&st.tables);
        cleanup();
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
                st.inner_police.release(st.inner_prov);
                for t in &st.tables {
                    t.release(st.inner_prov);
                }
                // SAFETY: owned by this state.
                unsafe {
                    OSSL_PROVIDER_unload(st.inner_prov);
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

/// `backend = backend:fips|backend:default` (required) and `policy = <path>` (optional,
/// used by `lexcipherctl apply` to smoke-test a staged policy) from our openssl.cnf section via
/// core get_params.
fn read_config(
    handle: *const OSSL_CORE_HANDLE,
    in_: *const OSSL_DISPATCH,
) -> Result<(Backend, Option<String>), String> {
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
    let mut params = [
        param_utf8_ptr(c"backend", &mut val),
        param_utf8_ptr(c"policy", &mut pol),
        PARAM_END,
    ];
    // SAFETY: valid handle and terminated param array with live destinations.
    if unsafe { get_params(handle, params.as_mut_ptr()) } == 0 || val.is_null() {
        return Err("missing 'backend = backend:fips|backend:default' in the provider's openssl.cnf section".into());
    }
    // SAFETY: core returns NUL-terminated strings owned by the config.
    let s = unsafe { core::ffi::CStr::from_ptr(val) }.to_string_lossy();
    let policy = (!pol.is_null()).then(|| {
        // SAFETY: as above (non-null, NUL-terminated, owned by the config).
        unsafe { core::ffi::CStr::from_ptr(pol) }
            .to_string_lossy()
            .into_owned()
    });
    // Values are prefixed because OpenSSL treats a bare value that
    // matches a section name (e.g. the global section "default") as a section reference.
    let backend = s
        .strip_prefix("backend:")
        .and_then(Backend::from_name)
        .ok_or_else(|| {
            format!("invalid backend '{s}' (expected backend:fips | backend:default)")
        })?;
    Ok((backend, policy))
}
