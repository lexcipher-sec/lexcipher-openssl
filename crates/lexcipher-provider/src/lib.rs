//! `lexcipher` — OpenSSL 3 policy provider.
//!
//! * inner library context with the real backend (`default` or `fips`)
//! * provctx aliasing: our provctx *is* the inner provider's provctx, so
//!   every algorithm we don't inspect is exported with the backend's own dispatch table
//! * table-level allow / deny / audit for every operation
//! * operation-level RSA, EC, PBKDF2 and HMAC rules, TLS group / sigalg filtering
//! * signed policy (ECDSA P-384, compiled-in anchors), audit events
//!
//! Legacy low-level APIs never reach a provider; `lexcipher-guard` covers those.
#![allow(unsafe_code)] // FFI crate; every block carries a SAFETY comment.
#![allow(clippy::missing_transmute_annotations)] // dispatch tables: fn ptr ↔ `void (*)(void)` by design

/// `OSSL_PROV_PARAM_VERSION`: the crate version.
const VERSION: &core::ffi::CStr =
    match core::ffi::CStr::from_bytes_with_nul(concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes())
    {
        Ok(c) => c,
        Err(_) => panic!("version contains NUL"),
    };

/// `OSSL_PROV_PARAM_BUILDINFO`: "lexcipher <crate version>".
const BUILDINFO: &core::ffi::CStr = match core::ffi::CStr::from_bytes_with_nul(
    concat!("lexcipher ", env!("CARGO_PKG_VERSION"), "\0").as_bytes(),
) {
    Ok(c) => c,
    Err(_) => panic!("version contains NUL"),
};

mod audit;
mod errors;
mod foreign;
mod inner;
mod keymgmt;
mod loader;
mod ops;
mod state;
mod tables;

use core::ffi::{CStr, c_char, c_int, c_void};
use lexcipher_format::RuleMode;
use lexcipher_format::registry::{self, AlgClass};
use lexcipher_ossl_sys::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// Every `extern "C"` entry point runs inside this. A panic becomes `fail`.
pub(crate) fn ffi_guard<R>(fail: R, f: impl FnOnce() -> R) -> R {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(fail)
}

/// Thin `Sync` wrapper for static tables that contain raw pointers to static data.
#[repr(transparent)]
pub(crate) struct SyncTable<T>(pub T);
// SAFETY: only used for immutable statics whose pointers reference other statics.
unsafe impl<T> Sync for SyncTable<T> {}

macro_rules! dispatch_fn {
    ($id:expr, $f:expr) => {
        OSSL_DISPATCH {
            function_id: $id,
            function: Some(
                #[allow(unused_unsafe)]
                // SAFETY: OpenSSL dispatch tables store every function as `void (*)(void)`;
                // the core casts back to the exact signature documented for `$id`.
                unsafe {
                    core::mem::transmute::<_, unsafe extern "C" fn()>($f as *const ())
                },
            ),
        }
    };
}
pub(crate) use dispatch_fn;

static PROVIDER_DISPATCH: SyncTable<[OSSL_DISPATCH; 7]> = SyncTable([
    dispatch_fn!(
        OSSL_FUNC_PROVIDER_TEARDOWN,
        lexcipher_teardown as unsafe extern "C" fn(*mut c_void)
    ),
    dispatch_fn!(
        OSSL_FUNC_PROVIDER_GETTABLE_PARAMS,
        lexcipher_gettable_params as unsafe extern "C" fn(*mut c_void) -> *const OSSL_PARAM
    ),
    dispatch_fn!(
        OSSL_FUNC_PROVIDER_GET_PARAMS,
        lexcipher_get_params as unsafe extern "C" fn(*mut c_void, *mut OSSL_PARAM) -> c_int
    ),
    dispatch_fn!(
        OSSL_FUNC_PROVIDER_QUERY_OPERATION,
        lexcipher_query_operation
            as unsafe extern "C" fn(*mut c_void, c_int, *mut c_int) -> *const OSSL_ALGORITHM
    ),
    dispatch_fn!(
        OSSL_FUNC_PROVIDER_UNQUERY_OPERATION,
        lexcipher_unquery_operation
            as unsafe extern "C" fn(*mut c_void, c_int, *const OSSL_ALGORITHM)
    ),
    dispatch_fn!(
        OSSL_FUNC_PROVIDER_GET_CAPABILITIES,
        lexcipher_get_capabilities
            as unsafe extern "C" fn(
                *mut c_void,
                *const c_char,
                OSSL_CALLBACK,
                *mut c_void,
            ) -> c_int
    ),
    OSSL_DISPATCH::END,
]);

/// Provider entry point — the only exported symbol.
///
/// # Safety
/// Called by libcrypto with valid `handle`, `in_` (terminated dispatch), `out`, `provctx`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_provider_init(
    handle: *const OSSL_CORE_HANDLE,
    in_: *const OSSL_DISPATCH,
    out: *mut *const OSSL_DISPATCH,
    provctx: *mut *mut c_void,
) -> c_int {
    // Before any libcrypto call: a statically linked OpenSSL may be the one loading
    // us. Come up inert there instead of mixing two libcryptos (see `foreign`).
    if let Some(obj) = ffi_guard(None, || foreign::foreign_core(in_)) {
        ffi_guard((), || {
            audit::init_failed(&format!(
                "loaded by a foreign OpenSSL core in {obj}; serving no algorithms"
            ))
        });
        // SAFETY: `out`/`provctx` are valid out-pointers supplied by the core.
        unsafe {
            *out = foreign::INERT_DISPATCH.0.as_ptr();
            *provctx = core::ptr::null_mut();
        }
        return 1;
    }
    ffi_guard(0, || match state::ProvState::init(handle, in_) {
        Ok(inner_provctx) => {
            // SAFETY: `out`/`provctx` are valid out-pointers supplied by the core.
            unsafe {
                *out = PROVIDER_DISPATCH.0.as_ptr();
                *provctx = inner_provctx;
            }
            state::with_state(inner_provctx, |st| {
                let v = lexcipher_ossl_sys::runtime_version();
                let ver = format!("openssl-{}.{}", v.0, v.1);
                audit::event(
                    &st.policy,
                    st.hsm,
                    "load",
                    &ver,
                    audit::Decision::Loaded,
                    "provider",
                    None,
                );
            });
            1
        }
        Err(msg) => {
            errors::raise(
                Reason::InitFail,
                &format!("lexcipher: provider init refused: {msg}"),
            );
            audit::init_failed(&msg);
            0
        }
    })
}

unsafe extern "C" fn lexcipher_teardown(provctx: *mut c_void) {
    ffi_guard((), || state::ProvState::teardown(provctx))
}

static GETTABLE: SyncTable<[OSSL_PARAM; 5]> = SyncTable([
    param_defn(OSSL_PROV_PARAM_NAME),
    param_defn(OSSL_PROV_PARAM_VERSION),
    param_defn(OSSL_PROV_PARAM_BUILDINFO),
    OSSL_PARAM {
        data_type: OSSL_PARAM_INTEGER as u32,
        ..param_defn(OSSL_PROV_PARAM_STATUS)
    },
    PARAM_END,
]);

const fn param_defn(key: &'static core::ffi::CStr) -> OSSL_PARAM {
    OSSL_PARAM {
        key: key.as_ptr(),
        data_type: OSSL_PARAM_UTF8_PTR as u32,
        data: core::ptr::null_mut(),
        data_size: 0,
        return_size: 0,
    }
}

unsafe extern "C" fn lexcipher_gettable_params(_provctx: *mut c_void) -> *const OSSL_PARAM {
    GETTABLE.0.as_ptr()
}

unsafe extern "C" fn lexcipher_get_params(provctx: *mut c_void, params: *mut OSSL_PARAM) -> c_int {
    ffi_guard(0, || {
        let set = |key: &core::ffi::CStr, v: &'static core::ffi::CStr| {
            // SAFETY: `params` is a terminated array from the core; locate/set validate types.
            unsafe {
                let p = OSSL_PARAM_locate(params, key.as_ptr());
                !p.is_null() && OSSL_PARAM_set_utf8_ptr(p, v.as_ptr()) == 0
            }
        };
        let hsm = state::with_state(provctx, |s| s.hsm).unwrap_or(false);
        let name = if hsm {
            c"lexcipher crypto policy provider (pkcs11 keys)"
        } else {
            c"lexcipher crypto policy provider"
        };
        if set(OSSL_PROV_PARAM_NAME, name)
            || set(OSSL_PROV_PARAM_VERSION, VERSION)
            || set(OSSL_PROV_PARAM_BUILDINFO, BUILDINFO)
        {
            return 0;
        }
        // SAFETY: as above.
        unsafe {
            let p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS.as_ptr());
            if !p.is_null() && OSSL_PARAM_set_int(p, 1) == 0 {
                return 0;
            }
        }
        1
    })
}

unsafe extern "C" fn lexcipher_query_operation(
    provctx: *mut c_void,
    op: c_int,
    no_cache: *mut c_int,
) -> *const OSSL_ALGORITHM {
    ffi_guard(core::ptr::null(), || {
        if !no_cache.is_null() {
            // SAFETY: valid out-pointer from the core.
            unsafe { *no_cache = 0 };
        }
        state::with_state(provctx, |s| s.query(op)).unwrap_or(core::ptr::null())
    })
}

unsafe extern "C" fn lexcipher_unquery_operation(
    _provctx: *mut c_void,
    _op: c_int,
    _algs: *const OSSL_ALGORITHM,
) {
    // Tables live until teardown; nothing to release per query.
}

unsafe extern "C" fn lexcipher_get_capabilities(
    provctx: *mut c_void,
    capability: *const c_char,
    cb: OSSL_CALLBACK,
    arg: *mut c_void,
) -> c_int {
    ffi_guard(0, || {
        state::with_state(provctx, |s| {
            // TLS groups and sigalgs come from the software backend load. A token load
            // advertises none: libssl would otherwise also see pkcs11's static list (it
            // includes ffdhe groups although pkcs11 has no DH) and fetch from it by name.
            if s.hsm {
                return 1;
            }
            let tls = &s.policy.tls;
            let mode = RuleMode::from_u8(tls.mode).unwrap_or(RuleMode::Enforce);
            // SAFETY: NUL-terminated capability name from libssl.
            let cap = unsafe { CStr::from_ptr(capability) }.to_bytes();
            let (class, set, key) = match cap {
                b"TLS-GROUP" => (
                    AlgClass::TlsGroup,
                    tls.groups,
                    OSSL_CAPABILITY_TLS_GROUP_NAME,
                ),
                // libssl's sigalg names are the IANA ones ("mldsa65"), as in `openssl list
                // -tls-signature-algorithms` and our registry; `tls-sigalg-name` is the
                // OpenSSL name ("ML-DSA-65") and only used as a fallback alias.
                b"TLS-SIGALG" => (
                    AlgClass::TlsSigalg,
                    tls.sigalgs,
                    OSSL_CAPABILITY_TLS_SIGALG_IANA_NAME,
                ),
                _ => (
                    AlgClass::TlsGroup,
                    Default::default(),
                    OSSL_CAPABILITY_TLS_GROUP_NAME,
                ),
            };
            let filter = matches!(cap, b"TLS-GROUP" | b"TLS-SIGALG") && mode != RuleMode::Off;
            if !filter {
                // SAFETY: inner_prov is valid for the lifetime of the state.
                return unsafe {
                    OSSL_PROVIDER_get_capabilities(s.inner_prov, capability, cb, arg)
                };
            }
            let mut f = CapFilter {
                cb,
                arg,
                class,
                set,
                key,
                enforce: mode == RuleMode::Enforce,
                policy: &s.policy,
            };
            // SAFETY: `f` outlives the synchronous enumeration; cap_filter only reads it.
            unsafe {
                OSSL_PROVIDER_get_capabilities(
                    s.inner_prov,
                    capability,
                    Some(cap_filter),
                    (&raw mut f).cast(),
                )
            }
        })
        .unwrap_or(0)
    })
}

/// libssl learns TLS groups (and provider sigalgs such as ML-DSA) only
/// from provider capabilities, so dropping an entry here removes it from every TLS
/// handshake in the process. Classic sigalgs are built into libssl; they are governed
/// by the signature rules (T1) and the generated libssl config.
struct CapFilter<'a> {
    cb: OSSL_CALLBACK,
    arg: *mut c_void,
    class: AlgClass,
    set: lexcipher_format::layout::AlgSet,
    key: &'static CStr,
    enforce: bool,
    policy: &'a lexcipher_format::Payload,
}

unsafe extern "C" fn cap_filter(params: *const OSSL_PARAM, arg: *mut c_void) -> c_int {
    ffi_guard(0, || {
        // SAFETY: `arg` is the CapFilter passed by lexcipher_get_capabilities.
        let f = unsafe { &*arg.cast::<CapFilter>() };
        let get = |key: &CStr| {
            // SAFETY: terminated capability param array from the backend.
            unsafe {
                let p = OSSL_PARAM_locate_const(params, key.as_ptr());
                let mut s: *const c_char = core::ptr::null();
                if p.is_null() || OSSL_PARAM_get_utf8_string_ptr(p, &mut s) != 1 || s.is_null() {
                    None
                } else {
                    Some(CStr::from_ptr(s).to_string_lossy().into_owned())
                }
            }
        };
        let mut names = vec![get(f.key)];
        if f.class == AlgClass::TlsSigalg {
            names.push(get(OSSL_CAPABILITY_TLS_SIGALG_NAME));
        }
        let names: Vec<String> = names.into_iter().flatten().collect();
        let name = names.first().cloned();
        let allowed = names
            .iter()
            .filter_map(|n| registry::lookup(f.class, n))
            .any(|d| f.set.contains(d.idx));
        if !allowed {
            let n = name.as_deref().unwrap_or("?");
            // Not in the TLS list: the rule name says it all, there is no numeric violation.
            let decision = if f.enforce {
                audit::Decision::EnforceDeny
            } else {
                audit::Decision::AuditPass
            };
            audit::event(
                f.policy,
                false, // the pkcs11 load advertises no TLS capabilities
                "tls-capability",
                n,
                decision,
                f.class.label(),
                None,
            );
            if f.enforce {
                return 1; // skip this entry, keep enumerating
            }
        }
        // SAFETY: forward to libssl's callback with its own argument.
        f.cb.map_or(1, |cb| unsafe { cb(params, f.arg) })
    })
}

/// Reason codes we raise. All errors use `ERR_LIB_PROV`.
#[derive(Clone, Copy)]
pub(crate) enum Reason {
    InitFail,
    OperationFail,
}
