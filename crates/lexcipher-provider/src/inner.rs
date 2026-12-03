//! `lexcipher-inner`: policing inside our own inner library context.
//!
//! Some primitives are fetched by the *backend itself* from the inner libctx, never
//! through `lexcipher`: the PBKDF2 behind an encrypted PKCS#8 encoding / decoding (PBES2,
//! 2048 iterations in OpenSSL's encoder) is the one that matters for the rules. To police
//! it, a second, builtin provider is added to the inner libctx. It exports only the
//! *wrapped* backend PBKDF2 (same slot, same side table, same audit events as the outer
//! one — its provctx is the backend's provctx too), and the inner libctx prefers
//! it via the default property query `?provider=lexcipher-inner`. Everything else the backend
//! fetches internally keeps resolving to the backend.
//!
//! Limits: a backend that implements PBES2 without a libctx fetch (none known) would not
//! be seen; and if a policy *denies* PBKDF2 at table level, `lexcipher-inner` exports nothing
//! and internal use falls back to the backend (no profile does that: PBKDF2 is required by
//! TLS-free key storage).

use crate::{SyncTable, dispatch_fn, ffi_guard, ops, tables};
use core::ffi::{CStr, c_int, c_void};
use lexcipher_format::registry::{self, AlgClass};
use lexcipher_format::{AlgMode, Payload};
use lexcipher_ossl_sys::*;
use std::ffi::CString;
use std::sync::Mutex;

pub(crate) const NAME: &CStr = c"lexcipher-inner";

/// What `lexcipher-inner` serves for one load (owned by `ProvState`).
pub(crate) struct InnerTable {
    kdf: Vec<OSSL_ALGORITHM>,
    _props: Vec<CString>,
    _dispatch: Vec<Box<[OSSL_DISPATCH]>>,
    backend_kdfs: *const OSSL_ALGORITHM,
    pub prov: *mut OSSL_PROVIDER,
}

/// (backend provctx, table) handed from `install` to the builtin init on the same thread.
static PENDING: Mutex<Option<(usize, usize)>> = Mutex::new(None);
/// provctx → table, for `query_operation`.
static LOADS: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());

static DISPATCH: SyncTable<[OSSL_DISPATCH; 3]> = SyncTable([
    dispatch_fn!(
        OSSL_FUNC_PROVIDER_TEARDOWN,
        teardown as unsafe extern "C" fn(*mut c_void)
    ),
    dispatch_fn!(
        OSSL_FUNC_PROVIDER_QUERY_OPERATION,
        query as unsafe extern "C" fn(*mut c_void, c_int, *mut c_int) -> *const OSSL_ALGORITHM
    ),
    OSSL_DISPATCH::END,
]);

unsafe extern "C" fn init(
    _handle: *const OSSL_CORE_HANDLE,
    _in: *const OSSL_DISPATCH,
    out: *mut *const OSSL_DISPATCH,
    provctx: *mut *mut c_void,
) -> c_int {
    ffi_guard(0, || {
        let Some((pctx, table)) = PENDING.lock().ok().and_then(|mut g| g.take()) else {
            return 0;
        };
        if let Ok(mut l) = LOADS.lock() {
            l.push((pctx, table));
        }
        // SAFETY: out-pointers supplied by the core.
        unsafe {
            *out = DISPATCH.0.as_ptr();
            *provctx = pctx as *mut c_void;
        }
        1
    })
}

unsafe extern "C" fn teardown(provctx: *mut c_void) {
    ffi_guard((), || {
        if let Ok(mut l) = LOADS.lock() {
            l.retain(|(p, _)| *p != provctx as usize);
        }
    })
}

unsafe extern "C" fn query(
    provctx: *mut c_void,
    op: c_int,
    no_cache: *mut c_int,
) -> *const OSSL_ALGORITHM {
    ffi_guard(core::ptr::null(), || {
        if !no_cache.is_null() {
            // SAFETY: valid out-pointer from the core.
            unsafe { *no_cache = 0 };
        }
        if op != OSSL_OP_KDF {
            return core::ptr::null();
        }
        let Ok(l) = LOADS.lock() else {
            return core::ptr::null();
        };
        match l.iter().find(|(p, _)| *p == provctx as usize) {
            // SAFETY: the table outlives the provider (unloaded before ProvState drops it).
            Some((_, t)) => unsafe { (*(*t as *const InnerTable)).kdf.as_ptr() },
            None => core::ptr::null(),
        }
    })
}

/// Build the wrapped PBKDF2 table, register and load `lexcipher-inner` in `inner_ctx`, and
/// make the inner libctx prefer it. Any failure fails provider init (closed).
pub(crate) fn install(
    inner_ctx: *mut OSSL_LIB_CTX,
    inner_prov: *mut OSSL_PROVIDER,
    inner_provctx: *mut c_void,
    policy: &Payload,
) -> Result<Box<InnerTable>, String> {
    let mut t = Box::new(InnerTable {
        kdf: Vec::new(),
        _props: Vec::new(),
        _dispatch: Vec::new(),
        backend_kdfs: core::ptr::null(),
        prov: core::ptr::null_mut(),
    });
    let keys = tables::key_inspectors(inner_prov);
    let mut no_cache = 0;
    // SAFETY: loaded provider; terminated array or NULL; released in `release`.
    unsafe {
        t.backend_kdfs = OSSL_PROVIDER_query_operation(inner_prov, OSSL_OP_KDF, &mut no_cache);
        let mut a = t.backend_kdfs;
        while !a.is_null() && !(*a).algorithm_names.is_null() {
            let alg = *a;
            a = a.add(1);
            let names = CStr::from_ptr(alg.algorithm_names).to_string_lossy();
            let Some(def) = registry::lookup_names(AlgClass::Kdf, &names) else {
                continue;
            };
            if def.canonical() != "PBKDF2"
                || policy.alg_mode(AlgClass::Kdf, Some(def.idx)) == AlgMode::Deny
            {
                continue;
            }
            let w = ops::wrap(
                alg.implementation,
                OSSL_OP_KDF,
                AlgClass::Kdf,
                Some(def.idx),
                "PBKDF2",
                ops::Kind::Pbkdf2,
                keys,
            )?;
            let src = if alg.property_definition.is_null() {
                ""
            } else {
                CStr::from_ptr(alg.property_definition)
                    .to_str()
                    .unwrap_or("")
            };
            let props = tables::rewrite_props_as(src, "lexcipher-inner");
            let mut out = alg;
            out.implementation = w.as_ptr();
            out.property_definition = props.as_ptr();
            t._dispatch.push(w);
            t._props.push(props);
            t.kdf.push(out);
        }
    }
    t.kdf.push(OSSL_ALGORITHM::END);

    *PENDING
        .lock()
        .map_err(|_| "lexcipher-inner: lock poisoned")? =
        Some((inner_provctx as usize, &*t as *const InnerTable as usize));
    // SAFETY: valid ctx, static name and init function.
    let prov = unsafe {
        if OSSL_PROVIDER_add_builtin(inner_ctx, NAME.as_ptr(), init) != 1 {
            return Err("lexcipher-inner: OSSL_PROVIDER_add_builtin failed".into());
        }
        OSSL_PROVIDER_load(inner_ctx, NAME.as_ptr())
    };
    if prov.is_null() {
        t.release(inner_prov);
        return Err("lexcipher-inner: load failed".into());
    }
    t.prov = prov;
    // SAFETY: valid ctx, NUL-terminated query.
    if unsafe { EVP_set_default_properties(inner_ctx, c"?provider=lexcipher-inner".as_ptr()) } != 1
    {
        t.release(inner_prov);
        return Err("lexcipher-inner: EVP_set_default_properties failed".into());
    }
    Ok(t)
}

impl InnerTable {
    /// Unload `lexcipher-inner` and return the backend's KDF table. Call before the inner
    /// libctx is freed.
    pub(crate) fn release(&mut self, inner_prov: *mut OSSL_PROVIDER) {
        // SAFETY: both obtained in `install` from the same providers.
        unsafe {
            if !self.prov.is_null() {
                OSSL_PROVIDER_unload(self.prov);
                self.prov = core::ptr::null_mut();
            }
            if !self.backend_kdfs.is_null() {
                OSSL_PROVIDER_unquery_operation(inner_prov, OSSL_OP_KDF, self.backend_kdfs);
                self.backend_kdfs = core::ptr::null();
            }
        }
    }
}
