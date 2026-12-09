//! T2: RSA / RSA-PSS / EC / DH / DHX key-generation gate.
//!
//! Only the gen-context functions are wrapped. Keydata stays the backend's object, so
//! import/export/match/dup/free etc. are the backend's own pointers.
//!
//! `gen_init`, `gen_settable_params` and `gen_gettable_params` don't receive a gen
//! context we created, so they can't tell which backend algorithm they belong to.
//! They are const-generic trampolines, one per slot.

use crate::{Reason, audit, dispatch_fn, errors, ffi_guard, state};
use core::ffi::{c_int, c_void};
use lexcipher_format::eval::{EcFacts, RsaFacts};
use lexcipher_format::registry::{self, AlgClass};
use lexcipher_format::{DhOp, EcOp, RsaOp, Verdict};
use lexcipher_ossl_sys::*;
use std::sync::{Mutex, OnceLock};

type GenInitFn = unsafe extern "C" fn(*mut c_void, c_int, *const OSSL_PARAM) -> *mut c_void;
type GenSetTemplateFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;
type GenSetParamsFn = unsafe extern "C" fn(*mut c_void, *const OSSL_PARAM) -> c_int;
type GenSettableFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const OSSL_PARAM;
type GenGetParamsFn = unsafe extern "C" fn(*mut c_void, *mut OSSL_PARAM) -> c_int;
type GenFn = unsafe extern "C" fn(*mut c_void, OSSL_CALLBACK, *mut c_void) -> *mut c_void;
type GenCleanupFn = unsafe extern "C" fn(*mut c_void);
type KeyFreeFn = unsafe extern "C" fn(*mut c_void);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RsaKind {
    Rsa,
    RsaPss,
    Ec,
    Dh,
    Dhx,
}

impl RsaKind {
    /// From the registry canonical name of a keymgmt entry.
    pub(crate) fn from_name(canonical: &str) -> Option<Self> {
        match canonical {
            "RSA" => Some(Self::Rsa),
            "RSA-PSS" => Some(Self::RsaPss),
            "EC" => Some(Self::Ec),
            "DH" => Some(Self::Dh),
            "DHX" => Some(Self::Dhx),
            _ => None,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Rsa => "RSA",
            Self::RsaPss => "RSA-PSS",
            Self::Ec => "EC",
            Self::Dh => "DH",
            Self::Dhx => "DHX",
        }
    }
}

/// OpenSSL's RSA default modulus when the application sets no `bits`.
const OPENSSL_DEFAULT_RSA_BITS: u32 = 2048;

struct GenSlot {
    inner_impl: usize,
    kind: RsaKind,
    init: GenInitFn,
    set_template: Option<GenSetTemplateFn>,
    set_params: Option<GenSetParamsFn>,
    settable: Option<GenSettableFn>,
    get_params: Option<GenGetParamsFn>,
    gettable: Option<GenSettableFn>,
    gen_: GenFn,
    cleanup: Option<GenCleanupFn>,
    /// The keymgmt's own `get_params` (reads the curve of an EC template key, the size of
    /// a generated DH key).
    key_get_params: Option<crate::ops::GetParams>,
    /// The keymgmt's own `free` (drops a DH key generated against the policy).
    key_free: Option<KeyFreeFn>,
}

const MAX_SLOTS: usize = 12;
static SLOTS: [OnceLock<GenSlot>; MAX_SLOTS] = [const { OnceLock::new() }; MAX_SLOTS];
static ALLOC: Mutex<usize> = Mutex::new(0);

/// Per-keygen wrapper context. Everything libcrypto passes back to the gen functions
/// is this struct; the backend only ever sees `inner`.
struct GenWrap {
    inner: *mut c_void,
    slot: usize,
    provctx: *mut c_void,
    bits: Option<u32>,
    e: Option<u64>,
    /// EC: curve name from `group` (params or template key).
    group: Option<String>,
}

fn capture(w: &mut GenWrap, params: *const OSSL_PARAM) {
    if params.is_null() {
        return;
    }
    // SAFETY: `params` is a terminated array from libcrypto; getters validate types.
    unsafe {
        let p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_BITS.as_ptr());
        let mut v = 0usize;
        if !p.is_null() && OSSL_PARAM_get_size_t(p, &mut v) == 1 {
            w.bits = Some(u32::try_from(v).unwrap_or(u32::MAX));
        }
        let p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_E.as_ptr());
        let mut e = 0u64;
        if !p.is_null() {
            // Larger than 64 bits → certainly ≥ any min_e we enforce.
            w.e = Some(if OSSL_PARAM_get_uint64(p, &mut e) == 1 {
                e
            } else {
                u64::MAX
            });
        }
        let p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME.as_ptr());
        let mut g: *const core::ffi::c_char = core::ptr::null();
        if !p.is_null() && OSSL_PARAM_get_utf8_string_ptr(p, &mut g) == 1 && !g.is_null() {
            w.group = Some(core::ffi::CStr::from_ptr(g).to_string_lossy().into_owned());
        }
    }
}

fn slot(i: usize) -> &'static GenSlot {
    SLOTS[i]
        .get()
        .expect("slot initialised before its trampolines are exported")
}

unsafe extern "C" fn gen_init_t<const S: usize>(
    provctx: *mut c_void,
    selection: c_int,
    params: *const OSSL_PARAM,
) -> *mut c_void {
    ffi_guard(core::ptr::null_mut(), || {
        let s = slot(S);
        // SAFETY: forwarding the core's arguments to the backend's gen_init.
        let inner = unsafe { (s.init)(provctx, selection, params) };
        if inner.is_null() {
            return core::ptr::null_mut();
        }
        let mut w = GenWrap {
            inner,
            slot: S,
            provctx,
            bits: None,
            e: None,
            group: None,
        };
        capture(&mut w, params);
        Box::into_raw(Box::new(w)).cast()
    })
}

unsafe extern "C" fn gen_settable_t<const S: usize>(
    genctx: *mut c_void,
    provctx: *mut c_void,
) -> *const OSSL_PARAM {
    ffi_guard(core::ptr::null(), || {
        let inner = if genctx.is_null() {
            core::ptr::null_mut()
        } else {
            // SAFETY: non-null genctx is always a GenWrap we created.
            unsafe { (*genctx.cast::<GenWrap>()).inner }
        };
        // SAFETY: backend function with backend objects.
        slot(S)
            .settable
            .map_or(core::ptr::null(), |f| unsafe { f(inner, provctx) })
    })
}

unsafe extern "C" fn gen_gettable_t<const S: usize>(
    genctx: *mut c_void,
    provctx: *mut c_void,
) -> *const OSSL_PARAM {
    ffi_guard(core::ptr::null(), || {
        let inner = if genctx.is_null() {
            core::ptr::null_mut()
        } else {
            // SAFETY: as above.
            unsafe { (*genctx.cast::<GenWrap>()).inner }
        };
        // SAFETY: as above.
        slot(S)
            .gettable
            .map_or(core::ptr::null(), |f| unsafe { f(inner, provctx) })
    })
}

/// # Safety
/// `genctx` must be a `GenWrap` created by `gen_init_t`.
unsafe fn wrap_ref<'a>(genctx: *mut c_void) -> &'a mut GenWrap {
    // SAFETY: caller contract.
    unsafe { &mut *genctx.cast::<GenWrap>() }
}

unsafe extern "C" fn gen_set_template(genctx: *mut c_void, templ: *mut c_void) -> c_int {
    ffi_guard(0, || {
        // SAFETY: genctx is ours; templ is backend keydata.
        let w = unsafe { wrap_ref(genctx) };
        let s = slot(w.slot);
        if s.kind == RsaKind::Ec
            && let Some(get) = s.key_get_params
            && !templ.is_null()
        {
            let mut buf = [0u8; 80];
            let mut p = [
                param(
                    OSSL_PKEY_PARAM_GROUP_NAME,
                    OSSL_PARAM_UTF8_STRING,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                ),
                PARAM_END,
            ];
            // SAFETY: backend get_params on its own keydata with a terminated request.
            if unsafe { get(templ, p.as_mut_ptr()) } == 1 && p[0].return_size < buf.len() {
                w.group = Some(String::from_utf8_lossy(&buf[..p[0].return_size]).into_owned());
            }
        }
        // SAFETY: backend function called with its own genctx and keydata.
        s.set_template.map_or(0, |f| unsafe { f(w.inner, templ) })
    })
}

unsafe extern "C" fn gen_set_params(genctx: *mut c_void, params: *const OSSL_PARAM) -> c_int {
    ffi_guard(0, || {
        // SAFETY: genctx is ours.
        let w = unsafe { wrap_ref(genctx) };
        capture(w, params);
        // SAFETY: forward to backend with its own genctx.
        slot(w.slot)
            .set_params
            .map_or(1, |f| unsafe { f(w.inner, params) })
    })
}

unsafe extern "C" fn gen_get_params(genctx: *mut c_void, params: *mut OSSL_PARAM) -> c_int {
    ffi_guard(0, || {
        // SAFETY: genctx is ours.
        let w = unsafe { wrap_ref(genctx) };
        // SAFETY: forward.
        slot(w.slot)
            .get_params
            .map_or(0, |f| unsafe { f(w.inner, params) })
    })
}

unsafe extern "C" fn gen_gen(
    genctx: *mut c_void,
    cb: OSSL_CALLBACK,
    cbarg: *mut c_void,
) -> *mut c_void {
    ffi_guard(core::ptr::null_mut(), || {
        // SAFETY: genctx is ours.
        let w = unsafe { wrap_ref(genctx) };
        let s = slot(w.slot);
        match s.kind {
            RsaKind::Dh | RsaKind::Dhx => return dh_gen(w, s, cb, cbarg),
            RsaKind::Ec => {
                let curve = w
                    .group
                    .as_deref()
                    .and_then(|g| registry::lookup(AlgClass::Curve, g))
                    .map(|c| c.idx);
                let facts = EcFacts {
                    curve_idx: curve,
                    digest_idx: None,
                };
                if !allowed(w, s, "ec.keygen", |p| p.eval_ec(EcOp::Keygen, &facts)) {
                    return core::ptr::null_mut();
                }
            }
            RsaKind::Rsa | RsaKind::RsaPss => {
                let facts = RsaFacts {
                    bits: w.bits.unwrap_or(OPENSSL_DEFAULT_RSA_BITS),
                    e: w.e,
                    padding: None,
                    digest_idx: None,
                };
                if !allowed(w, s, "rsa.keygen", |p| p.eval_rsa(RsaOp::Keygen, &facts)) {
                    return core::ptr::null_mut();
                }
            }
        }
        // SAFETY: forward to the backend with its own genctx.
        unsafe { (s.gen_)(w.inner, cb, cbarg) }
    })
}

/// DH / DHX: the prime comes from a named group, a template key, explicit parameters or
/// is generated here (`pbits`), so the size is only certain once the backend is done.
/// Generate, read the size of `p`, and drop the key if the policy refuses it.
fn dh_gen(w: &GenWrap, s: &GenSlot, cb: OSSL_CALLBACK, cbarg: *mut c_void) -> *mut c_void {
    // SAFETY: forward to the backend with its own genctx.
    let key = unsafe { (s.gen_)(w.inner, cb, cbarg) };
    if key.is_null() {
        return key;
    }
    let bits = s
        .key_get_params
        .and_then(|g| crate::ops::query_int(g, key, OSSL_PKEY_PARAM_BITS))
        .map_or(0, |b| b.max(0) as u32);
    if allowed(w, s, "dh.keygen", |p| p.eval_dh(DhOp::Keygen, bits)) {
        return key;
    }
    if let Some(free) = s.key_free {
        // SAFETY: the backend's own free on the keydata it just returned to us.
        unsafe { free(key) };
    }
    core::ptr::null_mut()
}

/// Evaluate a keygen rule, emit its audit event, and raise the error of a denial.
fn allowed(
    w: &GenWrap,
    s: &GenSlot,
    rule: &str,
    eval: impl FnOnce(&lexcipher_format::Payload) -> Verdict,
) -> bool {
    let verdict = state::with_state(w.provctx, |st| {
        let v = eval(&st.policy);
        audit::verdict(&st.policy, st.hsm, "keygen", s.kind.name(), rule, &v);
        (v, st.policy.profile_id().to_owned())
    });
    match verdict {
        // Unknown provctx should be impossible; fail closed.
        None => {
            errors::raise(
                Reason::OperationFail,
                "lexcipher: no policy state for this provider context",
            );
            false
        }
        Some((Verdict::Deny(v), profile)) => {
            errors::raise(
                Reason::OperationFail,
                &format!(
                    "lexcipher: {} keygen denied: {:?} (observed {}, required {}) [rule {rule}, profile {profile}]",
                    s.kind.name(),
                    v.kind,
                    v.observed,
                    v.required
                ),
            );
            false
        }
        Some(_) => true,
    }
}

unsafe extern "C" fn gen_cleanup(genctx: *mut c_void) {
    ffi_guard((), || {
        if genctx.is_null() {
            return;
        }
        // SAFETY: genctx is a GenWrap we boxed in gen_init_t; cleanup is its last use.
        let w = unsafe { Box::from_raw(genctx.cast::<GenWrap>()) };
        if let Some(f) = slot(w.slot).cleanup {
            // SAFETY: backend cleanup of its own genctx.
            unsafe { f(w.inner) };
        }
    })
}

macro_rules! per_slot {
    ($f:ident, $ty:ty) => {
        [
            $f::<0> as $ty,
            $f::<1>,
            $f::<2>,
            $f::<3>,
            $f::<4>,
            $f::<5>,
            $f::<6>,
            $f::<7>,
            $f::<8>,
            $f::<9>,
            $f::<10>,
            $f::<11>,
        ]
    };
}

/// Find or allocate the slot for a backend dispatch table.
fn slot_for(inner: *const OSSL_DISPATCH, kind: RsaKind) -> Result<usize, String> {
    let mut next = ALLOC.lock().map_err(|_| "slot allocator poisoned")?;
    if let Some(i) = SLOTS[..*next]
        .iter()
        .position(|s| s.get().is_some_and(|s| s.inner_impl == inner as usize))
    {
        return Ok(i);
    }
    if *next >= MAX_SLOTS {
        return Err(format!("keymgmt slots exhausted (MAX_SLOTS={MAX_SLOTS})"));
    }
    let mut s = GenSlot {
        inner_impl: inner as usize,
        kind,
        init: none_init,
        set_template: None,
        set_params: None,
        settable: None,
        get_params: None,
        gettable: None,
        gen_: none_gen,
        cleanup: None,
        key_get_params: None,
        key_free: None,
    };
    let (mut have_init, mut have_gen) = (false, false);
    let mut d = inner;
    // SAFETY: terminated backend dispatch table; each pointer is cast back to the
    // signature documented for its function id.
    unsafe {
        while (*d).function_id != 0 {
            let id = (*d).function_id;
            if let Some(f) = (*d).function {
                use core::mem::transmute as t;
                #[allow(clippy::missing_transmute_annotations)] // target type is the field's type
                match id {
                    x if x == OSSL_FUNC_KEYMGMT_GEN_INIT => {
                        s.init = t::<unsafe extern "C" fn(), GenInitFn>(f);
                        have_init = true;
                    }
                    x if x == OSSL_FUNC_KEYMGMT_GEN_SET_TEMPLATE => s.set_template = Some(t(f)),
                    x if x == OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS => s.set_params = Some(t(f)),
                    x if x == OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS => s.settable = Some(t(f)),
                    x if Some(x) == OSSL_FUNC_KEYMGMT_GEN_GET_PARAMS => s.get_params = Some(t(f)),
                    x if Some(x) == OSSL_FUNC_KEYMGMT_GEN_GETTABLE_PARAMS => {
                        s.gettable = Some(t(f))
                    }
                    x if x == OSSL_FUNC_KEYMGMT_GEN => {
                        s.gen_ = t::<unsafe extern "C" fn(), GenFn>(f);
                        have_gen = true;
                    }
                    x if x == OSSL_FUNC_KEYMGMT_GEN_CLEANUP => s.cleanup = Some(t(f)),
                    x if x == OSSL_FUNC_KEYMGMT_GET_PARAMS => s.key_get_params = Some(t(f)),
                    x if x == OSSL_FUNC_KEYMGMT_FREE => s.key_free = Some(t(f)),
                    _ => {}
                }
            }
            d = d.add(1);
        }
    }
    if matches!(kind, RsaKind::Dh | RsaKind::Dhx)
        && (s.key_get_params.is_none() || s.key_free.is_none())
    {
        return Err(format!(
            "backend {} keymgmt has no get_params/free to check generated keys",
            kind.name()
        ));
    }
    if !(have_init && have_gen) {
        return Err(format!(
            "backend {} keymgmt has no gen_init/gen",
            kind.name()
        ));
    }
    let i = *next;
    SLOTS[i].set(s).map_err(|_| "slot raced")?;
    *next += 1;
    Ok(i)
}

unsafe extern "C" fn none_init(_: *mut c_void, _: c_int, _: *const OSSL_PARAM) -> *mut c_void {
    core::ptr::null_mut()
}
unsafe extern "C" fn none_gen(_: *mut c_void, _: OSSL_CALLBACK, _: *mut c_void) -> *mut c_void {
    core::ptr::null_mut()
}

/// Copy the backend's keymgmt dispatch, replacing the gen-context functions.
pub(crate) fn wrap_gen(
    inner: *const OSSL_DISPATCH,
    kind: RsaKind,
) -> Result<Box<[OSSL_DISPATCH]>, String> {
    let i = slot_for(inner, kind)?;
    let inits = per_slot!(gen_init_t, GenInitFn);
    let settables = per_slot!(gen_settable_t, GenSettableFn);
    let gettables = per_slot!(gen_gettable_t, GenSettableFn);
    let mut out = Vec::new();
    let mut d = inner;
    // SAFETY: terminated backend dispatch table.
    unsafe {
        while (*d).function_id != 0 {
            let id = (*d).function_id;
            let e = match id {
                x if x == OSSL_FUNC_KEYMGMT_GEN_INIT => dispatch_fn!(id, inits[i]),
                x if x == OSSL_FUNC_KEYMGMT_GEN_SET_TEMPLATE => {
                    dispatch_fn!(id, gen_set_template as GenSetTemplateFn)
                }
                x if x == OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS => {
                    dispatch_fn!(id, gen_set_params as GenSetParamsFn)
                }
                x if x == OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS => dispatch_fn!(id, settables[i]),
                x if Some(x) == OSSL_FUNC_KEYMGMT_GEN_GET_PARAMS => {
                    dispatch_fn!(id, gen_get_params as GenGetParamsFn)
                }
                x if Some(x) == OSSL_FUNC_KEYMGMT_GEN_GETTABLE_PARAMS => {
                    dispatch_fn!(id, gettables[i])
                }
                x if x == OSSL_FUNC_KEYMGMT_GEN => dispatch_fn!(id, gen_gen as GenFn),
                x if x == OSSL_FUNC_KEYMGMT_GEN_CLEANUP => {
                    dispatch_fn!(id, gen_cleanup as GenCleanupFn)
                }
                _ => *d, // Everything keydata-related is the backend's own pointer
            };
            out.push(e);
            d = d.add(1);
        }
    }
    out.push(OSSL_DISPATCH::END);
    Ok(out.into_boxed_slice())
}
