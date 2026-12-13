//! Operation-time policy checks.
//!
//! The backend's operation contexts are **not** wrapped: every function we don't
//! intercept keeps the backend's own pointer and receives the backend's own ctx. What we
//! need to decide later (key size / curve, PBKDF2 and HMAC parameters, which provider
//! load the ctx belongs to) is recorded in a side table keyed by the ctx pointer,
//! created in `newctx`, copied in `dupctx`, dropped in `freectx`.
//!
//! * `newctx` has no ctx yet, so it is a const-generic trampoline per *slot* (one slot
//!   per wrapped backend algorithm); every other intercepted function finds its slot
//!   through the side table.
//! * Decisions are taken at the operation itself (`sign`, `verify`, `derive`, `final`,
//!   `encrypt`, …): parameters such as the RSA padding or the KDF iteration count can
//!   change after `init`, so checking only at `init` would be bypassable.
//! * Algorithms in table mode `audit` emit a `audit_use` event from `newctx`.
//! * Digests in table mode `deny` are exported but refused at use (`update`, `final`,
//!   `squeeze`; the one-shot `digest` is removed). Software that only probes for a digest
//!   (CPython's `hashlib` creates an empty MD5 at import, and drops `hashlib.md5` when that
//!   fails) keeps working; hashing anything fails closed.

use crate::audit::{self, Decision};
use crate::{Reason, dispatch_fn, errors, ffi_guard, state};
use core::ffi::{CStr, c_char, c_int, c_void};
use lexcipher_format::model::padding;
use lexcipher_format::registry::{self, AlgClass};
use lexcipher_format::{
    AlgMode, DhOp, EcFacts, EcOp, HmacFacts, Payload, Pbkdf2Facts, RsaFacts, RsaOp, Verdict,
};
use lexcipher_ossl_sys::*;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

type Raw = unsafe extern "C" fn();
type NewA = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type NewB = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
type NewRand = unsafe extern "C" fn(*mut c_void, *mut c_void, *const OSSL_DISPATCH) -> *mut c_void;
type GenInit = unsafe extern "C" fn(*mut c_void, c_int, *const OSSL_PARAM) -> *mut c_void;
type Free = unsafe extern "C" fn(*mut c_void);
type Dup = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type Init3 = unsafe extern "C" fn(*mut c_void, *mut c_void, *const OSSL_PARAM) -> c_int;
type DigestInit =
    unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_void, *const OSSL_PARAM) -> c_int;
type Out6 =
    unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize, usize, *const u8, usize) -> c_int;
type In5 = unsafe extern "C" fn(*mut c_void, *const u8, usize, *const u8, usize) -> c_int;
type Out4 = unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize, usize) -> c_int;
type In3 = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
type Ctx1 = unsafe extern "C" fn(*mut c_void) -> c_int;
type KdfDerive = unsafe extern "C" fn(*mut c_void, *mut u8, usize, *const OSSL_PARAM) -> c_int;
type SetParams = unsafe extern "C" fn(*mut c_void, *const OSSL_PARAM) -> c_int;
pub(crate) type GetParams = unsafe extern "C" fn(*mut c_void, *mut OSSL_PARAM) -> c_int;
type MacInit = unsafe extern "C" fn(*mut c_void, *const u8, usize, *const OSSL_PARAM) -> c_int;
type Reset = unsafe extern "C" fn(*mut c_void);

/// Which checks a wrapped algorithm gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Only an `audit_use` event from newctx (table mode `audit`).
    AuditOnly,
    /// `RSA` or a composite `RSA-<digest>` sigalg (fixed digest).
    RsaSig {
        fixed_digest: Option<u8>,
        composite: bool,
    },
    /// `ECDSA` or a composite `ECDSA-<digest>` sigalg (fixed digest).
    EcdsaSig {
        fixed_digest: Option<u8>,
    },
    Ecdh,
    /// Finite-field `DH` key agreement (size of the key's prime).
    Dh,
    Pbkdf2,
    Hmac,
    RsaAsym,
    /// Digest in table mode `deny`: exported, refused at `update` / `final` / `squeeze`.
    DeniedDigest,
}

impl Kind {
    fn tracked(self) -> bool {
        self != Kind::AuditOnly
    }
}

struct Slot {
    inner_impl: usize,
    op: c_int,
    class: AlgClass,
    idx: Option<u8>,
    name: &'static str,
    kind: Kind,
    funcs: Vec<(c_int, Raw)>,
    /// Backend keymgmt `get_params` for the keys this algorithm uses (RSA or EC).
    key_get_params: Option<GetParams>,
}

impl Slot {
    fn f(&self, id: c_int) -> Option<Raw> {
        self.funcs.iter().find(|(i, _)| *i == id).map(|(_, f)| *f)
    }
}

const MAX_SLOTS: usize = 96;
static SLOTS: [OnceLock<Slot>; MAX_SLOTS] = [const { OnceLock::new() }; MAX_SLOTS];
static ALLOC: Mutex<usize> = Mutex::new(0);

fn slot(i: usize) -> &'static Slot {
    SLOTS[i]
        .get()
        .expect("slot initialised before its trampolines are exported")
}

/// Facts recorded per backend ctx.
#[derive(Clone, Copy, Default)]
struct Info {
    slot: usize,
    provctx: usize,
    key_bits: Option<u32>,
    /// `Some(None)` = key has a curve that is not in the registry.
    curve: Option<Option<u8>>,
    digest: Option<Option<u8>>,
    pbkdf2: Pbkdf2Facts,
    hmac: HmacFacts,
}

/// Keys are ctx pointers: already unique, so hash them as they are (SipHash costs more than
/// the lookup it protects, and nobody outside chooses these keys).
#[derive(Default, Clone, Copy)]
struct PtrHash(u64);
impl std::hash::Hasher for PtrHash {
    fn finish(&self) -> u64 {
        // Pointers are 16-byte aligned: drop the low bits, mix the rest.
        (self.0 >> 4).wrapping_mul(0x9E37_79B9_7F4A_7C15)
    }
    fn write(&mut self, b: &[u8]) {
        for x in b {
            self.0 = (self.0 << 8) | u64::from(*x);
        }
    }
    fn write_usize(&mut self, n: usize) {
        self.0 = n as u64;
    }
}
type CtxMap = HashMap<usize, Info, std::hash::BuildHasherDefault<PtrHash>>;

/// Facts per ctx, in 64 shards picked by the ctx pointer: threads working on different
/// contexts rarely take the same lock (one global lock cost 20 % at 8 threads).
const SHARDS: usize = 64;
static CTXS: [Mutex<Option<CtxMap>>; SHARDS] = [const { Mutex::new(None) }; SHARDS];

fn shard(ctx: *mut c_void) -> &'static Mutex<Option<CtxMap>> {
    let h = ((ctx as usize as u64) >> 4).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    &CTXS[(h >> 58) as usize]
}

fn info(ctx: *mut c_void) -> Option<Info> {
    shard(ctx)
        .lock()
        .ok()?
        .as_ref()?
        .get(&(ctx as usize))
        .copied()
}

fn update(ctx: *mut c_void, f: impl FnOnce(&mut Info)) {
    if let Ok(mut g) = shard(ctx).lock()
        && let Some(i) = g.as_mut().and_then(|m| m.get_mut(&(ctx as usize)))
    {
        f(i);
    }
}

fn insert(ctx: *mut c_void, i: Info) {
    if let Ok(mut g) = shard(ctx).lock() {
        g.get_or_insert_with(CtxMap::default)
            .insert(ctx as usize, i);
    }
}

fn remove(ctx: *mut c_void) {
    if let Ok(mut g) = shard(ctx).lock()
        && let Some(m) = g.as_mut()
    {
        m.remove(&(ctx as usize));
    }
}

/// Resolve the backend function `id` for a tracked ctx. Unknown ctx = fail closed.
fn backend<F: Copy>(ctx: *mut c_void, id: c_int) -> Option<(F, Info, &'static Slot)> {
    let Some(i) = info(ctx) else {
        errors::raise(
            Reason::OperationFail,
            "lexcipher: unknown operation context",
        );
        return None;
    };
    let s = slot(i.slot);
    let f = s.f(id)?;
    // SAFETY: `F` is the exact signature documented for `id` (caller contract); both are
    // plain function pointers of the same size.
    Some((unsafe { core::mem::transmute_copy::<Raw, F>(&f) }, i, s))
}

// ------------------------------------------------------------------------------------
// Parameter helpers

pub(crate) fn query_int(get: GetParams, obj: *mut c_void, key: &'static CStr) -> Option<c_int> {
    let mut v: c_int = 0;
    let mut p = [
        param(
            key,
            OSSL_PARAM_INTEGER,
            (&raw mut v).cast(),
            size_of::<c_int>(),
        ),
        PARAM_END,
    ];
    // SAFETY: backend get_params with its own object and a terminated request array.
    let ok = unsafe { get(obj, p.as_mut_ptr()) } == 1;
    (ok && p[0].return_size != usize::MAX).then_some(v)
}

fn query_str(get: GetParams, obj: *mut c_void, key: &'static CStr) -> Option<String> {
    let mut buf = [0u8; 80];
    let mut p = [
        param(
            key,
            OSSL_PARAM_UTF8_STRING,
            buf.as_mut_ptr().cast(),
            buf.len(),
        ),
        PARAM_END,
    ];
    // SAFETY: as above; the buffer outlives the call.
    let ok = unsafe { get(obj, p.as_mut_ptr()) } == 1;
    let n = p[0].return_size;
    if !ok || n == usize::MAX || n == 0 || n >= buf.len() {
        return None;
    }
    Some(String::from_utf8_lossy(&buf[..n]).into_owned())
}

/// UTF-8 string parameter from an input array (digest names).
fn in_str(params: *const OSSL_PARAM, key: &'static CStr) -> Option<String> {
    if params.is_null() {
        return None;
    }
    // SAFETY: terminated array from libcrypto.
    unsafe {
        let p = OSSL_PARAM_locate_const(params, key.as_ptr());
        let mut s: *const c_char = core::ptr::null();
        if p.is_null() || OSSL_PARAM_get_utf8_string_ptr(p, &mut s) != 1 || s.is_null() {
            return None;
        }
        Some(CStr::from_ptr(s).to_string_lossy().into_owned())
    }
}

/// Octet-string length of an input parameter (salt, key).
fn in_len(params: *const OSSL_PARAM, key: &'static CStr) -> Option<usize> {
    if params.is_null() {
        return None;
    }
    // SAFETY: terminated array from libcrypto.
    unsafe {
        let p = OSSL_PARAM_locate_const(params, key.as_ptr());
        (!p.is_null()).then(|| (*p).data_size)
    }
}

fn in_u64(params: *const OSSL_PARAM, key: &'static CStr) -> Option<u64> {
    if params.is_null() {
        return None;
    }
    // SAFETY: terminated array from libcrypto.
    unsafe {
        let p = OSSL_PARAM_locate_const(params, key.as_ptr());
        let mut v = 0u64;
        (!p.is_null() && OSSL_PARAM_get_uint64(p, &mut v) == 1).then_some(v)
    }
}

fn digest_idx(name: &str) -> Option<u8> {
    registry::lookup(AlgClass::Digest, name).map(|d| d.idx)
}

fn curve_idx(name: &str) -> Option<u8> {
    registry::lookup(AlgClass::Curve, name).map(|d| d.idx)
}

fn capture_key(s: &Slot, provkey: *mut c_void, i: &mut Info) {
    let (Some(get), false) = (s.key_get_params, provkey.is_null()) else {
        return;
    };
    match s.kind {
        Kind::RsaSig { .. } | Kind::RsaAsym => {
            i.key_bits = query_int(get, provkey, OSSL_PKEY_PARAM_BITS).map(|b| b as u32);
        }
        Kind::Dh => {
            i.key_bits = query_int(get, provkey, OSSL_PKEY_PARAM_BITS).map(|b| b.max(0) as u32);
        }
        Kind::EcdsaSig { .. } | Kind::Ecdh => {
            i.curve = Some(
                query_str(get, provkey, OSSL_PKEY_PARAM_GROUP_NAME).and_then(|c| curve_idx(&c)),
            );
        }
        _ => {}
    }
}

/// RSA `pad-mode` integer (include/openssl/rsa.h) → policy padding bit.
fn pad_bit(mode: c_int) -> Option<u8> {
    Some(match mode {
        1 => padding::PKCS1,
        3 => padding::NONE,
        4 => padding::OAEP,
        5 => padding::X931,
        6 => padding::PSS,
        _ => return None,
    })
}

// ------------------------------------------------------------------------------------
// Decisions

fn decide(
    i: &Info,
    s: &Slot,
    op: &str,
    rule: &str,
    eval: impl FnOnce(&Payload) -> Verdict,
) -> bool {
    let r = state::with_state(i.provctx as *mut c_void, |st| {
        let v = eval(&st.policy);
        audit::verdict(&st.policy, st.hsm, op, s.name, rule, &v);
        // The profile name only goes into a refusal message: no allocation on the allow path.
        let profile = match v {
            Verdict::Deny(_) => st.policy.profile_id().to_owned(),
            _ => String::new(),
        };
        (v, profile)
    });
    match r {
        None => {
            errors::raise(
                Reason::OperationFail,
                "lexcipher: no policy state for this context",
            );
            false
        }
        Some((Verdict::Deny(v), profile)) => {
            errors::raise(
                Reason::OperationFail,
                &format!(
                    "lexcipher: {op} with {} denied: {:?} (observed {}, required {}) [rule {rule}, profile {profile}]",
                    s.name, v.kind, v.observed, v.required
                ),
            );
            false
        }
        Some(_) => true,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    Sign,
    Verify,
}

fn check_sig(ctx: *mut c_void, i: &Info, s: &Slot, dir: Dir) -> bool {
    let (op, rsa_op, ec_op) = match dir {
        Dir::Sign => ("sign", RsaOp::Sign, EcOp::Sign),
        Dir::Verify => ("verify", RsaOp::Verify, EcOp::Verify),
    };
    match s.kind {
        Kind::RsaSig {
            fixed_digest,
            composite,
        } => {
            let gcp = s
                .f(OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS)
                // SAFETY: get_ctx_params has the GetParams shape.
                .map(|f| unsafe { core::mem::transmute::<Raw, GetParams>(f) });
            let pad = gcp
                .and_then(|g| query_int(g, ctx, OSSL_SIGNATURE_PARAM_PAD_MODE))
                .and_then(pad_bit)
                .or(composite.then_some(padding::PKCS1));
            let digest = gcp
                .and_then(|g| query_str(g, ctx, OSSL_SIGNATURE_PARAM_DIGEST))
                .map(|n| digest_idx(&n))
                .or(i.digest)
                .or(fixed_digest.map(Some));
            let facts = RsaFacts {
                bits: i.key_bits.unwrap_or(0),
                e: None,
                padding: pad,
                // Some(None) = a digest the registry does not know → never in an allow-set.
                digest_idx: digest.map(|d| d.unwrap_or(0)),
            };
            let rule = if dir == Dir::Sign {
                "rsa.sign"
            } else {
                "rsa.verify"
            };
            decide(i, s, op, rule, |p| p.eval_rsa(rsa_op, &facts))
        }
        Kind::EcdsaSig { fixed_digest } => {
            let gcp = s
                .f(OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS)
                // SAFETY: get_ctx_params has the GetParams shape.
                .map(|f| unsafe { core::mem::transmute::<Raw, GetParams>(f) });
            let digest = gcp
                .and_then(|g| query_str(g, ctx, OSSL_SIGNATURE_PARAM_DIGEST))
                .map(|n| digest_idx(&n))
                .or(i.digest)
                .or(fixed_digest.map(Some));
            let facts = EcFacts {
                curve_idx: i.curve.flatten(),
                // Some(None) = a digest the registry does not know → sentinel 0, never in an allow-set.
                digest_idx: digest.map(|d| d.unwrap_or(0)),
            };
            let rule = if dir == Dir::Sign {
                "ec.sign"
            } else {
                "ec.verify"
            };
            decide(i, s, op, rule, |p| p.eval_ec(ec_op, &facts))
        }
        _ => true,
    }
}

// ------------------------------------------------------------------------------------
// newctx trampolines (per slot)

fn on_new(si: usize, provctx: *mut c_void, ctx: *mut c_void) {
    if ctx.is_null() {
        return;
    }
    let s = slot(si);
    state::with_state(provctx, |st| {
        if st.policy.alg_mode(s.class, s.idx) == AlgMode::Audit {
            audit::event(
                &st.policy,
                st.hsm,
                s.class.label(),
                s.name,
                Decision::Use,
                "table",
                None,
            );
        }
    });
    if s.kind.tracked() {
        insert(
            ctx,
            Info {
                slot: si,
                provctx: provctx as usize,
                ..Info::default()
            },
        );
    }
}

fn new_fn<F: Copy>(si: usize, id: c_int) -> F {
    let f = slot(si).f(id).expect("newctx present");
    // SAFETY: F matches the documented signature of `id`.
    unsafe { core::mem::transmute_copy::<Raw, F>(&f) }
}

unsafe extern "C" fn new_a<const S: usize>(provctx: *mut c_void) -> *mut c_void {
    ffi_guard(core::ptr::null_mut(), || {
        let s = slot(S);
        let f: NewA = new_fn(S, newctx_id(s.op));
        // SAFETY: forward to the backend.
        let ctx = unsafe { f(provctx) };
        on_new(S, provctx, ctx);
        ctx
    })
}

unsafe extern "C" fn new_b<const S: usize>(
    provctx: *mut c_void,
    propq: *const c_char,
) -> *mut c_void {
    ffi_guard(core::ptr::null_mut(), || {
        let f: NewB = new_fn(S, OSSL_FUNC_SIGNATURE_NEWCTX);
        // SAFETY: forward to the backend.
        let ctx = unsafe { f(provctx, propq) };
        on_new(S, provctx, ctx);
        ctx
    })
}

unsafe extern "C" fn new_rand<const S: usize>(
    provctx: *mut c_void,
    parent: *mut c_void,
    pd: *const OSSL_DISPATCH,
) -> *mut c_void {
    ffi_guard(core::ptr::null_mut(), || {
        let f: NewRand = new_fn(S, OSSL_FUNC_RAND_NEWCTX);
        // SAFETY: forward to the backend.
        let ctx = unsafe { f(provctx, parent, pd) };
        on_new(S, provctx, ctx);
        ctx
    })
}

unsafe extern "C" fn gen_init_g<const S: usize>(
    provctx: *mut c_void,
    sel: c_int,
    params: *const OSSL_PARAM,
) -> *mut c_void {
    ffi_guard(core::ptr::null_mut(), || {
        let f: GenInit = new_fn(S, OSSL_FUNC_KEYMGMT_GEN_INIT);
        // SAFETY: forward to the backend.
        let ctx = unsafe { f(provctx, sel, params) };
        on_new(S, provctx, ctx);
        ctx
    })
}

fn newctx_id(op: c_int) -> c_int {
    match op {
        x if x == OSSL_OP_DIGEST => OSSL_FUNC_DIGEST_NEWCTX,
        x if x == OSSL_OP_CIPHER => OSSL_FUNC_CIPHER_NEWCTX,
        x if x == OSSL_OP_MAC => OSSL_FUNC_MAC_NEWCTX,
        x if x == OSSL_OP_KDF => OSSL_FUNC_KDF_NEWCTX,
        x if x == OSSL_OP_KEYEXCH => OSSL_FUNC_KEYEXCH_NEWCTX,
        x if x == OSSL_OP_ASYM_CIPHER => OSSL_FUNC_ASYM_CIPHER_NEWCTX,
        x if x == OSSL_OP_KEM => OSSL_FUNC_KEM_NEWCTX,
        x if x == OSSL_OP_KEYMGMT => OSSL_FUNC_KEYMGMT_NEW,
        _ => -1,
    }
}

// ------------------------------------------------------------------------------------
// ctx lifecycle (shared by every tracked op; the backend id differs per op)

fn free_id(op: c_int) -> c_int {
    match op {
        x if x == OSSL_OP_SIGNATURE => OSSL_FUNC_SIGNATURE_FREECTX,
        x if x == OSSL_OP_KEYEXCH => OSSL_FUNC_KEYEXCH_FREECTX,
        x if x == OSSL_OP_KDF => OSSL_FUNC_KDF_FREECTX,
        x if x == OSSL_OP_MAC => OSSL_FUNC_MAC_FREECTX,
        x if x == OSSL_OP_DIGEST => OSSL_FUNC_DIGEST_FREECTX,
        _ => OSSL_FUNC_ASYM_CIPHER_FREECTX,
    }
}

fn dup_id(op: c_int) -> c_int {
    match op {
        x if x == OSSL_OP_SIGNATURE => OSSL_FUNC_SIGNATURE_DUPCTX,
        x if x == OSSL_OP_KEYEXCH => OSSL_FUNC_KEYEXCH_DUPCTX,
        x if x == OSSL_OP_KDF => OSSL_FUNC_KDF_DUPCTX,
        x if x == OSSL_OP_MAC => OSSL_FUNC_MAC_DUPCTX,
        x if x == OSSL_OP_DIGEST => OSSL_FUNC_DIGEST_DUPCTX,
        _ => OSSL_FUNC_ASYM_CIPHER_DUPCTX,
    }
}

unsafe extern "C" fn freectx(ctx: *mut c_void) {
    ffi_guard((), || {
        if let Some(i) = info(ctx) {
            remove(ctx);
            let s = slot(i.slot);
            if let Some(f) = s.f(free_id(s.op)) {
                // SAFETY: backend freectx with its own ctx.
                unsafe { core::mem::transmute::<Raw, Free>(f)(ctx) };
            }
        }
    })
}

unsafe extern "C" fn dupctx(ctx: *mut c_void) -> *mut c_void {
    ffi_guard(core::ptr::null_mut(), || {
        let Some(i) = info(ctx) else {
            return core::ptr::null_mut();
        };
        let s = slot(i.slot);
        let Some(f) = s.f(dup_id(s.op)) else {
            return core::ptr::null_mut();
        };
        // SAFETY: backend dupctx with its own ctx.
        let n = unsafe { core::mem::transmute::<Raw, Dup>(f)(ctx) };
        if !n.is_null() {
            insert(n, i);
        }
        n
    })
}

// ------------------------------------------------------------------------------------
// signature

macro_rules! sig_init {
    ($name:ident, $id:expr) => {
        unsafe extern "C" fn $name(
            ctx: *mut c_void,
            provkey: *mut c_void,
            params: *const OSSL_PARAM,
        ) -> c_int {
            ffi_guard(0, || {
                let Some((f, _, s)) = backend::<Init3>(ctx, $id) else {
                    return 0;
                };
                // SAFETY: forward to the backend with its own ctx / keydata.
                let r = unsafe { f(ctx, provkey, params) };
                if r == 1 {
                    update(ctx, |i| {
                        capture_key(s, provkey, i);
                        i.digest = None;
                    });
                }
                r
            })
        }
    };
}
sig_init!(sign_init, OSSL_FUNC_SIGNATURE_SIGN_INIT);
sig_init!(verify_init, OSSL_FUNC_SIGNATURE_VERIFY_INIT);
sig_init!(verify_recover_init, OSSL_FUNC_SIGNATURE_VERIFY_RECOVER_INIT);

unsafe extern "C" fn sign_message_init(
    ctx: *mut c_void,
    k: *mut c_void,
    p: *const OSSL_PARAM,
) -> c_int {
    msg_init(ctx, k, p, OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT)
}
unsafe extern "C" fn verify_message_init(
    ctx: *mut c_void,
    k: *mut c_void,
    p: *const OSSL_PARAM,
) -> c_int {
    msg_init(ctx, k, p, OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT)
}
fn msg_init(
    ctx: *mut c_void,
    provkey: *mut c_void,
    params: *const OSSL_PARAM,
    id: Option<c_int>,
) -> c_int {
    ffi_guard(0, || {
        let Some(id) = id else { return 0 };
        let Some((f, _, s)) = backend::<Init3>(ctx, id) else {
            return 0;
        };
        // SAFETY: forward.
        let r = unsafe { f(ctx, provkey, params) };
        if r == 1 {
            update(ctx, |i| {
                capture_key(s, provkey, i);
                i.digest = None;
            });
        }
        r
    })
}

macro_rules! digest_init {
    ($name:ident, $id:expr) => {
        unsafe extern "C" fn $name(
            ctx: *mut c_void,
            md: *const c_char,
            provkey: *mut c_void,
            params: *const OSSL_PARAM,
        ) -> c_int {
            ffi_guard(0, || {
                let Some((f, _, s)) = backend::<DigestInit>(ctx, $id) else {
                    return 0;
                };
                // SAFETY: forward.
                let r = unsafe { f(ctx, md, provkey, params) };
                if r == 1 {
                    let d = (!md.is_null())
                        // SAFETY: NUL-terminated digest name from libcrypto.
                        .then(|| digest_idx(&unsafe { CStr::from_ptr(md) }.to_string_lossy()));
                    update(ctx, |i| {
                        capture_key(s, provkey, i);
                        i.digest = d;
                    });
                }
                r
            })
        }
    };
}
digest_init!(digest_sign_init, OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT);
digest_init!(digest_verify_init, OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT);

macro_rules! checked {
    ($name:ident, $ty:ty, $id:expr, $dir:expr, ($($a:ident: $t:ty),*)) => {
        unsafe extern "C" fn $name(ctx: *mut c_void, $($a: $t),*) -> c_int {
            ffi_guard(0, || {
                let Some((f, i, s)) = backend::<$ty>(ctx, $id) else { return 0 };
                if !check_sig(ctx, &i, s, $dir) {
                    return 0;
                }
                // SAFETY: forward.
                unsafe { f(ctx, $($a),*) }
            })
        }
    };
}
checked!(sign, Out6, OSSL_FUNC_SIGNATURE_SIGN, Dir::Sign, (a: *mut u8, b: *mut usize, c: usize, d: *const u8, e: usize));
checked!(digest_sign, Out6, OSSL_FUNC_SIGNATURE_DIGEST_SIGN, Dir::Sign, (a: *mut u8, b: *mut usize, c: usize, d: *const u8, e: usize));
checked!(verify_recover, Out6, OSSL_FUNC_SIGNATURE_VERIFY_RECOVER, Dir::Verify, (a: *mut u8, b: *mut usize, c: usize, d: *const u8, e: usize));
checked!(verify, In5, OSSL_FUNC_SIGNATURE_VERIFY, Dir::Verify, (a: *const u8, b: usize, c: *const u8, d: usize));
checked!(digest_verify, In5, OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, Dir::Verify, (a: *const u8, b: usize, c: *const u8, d: usize));
// Updates are checked too: a token (pkcs11-provider) starts its PKCS#11 operation on the
// first update, and an operation refused only at final would stay active in the token
// session, breaking the next operation on that key. Refusing here, before the backend
// sees any data, never starts it.
checked!(digest_sign_update, In3, OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, Dir::Sign, (a: *const u8, b: usize));
checked!(digest_verify_update, In3, OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE, Dir::Verify, (a: *const u8, b: usize));
checked!(digest_sign_final, Out4, OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, Dir::Sign, (a: *mut u8, b: *mut usize, c: usize));
checked!(digest_verify_final, In3, OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL, Dir::Verify, (a: *const u8, b: usize));

unsafe extern "C" fn sign_message_final(
    ctx: *mut c_void,
    a: *mut u8,
    b: *mut usize,
    c: usize,
) -> c_int {
    ffi_guard(0, || {
        let Some(id) = OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_FINAL else {
            return 0;
        };
        let Some((f, i, s)) = backend::<Out4>(ctx, id) else {
            return 0;
        };
        if !check_sig(ctx, &i, s, Dir::Sign) {
            return 0;
        }
        // SAFETY: forward.
        unsafe { f(ctx, a, b, c) }
    })
}

macro_rules! checked_opt {
    ($name:ident, $id:expr, $dir:expr) => {
        unsafe extern "C" fn $name(ctx: *mut c_void, a: *const u8, b: usize) -> c_int {
            ffi_guard(0, || {
                let Some(id) = $id else { return 0 };
                let Some((f, i, s)) = backend::<In3>(ctx, id) else {
                    return 0;
                };
                if !check_sig(ctx, &i, s, $dir) {
                    return 0;
                }
                // SAFETY: forward.
                unsafe { f(ctx, a, b) }
            })
        }
    };
}
checked_opt!(
    sign_message_update,
    OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_UPDATE,
    Dir::Sign
);
checked_opt!(
    verify_message_update,
    OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_UPDATE,
    Dir::Verify
);

unsafe extern "C" fn verify_message_final(ctx: *mut c_void) -> c_int {
    ffi_guard(0, || {
        let Some(id) = OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_FINAL else {
            return 0;
        };
        let Some((f, i, s)) = backend::<Ctx1>(ctx, id) else {
            return 0;
        };
        if !check_sig(ctx, &i, s, Dir::Verify) {
            return 0;
        }
        // SAFETY: forward.
        unsafe { f(ctx) }
    })
}

// ------------------------------------------------------------------------------------
// keyexch (ECDH curve rule, DH size rule)

unsafe extern "C" fn kx_init(
    ctx: *mut c_void,
    provkey: *mut c_void,
    params: *const OSSL_PARAM,
) -> c_int {
    ffi_guard(0, || {
        let Some((f, _, s)) = backend::<Init3>(ctx, OSSL_FUNC_KEYEXCH_INIT) else {
            return 0;
        };
        // SAFETY: forward.
        let r = unsafe { f(ctx, provkey, params) };
        if r == 1 {
            update(ctx, |i| {
                capture_key(s, provkey, i);
                i.digest = None;
            });
        }
        r
    })
}

unsafe extern "C" fn kx_derive(
    ctx: *mut c_void,
    out: *mut u8,
    outl: *mut usize,
    outsize: usize,
) -> c_int {
    ffi_guard(0, || {
        let Some((f, i, s)) = backend::<Out4>(ctx, OSSL_FUNC_KEYEXCH_DERIVE) else {
            return 0;
        };
        let ok = if s.kind == Kind::Dh {
            // Unknown size (no key seen at init) is 0: below any minimum.
            let bits = i.key_bits.unwrap_or(0);
            decide(&i, s, "derive", "dh.keyexch", |p| {
                p.eval_dh(DhOp::KeyExch, bits)
            })
        } else {
            let facts = EcFacts {
                curve_idx: i.curve.flatten(),
                digest_idx: None,
            };
            decide(&i, s, "derive", "ec.keyexch", |p| {
                p.eval_ec(EcOp::KeyExch, &facts)
            })
        };
        if !ok {
            return 0;
        }
        // SAFETY: forward.
        unsafe { f(ctx, out, outl, outsize) }
    })
}

// ------------------------------------------------------------------------------------
// kdf (PBKDF2 rule)

fn capture_pbkdf2(i: &mut Info, params: *const OSSL_PARAM) {
    if let Some(n) = in_u64(params, OSSL_KDF_PARAM_ITER) {
        i.pbkdf2.iterations = Some(n);
    }
    if let Some(n) = in_len(params, OSSL_KDF_PARAM_SALT) {
        i.pbkdf2.salt_len = Some(n);
    }
    if let Some(d) = in_str(params, OSSL_KDF_PARAM_DIGEST) {
        // Unknown digest name → idx 0, which is never in an allow-set.
        i.pbkdf2.digest_idx = Some(digest_idx(&d).unwrap_or(0));
    }
}

unsafe extern "C" fn kdf_set_params(ctx: *mut c_void, params: *const OSSL_PARAM) -> c_int {
    ffi_guard(0, || {
        let Some((f, _, _)) = backend::<SetParams>(ctx, OSSL_FUNC_KDF_SET_CTX_PARAMS) else {
            return 0;
        };
        // SAFETY: forward.
        let r = unsafe { f(ctx, params) };
        if r == 1 {
            update(ctx, |i| capture_pbkdf2(i, params));
        }
        r
    })
}

unsafe extern "C" fn kdf_reset(ctx: *mut c_void) {
    ffi_guard((), || {
        if let Some((f, _, _)) = backend::<Reset>(ctx, OSSL_FUNC_KDF_RESET) {
            // SAFETY: forward.
            unsafe { f(ctx) };
        }
        update(ctx, |i| i.pbkdf2 = Pbkdf2Facts::default());
    })
}

unsafe extern "C" fn kdf_derive(
    ctx: *mut c_void,
    key: *mut u8,
    keylen: usize,
    params: *const OSSL_PARAM,
) -> c_int {
    ffi_guard(0, || {
        let Some((f, mut i, s)) = backend::<KdfDerive>(ctx, OSSL_FUNC_KDF_DERIVE) else {
            return 0;
        };
        capture_pbkdf2(&mut i, params);
        let mut facts = i.pbkdf2;
        if facts.digest_idx.is_none() {
            facts.digest_idx = digest_idx("SHA1"); // OpenSSL's PBKDF2 default digest
        }
        if !decide(&i, s, "derive", "pbkdf2", |p| p.eval_pbkdf2(&facts)) {
            return 0;
        }
        // SAFETY: forward.
        unsafe { f(ctx, key, keylen, params) }
    })
}

// ------------------------------------------------------------------------------------
// mac (HMAC rule)

fn capture_hmac(i: &mut Info, params: *const OSSL_PARAM) {
    if let Some(n) = in_len(params, OSSL_MAC_PARAM_KEY) {
        i.hmac.key_len = Some(n);
    }
    if let Some(d) = in_str(params, OSSL_MAC_PARAM_DIGEST) {
        i.hmac.digest_bits = registry::lookup(AlgClass::Digest, &d).and_then(registry::digest_bits);
    }
}

unsafe extern "C" fn mac_init(
    ctx: *mut c_void,
    key: *const u8,
    keylen: usize,
    params: *const OSSL_PARAM,
) -> c_int {
    ffi_guard(0, || {
        let Some((f, _, _)) = backend::<MacInit>(ctx, OSSL_FUNC_MAC_INIT) else {
            return 0;
        };
        // SAFETY: forward.
        let r = unsafe { f(ctx, key, keylen, params) };
        if r == 1 {
            update(ctx, |i| {
                capture_hmac(i, params);
                if !key.is_null() {
                    i.hmac.key_len = Some(keylen);
                }
            });
        }
        r
    })
}

unsafe extern "C" fn mac_set_params(ctx: *mut c_void, params: *const OSSL_PARAM) -> c_int {
    ffi_guard(0, || {
        let Some((f, _, _)) = backend::<SetParams>(ctx, OSSL_FUNC_MAC_SET_CTX_PARAMS) else {
            return 0;
        };
        // SAFETY: forward.
        let r = unsafe { f(ctx, params) };
        if r == 1 {
            update(ctx, |i| capture_hmac(i, params));
        }
        r
    })
}

unsafe extern "C" fn mac_final(
    ctx: *mut c_void,
    out: *mut u8,
    outl: *mut usize,
    outsize: usize,
) -> c_int {
    ffi_guard(0, || {
        let Some((f, i, s)) = backend::<Out4>(ctx, OSSL_FUNC_MAC_FINAL) else {
            return 0;
        };
        let facts = i.hmac;
        if !decide(&i, s, "mac", "hmac", |p| p.eval_hmac(&facts)) {
            return 0;
        }
        // SAFETY: forward.
        unsafe { f(ctx, out, outl, outsize) }
    })
}

// ------------------------------------------------------------------------------------
// table-denied digests: refused at use

fn deny_digest(ctx: *mut c_void) -> c_int {
    let Some(i) = info(ctx) else {
        errors::raise(
            Reason::OperationFail,
            "lexcipher: unknown operation context",
        );
        return 0;
    };
    let s = slot(i.slot);
    let profile = state::with_state(i.provctx as *mut c_void, |st| {
        audit::event(
            &st.policy,
            st.hsm,
            s.class.label(),
            s.name,
            Decision::EnforceDeny,
            "table",
            None,
        );
        st.policy.profile_id().to_owned()
    })
    .unwrap_or_default();
    errors::raise(
        Reason::OperationFail,
        &format!(
            "lexcipher: digest {} denied by policy [rule table, profile {profile}]",
            s.name
        ),
    );
    0
}

unsafe extern "C" fn denied_update(ctx: *mut c_void, _in: *const u8, _inl: usize) -> c_int {
    ffi_guard(0, || deny_digest(ctx))
}

unsafe extern "C" fn denied_final(
    ctx: *mut c_void,
    _out: *mut u8,
    _outl: *mut usize,
    _outsize: usize,
) -> c_int {
    ffi_guard(0, || deny_digest(ctx))
}

// ------------------------------------------------------------------------------------
// asym cipher (RSA encrypt/decrypt rule)

macro_rules! asym_init {
    ($name:ident, $id:expr) => {
        unsafe extern "C" fn $name(
            ctx: *mut c_void,
            provkey: *mut c_void,
            params: *const OSSL_PARAM,
        ) -> c_int {
            ffi_guard(0, || {
                let Some((f, _, s)) = backend::<Init3>(ctx, $id) else {
                    return 0;
                };
                // SAFETY: forward.
                let r = unsafe { f(ctx, provkey, params) };
                if r == 1 {
                    update(ctx, |i| capture_key(s, provkey, i));
                }
                r
            })
        }
    };
}
asym_init!(enc_init, OSSL_FUNC_ASYM_CIPHER_ENCRYPT_INIT);
asym_init!(dec_init, OSSL_FUNC_ASYM_CIPHER_DECRYPT_INIT);

macro_rules! asym_op {
    ($name:ident, $id:expr, $op:literal) => {
        unsafe extern "C" fn $name(
            ctx: *mut c_void,
            out: *mut u8,
            outl: *mut usize,
            outsize: usize,
            inp: *const u8,
            inl: usize,
        ) -> c_int {
            ffi_guard(0, || {
                let Some((f, i, s)) = backend::<Out6>(ctx, $id) else {
                    return 0;
                };
                let pad = s
                    .f(OSSL_FUNC_ASYM_CIPHER_GET_CTX_PARAMS)
                    // SAFETY: get_ctx_params has the GetParams shape.
                    .map(|g| unsafe { core::mem::transmute::<Raw, GetParams>(g) })
                    .and_then(|g| query_int(g, ctx, OSSL_ASYM_CIPHER_PARAM_PAD_MODE))
                    .and_then(pad_bit);
                let facts = RsaFacts {
                    bits: i.key_bits.unwrap_or(0),
                    e: None,
                    padding: pad,
                    digest_idx: None,
                };
                if !decide(&i, s, $op, "rsa.asym_cipher", |p| {
                    p.eval_rsa(RsaOp::AsymCipher, &facts)
                }) {
                    return 0;
                }
                // SAFETY: forward.
                unsafe { f(ctx, out, outl, outsize, inp, inl) }
            })
        }
    };
}
asym_op!(encrypt, OSSL_FUNC_ASYM_CIPHER_ENCRYPT, "encrypt");
asym_op!(decrypt, OSSL_FUNC_ASYM_CIPHER_DECRYPT, "decrypt");

// ------------------------------------------------------------------------------------
// Building wrapped dispatch tables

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
            $f::<12>,
            $f::<13>,
            $f::<14>,
            $f::<15>,
            $f::<16>,
            $f::<17>,
            $f::<18>,
            $f::<19>,
            $f::<20>,
            $f::<21>,
            $f::<22>,
            $f::<23>,
            $f::<24>,
            $f::<25>,
            $f::<26>,
            $f::<27>,
            $f::<28>,
            $f::<29>,
            $f::<30>,
            $f::<31>,
            $f::<32>,
            $f::<33>,
            $f::<34>,
            $f::<35>,
            $f::<36>,
            $f::<37>,
            $f::<38>,
            $f::<39>,
            $f::<40>,
            $f::<41>,
            $f::<42>,
            $f::<43>,
            $f::<44>,
            $f::<45>,
            $f::<46>,
            $f::<47>,
            $f::<48>,
            $f::<49>,
            $f::<50>,
            $f::<51>,
            $f::<52>,
            $f::<53>,
            $f::<54>,
            $f::<55>,
            $f::<56>,
            $f::<57>,
            $f::<58>,
            $f::<59>,
            $f::<60>,
            $f::<61>,
            $f::<62>,
            $f::<63>,
            $f::<64>,
            $f::<65>,
            $f::<66>,
            $f::<67>,
            $f::<68>,
            $f::<69>,
            $f::<70>,
            $f::<71>,
            $f::<72>,
            $f::<73>,
            $f::<74>,
            $f::<75>,
            $f::<76>,
            $f::<77>,
            $f::<78>,
            $f::<79>,
            $f::<80>,
            $f::<81>,
            $f::<82>,
            $f::<83>,
            $f::<84>,
            $f::<85>,
            $f::<86>,
            $f::<87>,
            $f::<88>,
            $f::<89>,
            $f::<90>,
            $f::<91>,
            $f::<92>,
            $f::<93>,
            $f::<94>,
            $f::<95>,
        ]
    };
}

/// What to wrap for an algorithm, given its registry identity and table mode.
pub(crate) fn kind_for(op: c_int, canonical: Option<&str>, mode: AlgMode) -> Option<Kind> {
    let c = canonical.unwrap_or("");
    let fixed = |prefix: &str| c.strip_prefix(prefix).and_then(digest_idx);
    let k = match op {
        x if x == OSSL_OP_SIGNATURE && (c == "RSA" || c.starts_with("RSA-")) => Kind::RsaSig {
            fixed_digest: fixed("RSA-"),
            composite: c != "RSA",
        },
        x if x == OSSL_OP_SIGNATURE && (c == "ECDSA" || c.starts_with("ECDSA-")) => {
            Kind::EcdsaSig {
                fixed_digest: fixed("ECDSA-"),
            }
        }
        x if x == OSSL_OP_KEYEXCH && c == "ECDH" => Kind::Ecdh,
        x if x == OSSL_OP_KEYEXCH && c == "DH" => Kind::Dh,
        x if x == OSSL_OP_KDF && c == "PBKDF2" => Kind::Pbkdf2,
        x if x == OSSL_OP_MAC && c == "HMAC" => Kind::Hmac,
        x if x == OSSL_OP_ASYM_CIPHER && c == "RSA" => Kind::RsaAsym,
        x if x == OSSL_OP_DIGEST && mode == AlgMode::Deny => Kind::DeniedDigest,
        _ if mode == AlgMode::Deny => return None,
        _ if mode == AlgMode::Audit => Kind::AuditOnly,
        _ => return None,
    };
    // SKEYMGMT has no newctx; its use is governed at table level only.
    (Some(op) != OSSL_OP_SKEYMGMT).then_some(k)
}

/// Backend key inspectors (`get_params` of the RSA, EC and DH keymgmt), found once per load.
#[derive(Clone, Copy, Default)]
pub(crate) struct KeyInspectors {
    pub rsa: Option<GetParams>,
    pub ec: Option<GetParams>,
    /// Also reads DHX keys: OpenSSL's DH and DHX keymgmt share one key type.
    pub dh: Option<GetParams>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn wrap(
    inner: *const OSSL_DISPATCH,
    op: c_int,
    class: AlgClass,
    idx: Option<u8>,
    name: &'static str,
    kind: Kind,
    keys: KeyInspectors,
) -> Result<Box<[OSSL_DISPATCH]>, String> {
    let si = slot_for(inner, op, class, idx, name, kind, keys)?;
    let mut out = Vec::new();
    let mut d = inner;
    let tracked = kind.tracked();
    // SAFETY: terminated backend dispatch table.
    unsafe {
        while (*d).function_id != 0 {
            let id = (*d).function_id;
            let is = |x: c_int| id == x;
            let opt = |x: Option<c_int>| Some(id) == x;
            let e = match op {
                _ if is(newctx_id(op)) && op != OSSL_OP_SIGNATURE && op != OSSL_OP_RAND => {
                    dispatch_fn!(id, per_slot!(new_a, NewA)[si])
                }
                _ if op == OSSL_OP_SIGNATURE && is(OSSL_FUNC_SIGNATURE_NEWCTX) => {
                    dispatch_fn!(id, per_slot!(new_b, NewB)[si])
                }
                _ if op == OSSL_OP_RAND && is(OSSL_FUNC_RAND_NEWCTX) => {
                    dispatch_fn!(id, per_slot!(new_rand, NewRand)[si])
                }
                _ if op == OSSL_OP_KEYMGMT && is(OSSL_FUNC_KEYMGMT_GEN_INIT) => {
                    dispatch_fn!(id, per_slot!(gen_init_g, GenInit)[si])
                }
                _ if !tracked => *d,
                _ if is(free_id(op)) => dispatch_fn!(id, freectx as Free),
                _ if is(dup_id(op)) => dispatch_fn!(id, dupctx as Dup),
                x if x == OSSL_OP_SIGNATURE => match id {
                    _ if is(OSSL_FUNC_SIGNATURE_SIGN_INIT) => dispatch_fn!(id, sign_init as Init3),
                    _ if is(OSSL_FUNC_SIGNATURE_VERIFY_INIT) => {
                        dispatch_fn!(id, verify_init as Init3)
                    }
                    _ if is(OSSL_FUNC_SIGNATURE_VERIFY_RECOVER_INIT) => {
                        dispatch_fn!(id, verify_recover_init as Init3)
                    }
                    _ if opt(OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT) => {
                        dispatch_fn!(id, sign_message_init as Init3)
                    }
                    _ if opt(OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT) => {
                        dispatch_fn!(id, verify_message_init as Init3)
                    }
                    _ if is(OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT) => {
                        dispatch_fn!(id, digest_sign_init as DigestInit)
                    }
                    _ if is(OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT) => {
                        dispatch_fn!(id, digest_verify_init as DigestInit)
                    }
                    _ if is(OSSL_FUNC_SIGNATURE_SIGN) => dispatch_fn!(id, sign as Out6),
                    _ if is(OSSL_FUNC_SIGNATURE_DIGEST_SIGN) => {
                        dispatch_fn!(id, digest_sign as Out6)
                    }
                    _ if is(OSSL_FUNC_SIGNATURE_VERIFY_RECOVER) => {
                        dispatch_fn!(id, verify_recover as Out6)
                    }
                    _ if is(OSSL_FUNC_SIGNATURE_VERIFY) => dispatch_fn!(id, verify as In5),
                    _ if is(OSSL_FUNC_SIGNATURE_DIGEST_VERIFY) => {
                        dispatch_fn!(id, digest_verify as In5)
                    }
                    _ if is(OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE) => {
                        dispatch_fn!(id, digest_sign_update as In3)
                    }
                    _ if is(OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE) => {
                        dispatch_fn!(id, digest_verify_update as In3)
                    }
                    _ if opt(OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_UPDATE) => {
                        dispatch_fn!(id, sign_message_update as In3)
                    }
                    _ if opt(OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_UPDATE) => {
                        dispatch_fn!(id, verify_message_update as In3)
                    }
                    _ if is(OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL) => {
                        dispatch_fn!(id, digest_sign_final as Out4)
                    }
                    _ if is(OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL) => {
                        dispatch_fn!(id, digest_verify_final as In3)
                    }
                    _ if opt(OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_FINAL) => {
                        dispatch_fn!(id, sign_message_final as Out4)
                    }
                    _ if opt(OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_FINAL) => {
                        dispatch_fn!(id, verify_message_final as Ctx1)
                    }
                    _ => *d,
                },
                x if x == OSSL_OP_KEYEXCH => match id {
                    _ if is(OSSL_FUNC_KEYEXCH_INIT) => dispatch_fn!(id, kx_init as Init3),
                    _ if is(OSSL_FUNC_KEYEXCH_DERIVE) => dispatch_fn!(id, kx_derive as Out4),
                    _ if opt(OSSL_FUNC_KEYEXCH_DERIVE_SKEY) => {
                        d = d.add(1);
                        continue; // opaque-key path we cannot inspect: removed (fail closed)
                    }
                    _ => *d,
                },
                x if x == OSSL_OP_KDF => match id {
                    _ if is(OSSL_FUNC_KDF_SET_CTX_PARAMS) => {
                        dispatch_fn!(id, kdf_set_params as SetParams)
                    }
                    _ if is(OSSL_FUNC_KDF_RESET) => dispatch_fn!(id, kdf_reset as Reset),
                    _ if is(OSSL_FUNC_KDF_DERIVE) => dispatch_fn!(id, kdf_derive as KdfDerive),
                    _ if opt(OSSL_FUNC_KDF_DERIVE_SKEY) => {
                        d = d.add(1);
                        continue;
                    }
                    _ => *d,
                },
                x if x == OSSL_OP_MAC => match id {
                    _ if is(OSSL_FUNC_MAC_INIT) => dispatch_fn!(id, mac_init as MacInit),
                    _ if is(OSSL_FUNC_MAC_SET_CTX_PARAMS) => {
                        dispatch_fn!(id, mac_set_params as SetParams)
                    }
                    _ if is(OSSL_FUNC_MAC_FINAL) => dispatch_fn!(id, mac_final as Out4),
                    _ if opt(OSSL_FUNC_MAC_INIT_SKEY) => {
                        d = d.add(1);
                        continue;
                    }
                    _ => *d,
                },
                x if x == OSSL_OP_DIGEST => match id {
                    _ if is(OSSL_FUNC_DIGEST_UPDATE) => dispatch_fn!(id, denied_update as In3),
                    _ if is(OSSL_FUNC_DIGEST_FINAL) => dispatch_fn!(id, denied_final as Out4),
                    _ if opt(OSSL_FUNC_DIGEST_SQUEEZE) => dispatch_fn!(id, denied_final as Out4),
                    _ if is(OSSL_FUNC_DIGEST_DIGEST) => {
                        d = d.add(1);
                        continue; // one-shot without a ctx: removed
                    }
                    _ => *d,
                },
                x if x == OSSL_OP_ASYM_CIPHER => match id {
                    _ if is(OSSL_FUNC_ASYM_CIPHER_ENCRYPT_INIT) => {
                        dispatch_fn!(id, enc_init as Init3)
                    }
                    _ if is(OSSL_FUNC_ASYM_CIPHER_DECRYPT_INIT) => {
                        dispatch_fn!(id, dec_init as Init3)
                    }
                    _ if is(OSSL_FUNC_ASYM_CIPHER_ENCRYPT) => dispatch_fn!(id, encrypt as Out6),
                    _ if is(OSSL_FUNC_ASYM_CIPHER_DECRYPT) => dispatch_fn!(id, decrypt as Out6),
                    _ => *d,
                },
                _ => *d,
            };
            out.push(e);
            d = d.add(1);
        }
    }
    out.push(OSSL_DISPATCH::END);
    Ok(out.into_boxed_slice())
}

#[allow(clippy::too_many_arguments)]
fn slot_for(
    inner: *const OSSL_DISPATCH,
    op: c_int,
    class: AlgClass,
    idx: Option<u8>,
    name: &'static str,
    kind: Kind,
    keys: KeyInspectors,
) -> Result<usize, String> {
    let mut next = ALLOC.lock().map_err(|_| "slot allocator poisoned")?;
    if let Some(i) = SLOTS[..*next].iter().position(|s| {
        s.get()
            .is_some_and(|s| s.inner_impl == inner as usize && s.kind == kind)
    }) {
        return Ok(i);
    }
    if *next >= MAX_SLOTS {
        return Err(format!("operation slots exhausted (MAX_SLOTS={MAX_SLOTS})"));
    }
    let mut funcs = Vec::new();
    let mut d = inner;
    // SAFETY: terminated backend dispatch table.
    unsafe {
        while (*d).function_id != 0 {
            if let Some(f) = (*d).function {
                funcs.push(((*d).function_id, f));
            }
            d = d.add(1);
        }
    }
    let key_get_params = match kind {
        Kind::RsaSig { .. } | Kind::RsaAsym => keys.rsa,
        Kind::EcdsaSig { .. } | Kind::Ecdh => keys.ec,
        Kind::Dh => keys.dh,
        _ => None,
    };
    if key_get_params.is_none()
        && matches!(
            kind,
            Kind::RsaSig { .. } | Kind::RsaAsym | Kind::EcdsaSig { .. } | Kind::Ecdh | Kind::Dh
        )
    {
        return Err(format!(
            "{name}: backend has no keymgmt to inspect its keys"
        ));
    }
    let i = *next;
    SLOTS[i]
        .set(Slot {
            inner_impl: inner as usize,
            op,
            class,
            idx,
            name,
            kind,
            funcs,
            key_get_params,
        })
        .map_err(|_| "slot raced")?;
    *next += 1;
    Ok(i)
}

#[cfg(test)]
mod ctx_table {
    use super::*;

    #[test]
    fn facts_round_trip_and_contexts_spread_over_the_shards() {
        let mut used = [false; SHARDS];
        // Heap-like addresses: 16-byte aligned, close together.
        for k in 0..4096usize {
            let ctx = (0x5555_0000_0000 + k * 48) as *mut c_void;
            let i = Info {
                slot: k % 7,
                key_bits: Some(k as u32),
                ..Info::default()
            };
            insert(ctx, i);
            update(ctx, |x| x.curve = Some(Some(3)));
            let got = info(ctx).expect("inserted");
            assert_eq!(
                (got.slot, got.key_bits, got.curve),
                (k % 7, Some(k as u32), Some(Some(3)))
            );
            used[std::ptr::from_ref(shard(ctx))
                .addr()
                .wrapping_sub(CTXS.as_ptr().addr())
                / size_of::<Mutex<Option<CtxMap>>>()] = true;
            remove(ctx);
            assert!(info(ctx).is_none());
        }
        assert!(
            used.iter().all(|u| *u),
            "every shard should get some contexts"
        );
    }
}
