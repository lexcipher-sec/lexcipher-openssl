//! The libcrypto calls the guard itself makes, all resolved at run time (`sym::real!`).

use crate::sym::real;
use core::ffi::{CStr, c_char, c_int, c_uint, c_ulong, c_void};
use core::ptr::{null, null_mut};
use lexcipher_format::model::SigAlg;
use lexcipher_format::parse::SigVerifier;

pub(crate) type P = *mut c_void;

/// Header-stable OpenSSL ABI values (`err.h`, `core.h`, `evp.h`).
const ERR_LIB_PROV: c_int = 57;
const ERR_R_OPERATION_FAIL: c_int = 0xc0107;
const OSSL_PARAM_UTF8_STRING: c_uint = 4;
const OSSL_PARAM_OCTET_STRING: c_uint = 5;
const OSSL_PARAM_UTF8_PTR: c_uint = 6;
const EVP_PKEY_PUBLIC_KEY: c_int = 0x86;

#[repr(C)]
struct Param {
    key: *const c_char,
    data_type: c_uint,
    data: *mut c_void,
    data_size: usize,
    return_size: usize,
}

const PARAM_END: Param = Param {
    key: null(),
    data_type: 0,
    data: null_mut(),
    data_size: 0,
    return_size: 0,
};

fn cstr<'a>(p: *const c_char) -> Option<&'a str> {
    // SAFETY: OpenSSL returns NUL-terminated static or object-owned strings; the caller
    // only uses the result while the object lives.
    (!p.is_null()).then(|| unsafe { CStr::from_ptr(p) }.to_str().ok())?
}

/// `(major, minor)` of the libcrypto in this process.
pub(crate) fn version() -> Option<(u8, u8)> {
    let maj = real!("OPENSSL_version_major"; fn() -> c_uint)?;
    let min = real!("OPENSSL_version_minor"; fn() -> c_uint)?;
    // SAFETY: no arguments.
    unsafe { Some((maj() as u8, min() as u8)) }
}

/// Push "lexcipher: <msg>" onto the thread's OpenSSL error queue.
pub(crate) fn raise(func: &CStr, msg: &str) {
    type SetError = unsafe extern "C" fn(c_int, c_int, *const c_char, ...);
    let set = crate::sym::next(c"ERR_set_error");
    let (Some(new), Some(debug)) = (
        real!("ERR_new"; fn()),
        real!("ERR_set_debug"; fn(*const c_char, c_int, *const c_char)),
    ) else {
        return;
    };
    if set.is_null() {
        return;
    }
    // SAFETY: libcrypto's ERR_set_error, whose signature is `SetError`.
    let set = unsafe { core::mem::transmute::<*mut c_void, SetError>(set) };
    let msg = std::ffi::CString::new(msg.replace('\0', " ")).unwrap_or_default();
    // SAFETY: plain error-stack calls with NUL-terminated strings; the variadic call
    // passes exactly one `%s` argument.
    unsafe {
        new();
        debug(c"lexcipher-guard".as_ptr(), 0, func.as_ptr());
        set(
            ERR_LIB_PROV,
            ERR_R_OPERATION_FAIL,
            c"%s".as_ptr(),
            msg.as_ptr(),
        );
    }
}

/// `EVP_MD` → (name, output bits).
pub(crate) fn md_info(md: P) -> Option<(&'static str, u16)> {
    if md.is_null() {
        return None;
    }
    let name = real!("EVP_MD_get0_name"; fn(P) -> *const c_char)?;
    let size = real!("EVP_MD_get_size"; fn(P) -> c_int)?;
    // SAFETY: `md` is the caller's EVP_MD; its name is static for legacy method objects
    // and lives as long as a fetched one, which outlives the hook call.
    let (n, s) = unsafe { (name(md), size(md)) };
    Some((cstr(n)?, u16::try_from(s.max(0)).ok()?.saturating_mul(8)))
}

pub(crate) fn hmac_ctx_md(ctx: P) -> P {
    match real!("HMAC_CTX_get_md"; fn(P) -> P) {
        // SAFETY: caller's HMAC_CTX.
        Some(f) if !ctx.is_null() => unsafe { f(ctx) },
        _ => null_mut(),
    }
}

/// Short name of a NID (`OBJ_nid2sn`).
pub(crate) fn nid_name(nid: c_int) -> Option<&'static str> {
    let f = real!("OBJ_nid2sn"; fn(c_int) -> *const c_char)?;
    // SAFETY: returns a static string or NULL.
    cstr(unsafe { f(nid) })
}

pub(crate) fn rsa_bits(rsa: P) -> u32 {
    match real!("RSA_bits"; fn(P) -> c_int) {
        // SAFETY: caller's RSA.
        Some(f) if !rsa.is_null() => unsafe { f(rsa) }.max(0) as u32,
        _ => 0,
    }
}

/// Size of a legacy `DH`'s prime `p` (0 = no parameters yet).
pub(crate) fn dh_bits(dh: P) -> u32 {
    match real!("DH_bits"; fn(P) -> c_int) {
        // SAFETY: caller's DH.
        Some(f) if !dh.is_null() => unsafe { f(dh) }.max(0) as u32,
        _ => 0,
    }
}

pub(crate) fn rsa_e(rsa: P) -> Option<u64> {
    let get_e = real!("RSA_get0_e"; fn(P) -> P)?;
    if rsa.is_null() {
        return None;
    }
    // SAFETY: caller's RSA.
    bn_word(unsafe { get_e(rsa) })
}

pub(crate) fn bn_word(bn: P) -> Option<u64> {
    let f = real!("BN_get_word"; fn(P) -> c_ulong)?;
    // SAFETY: caller's BIGNUM.
    (!bn.is_null()).then(|| unsafe { f(bn) } as u64)
}

/// Curve name of an `EC_KEY` (registry aliases include the SN forms like `secp384r1`).
pub(crate) fn ec_curve(key: P) -> Option<&'static str> {
    let group = real!("EC_KEY_get0_group"; fn(P) -> P)?;
    let nid = real!("EC_GROUP_get_curve_name"; fn(P) -> c_int)?;
    if key.is_null() {
        return None;
    }
    // SAFETY: caller's EC_KEY; group is owned by it.
    let g = unsafe { group(key) };
    if g.is_null() {
        return None;
    }
    // SAFETY: valid group.
    nid_name(unsafe { nid(g) })
}

/// The provider's self-reported name (`OSSL_PROV_PARAM_NAME`), independent of the
/// config section name it was loaded under.
pub(crate) fn provider_reported_name(prov: P) -> Option<String> {
    let get = real!("OSSL_PROVIDER_get_params"; fn(P, *mut Param) -> c_int)?;
    let mut val: *const c_char = null();
    let mut params = [
        Param {
            key: c"name".as_ptr(),
            data_type: OSSL_PARAM_UTF8_PTR,
            data: (&raw mut val).cast(),
            data_size: size_of::<*const c_char>(),
            return_size: 0,
        },
        PARAM_END,
    ];
    // SAFETY: terminated param array with a live destination.
    if unsafe { get(prov, params.as_mut_ptr()) } != 1 {
        return None;
    }
    cstr(val).map(str::to_owned)
}

/// Providers whose whole point is to offer algorithms outside the policy.
pub(crate) fn is_forbidden_builtin(reported: &str) -> bool {
    ["Default Provider", "Legacy Provider", "FIPS Provider"]
        .iter()
        .any(|s| reported.contains(s))
}

/// pkcs11-provider loaded directly (not wrapped by `lexcipher-pkcs11`).
pub(crate) fn is_raw_pkcs11(reported: &str) -> bool {
    reported == "PKCS#11 Provider"
}

/// The lexcipher provider's reported name (`OSSL_PROV_PARAM_NAME`).
pub(crate) fn is_lexcipher(reported: &str) -> bool {
    reported == "lexcipher crypto policy provider"
}

/// Reported names of every provider activated in `ctx`.
pub(crate) fn activated(ctx: P) -> Vec<String> {
    unsafe extern "C" fn cb(prov: P, data: *mut c_void) -> c_int {
        // SAFETY: `data` is the Vec passed below, alive for the whole do_all call.
        let out = unsafe { &mut *data.cast::<Vec<String>>() };
        out.push(provider_reported_name(prov).unwrap_or_default());
        1
    }
    let mut out: Vec<String> = Vec::new();
    if let Some(all) = real!("OSSL_PROVIDER_do_all"; fn(P, unsafe extern "C" fn(P, *mut c_void) -> c_int, *mut c_void) -> c_int)
    {
        // SAFETY: valid (or NULL = default) libctx, callback and data.
        unsafe { all(ctx, cb, (&raw mut out).cast()) };
    }
    out
}

/// ECDSA P-384 / SHA-384 policy signature, checked in a private library context with
/// libcrypto's own provider (the guard has no provider of its own).
pub(crate) struct Verifier;

include!(concat!(env!("OUT_DIR"), "/anchors.rs"));

impl SigVerifier for Verifier {
    fn verify(&self, alg: SigAlg, msg: &[u8], sig: &[u8]) -> bool {
        if alg != SigAlg::EcdsaP384Sha384 {
            return false;
        }
        let (Some(new), Some(free), Some(load), Some(unload)) = (
            real!("OSSL_LIB_CTX_new"; fn() -> P),
            real!("OSSL_LIB_CTX_free"; fn(P)),
            real!("OSSL_PROVIDER_load"; fn(P, *const c_char) -> P),
            real!("OSSL_PROVIDER_unload"; fn(P) -> c_int),
        ) else {
            return false;
        };
        // SAFETY: private context and provider, freed below; never shared.
        unsafe {
            let ctx = new();
            if ctx.is_null() {
                return false;
            }
            let mut prov = load(ctx, c"default".as_ptr());
            if prov.is_null() {
                prov = load(ctx, c"fips".as_ptr());
            }
            let ok = !prov.is_null() && TRUST_ANCHORS.iter().any(|a| verify_p384(ctx, a, msg, sig));
            if !prov.is_null() {
                unload(prov);
            }
            free(ctx);
            ok
        }
    }
}

fn verify_p384(ctx: P, point: &[u8; 97], msg: &[u8], sig: &[u8]) -> bool {
    let (
        Some(mark),
        Some(pop),
        Some(pctx_new),
        Some(fd_init),
        Some(fromdata),
        Some(md_new),
        Some(dv_init),
        Some(dv),
        Some(md_free),
        Some(pkey_free),
        Some(pctx_free),
    ) = (
        real!("ERR_set_mark"; fn() -> c_int),
        real!("ERR_pop_to_mark"; fn() -> c_int),
        real!("EVP_PKEY_CTX_new_from_name"; fn(P, *const c_char, *const c_char) -> P),
        real!("EVP_PKEY_fromdata_init"; fn(P) -> c_int),
        real!("EVP_PKEY_fromdata"; fn(P, *mut P, c_int, *mut Param) -> c_int),
        real!("EVP_MD_CTX_new"; fn() -> P),
        real!("EVP_DigestVerifyInit_ex"; fn(P, *mut P, *const c_char, P, *const c_char, P, *const c_void) -> c_int),
        real!("EVP_DigestVerify"; fn(P, *const u8, usize, *const u8, usize) -> c_int),
        real!("EVP_MD_CTX_free"; fn(P)),
        real!("EVP_PKEY_free"; fn(P)),
        real!("EVP_PKEY_CTX_free"; fn(P)),
    )
    else {
        return false;
    };
    let mut pt = *point;
    let mut group = *b"P-384\0";
    let mut params = [
        Param {
            key: c"group".as_ptr(),
            data_type: OSSL_PARAM_UTF8_STRING,
            data: group.as_mut_ptr().cast(),
            data_size: 5,
            return_size: 0,
        },
        Param {
            key: c"pub".as_ptr(),
            data_type: OSSL_PARAM_OCTET_STRING,
            data: pt.as_mut_ptr().cast(),
            data_size: 97,
            return_size: 0,
        },
        PARAM_END,
    ];
    // SAFETY: as in the provider's verifier: objects created and freed here, every
    // pointer valid for its call; errors from a non-matching anchor are popped.
    unsafe {
        mark();
        let mut ok = false;
        let pctx = pctx_new(ctx, c"EC".as_ptr(), null());
        let mut pkey: P = null_mut();
        if !pctx.is_null()
            && fd_init(pctx) == 1
            && fromdata(pctx, &mut pkey, EVP_PKEY_PUBLIC_KEY, params.as_mut_ptr()) == 1
        {
            let md = md_new();
            ok = !md.is_null()
                && dv_init(
                    md,
                    null_mut(),
                    c"SHA2-384".as_ptr(),
                    ctx,
                    null(),
                    pkey,
                    null(),
                ) == 1
                && dv(md, sig.as_ptr(), sig.len(), msg.as_ptr(), msg.len()) == 1;
            md_free(md);
        }
        pkey_free(pkey);
        pctx_free(pctx);
        pop();
        ok
    }
}
