//! Minimal OpenSSL 3 FFI used by the provider.
//!
//! * Constants and struct layouts: generated from the system headers by `build.rs`
//!   (`consts.rs`), including compile-time size/offset assertions for every struct below.
//! * Function declarations: hand-written, only what we call. Each one is copied from the
//!   OpenSSL 3.0 public headers (the oldest ABI we target); newer functions must be
//!   resolved at runtime, never declared here.
#![allow(non_camel_case_types, non_snake_case, unsafe_code)]

use core::ffi::{CStr, c_char, c_int, c_uint, c_ulong, c_void};

/// `void (*)(void)` — OpenSSL's generic function pointer in dispatch tables.
pub type OSSL_FUNC = Option<unsafe extern "C" fn()>;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OSSL_DISPATCH {
    pub function_id: c_int,
    pub function: OSSL_FUNC,
}

impl OSSL_DISPATCH {
    pub const END: Self = Self {
        function_id: 0,
        function: None,
    };
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OSSL_ALGORITHM {
    pub algorithm_names: *const c_char,
    pub property_definition: *const c_char,
    pub implementation: *const OSSL_DISPATCH,
    pub algorithm_description: *const c_char,
}

impl OSSL_ALGORITHM {
    pub const END: Self = Self {
        algorithm_names: core::ptr::null(),
        property_definition: core::ptr::null(),
        implementation: core::ptr::null(),
        algorithm_description: core::ptr::null(),
    };
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OSSL_PARAM {
    pub key: *const c_char,
    pub data_type: c_uint,
    pub data: *mut c_void,
    pub data_size: usize,
    pub return_size: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OSSL_ITEM {
    pub id: c_uint,
    pub ptr: *mut c_void,
}

/// Opaque types.
#[repr(C)]
pub struct OSSL_CORE_HANDLE {
    _p: [u8; 0],
}
#[repr(C)]
pub struct OSSL_LIB_CTX {
    _p: [u8; 0],
}
#[repr(C)]
pub struct OSSL_PROVIDER {
    _p: [u8; 0],
}
#[repr(C)]
pub struct EVP_PKEY {
    _p: [u8; 0],
}
#[repr(C)]
pub struct EVP_PKEY_CTX {
    _p: [u8; 0],
}
#[repr(C)]
pub struct EVP_MD_CTX {
    _p: [u8; 0],
}

/// Build an `OSSL_PARAM` that points at caller-owned storage (request or input).
pub const fn param(
    key: &'static CStr,
    data_type: c_int,
    data: *mut c_void,
    size: usize,
) -> OSSL_PARAM {
    OSSL_PARAM {
        key: key.as_ptr(),
        data_type: data_type as c_uint,
        data,
        data_size: size,
        return_size: usize::MAX, // OSSL_PARAM_UNMODIFIED
    }
}

/// `OSSL_provider_init_fn`.
pub type OSSL_provider_init_fn = unsafe extern "C" fn(
    handle: *const OSSL_CORE_HANDLE,
    in_: *const OSSL_DISPATCH,
    out: *mut *const OSSL_DISPATCH,
    provctx: *mut *mut c_void,
) -> c_int;

pub type OSSL_CALLBACK =
    Option<unsafe extern "C" fn(params: *const OSSL_PARAM, arg: *mut c_void) -> c_int>;
pub type OSSL_core_get_params_fn =
    unsafe extern "C" fn(handle: *const OSSL_CORE_HANDLE, params: *mut OSSL_PARAM) -> c_int;

include!(concat!(env!("OUT_DIR"), "/consts.rs"));

unsafe extern "C" {
    pub fn OpenSSL_version_num() -> c_ulong;

    pub fn OSSL_LIB_CTX_new_from_dispatch(
        handle: *const OSSL_CORE_HANDLE,
        in_: *const OSSL_DISPATCH,
    ) -> *mut OSSL_LIB_CTX;
    pub fn OSSL_LIB_CTX_load_config(ctx: *mut OSSL_LIB_CTX, config_file: *const c_char) -> c_int;
    pub fn OSSL_LIB_CTX_free(ctx: *mut OSSL_LIB_CTX);

    pub fn OSSL_PROVIDER_load(ctx: *mut OSSL_LIB_CTX, name: *const c_char) -> *mut OSSL_PROVIDER;
    pub fn OSSL_PROVIDER_add_builtin(
        ctx: *mut OSSL_LIB_CTX,
        name: *const c_char,
        init_fn: OSSL_provider_init_fn,
    ) -> c_int;
    pub fn EVP_set_default_properties(ctx: *mut OSSL_LIB_CTX, propq: *const c_char) -> c_int;
    pub fn OSSL_PROVIDER_unload(prov: *mut OSSL_PROVIDER) -> c_int;
    pub fn OSSL_PROVIDER_query_operation(
        prov: *const OSSL_PROVIDER,
        operation_id: c_int,
        no_cache: *mut c_int,
    ) -> *const OSSL_ALGORITHM;
    pub fn OSSL_PROVIDER_unquery_operation(
        prov: *const OSSL_PROVIDER,
        operation_id: c_int,
        algs: *const OSSL_ALGORITHM,
    );
    pub fn OSSL_PROVIDER_get0_provider_ctx(prov: *const OSSL_PROVIDER) -> *mut c_void;
    pub fn OSSL_PROVIDER_get_capabilities(
        prov: *const OSSL_PROVIDER,
        capability: *const c_char,
        cb: OSSL_CALLBACK,
        arg: *mut c_void,
    ) -> c_int;

    pub fn OSSL_PARAM_locate(p: *mut OSSL_PARAM, key: *const c_char) -> *mut OSSL_PARAM;
    pub fn OSSL_PARAM_locate_const(p: *const OSSL_PARAM, key: *const c_char) -> *const OSSL_PARAM;
    pub fn OSSL_PARAM_get_size_t(p: *const OSSL_PARAM, val: *mut usize) -> c_int;
    pub fn OSSL_PARAM_get_uint64(p: *const OSSL_PARAM, val: *mut u64) -> c_int;
    pub fn OSSL_PARAM_get_utf8_string_ptr(p: *const OSSL_PARAM, val: *mut *const c_char) -> c_int;
    pub fn OSSL_PARAM_set_utf8_ptr(p: *mut OSSL_PARAM, val: *const c_char) -> c_int;
    pub fn OSSL_PARAM_set_int(p: *mut OSSL_PARAM, val: c_int) -> c_int;
    pub fn OSSL_PARAM_get_int(p: *const OSSL_PARAM, val: *mut c_int) -> c_int;

    // Policy-signature verification inside the inner library context.
    pub fn EVP_PKEY_CTX_new_from_name(
        libctx: *mut OSSL_LIB_CTX,
        name: *const c_char,
        propquery: *const c_char,
    ) -> *mut EVP_PKEY_CTX;
    pub fn EVP_PKEY_CTX_free(ctx: *mut EVP_PKEY_CTX);
    pub fn EVP_PKEY_fromdata_init(ctx: *mut EVP_PKEY_CTX) -> c_int;
    pub fn EVP_PKEY_fromdata(
        ctx: *mut EVP_PKEY_CTX,
        ppkey: *mut *mut EVP_PKEY,
        selection: c_int,
        params: *mut OSSL_PARAM,
    ) -> c_int;
    pub fn EVP_PKEY_free(pkey: *mut EVP_PKEY);
    pub fn EVP_MD_CTX_new() -> *mut EVP_MD_CTX;
    pub fn EVP_MD_CTX_free(ctx: *mut EVP_MD_CTX);
    pub fn EVP_DigestVerifyInit_ex(
        ctx: *mut EVP_MD_CTX,
        pctx: *mut *mut EVP_PKEY_CTX,
        mdname: *const c_char,
        libctx: *mut OSSL_LIB_CTX,
        props: *const c_char,
        pkey: *mut EVP_PKEY,
        params: *const OSSL_PARAM,
    ) -> c_int;
    pub fn EVP_DigestVerify(
        ctx: *mut EVP_MD_CTX,
        sig: *const u8,
        siglen: usize,
        tbs: *const u8,
        tbslen: usize,
    ) -> c_int;
    pub fn ERR_set_mark() -> c_int;
    pub fn ERR_pop_to_mark() -> c_int;

    pub fn ERR_new();
    pub fn ERR_set_debug(file: *const c_char, line: c_int, func: *const c_char);
    pub fn ERR_set_error(lib: c_int, reason: c_int, fmt: *const c_char, ...);
}

/// Major/minor of the runtime libcrypto (`0xMNN00PP0L` encoding).
pub fn runtime_version() -> (u8, u8) {
    // SAFETY: no preconditions; returns a constant.
    let v = unsafe { OpenSSL_version_num() } as u64;
    (((v >> 28) & 0xf) as u8, ((v >> 20) & 0xff) as u8)
}

/// Build a terminated `OSSL_PARAM` with a utf8 pointer destination (used for core get_params).
pub fn param_utf8_ptr(key: &'static CStr, dst: *mut *const c_char) -> OSSL_PARAM {
    OSSL_PARAM {
        key: key.as_ptr(),
        data_type: OSSL_PARAM_UTF8_PTR as c_uint,
        data: dst.cast(),
        data_size: 0,
        return_size: usize::MAX, // OSSL_PARAM_UNMODIFIED
    }
}

pub const PARAM_END: OSSL_PARAM = OSSL_PARAM {
    key: core::ptr::null(),
    data_type: 0,
    data: core::ptr::null_mut(),
    data_size: 0,
    return_size: 0,
};
