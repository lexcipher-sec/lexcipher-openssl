//! Raising OpenSSL errors.
//!
//! Core upcalls `core_vset_error` take a `va_list`, which stable Rust cannot build.
//! We therefore call libcrypto's `ERR_new/ERR_set_debug/ERR_set_error` directly with
//! `ERR_LIB_PROV`, putting the human-readable reason in the error data string.

use crate::Reason;
use lexcipher_ossl_sys::*;
use std::ffi::CString;

pub(crate) fn raise(reason: Reason, msg: &str) {
    let r = match reason {
        Reason::InitFail => ERR_R_INIT_FAIL,
        Reason::OperationFail => ERR_R_OPERATION_FAIL,
    };
    let msg = CString::new(msg.replace('\0', " ")).unwrap_or_default();
    // SAFETY: plain libcrypto error-stack calls with valid NUL-terminated strings; the
    // variadic call passes exactly one `%s` argument.
    unsafe {
        ERR_new();
        ERR_set_debug(c"lexcipher".as_ptr(), 0, c"lexcipher".as_ptr());
        ERR_set_error(ERR_LIB_PROV, r, c"%s".as_ptr(), msg.as_ptr());
    }
}
