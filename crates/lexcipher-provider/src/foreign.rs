//! Foreign-core detection.
//!
//! The provider wraps the libcrypto it is linked against. A process can carry a
//! second, statically linked OpenSSL (rustup's and cargo's curl); if that
//! copy reads the lexcipher `OPENSSL_CONF` it loads us into *its* core. Our calls
//! into libcrypto then resolve partly to the executable's exported copy of OpenSSL
//! and partly to the system library, and the process crashes (issue #47).
//!
//! So before touching libcrypto, `OSSL_provider_init` checks that the core calling
//! it lives in the same object as the libcrypto we link. If not, the provider comes
//! up inert: it serves no algorithms, so the foreign OpenSSL has nothing to use
//! (the guard keeps its `default` from auto-loading). Nothing is enforced there,
//! and nothing runs there either.

use core::ffi::{c_char, c_int, c_void};
use core::ptr::null_mut;
use lexcipher_ossl_sys::*;

#[repr(C)]
struct DlInfo {
    fname: *const c_char,
    fbase: *mut c_void,
    sname: *const c_char,
    saddr: *mut c_void,
}

unsafe extern "C" {
    fn dladdr(addr: *const c_void, info: *mut DlInfo) -> c_int;
}

fn info(addr: *const c_void) -> Option<DlInfo> {
    let mut i = DlInfo {
        fname: core::ptr::null(),
        fbase: null_mut(),
        sname: core::ptr::null(),
        saddr: null_mut(),
    };
    // SAFETY: `i` is a valid out-pointer; dladdr only reads `addr`.
    (unsafe { dladdr(addr, &mut i) } != 0).then_some(i)
}

/// Base address of the libcrypto this library depends on, looked up through our own
/// handle so a definition exported by the executable cannot answer.
fn linked_libcrypto_base() -> Option<*mut c_void> {
    let me = info(linked_libcrypto_base as *const c_void)?;
    if me.fname.is_null() {
        return None;
    }
    // SAFETY: `fname` names an object that is already loaded (us); NOLOAD only
    // returns its handle.
    let h = unsafe { libc::dlopen(me.fname, libc::RTLD_NOW | libc::RTLD_NOLOAD) };
    if h.is_null() {
        return None;
    }
    // A handle lookup searches us, then our dependencies: libcrypto's definition.
    // The symbol must be one lexcipher-guard does not wrap: its `dlsym` hands out
    // its own wrapper for those, which would place "libcrypto" in the guard.
    // SAFETY: valid handle and NUL-terminated name.
    let sym = unsafe { libc::dlsym(h, c"OPENSSL_version_major".as_ptr()) };
    // SAFETY: balances the dlopen above; we stay loaded through the core's handle.
    unsafe { libc::dlclose(h) };
    if sym.is_null() {
        return None;
    }
    info(sym).map(|i| i.fbase)
}

/// The object that holds the core's upcalls, or `None` if `in_` carries none.
fn core_base(in_: *const OSSL_DISPATCH) -> Option<*mut c_void> {
    if in_.is_null() {
        return None;
    }
    // SAFETY: `in_` is the core's dispatch array, terminated by function_id 0.
    let f = unsafe { (*in_).function }?;
    info(f as *const c_void).map(|i| i.fbase)
}

/// `Some(path of the foreign object)` if the core calling us is not the libcrypto we
/// link. Any lookup that fails answers "not foreign": the normal init path then
/// runs, exactly as before this check existed.
pub(crate) fn foreign_core(in_: *const OSSL_DISPATCH) -> Option<String> {
    let core = core_base(in_)?;
    let ours = linked_libcrypto_base()?;
    if core == ours {
        return None;
    }
    let f = info(core as *const c_void)
        .map(|i| i.fname)
        .filter(|p| !p.is_null());
    Some(match f {
        // SAFETY: dladdr returns a NUL-terminated path owned by the loader.
        Some(p) => unsafe { core::ffi::CStr::from_ptr(p) }
            .to_string_lossy()
            .into_owned(),
        None => "unknown object".into(),
    })
}

unsafe extern "C" fn inert_teardown(_provctx: *mut c_void) {}

unsafe extern "C" fn inert_query(
    _provctx: *mut c_void,
    _op: c_int,
    no_cache: *mut c_int,
) -> *const OSSL_ALGORITHM {
    if !no_cache.is_null() {
        // SAFETY: out-pointer supplied by the core.
        unsafe { *no_cache = 0 };
    }
    core::ptr::null()
}

/// Dispatch for the inert provider: teardown, and a query that offers nothing.
pub(crate) static INERT_DISPATCH: crate::SyncTable<[OSSL_DISPATCH; 3]> = crate::SyncTable([
    crate::dispatch_fn!(
        OSSL_FUNC_PROVIDER_TEARDOWN,
        inert_teardown as unsafe extern "C" fn(*mut c_void)
    ),
    crate::dispatch_fn!(
        OSSL_FUNC_PROVIDER_QUERY_OPERATION,
        inert_query
            as unsafe extern "C" fn(*mut c_void, c_int, *mut c_int) -> *const OSSL_ALGORITHM
    ),
    OSSL_DISPATCH::END,
]);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_dispatch_is_not_foreign() {
        assert_eq!(foreign_core(core::ptr::null()), None);
    }
}
