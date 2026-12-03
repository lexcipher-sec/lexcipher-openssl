//! Pinning OpenSSL's environment.
//!
//! libcrypto reads `OPENSSL_CONF` (and the module / engine / include directories) through
//! libc's `secure_getenv`/`getenv`. Those calls cross a library boundary, so the guard's
//! definitions win:
//!
//! * `OPENSSL_CONF` → `/etc/lexcipher/openssl.cnf` when it exists, else unset (OpenSSL's
//!   built-in default file, which `lexcipherctl apply` configures on EL systems);
//! * `OPENSSL_MODULES`, `OPENSSL_ENGINES`, `OPENSSL_CONF_INCLUDE` → unset, so a provider
//!   named `lexcipher` can only come from the system module directory.
//!
//! Everything else is a plain lookup in `environ` (no allocation, no locks — the same as
//! glibc's own `getenv`).

use core::ffi::{CStr, c_char};
use core::ptr::null_mut;

pub(crate) const GUARD_CONF: &CStr = c"/etc/lexcipher/openssl.cnf";

unsafe extern "C" {
    static environ: *const *const c_char;
}

/// `environ` lookup without going through any `getenv` (ours or libc's).
fn raw(name: &[u8]) -> *mut c_char {
    // SAFETY: `environ` is a NULL-terminated array of NUL-terminated "K=V" strings, as
    // glibc's getenv assumes.
    unsafe {
        let mut e = environ;
        if e.is_null() {
            return null_mut();
        }
        while !(*e).is_null() {
            let s = *e;
            let mut i = 0usize;
            while i < name.len() && *s.add(i) as u8 == name[i] {
                i += 1;
            }
            if i == name.len() && *s.add(i) as u8 == b'=' {
                return s.add(i + 1).cast_mut();
            }
            e = e.add(1);
        }
    }
    null_mut()
}

/// The configuration every OpenSSL user in this process must load.
pub(crate) fn forced_conf() -> *mut c_char {
    #[cfg(feature = "test-policy-path")]
    {
        let t = raw(b"LEXCIPHER_TEST_GUARD_CONF");
        if !t.is_null() {
            return t;
        }
    }
    // SAFETY: NUL-terminated path.
    if unsafe { libc::access(GUARD_CONF.as_ptr(), libc::R_OK) } == 0 {
        GUARD_CONF.as_ptr().cast_mut()
    } else {
        null_mut()
    }
}

/// `Some(value)` when the guard decides the value of `name`.
fn pinned(name: &[u8]) -> Option<*mut c_char> {
    if name.first() != Some(&b'O') {
        return None;
    }
    match name {
        b"OPENSSL_CONF" => Some(forced_conf()),
        #[cfg(not(feature = "test-policy-path"))]
        b"OPENSSL_MODULES" | b"OPENSSL_ENGINES" | b"OPENSSL_CONF_INCLUDE" => Some(null_mut()),
        _ => None,
    }
}

fn lookup(name: *const c_char) -> *mut c_char {
    if name.is_null() {
        return null_mut();
    }
    // SAFETY: non-null C string from the caller.
    let n = unsafe { CStr::from_ptr(name) }.to_bytes();
    pinned(n).unwrap_or_else(|| raw(n))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn getenv(name: *const c_char) -> *mut c_char {
    lookup(name)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn secure_getenv(name: *const c_char) -> *mut c_char {
    if !name.is_null() {
        // SAFETY: non-null C string from the caller.
        if let Some(v) = pinned(unsafe { CStr::from_ptr(name) }.to_bytes()) {
            return v;
        }
    }
    // SAFETY: getauxval has no preconditions.
    if unsafe { libc::getauxval(libc::AT_SECURE) } != 0 {
        return null_mut();
    }
    lookup(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_openssl_variables_are_pinned() {
        assert!(pinned(b"OPENSSL_CONF").is_some());
        assert!(pinned(b"PATH").is_none());
        assert!(pinned(b"OPENSSL_CONFX").is_none());
        #[cfg(not(feature = "test-policy-path"))]
        assert_eq!(pinned(b"OPENSSL_MODULES"), Some(null_mut()));
    }

    #[test]
    fn raw_lookup_matches_whole_names() {
        // SAFETY: single-threaded test process section; set before reading.
        unsafe { std::env::set_var("LEXCIPHER_GUARD_T", "v1") };
        let p = raw(b"LEXCIPHER_GUARD_T");
        assert!(!p.is_null());
        // SAFETY: points into environ.
        assert_eq!(unsafe { CStr::from_ptr(p) }.to_bytes(), b"v1");
        assert!(raw(b"LEXCIPHER_GUARD").is_null());
    }
}
