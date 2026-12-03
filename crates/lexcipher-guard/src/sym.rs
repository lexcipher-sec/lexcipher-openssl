//! Symbol resolution and the `dlsym` shim.
//!
//! Every OpenSSL function the guard calls is resolved with `dlsym(RTLD_NEXT, ...)`
//! through glibc's real `dlsym` (found with `dlvsym`), so the guard never calls its own
//! hooks and never links libcrypto.
//!
//! `dlsym` itself is interposed so that `dlopen` + `dlsym` callers (Python `ctypes`, JNI,
//! plugin loaders) get the guarded entry point instead of libcrypto's. `RTLD_NEXT`
//! lookups depend on the caller's address, so the exported `dlsym` is a naked trampoline:
//! `RTLD_NEXT` jumps straight to glibc with the caller's return address intact,
//! everything else goes to [`dlsym_impl`].

use core::ffi::{CStr, c_char, c_int, c_void};
use core::ptr::null_mut;
use std::sync::atomic::{AtomicPtr, Ordering};

pub(crate) const RTLD_NEXT: *mut c_void = -1isize as *mut c_void;

type DlsymFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;

/// glibc's `dlsym`. Read by the trampoline, so it must stay a plain pointer-sized static.
static REAL_DLSYM: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
/// Our own object, for "do we export a guarded version of this symbol?".
static SELF_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static SELF_BASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

unsafe extern "C" {
    fn dlvsym(handle: *mut c_void, symbol: *const c_char, version: *const c_char) -> *mut c_void;
}

#[used]
#[unsafe(link_section = ".init_array")]
static INIT: extern "C" fn() = init;

extern "C" fn init() {
    real_dlsym_fn();
}

fn real_dlsym_fn() -> Option<DlsymFn> {
    let mut p = REAL_DLSYM.load(Ordering::Acquire);
    if p.is_null() {
        for v in [c"GLIBC_2.34", c"GLIBC_2.2.5", c"GLIBC_2.17"] {
            // SAFETY: NUL-terminated strings; RTLD_NEXT from our own code finds libc's.
            p = unsafe { dlvsym(RTLD_NEXT, c"dlsym".as_ptr(), v.as_ptr()) };
            if !p.is_null() {
                break;
            }
        }
        if p.is_null() {
            return None;
        }
        REAL_DLSYM.store(p, Ordering::Release);
    }
    // SAFETY: `p` is glibc's dlsym, whose signature is `DlsymFn`.
    Some(unsafe { core::mem::transmute::<*mut c_void, DlsymFn>(p) })
}

/// glibc `dlsym` called from the guard (so `RTLD_NEXT` means "after the guard").
pub(crate) fn real_dlsym(handle: *mut c_void, name: &CStr) -> *mut c_void {
    match real_dlsym_fn() {
        // SAFETY: `name` is NUL-terminated; `handle` is the caller's handle.
        Some(f) => unsafe { f(handle, name.as_ptr()) },
        None => null_mut(),
    }
}

/// The next definition of `name` after the guard: libcrypto's own function.
///
/// `RTLD_NEXT` only searches the global scope. A library loaded with `RTLD_LOCAL`
/// (Python extension modules pull libcrypto in that way) is not in it, so fall back to
/// asking every loaded libcrypto / libssl by handle.
pub(crate) fn next(name: &CStr) -> *mut c_void {
    let p = real_dlsym(RTLD_NEXT, name);
    if !p.is_null() {
        return p;
    }
    let mut found = null_mut();
    for h in openssl_handles() {
        found = real_dlsym(h, name);
        if !found.is_null() && base_of(found) != SELF_BASE.load(Ordering::Acquire) {
            break;
        }
        found = null_mut();
    }
    found
}

/// Handles of the loaded libcrypto / libssl objects (not cached: a process may load
/// OpenSSL at any time, and this is only reached on a cache miss in `real!`).
fn openssl_handles() -> Vec<*mut c_void> {
    unsafe extern "C" fn cb(info: *mut libc::dl_phdr_info, _: usize, data: *mut c_void) -> c_int {
        // SAFETY: glibc passes a valid info struct; `data` is the Vec below.
        let (name, out) = unsafe {
            (
                (*info).dlpi_name,
                &mut *data.cast::<Vec<std::ffi::CString>>(),
            )
        };
        if !name.is_null() {
            // SAFETY: NUL-terminated object path.
            let n = unsafe { CStr::from_ptr(name) };
            let b = n.to_bytes();
            let base = b.rsplit(|c| *c == b'/').next().unwrap_or(b);
            if base.starts_with(b"libcrypto.so") || base.starts_with(b"libssl.so") {
                out.push(n.to_owned());
            }
        }
        0
    }
    self_handle();
    let mut names: Vec<std::ffi::CString> = Vec::new();
    // SAFETY: callback and data valid for the duration of the call.
    unsafe { libc::dl_iterate_phdr(Some(cb), (&raw mut names).cast()) };
    names
        .iter()
        // SAFETY: path of an object that is already loaded; NOLOAD only returns a handle.
        .map(|n| unsafe { libc::dlopen(n.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) })
        .filter(|h| !h.is_null())
        .collect()
}

/// `real!("NAME": fn(args) -> ret)`: libcrypto's `NAME` as a typed fn pointer, cached.
macro_rules! real {
    (@id $id:ident ; $($rest:tt)*) => { $crate::sym::real!(@c $crate::cstr!(stringify!($id)) ; $($rest)*) };
    ($name:literal ; $($rest:tt)*) => { $crate::sym::real!(@c $crate::cstr!($name) ; $($rest)*) };
    (@c $c:expr ; fn($($a:ty),* $(,)?) $(-> $r:ty)?) => {{
        static P: ::std::sync::atomic::AtomicPtr<::core::ffi::c_void> =
            ::std::sync::atomic::AtomicPtr::new(::core::ptr::null_mut());
        let mut p = P.load(::std::sync::atomic::Ordering::Acquire);
        if p.is_null() {
            p = $crate::sym::next($c);
            if !p.is_null() {
                P.store(p, ::std::sync::atomic::Ordering::Release);
            }
        }
        if p.is_null() {
            None
        } else {
            // SAFETY: `p` is libcrypto's definition of this symbol; the signature is the
            // one from the OpenSSL headers (checked by tests/integration/guard.sh).
            Some(unsafe {
                ::core::mem::transmute::<*mut ::core::ffi::c_void, unsafe extern "C" fn($($a),*) $(-> $r)?>(p)
            })
        }
    }};
}
pub(crate) use real;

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

fn base_of(addr: *const c_void) -> *mut c_void {
    let mut i = DlInfo {
        fname: core::ptr::null(),
        fbase: null_mut(),
        sname: core::ptr::null(),
        saddr: null_mut(),
    };
    // SAFETY: `i` is a valid out-pointer.
    if unsafe { dladdr(addr, &mut i) } == 0 {
        return null_mut();
    }
    i.fbase
}

fn self_handle() -> *mut c_void {
    let h = SELF_HANDLE.load(Ordering::Acquire);
    if !h.is_null() {
        return h;
    }
    let mut i = DlInfo {
        fname: core::ptr::null(),
        fbase: null_mut(),
        sname: core::ptr::null(),
        saddr: null_mut(),
    };
    // SAFETY: address of one of our own functions; `i` is a valid out-pointer.
    if unsafe { dladdr(self_handle as *const c_void, &mut i) } == 0 || i.fname.is_null() {
        return null_mut();
    }
    // SAFETY: `fname` is the path of an object that is already loaded (us); NOLOAD
    // only returns its handle.
    let h = unsafe { libc::dlopen(i.fname, libc::RTLD_NOW | libc::RTLD_NOLOAD) };
    SELF_BASE.store(i.fbase, Ordering::Release);
    SELF_HANDLE.store(h, Ordering::Release);
    h
}

/// `dlsym` for everything except `RTLD_NEXT`: if the caller resolved libcrypto's
/// definition of a function the guard wraps, hand out the wrapper.
extern "C" fn dlsym_impl(handle: *mut c_void, name: *const c_char) -> *mut c_void {
    let Some(real) = real_dlsym_fn() else {
        return null_mut();
    };
    // SAFETY: caller's arguments, forwarded unchanged.
    let r = unsafe { real(handle, name) };
    if r.is_null() || name.is_null() || handle == RTLD_NEXT {
        return r;
    }
    crate::shield(r, || {
        // SAFETY: non-null C string from the caller.
        let n = unsafe { CStr::from_ptr(name) };
        let me = self_handle();
        if me.is_null() {
            return r;
        }
        let ours = real_dlsym(me, n);
        if ours.is_null()
            || ours == r
            || base_of(ours) != SELF_BASE.load(Ordering::Acquire)
            || next(n) != r
        {
            return r;
        }
        ours
    })
}

#[cfg(all(target_arch = "x86_64", target_env = "gnu"))]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void {
    core::arch::naked_asm!(
        "cmp rdi, -1",
        "jne 2f",
        "mov rax, qword ptr [rip + {real}]",
        "test rax, rax",
        "jz 2f",
        "jmp rax",
        "2:",
        "jmp {imp}",
        real = sym REAL_DLSYM,
        imp = sym dlsym_impl,
    )
}

#[cfg(all(target_arch = "aarch64", target_env = "gnu"))]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void {
    core::arch::naked_asm!(
        "cmn x0, #1",
        "b.ne 2f",
        "adrp x16, {real}",
        "ldr x16, [x16, :lo12:{real}]",
        "cbz x16, 2f",
        "br x16",
        "2:",
        "b {imp}",
        real = sym REAL_DLSYM,
        imp = sym dlsym_impl,
    )
}
