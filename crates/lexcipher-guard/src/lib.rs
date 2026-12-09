//! `liblexcipher_guard.so`: applies the lexcipher policy where the provider cannot see.
//!
//! The provider sees every operation that goes through a provider (EVP, TLS, X.509). It
//! cannot see:
//!
//! * the legacy low-level APIs (`MD5_Init`, `HMAC_Init_ex`, `AES_set_encrypt_key`,
//!   `RSA_sign`, `ECDSA_do_sign`, ...), which OpenSSL 3 still implements inside libcrypto
//!   without any provider, and
//! * a process that steps around it: `OSSL_PROVIDER_load(NULL, "default")`,
//!   `OPENSSL_CONF=/dev/null`, `OPENSSL_INIT_NO_LOAD_CONFIG`, a private `OSSL_LIB_CTX`
//!   that falls back to `default`, or a different config file.
//!
//! The guard is loaded into every process via `/etc/ld.so.preload` (or `LD_PRELOAD`) and
//! interposes those entry points:
//!
//! * legacy APIs are checked against the same signed `policy.bin` (same table modes,
//!   same RSA / EC / HMAC rules) and fail the way the API reports failure; the few
//!   `void` key-setup functions that cannot report failure abort the process instead;
//! * provider loads are limited to an allowlist, configuration is pinned to the
//!   lexcipher configuration, and new library contexts load it too;
//! * `dlsym` returns the guarded entry point, so `dlopen` + `dlsym` (e.g. Python `ctypes`)
//!   reaches the same checks.
//!
//! The guard does not link libcrypto: every OpenSSL function is resolved at run time, so
//! a process that never loads OpenSSL pays nothing beyond the `getenv` / `dlsym` shims.
//! Whether calls libcrypto makes to itself are interposed depends on how it was linked:
//! Fedora / EL bind them inside the object, Debian / Ubuntu call most exported functions
//! through the PLT, so `OSSL_PROVIDER_load` reaches our `OSSL_PROVIDER_try_load_ex` and
//! the provider's SHA-256 reaches our `SHA256_Init`. While the guard is doing its own
//! work (loading and verifying the policy, judging a call) every hook on that thread
//! forwards unchanged ([`busy`]); otherwise such internal calls are judged like any other.
#![allow(unsafe_code)] // FFI shim library; every block carries a SAFETY comment.
#![allow(clippy::missing_safety_doc)] // exported C ABI; contracts are OpenSSL's.
#![allow(non_snake_case)] // exported names are OpenSSL's.

#[allow(dead_code)] // shared with the provider, which uses all of it
#[path = "../../lexcipher-provider/src/audit.rs"]
mod audit;
mod env;
mod legacy;
#[path = "../../lexcipher-provider/src/loader.rs"]
mod loader;
mod ossl;
mod policy;
mod providers;
mod sym;
mod x509;

/// `cstr!("x")` / `cstr!(stringify!(x))` → `&'static CStr`.
#[macro_export]
#[doc(hidden)]
macro_rules! cstr {
    ($($s:tt)*) => {
        const {
            match ::core::ffi::CStr::from_bytes_with_nul(concat!($($s)*, "\0").as_bytes()) {
                Ok(c) => c,
                Err(_) => panic!("interior NUL"),
            }
        }
    };
}

thread_local! {
    static BUSY: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// The guard itself is running on this thread: a hook reached from here is libcrypto
/// calling itself on our behalf (e.g. the policy signature check), not the application.
pub(crate) fn busy() -> bool {
    BUSY.with(core::cell::Cell::get)
}

struct Busy(bool);
impl Busy {
    fn enter() -> Self {
        Busy(BUSY.with(|b| b.replace(true)))
    }
}
impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.with(|b| b.set(self.0));
    }
}

/// Run `f` (a real libcrypto function the guard forwards to) with every hook it reaches
/// on this thread forwarding unchanged.
pub(crate) fn quiet<R>(f: impl FnOnce() -> R) -> R {
    let _b = Busy::enter();
    f()
}

/// Run the guard's own work `f`, turning a panic into `fallback` (no unwinding across
/// the C ABI). Re-entered from inside `f` (see [`busy`]), `f` is skipped and `fallback`
/// returned: every caller passes a `fallback` that leaves the call as it was.
pub(crate) fn shield<R>(fallback: R, f: impl FnOnce() -> R) -> R {
    if busy() {
        return fallback;
    }
    let _b = Busy::enter();
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(fallback)
}

/// A policy check: `false` (deny) on panic, `true` (forward) when re-entered from the
/// guard's own work.
pub(crate) fn check(f: impl FnOnce() -> bool) -> bool {
    busy() || shield(false, f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busy_only_inside_the_guards_own_work() {
        assert!(!busy());
        // A check runs as guard work; a hook it reaches is forwarded, not judged again.
        let inner = shield(false, || {
            assert!(busy());
            // Re-entered: the check is skipped and the call forwarded…
            let nested_check = check(|| panic!("re-entered check must not run"));
            // …and any other guard work returns its pass-through value.
            let nested = shield(7, || 8);
            nested_check && nested == 7
        });
        assert!(inner);
        assert!(!busy(), "flag cleared after the work");
        // Outside, a check runs and its panic denies.
        assert!(!check(|| panic!("deny")));
        assert!(!busy(), "flag cleared after a panic");
        assert!(check(|| true));
    }

    #[test]
    fn quiet_nests_and_restores() {
        quiet(|| {
            assert!(busy());
            quiet(|| assert!(busy()));
            assert!(busy(), "inner quiet restores the outer state");
        });
        assert!(!busy());
    }

    #[test]
    fn busy_is_per_thread() {
        quiet(|| {
            assert!(busy());
            std::thread::spawn(|| assert!(!busy())).join().unwrap();
        });
    }
}
