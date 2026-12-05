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
//! Calls libcrypto makes to itself are not interposed (ELF symbol binding inside one
//! object), which is fine: those already go through the provider.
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

/// Run `f`, turning a panic into `fallback` (no unwinding across the C ABI).
pub(crate) fn shield<R>(fallback: R, f: impl FnOnce() -> R) -> R {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(fallback)
}
