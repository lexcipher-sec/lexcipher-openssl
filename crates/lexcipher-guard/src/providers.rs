//! Keeping lexcipher in charge of every library context in the process.
//!
//! * Explicit provider loads from application code are limited to an allowlist
//!   (`lexcipher`, `lexcipher-pkcs11`, `base`, `null`, plus `/etc/lexcipher/providers.allow`),
//!   and a loaded provider that reports itself as OpenSSL's default / legacy / FIPS provider,
//!   or as raw pkcs11-provider, is unloaded again whatever name it was loaded under.
//! * A load of `default` or `legacy` from application code is answered with the `null`
//!   provider (no algorithms) instead of NULL. pyca/cryptography loads both at import and
//!   aborts when a load fails; it now gets a valid handle while `default` / `legacy` stay
//!   inactive. The redirect is audited. `fips` and every other name are still refused.
//! * Raw pkcs11-provider runs token-key operations in its own provider with no policy;
//!   token keys go through `lexcipher-pkcs11` instead. A host that really wants raw
//!   pkcs11 lists `pkcs11` in `/etc/lexcipher/providers.allow`.
//! * Library contexts created by providers (`OSSL_LIB_CTX_new_from_dispatch` /
//!   `_new_child`, e.g. lexcipher's own inner context with the real backend) are exempt.
//! * A new application library context loads the pinned configuration immediately, so it
//!   never falls back to `default`.
//! * `OPENSSL_INIT_NO_LOAD_CONFIG`, `OPENSSL_INIT_set_config_filename`,
//!   `OPENSSL_INIT_set_config_appname`, `OPENSSL_INIT_set_config_file_flags` and
//!   `OPENSSL_no_config` are ignored; `OPENSSL_CONF` is pinned in [`crate::env`].
//! * After an application loads a configuration file itself, the context must not have
//!   default / legacy / FIPS active; if it has, the process is stopped (an activated
//!   provider cannot be taken back safely).

use crate::ossl::{self, P};
use crate::policy::Call;
use crate::sym::real;
use core::ffi::{CStr, c_char, c_int, c_void};
use core::ptr::null_mut;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicPtr, Ordering};

const BUILTIN_ALLOW: &[&str] = &["lexcipher", "lexcipher-pkcs11", "base", "null"];
const ALLOW_FILE: &CStr = c"/etc/lexcipher/providers.allow";

const OPENSSL_INIT_LOAD_CONFIG: u64 = 0x40;
const OPENSSL_INIT_NO_LOAD_CONFIG: u64 = 0x80;

// ---------------------------------------------------------------- provider-owned contexts

const MAX_INTERNAL: usize = 64;
static INTERNAL: [AtomicPtr<c_void>; MAX_INTERNAL] =
    [const { AtomicPtr::new(null_mut()) }; MAX_INTERNAL];

fn mark_internal(ctx: P) {
    if ctx.is_null() {
        return;
    }
    for s in &INTERNAL {
        if s.compare_exchange(null_mut(), ctx, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return;
        }
    }
}

fn unmark(ctx: P) {
    for s in &INTERNAL {
        let _ = s.compare_exchange(ctx, null_mut(), Ordering::AcqRel, Ordering::Acquire);
    }
}

fn is_internal(ctx: P) -> bool {
    !ctx.is_null() && INTERNAL.iter().any(|s| s.load(Ordering::Acquire) == ctx)
}

// ---------------------------------------------------------------- allowlist

fn extra_allowed() -> &'static [String] {
    static EXTRA: OnceLock<Vec<String>> = OnceLock::new();
    EXTRA.get_or_init(|| {
        // Same ownership / permission rules as policy.bin.
        let Ok((buf, len)) = crate::loader::read_policy(ALLOW_FILE) else {
            return Vec::new();
        };
        String::from_utf8_lossy(&buf[..len])
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_owned)
            .collect()
    })
}

/// `name` may be a provider name or a module path (`/x/legacy.so`): judge the stem.
fn name_allowed(name: &str) -> bool {
    let stem = name.rsplit('/').next().unwrap_or(name);
    let stem = stem.strip_suffix(".so").unwrap_or(stem);
    if ["default", "legacy", "fips"].contains(&stem) {
        return false;
    }
    BUILTIN_ALLOW.contains(&stem) || extra_allowed().iter().any(|a| a == stem)
}

/// A provider (by reported name) whose activation takes crypto out of the policy's hands.
fn bypasses(reported: &str) -> bool {
    bypasses_with(reported, extra_allowed())
}

fn bypasses_with(reported: &str, extra: &[String]) -> bool {
    ossl::is_forbidden_builtin(reported)
        || (ossl::is_raw_pkcs11(reported) && !extra.iter().any(|a| a == "pkcs11"))
}

/// `default` / `legacy`, by name or module path: answered with `null` instead of NULL.
fn redirected(name: &str) -> bool {
    let stem = name.rsplit('/').next().unwrap_or(name);
    let stem = stem.strip_suffix(".so").unwrap_or(stem);
    ["default", "legacy"].contains(&stem)
}

/// The `null` provider for a `default` / `legacy` load from application code, or `None`
/// when the load is judged normally.
fn redirect(k: &Call, ctx: P, name: *const c_char) -> Option<P> {
    if is_internal(ctx) || name.is_null() {
        return None;
    }
    // SAFETY: non-null C string from the caller.
    let n = unsafe { CStr::from_ptr(name) }.to_string_lossy();
    if !redirected(&n) {
        return None;
    }
    let load = real!("OSSL_PROVIDER_load"; fn(P, *const c_char) -> P)?;
    // SAFETY: the caller's context; `null` is built into libcrypto and offers nothing.
    let prov = unsafe { load(ctx, c"null".as_ptr()) };
    if prov.is_null() {
        return None; // judged (and refused) normally
    }
    k.redirect(
        &n,
        "provider not allowed by lexcipher-guard; null provider returned",
    );
    Some(prov)
}

fn load_allowed(k: &Call, ctx: P, name: *const c_char) -> bool {
    if is_internal(ctx) {
        return true;
    }
    if name.is_null() {
        return true; // libcrypto rejects it
    }
    // SAFETY: non-null C string from the caller.
    let n = unsafe { CStr::from_ptr(name) }.to_string_lossy();
    name_allowed(&n) || k.refuse(&n, "provider not allowed by lexcipher-guard")
}

/// Second line of defence: whatever it was called, a loaded provider that *is*
/// default / legacy / FIPS goes away again.
fn vet_loaded(k: &Call, ctx: P, prov: P) -> P {
    if prov.is_null() || is_internal(ctx) {
        return prov;
    }
    match ossl::provider_reported_name(prov) {
        Some(r) if bypasses(&r) => {
            if let Some(unload) = real!("OSSL_PROVIDER_unload"; fn(P) -> c_int) {
                // SAFETY: provider handle returned by the real load just now.
                unsafe { unload(prov) };
            }
            k.refuse(&r, "provider not allowed by lexcipher-guard");
            null_mut()
        }
        _ => prov,
    }
}

macro_rules! load_hook {
    ($name:ident($ctx:ident, $pname:ident $(, $arg:ident : $ty:ty)*)) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name($ctx: P, $pname: *const c_char $(, $arg: $ty)*) -> P {
            let k = Call { api: crate::cstr!(stringify!($name)), op: "provider" };
            if let Some(prov) = crate::shield(None, || redirect(&k, $ctx, $pname)) {
                return prov;
            }
            if !crate::check(|| load_allowed(&k, $ctx, $pname)) {
                return null_mut();
            }
            let Some(f) = real!(@id $name; fn(P, *const c_char $(, $ty)*) -> P) else {
                return null_mut();
            };
            // SAFETY: the caller's arguments, forwarded unchanged.
            let prov = unsafe { f($ctx, $pname $(, $arg)*) };
            crate::shield(prov, || vet_loaded(&k, $ctx, prov))
        }
    };
}

load_hook!(OSSL_PROVIDER_load(ctx, name));
load_hook!(OSSL_PROVIDER_try_load(ctx, name, retain_fallbacks: c_int));
load_hook!(OSSL_PROVIDER_load_ex(ctx, name, params: P));
load_hook!(OSSL_PROVIDER_try_load_ex(ctx, name, params: P, retain_fallbacks: c_int));

/// Registering an in-process provider or another module directory would let any name
/// on the allowlist mean anything.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PROVIDER_add_builtin(ctx: P, name: *const c_char, init: P) -> c_int {
    if !is_internal(ctx) && !crate::busy() {
        let k = Call {
            api: c"OSSL_PROVIDER_add_builtin",
            op: "provider",
        };
        crate::shield(false, || {
            k.refuse("builtin provider", "not allowed by lexcipher-guard")
        });
        return 0;
    }
    match real!("OSSL_PROVIDER_add_builtin"; fn(P, *const c_char, P) -> c_int) {
        // SAFETY: forwarded unchanged.
        Some(f) => unsafe { f(ctx, name, init) },
        None => 0,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_PROVIDER_set_default_search_path(
    ctx: P,
    path: *const c_char,
) -> c_int {
    if !is_internal(ctx) && !crate::busy() {
        let k = Call {
            api: c"OSSL_PROVIDER_set_default_search_path",
            op: "provider",
        };
        crate::shield(false, || {
            k.refuse("module path", "not allowed by lexcipher-guard")
        });
        return 0;
    }
    match real!("OSSL_PROVIDER_set_default_search_path"; fn(P, *const c_char) -> c_int) {
        // SAFETY: forwarded unchanged.
        Some(f) => unsafe { f(ctx, path) },
        None => 0,
    }
}

// ---------------------------------------------------------------- library contexts

/// Load the pinned configuration into a fresh application context.
fn seed(ctx: P) {
    let (Some(load_cfg), Some(get_file), Some(free), Some(load)) = (
        real!("OSSL_LIB_CTX_load_config"; fn(P, *const c_char) -> c_int),
        real!("CONF_get1_default_config_file"; fn() -> *mut c_char),
        real!("CRYPTO_free"; fn(*mut c_void, *const c_char, c_int)),
        real!("OSSL_PROVIDER_load"; fn(P, *const c_char) -> P),
    ) else {
        return;
    };
    // SAFETY: fresh context owned by the caller; the file name is freed with CRYPTO_free.
    // `null` first: once any provider is active the context never falls back to
    // `default`, whatever the configuration does.
    unsafe {
        load(ctx, c"null".as_ptr());
        let file = get_file();
        if !file.is_null() {
            load_cfg(ctx, file);
            free(file.cast(), c"lexcipher-guard".as_ptr(), 0);
        }
    }
    after_config(c"OSSL_LIB_CTX_new", ctx);
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_LIB_CTX_new() -> P {
    let Some(f) = real!("OSSL_LIB_CTX_new"; fn() -> P) else {
        return null_mut();
    };
    // SAFETY: no arguments.
    let ctx = unsafe { f() };
    if !ctx.is_null() {
        crate::shield((), || seed(ctx));
    }
    ctx
}

macro_rules! internal_ctx_hook {
    ($name:ident) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(handle: P, dispatch: P) -> P {
            let Some(f) = real!(@id $name; fn(P, P) -> P) else {
                return null_mut();
            };
            // SAFETY: forwarded unchanged. A provider's own context: libcrypto builds it
            // with OSSL_LIB_CTX_new, which must not be seeded with the configuration
            // (that would load lexcipher into its own inner context, recursively).
            let ctx = crate::quiet(|| unsafe { f(handle, dispatch) });
            mark_internal(ctx);
            ctx
        }
    };
}

internal_ctx_hook!(OSSL_LIB_CTX_new_from_dispatch);
internal_ctx_hook!(OSSL_LIB_CTX_new_child);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_LIB_CTX_free(ctx: P) {
    unmark(ctx);
    if let Some(f) = real!("OSSL_LIB_CTX_free"; fn(P)) {
        // SAFETY: forwarded unchanged.
        unsafe { f(ctx) }
    }
}

// ---------------------------------------------------------------- configuration

/// After an application loaded configuration into `ctx` (NULL = default context).
///
/// Only when lexcipher governs the context: on a host where OpenSSL's configuration does
/// not load lexcipher at all, `default` is simply OpenSSL's normal state, and stopping
/// every program that reads a configuration file would only break the host.
fn after_config(api: &'static CStr, ctx: P) {
    if is_internal(ctx) {
        return;
    }
    let active = ossl::activated(ctx);
    if !active.iter().any(|n| ossl::is_lexcipher(n)) {
        return;
    }
    if let Some(bad) = active.into_iter().find(|n| bypasses(n)) {
        let k = Call { api, op: "config" };
        k.refuse(&bad, "activated by configuration; stopping the process");
        eprintln!(
            "lexcipher-guard: {}: configuration activated '{bad}', which bypasses the crypto policy; aborting",
            api.to_str().unwrap_or("?")
        );
        std::process::abort();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_LIB_CTX_load_config(ctx: P, file: *const c_char) -> c_int {
    let Some(f) = real!("OSSL_LIB_CTX_load_config"; fn(P, *const c_char) -> c_int) else {
        return 0;
    };
    // SAFETY: forwarded unchanged.
    let r = unsafe { f(ctx, file) };
    crate::shield((), || after_config(c"OSSL_LIB_CTX_load_config", ctx));
    r
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn CONF_modules_load(
    cnf: P,
    appname: *const c_char,
    flags: core::ffi::c_ulong,
) -> c_int {
    let Some(f) = real!("CONF_modules_load"; fn(P, *const c_char, core::ffi::c_ulong) -> c_int)
    else {
        return 0;
    };
    // SAFETY: forwarded unchanged.
    let r = unsafe { f(cnf, appname, flags) };
    crate::shield((), || after_config(c"CONF_modules_load", null_mut()));
    r
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn CONF_modules_load_file(
    file: *const c_char,
    appname: *const c_char,
    flags: core::ffi::c_ulong,
) -> c_int {
    let Some(f) = real!("CONF_modules_load_file"; fn(*const c_char, *const c_char, core::ffi::c_ulong) -> c_int)
    else {
        return 0;
    };
    // SAFETY: forwarded unchanged.
    let r = unsafe { f(file, appname, flags) };
    crate::shield((), || after_config(c"CONF_modules_load_file", null_mut()));
    r
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn CONF_modules_load_file_ex(
    ctx: P,
    file: *const c_char,
    appname: *const c_char,
    flags: core::ffi::c_ulong,
) -> c_int {
    let Some(f) = real!("CONF_modules_load_file_ex"; fn(P, *const c_char, *const c_char, core::ffi::c_ulong) -> c_int)
    else {
        return 0;
    };
    // SAFETY: forwarded unchanged.
    let r = unsafe { f(ctx, file, appname, flags) };
    crate::shield((), || after_config(c"CONF_modules_load_file_ex", ctx));
    r
}

fn pin_init_opts(opts: u64) -> u64 {
    if opts & OPENSSL_INIT_NO_LOAD_CONFIG != 0 {
        (opts & !OPENSSL_INIT_NO_LOAD_CONFIG) | OPENSSL_INIT_LOAD_CONFIG
    } else {
        opts
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_init_crypto(opts: u64, settings: P) -> c_int {
    match real!("OPENSSL_init_crypto"; fn(u64, P) -> c_int) {
        // SAFETY: forwarded with NO_LOAD_CONFIG turned into LOAD_CONFIG.
        Some(f) => unsafe { f(pin_init_opts(opts), settings) },
        None => 0,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_init_ssl(opts: u64, settings: P) -> c_int {
    match real!("OPENSSL_init_ssl"; fn(u64, P) -> c_int) {
        // SAFETY: as above.
        Some(f) => unsafe { f(pin_init_opts(opts), settings) },
        None => 0,
    }
}

/// The init-time config file comes from `OPENSSL_CONF` (pinned) only, always using the
/// default `openssl_conf` root section and OpenSSL's default flags.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_INIT_set_config_filename(
    _settings: P,
    _file: *const c_char,
) -> c_int {
    1
}

/// Ignore caller-supplied config section names (e.g. Debian/Ubuntu Node.js `"nodejs_conf"`
/// or an arbitrary `"bogus"` appname), leaving `settings->appname` at `NULL` so OpenSSL
/// always loads `openssl_conf` from the pinned configuration.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_INIT_set_config_appname(
    _settings: P,
    _appname: *const c_char,
) -> c_int {
    1
}

/// Ignore caller-supplied config file flags so an application cannot clear
/// `CONF_MFLAGS_DEFAULT_SECTION` or set `CONF_MFLAGS_NO_DSO` to skip loading the
/// pinned configuration's providers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_INIT_set_config_file_flags(
    _settings: P,
    _flags: core::ffi::c_ulong,
) {
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_no_config() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_names() {
        for ok in [
            "lexcipher",
            "lexcipher-pkcs11",
            "base",
            "null",
            "/usr/lib64/ossl-modules/lexcipher.so",
        ] {
            assert!(name_allowed(ok), "{ok}");
        }
        for bad in [
            "default",
            "legacy",
            "fips",
            "/usr/lib64/ossl-modules/legacy.so",
            "fips.so",
            "oqsprovider",
            "pkcs11",
            "/usr/lib64/ossl-modules/pkcs11.so",
            "",
        ] {
            assert!(!name_allowed(bad), "{bad}");
        }
    }

    #[test]
    fn redirected_names() {
        for r in [
            "default",
            "legacy",
            "/usr/lib64/ossl-modules/legacy.so",
            "default.so",
        ] {
            assert!(redirected(r), "{r}");
        }
        for n in ["fips", "fips.so", "lexcipher", "null", "base", "pkcs11", ""] {
            assert!(!redirected(n), "{n}");
        }
    }

    #[test]
    fn no_load_config_is_ignored() {
        assert_eq!(
            pin_init_opts(OPENSSL_INIT_NO_LOAD_CONFIG),
            OPENSSL_INIT_LOAD_CONFIG
        );
        assert_eq!(
            pin_init_opts(OPENSSL_INIT_NO_LOAD_CONFIG | 0x2),
            OPENSSL_INIT_LOAD_CONFIG | 0x2
        );
        assert_eq!(pin_init_opts(0x2), 0x2);
    }

    #[test]
    fn init_config_overrides_are_noops() {
        // SAFETY: no-op shims ignore their pointer arguments.
        unsafe {
            assert_eq!(
                OPENSSL_INIT_set_config_filename(null_mut(), c"/dev/null".as_ptr()),
                1
            );
            assert_eq!(
                OPENSSL_INIT_set_config_appname(null_mut(), c"bogus".as_ptr()),
                1
            );
            OPENSSL_INIT_set_config_file_flags(null_mut(), 0x18);
        }
    }

    #[test]
    fn internal_contexts() {
        let a = 0x1000 as P;
        assert!(!is_internal(a) && !is_internal(null_mut()));
        mark_internal(a);
        assert!(is_internal(a));
        unmark(a);
        assert!(!is_internal(a));
    }

    #[test]
    fn forbidden_builtins_by_reported_name() {
        assert!(ossl::is_forbidden_builtin("OpenSSL Default Provider"));
        assert!(ossl::is_forbidden_builtin("OpenSSL Legacy Provider"));
        assert!(ossl::is_forbidden_builtin(
            "Red Hat Enterprise Linux 10 - OpenSSL FIPS Provider"
        ));
        assert!(!ossl::is_forbidden_builtin("OpenSSL Base Provider"));
        assert!(!ossl::is_forbidden_builtin("OpenSSL Null Provider"));
    }

    #[test]
    fn raw_pkcs11_is_a_bypass_unless_allowed() {
        assert!(bypasses_with("PKCS#11 Provider", &[]));
        assert!(!bypasses_with("PKCS#11 Provider", &["pkcs11".into()]));
        assert!(bypasses_with(
            "OpenSSL Default Provider",
            &["pkcs11".into()]
        ));
        assert!(!bypasses_with(
            "lexcipher crypto policy provider (pkcs11 keys)",
            &[]
        ));
        assert!(!bypasses_with("OpenSSL Base Provider", &[]));
    }
}
