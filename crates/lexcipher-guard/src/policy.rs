//! The policy, loaded once per process on the first guarded call, and the decisions
//! the hooks ask for. Same file, same signature check and same rules as the provider.
//! No valid policy → every guarded legacy call fails (fail closed).

use crate::audit::{self, Decision};
use crate::{loader, ossl};
use core::ffi::CStr;
use lexcipher_format::model::SigAlg;
use lexcipher_format::parse::{self, Context};
use lexcipher_format::registry::{self, AlgClass};
use lexcipher_format::{AlgMode, Backend, Payload, Verdict};
use std::sync::OnceLock;

#[cfg(feature = "dev-unsigned-policy")]
const ACCEPTED_SIG_ALGS: &[SigAlg] = &[SigAlg::None, SigAlg::EcdsaP384Sha384];
#[cfg(not(feature = "dev-unsigned-policy"))]
const ACCEPTED_SIG_ALGS: &[SigAlg] = &[SigAlg::EcdsaP384Sha384];

static POLICY: OnceLock<Result<Box<Payload>, String>> = OnceLock::new();

fn load() -> Result<Box<Payload>, String> {
    let path = loader::policy_path(None)?;
    let (buf, len) = loader::read_policy(&path)?;
    let unverified = parse::parse_unverified(&buf[..len]).map_err(|e| e.to_string())?;
    // The guard runs no backend of its own: the policy's backend is the one in use.
    let backend = Backend::from_u8(unverified.payload_unauthenticated().header.backend)
        .ok_or("policy names an unknown backend")?;
    let (major, minor) = ossl::version().ok_or("libcrypto is not loaded")?;
    let cx = Context {
        now_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64),
        loaded_backend: backend,
        openssl_version: (major << 4) | minor.min(15),
        accepted_sig_algs: ACCEPTED_SIG_ALGS,
    };
    let p = unverified
        .verify(&ossl::Verifier, &cx)
        .map_err(|e| format!("{}: {e}", path.to_string_lossy()))?;
    Ok(Box::new(*p))
}

pub(crate) fn get() -> Result<&'static Payload, &'static str> {
    policy()
}

fn policy() -> Result<&'static Payload, &'static str> {
    let r = POLICY.get_or_init(|| {
        let r = load();
        if let Err(e) = &r {
            audit::init_failed(e);
            eprintln!("lexcipher-guard: legacy OpenSSL APIs disabled: {e}");
        }
        r
    });
    match r {
        Ok(p) => Ok(p),
        Err(e) => Err(e),
    }
}

/// One guarded call: what it is, for audit events and error messages.
pub(crate) struct Call {
    pub api: &'static CStr,
    pub op: &'static str,
}

impl Call {
    fn api(&self) -> &str {
        self.api.to_str().unwrap_or("?")
    }

    fn deny(
        &self,
        p: Option<&Payload>,
        alg: &str,
        rule: &str,
        v: Option<&lexcipher_format::Violation>,
    ) -> bool {
        if let Some(p) = p {
            audit::event(p, false, &self.op(), alg, Decision::EnforceDeny, rule, v);
        }
        let why = match v {
            Some(v) => format!(
                "{alg} denied by policy ({rule}: {:?}, observed {}, required {})",
                v.kind, v.observed, v.required
            ),
            None => format!("{alg} denied by policy ({rule})"),
        };
        ossl::raise(self.api, &format!("{}: {why}", self.api()));
        false
    }

    fn op(&self) -> String {
        format!("legacy-{}", self.op)
    }

    fn no_policy(&self, e: &str) -> bool {
        ossl::raise(
            self.api,
            &format!("{}: no valid lexcipher policy ({e})", self.api()),
        );
        false
    }

    /// Table mode of one registered algorithm (`name` may be any alias).
    pub(crate) fn alg(&self, class: AlgClass, name: &str) -> bool {
        let p = match policy() {
            Ok(p) => p,
            Err(e) => return self.no_policy(e),
        };
        let idx = registry::lookup(class, name).map(|d| d.idx);
        let canon = idx
            .and_then(|i| registry::by_idx(class, i))
            .map_or(name, |d| d.canonical());
        match p.alg_mode(class, idx) {
            AlgMode::Allow => true,
            AlgMode::Audit => {
                audit::event(p, false, &self.op(), canon, Decision::Use, "table", None);
                true
            }
            _ => self.deny(Some(p), canon, "table", None),
        }
    }

    /// Low-level key setup only knows the cipher family and key size, not the mode:
    /// allowed if any registered cipher starting with `prefix` (e.g. `AES-128-`) is.
    pub(crate) fn cipher_family(&self, prefix: &str) -> bool {
        let p = match policy() {
            Ok(p) => p,
            Err(e) => return self.no_policy(e),
        };
        let best = registry::in_class(AlgClass::Cipher)
            .filter(|d| d.canonical().starts_with(prefix))
            .map(|d| p.alg_mode(AlgClass::Cipher, Some(d.idx)))
            .max_by_key(|m| *m as u8);
        let alg = prefix.trim_end_matches('-');
        match best {
            Some(AlgMode::Allow) => true,
            Some(AlgMode::Audit) => {
                audit::event(p, false, &self.op(), alg, Decision::Use, "table", None);
                true
            }
            _ => self.deny(Some(p), alg, "table", None),
        }
    }

    /// A parameterised rule (`rsa.sign`, `ec.keygen`, `hmac`, ...).
    pub(crate) fn rule(
        &self,
        alg: &str,
        rule: &str,
        eval: impl FnOnce(&Payload) -> Verdict,
    ) -> bool {
        let p = match policy() {
            Ok(p) => p,
            Err(e) => return self.no_policy(e),
        };
        match eval(p) {
            Verdict::Allow => true,
            Verdict::Audit(v) => {
                audit::event(
                    p,
                    false,
                    &self.op(),
                    alg,
                    Decision::AuditPass,
                    rule,
                    Some(&v),
                );
                true
            }
            Verdict::Deny(v) => self.deny(Some(p), alg, rule, Some(&v)),
        }
    }

    /// A refused request answered with a harmless substitute: audited as a denial, but no
    /// error is raised, because the caller carries on and must not find a stale error on
    /// the queue (pyca/cryptography treats any queued error as fatal).
    pub(crate) fn redirect(&self, what: &str, why: &str) {
        if let Ok(p) = policy() {
            audit::event(p, false, &self.op(), what, Decision::EnforceDeny, why, None);
        }
    }

    /// Something the guard refuses regardless of the policy (provider loads etc.).
    pub(crate) fn refuse(&self, what: &str, why: &str) -> bool {
        let p = policy().ok();
        if let Some(p) = p {
            audit::event(p, false, &self.op(), what, Decision::EnforceDeny, why, None);
        }
        ossl::raise(self.api, &format!("{}: {what}: {why}", self.api()));
        false
    }
}

/// For `void` legacy functions that cannot report failure: stop the process rather
/// than run a primitive the policy denies.
pub(crate) fn abort_denied(api: &CStr) -> ! {
    eprintln!(
        "lexcipher-guard: {} is denied by the crypto policy and cannot report errors; aborting",
        api.to_str().unwrap_or("?")
    );
    std::process::abort()
}

pub(crate) fn digest_idx(name: &str) -> Option<u8> {
    registry::lookup(AlgClass::Digest, name).map(|d| d.idx)
}

pub(crate) fn curve_idx(name: Option<&str>) -> Option<u8> {
    name.and_then(|n| registry::lookup(AlgClass::Curve, n))
        .map(|d| d.idx)
}
