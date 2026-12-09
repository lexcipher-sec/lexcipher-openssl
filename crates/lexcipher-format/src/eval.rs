//! Rule evaluation. Pure functions over an authenticated `Payload`; no I/O.

use crate::layout::Payload;
use crate::model::{AlgMode, DhOp, EcOp, RsaOp, RuleMode};
use crate::registry::AlgClass;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViolationKind {
    KeyTooSmall,
    KeyTooLarge,
    ExponentTooSmall,
    PaddingNotAllowed,
    DigestNotAllowed,
    AlgorithmAudited,
    CurveNotAllowed,
    IterationsTooLow,
    SaltTooShort,
    DigestTooWeak,
    KeyTooShort,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Violation {
    pub kind: ViolationKind,
    pub observed: u64,
    pub required: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// Log and let the operation proceed.
    Audit(Violation),
    /// Log and fail the operation.
    Deny(Violation),
}

impl Verdict {
    fn from_violation(mode: RuleMode, v: Option<Violation>) -> Self {
        match (mode, v) {
            (_, None) | (RuleMode::Off, _) => Self::Allow,
            (RuleMode::Audit, Some(v)) => Self::Audit(v),
            (RuleMode::Enforce, Some(v)) => Self::Deny(v),
        }
    }
}

/// What we observed about an RSA operation. `None` = unknown / not applicable.
#[derive(Clone, Copy, Debug, Default)]
pub struct RsaFacts {
    pub bits: u32,
    pub e: Option<u64>,
    /// One bit of `model::padding`.
    pub padding: Option<u8>,
    /// Registry index in [`AlgClass::Digest`].
    pub digest_idx: Option<u8>,
}

/// What we observed about an EC operation. `None` = unknown / not applicable.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EcFacts {
    /// Registry index in [`AlgClass::Curve`]. `None` = explicit parameters / unknown curve.
    pub curve_idx: Option<u8>,
    /// Registry index in [`AlgClass::Digest`]. `None` = not applicable (keygen, keyexch,
    /// raw pre-hashed ECDSA); `Some(0)` = unknown digest (never allowed when `digests` is set).
    pub digest_idx: Option<u8>,
}

/// What we observed about a PBKDF2 derivation. `None` = backend default / not set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pbkdf2Facts {
    pub iterations: Option<u64>,
    pub salt_len: Option<usize>,
    pub digest_idx: Option<u8>,
}

/// What we observed about an HMAC computation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HmacFacts {
    /// Output size of the underlying digest; `None` = unknown digest.
    pub digest_bits: Option<u16>,
    pub key_len: Option<usize>,
}

/// OpenSSL's PBKDF2 defaults when the caller sets nothing (providers/implementations/kdfs/pbkdf2.c).
pub const PBKDF2_DEFAULT_ITER: u64 = 2048;

fn v(kind: ViolationKind, observed: u64, required: u64) -> Option<Violation> {
    Some(Violation {
        kind,
        observed,
        required,
    })
}

impl Payload {
    /// Effective table mode: explicit entry → class default → global default.
    /// `idx = None` means "not in the registry" (e.g. an algorithm added by a newer
    /// OpenSSL), which resolves through the defaults — deny-by-default profiles stay
    /// closed against algorithms nobody has reviewed yet.
    pub fn alg_mode(&self, class: AlgClass, idx: Option<u8>) -> AlgMode {
        let explicit = match idx {
            Some(i) if class.is_operation() => self.alg_modes[class as usize].get(i),
            _ => 0,
        };
        let class_default = if class.is_operation() {
            self.class_defaults[class as usize]
        } else {
            0
        };
        [explicit, class_default, self.header.default_action]
            .into_iter()
            .find_map(|m| match AlgMode::from_u8(m) {
                Some(AlgMode::Unspecified) | None => None,
                Some(m) => Some(m),
            })
            .unwrap_or(AlgMode::Deny)
    }

    pub fn eval_rsa(&self, op: RsaOp, f: &RsaFacts) -> Verdict {
        let r = &self.rsa[op as usize];
        let mode = RuleMode::from_u8(r.mode).unwrap_or(RuleMode::Enforce);
        let min_bits = u32::from(r.min_bits.get());
        let max_bits = u32::from(r.max_bits.get());
        let v = if f.bits < min_bits {
            Some(Violation {
                kind: ViolationKind::KeyTooSmall,
                observed: f.bits.into(),
                required: min_bits.into(),
            })
        } else if max_bits != 0 && f.bits > max_bits {
            Some(Violation {
                kind: ViolationKind::KeyTooLarge,
                observed: f.bits.into(),
                required: max_bits.into(),
            })
        } else if let (Some(e), min_e) = (f.e, u64::from(r.min_e.get())) {
            (min_e != 0 && e < min_e).then_some(Violation {
                kind: ViolationKind::ExponentTooSmall,
                observed: e,
                required: min_e,
            })
        } else {
            None
        };
        let v = v.or_else(|| match f.padding {
            Some(p) if r.padding_mask != 0 && r.padding_mask & p == 0 => Some(Violation {
                kind: ViolationKind::PaddingNotAllowed,
                observed: p.into(),
                required: r.padding_mask.into(),
            }),
            _ => None,
        });
        let v = v.or_else(|| match f.digest_idx {
            Some(d) if !r.digests.is_empty() && !r.digests.contains(d) => Some(Violation {
                kind: ViolationKind::DigestNotAllowed,
                observed: d.into(),
                required: 0,
            }),
            _ => None,
        });
        Verdict::from_violation(mode, v)
    }

    /// DH rule: `bits` is the size of the prime `p` (0 = unknown, below any `min_bits`).
    pub fn eval_dh(&self, op: DhOp, bits: u32) -> Verdict {
        let r = &self.dh[op as usize];
        let mode = RuleMode::from_u8(r.mode).unwrap_or(RuleMode::Enforce);
        let min_bits = u32::from(r.min_bits.get());
        let max_bits = u32::from(r.max_bits.get());
        let viol = if bits < min_bits {
            v(ViolationKind::KeyTooSmall, bits.into(), min_bits.into())
        } else if max_bits != 0 && bits > max_bits {
            v(ViolationKind::KeyTooLarge, bits.into(), max_bits.into())
        } else {
            None
        };
        Verdict::from_violation(mode, viol)
    }

    /// EC rule: the key's curve must be in the rule's set, and (when `digests` is non-empty
    /// and a digest was observed) the digest must be in `digests`. `curve_idx = None` means
    /// the curve is not in the registry (explicit parameters, exotic curve) → never allowed.
    pub fn eval_ec(&self, op: EcOp, f: &EcFacts) -> Verdict {
        let r = &self.ec[op as usize];
        let mode = RuleMode::from_u8(r.mode).unwrap_or(RuleMode::Enforce);
        let ok = f.curve_idx.is_some_and(|c| r.curves.contains(c));
        let viol = if !ok {
            v(
                ViolationKind::CurveNotAllowed,
                f.curve_idx.map_or(0, u64::from),
                0,
            )
        } else {
            match f.digest_idx {
                Some(d) if !r.digests.is_empty() && !r.digests.contains(d) => {
                    v(ViolationKind::DigestNotAllowed, d.into(), 0)
                }
                _ => None,
            }
        };
        Verdict::from_violation(mode, viol)
    }

    /// Certificate-chain signature digest rule (`x509.chain_signature`).
    ///
    /// Digestless signature algorithms (Ed25519, Ed448, ML-DSA, SLH-DSA) are exempt and
    /// skipped by the caller; `digest_idx = None` or `Some(0)` means an unrecognized digest
    /// and fails closed whenever the rule is active with a non-empty allow-set.
    pub fn eval_x509_chain(&self, digest_idx: Option<u8>) -> Verdict {
        let r = &self.x509;
        let mode = RuleMode::from_u8(r.mode).unwrap_or(RuleMode::Enforce);
        let viol = if !r.chain_digests.is_empty()
            && !digest_idx.is_some_and(|d| r.chain_digests.contains(d))
        {
            v(
                ViolationKind::DigestNotAllowed,
                digest_idx.map_or(0, u64::from),
                0,
            )
        } else {
            None
        };
        Verdict::from_violation(mode, viol)
    }

    pub fn eval_pbkdf2(&self, f: &Pbkdf2Facts) -> Verdict {
        let r = &self.pbkdf2;
        let mode = RuleMode::from_u8(r.mode).unwrap_or(RuleMode::Enforce);
        let iter = f.iterations.unwrap_or(PBKDF2_DEFAULT_ITER);
        let min_iter = u64::from(r.min_iterations.get());
        let min_salt = r.min_salt_len.get() as usize;
        let viol = if iter < min_iter {
            v(ViolationKind::IterationsTooLow, iter, min_iter)
        } else if min_salt != 0 && f.salt_len.unwrap_or(0) < min_salt {
            v(
                ViolationKind::SaltTooShort,
                f.salt_len.unwrap_or(0) as u64,
                min_salt as u64,
            )
        } else {
            match f.digest_idx {
                // Unset digest = OpenSSL default SHA-1 (idx resolved by caller); unknown
                // digest with a non-empty allow-set is a violation.
                d if !r.digests.is_empty() && !d.is_some_and(|d| r.digests.contains(d)) => {
                    v(ViolationKind::DigestNotAllowed, d.map_or(0, u64::from), 0)
                }
                _ => None,
            }
        };
        Verdict::from_violation(mode, viol)
    }

    pub fn eval_hmac(&self, f: &HmacFacts) -> Verdict {
        let r = &self.hmac;
        let mode = RuleMode::from_u8(r.mode).unwrap_or(RuleMode::Enforce);
        let min_bits = r.min_digest_bits.get();
        let min_key = r.min_key_len.get() as usize;
        let viol = if min_bits != 0 && f.digest_bits.unwrap_or(0) < min_bits {
            v(
                ViolationKind::DigestTooWeak,
                f.digest_bits.unwrap_or(0).into(),
                min_bits.into(),
            )
        } else if min_key != 0 && f.key_len.unwrap_or(0) < min_key {
            v(
                ViolationKind::KeyTooShort,
                f.key_len.unwrap_or(0) as u64,
                min_key as u64,
            )
        } else {
            None
        };
        Verdict::from_violation(mode, viol)
    }
}
