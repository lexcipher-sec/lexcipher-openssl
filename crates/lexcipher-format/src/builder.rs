//! Building and encoding policies. Used by `lexcipherctl` and tests; the provider never builds.

use crate::layout::*;
use crate::model::{AlgMode, Backend, DhOp, EcOp, RsaOp, RuleMode, SigAlg};
use crate::registry::{self, AlgClass};
use zerocopy::little_endian::{I64, U16, U32, U64};
use zerocopy::{FromZeros, IntoBytes};

pub struct PolicyBuilder {
    p: Payload,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BuildError {
    UnknownAlgorithm,
    NotAnOperationClass,
    ProfileIdTooLong,
    BufferTooSmall,
    SignatureTooLong,
}

impl PolicyBuilder {
    pub fn new(profile_id: &str, epoch: u64, backend: Backend) -> Result<Self, BuildError> {
        let mut p = Payload::new_zeroed();
        let h = &mut p.header;
        h.magic = MAGIC;
        h.format_version = U16::new(FORMAT_VERSION);
        h.header_len = U16::new(HEADER_LEN);
        h.payload_len = U32::new(PAYLOAD_LEN);
        h.epoch = U64::new(epoch);
        h.backend = backend as u8;
        h.default_action = AlgMode::Deny as u8;
        h.min_openssl = 0;
        if profile_id.len() >= h.profile_id.len() {
            return Err(BuildError::ProfileIdTooLong);
        }
        h.profile_id[..profile_id.len()].copy_from_slice(profile_id.as_bytes());
        let v = env_version();
        h.compiler_version[..v.len()].copy_from_slice(v.as_bytes());
        Ok(Self { p })
    }

    pub fn validity(mut self, not_before: i64, not_after: i64) -> Self {
        self.p.header.not_before = I64::new(not_before);
        self.p.header.not_after = I64::new(not_after);
        self
    }

    pub fn default_action(mut self, m: AlgMode) -> Self {
        self.p.header.default_action = m as u8;
        self
    }

    /// `major`/`minor` of the oldest OpenSSL runtime the policy accepts.
    pub fn min_openssl(mut self, major: u8, minor: u8) -> Self {
        self.p.header.min_openssl = (major << 4) | (minor & 0xf);
        self
    }

    pub fn alg(self, class: AlgClass, name: &str, m: AlgMode) -> Result<Self, BuildError> {
        let d = registry::lookup(class, name).ok_or(BuildError::UnknownAlgorithm)?;
        self.alg_idx(class, d.idx, m)
    }

    /// Set a table entry by registry index. Only operation classes have tables.
    pub fn alg_idx(mut self, class: AlgClass, idx: u8, m: AlgMode) -> Result<Self, BuildError> {
        if !class.is_operation() || idx == 0 {
            return Err(BuildError::NotAnOperationClass);
        }
        self.p.alg_modes[class as usize].set(idx, m as u8);
        Ok(self)
    }

    /// Mode for every algorithm of `class` not listed explicitly.
    pub fn class_default(mut self, class: AlgClass, m: AlgMode) -> Result<Self, BuildError> {
        if !class.is_operation() {
            return Err(BuildError::NotAnOperationClass);
        }
        self.p.class_defaults[class as usize] = m as u8;
        Ok(self)
    }

    pub fn tls(
        mut self,
        groups: AlgSet,
        sigalgs: AlgSet,
        min_protocol: u8,
        mode: RuleMode,
    ) -> Self {
        let t = &mut self.p.tls;
        t.groups = groups;
        t.sigalgs = sigalgs;
        t.min_protocol = min_protocol;
        t.mode = mode as u8;
        self
    }

    pub fn rsa(
        mut self,
        op: RsaOp,
        min_bits: u16,
        max_bits: u16,
        min_e: u32,
        padding_mask: u8,
        mode: RuleMode,
    ) -> Self {
        let r = &mut self.p.rsa[op as usize];
        r.min_bits = U16::new(min_bits);
        r.max_bits = U16::new(max_bits);
        r.min_e = U32::new(min_e);
        r.padding_mask = padding_mask;
        r.mode = mode as u8;
        self
    }

    pub fn rsa_digests(mut self, op: RsaOp, digests: AlgSet) -> Self {
        self.p.rsa[op as usize].digests = digests;
        self
    }

    pub fn ec(mut self, op: EcOp, curves: AlgSet, mode: RuleMode) -> Self {
        let r = &mut self.p.ec[op as usize];
        r.curves = curves;
        r.mode = mode as u8;
        self
    }

    pub fn ec_digests(mut self, op: EcOp, digests: AlgSet) -> Self {
        self.p.ec[op as usize].digests = digests;
        self
    }

    pub fn dh(mut self, op: DhOp, min_bits: u16, max_bits: u16, mode: RuleMode) -> Self {
        let r = &mut self.p.dh[op as usize];
        r.min_bits = U16::new(min_bits);
        r.max_bits = U16::new(max_bits);
        r.mode = mode as u8;
        self
    }

    pub fn x509_chain(mut self, chain_digests: AlgSet, mode: RuleMode) -> Self {
        let r = &mut self.p.x509;
        r.chain_digests = chain_digests;
        r.mode = mode as u8;
        self
    }

    pub fn pbkdf2(
        mut self,
        min_iterations: u32,
        min_salt_len: u16,
        digests: AlgSet,
        mode: RuleMode,
    ) -> Self {
        let r = &mut self.p.pbkdf2;
        r.min_iterations = U32::new(min_iterations);
        r.min_salt_len = U16::new(min_salt_len);
        r.digests = digests;
        r.mode = mode as u8;
        self
    }

    pub fn hmac(mut self, min_digest_bits: u16, min_key_len: u16, mode: RuleMode) -> Self {
        let r = &mut self.p.hmac;
        r.min_digest_bits = U16::new(min_digest_bits);
        r.min_key_len = U16::new(min_key_len);
        r.mode = mode as u8;
        self
    }

    pub fn audit(mut self, enabled: bool, dedup_window_sec: u16, max_events_per_min: u16) -> Self {
        self.p.audit.enabled = enabled.into();
        self.p.audit.dedup_window_sec = U16::new(dedup_window_sec);
        self.p.audit.max_events_per_min = U16::new(max_events_per_min);
        self
    }

    pub fn payload(&self) -> &Payload {
        &self.p
    }

    /// Encode payload + trailer into `out`; returns bytes written.
    pub fn encode(&self, sig_alg: SigAlg, sig: &[u8], out: &mut [u8]) -> Result<usize, BuildError> {
        encode(&self.p, sig_alg, sig, out)
    }
}

pub fn encode(
    p: &Payload,
    sig_alg: SigAlg,
    sig: &[u8],
    out: &mut [u8],
) -> Result<usize, BuildError> {
    if sig.len() > MAX_SIG_LEN {
        return Err(BuildError::SignatureTooLong);
    }
    let total = PAYLOAD_LEN as usize + TRAILER_HEADER_LEN + sig.len();
    if out.len() < total {
        return Err(BuildError::BufferTooSmall);
    }
    let t = SigTrailerHeader {
        sig_alg: U16::new(sig_alg as u16),
        sig_len: U16::new(sig.len() as u16),
        reserved: U32::new(0),
    };
    let pl = PAYLOAD_LEN as usize;
    out[..pl].copy_from_slice(p.as_bytes());
    out[pl..pl + TRAILER_HEADER_LEN].copy_from_slice(t.as_bytes());
    out[pl + TRAILER_HEADER_LEN..total].copy_from_slice(sig);
    Ok(total)
}

fn env_version() -> &'static str {
    // Truncated to fit the 16-byte field, NUL-padded by construction.
    let v = concat!("lexcipher-", env!("CARGO_PKG_VERSION"));
    if v.len() < 16 { v } else { &v[..15] }
}
