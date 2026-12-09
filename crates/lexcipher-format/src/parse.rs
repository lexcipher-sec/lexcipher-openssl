//! Parsing and verification. Shared by the provider and `lexcipherctl`.
//!
//! Order matters: only fixed-offset framing is read before the signature is checked;
//! semantic fields are interpreted only after a valid signature.

use crate::layout::*;
use crate::model::{AlgMode, Backend, RuleMode, SigAlg};
use zerocopy::FromBytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    TooShort,
    TooLong,
    BadMagic,
    UnsupportedVersion(u16),
    BadHeaderLen,
    BadPayloadLen,
    LengthMismatch,
    UnknownSigAlg(u16),
    SigAlgNotAccepted(SigAlg),
    SigTooLong,
    BadSignature,
    ReservedNotZero,
    BadEnum(&'static str),
    NotYetValid,
    Expired,
    MissingExpiry,
    BackendMismatch { policy: u8, loaded: Backend },
    OpensslTooOld { required: u8 },
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooShort => f.write_str("policy file too short"),
            Self::TooLong => f.write_str("policy file too long"),
            Self::BadMagic => f.write_str("bad magic (not a LEXCIPHER file)"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported format version {v}"),
            Self::BadHeaderLen => f.write_str("bad header length"),
            Self::BadPayloadLen => f.write_str("bad payload length"),
            Self::LengthMismatch => f.write_str("file length does not match payload + signature"),
            Self::UnknownSigAlg(a) => write!(f, "unknown signature algorithm {a}"),
            Self::SigAlgNotAccepted(a) => {
                write!(f, "signature algorithm {a:?} not accepted by this build")
            }
            Self::SigTooLong => f.write_str("signature too long"),
            Self::BadSignature => f.write_str("signature verification failed"),
            Self::ReservedNotZero => f.write_str("reserved bytes not zero"),
            Self::BadEnum(field) => write!(f, "invalid value in field {field}"),
            Self::NotYetValid => f.write_str("policy not yet valid (not_before)"),
            Self::Expired => f.write_str("policy expired (not_after)"),
            Self::MissingExpiry => f.write_str("policy has no not_after"),
            Self::BackendMismatch { policy, loaded } => {
                write!(
                    f,
                    "policy expects backend {policy}, provider loaded {}",
                    loaded.name()
                )
            }
            Self::OpensslTooOld { required } => {
                write!(
                    f,
                    "policy requires OpenSSL >= {}.{}",
                    required >> 4,
                    required & 0xf
                )
            }
        }
    }
}

/// Framing-checked, **not yet authenticated** view of a policy file.
pub struct Unverified<'a> {
    pub signed_bytes: &'a [u8],
    pub sig_alg: SigAlg,
    pub signature: &'a [u8],
    payload: &'a Payload,
}

/// Framing-checked, **not yet authenticated** header view supporting v2, v3 and v4
/// `policy.bin` files (for `lexcipherctl apply` / `status` upgrades from an installed older
/// policy; runtime loaders still require the current format via [`parse_unverified`]).
pub struct UnverifiedHeader<'a> {
    pub header: &'a Header,
    pub sig_alg: SigAlg,
    pub sig_len: usize,
}

impl UnverifiedHeader<'_> {
    pub fn profile_id(&self) -> &str {
        nul_padded_str(&self.header.profile_id)
    }
}

/// Read and frame-check the fixed 96-byte header and trailer of a v2, v3 or v4 policy file.
pub fn parse_header(bytes: &[u8]) -> Result<UnverifiedHeader<'_>, Error> {
    if bytes.len() > MAX_FILE_LEN {
        return Err(Error::TooLong);
    }
    let (h, _) = Header::ref_from_prefix(bytes).map_err(|_| Error::TooShort)?;
    if h.magic != MAGIC {
        return Err(Error::BadMagic);
    }
    let expected_payload = match h.format_version.get() {
        FORMAT_VERSION | FORMAT_VERSION_V3 => PAYLOAD_LEN,
        FORMAT_VERSION_V2 => PAYLOAD_LEN_V2,
        v => return Err(Error::UnsupportedVersion(v)),
    };
    if h.header_len.get() != HEADER_LEN {
        return Err(Error::BadHeaderLen);
    }
    if h.payload_len.get() != expected_payload {
        return Err(Error::BadPayloadLen);
    }
    let pl = expected_payload as usize;
    let rest = bytes.get(pl..).ok_or(Error::TooShort)?;
    let (trailer, sig) = SigTrailerHeader::ref_from_prefix(rest).map_err(|_| Error::TooShort)?;
    let sig_len = usize::from(trailer.sig_len.get());
    if sig_len > MAX_SIG_LEN {
        return Err(Error::SigTooLong);
    }
    if sig.len() != sig_len || trailer.reserved.get() != 0 {
        return Err(Error::LengthMismatch);
    }
    let sig_alg = SigAlg::from_u16(trailer.sig_alg.get())
        .ok_or(Error::UnknownSigAlg(trailer.sig_alg.get()))?;
    Ok(UnverifiedHeader {
        header: h,
        sig_alg,
        sig_len,
    })
}

/// Steps 1–3: sizes, magic, version, lengths, trailer framing.
pub fn parse_unverified(bytes: &[u8]) -> Result<Unverified<'_>, Error> {
    if bytes.len() < MIN_FILE_LEN {
        return Err(Error::TooShort);
    }
    if bytes.len() > MAX_FILE_LEN {
        return Err(Error::TooLong);
    }
    let (payload, rest) = Payload::ref_from_prefix(bytes).map_err(|_| Error::TooShort)?;
    let h = &payload.header;
    if h.magic != MAGIC {
        return Err(Error::BadMagic);
    }
    if h.format_version.get() != FORMAT_VERSION {
        return Err(Error::UnsupportedVersion(h.format_version.get()));
    }
    if h.header_len.get() != HEADER_LEN {
        return Err(Error::BadHeaderLen);
    }
    if h.payload_len.get() != PAYLOAD_LEN {
        return Err(Error::BadPayloadLen);
    }
    let (trailer, sig) = SigTrailerHeader::ref_from_prefix(rest).map_err(|_| Error::TooShort)?;
    let sig_len = usize::from(trailer.sig_len.get());
    if sig_len > MAX_SIG_LEN {
        return Err(Error::SigTooLong);
    }
    if sig.len() != sig_len || trailer.reserved.get() != 0 {
        return Err(Error::LengthMismatch);
    }
    let sig_alg = SigAlg::from_u16(trailer.sig_alg.get())
        .ok_or(Error::UnknownSigAlg(trailer.sig_alg.get()))?;
    Ok(Unverified {
        signed_bytes: &bytes[..PAYLOAD_LEN as usize],
        sig_alg,
        signature: sig,
        payload,
    })
}

/// Something that can check a signature over `msg`. The provider implements this with
/// the inner backend; tests use fakes.
pub trait SigVerifier {
    fn verify(&self, alg: SigAlg, msg: &[u8], sig: &[u8]) -> bool;
}

/// Runtime facts the semantic checks need.
pub struct Context {
    pub now_unix: i64,
    pub loaded_backend: Backend,
    /// Runtime OpenSSL as `major << 4 | minor` (see `Header::min_openssl`).
    pub openssl_version: u8,
    /// Signature algorithms this build accepts. `SigAlg::None` only in dev builds.
    pub accepted_sig_algs: &'static [SigAlg],
}

impl<'a> Unverified<'a> {
    /// Step 4 (signature) then step 5 (semantics). Returns the authenticated payload.
    pub fn verify(self, verifier: &dyn SigVerifier, cx: &Context) -> Result<&'a Payload, Error> {
        if !cx.accepted_sig_algs.contains(&self.sig_alg) {
            return Err(Error::SigAlgNotAccepted(self.sig_alg));
        }
        if self.sig_alg != SigAlg::None
            && !verifier.verify(self.sig_alg, self.signed_bytes, self.signature)
        {
            return Err(Error::BadSignature);
        }
        check_semantics(self.payload, cx)?;
        Ok(self.payload)
    }

    /// For `lexcipherctl inspect`: look at the payload without authenticating it.
    pub fn payload_unauthenticated(&self) -> &'a Payload {
        self.payload
    }
}

pub fn check_semantics(p: &Payload, cx: &Context) -> Result<(), Error> {
    if !p.reserved_is_zero() {
        return Err(Error::ReservedNotZero);
    }
    let h = &p.header;
    // alg_modes: every 2-bit value is a valid AlgMode — nothing to check.
    for m in &p.class_defaults[..crate::registry::OP_CLASSES] {
        AlgMode::from_u8(*m).ok_or(Error::BadEnum("class_defaults"))?;
    }
    RuleMode::from_u8(p.tls.mode).ok_or(Error::BadEnum("tls.mode"))?;
    RuleMode::from_u8(p.x509.mode).ok_or(Error::BadEnum("x509.mode"))?;
    if !matches!(p.tls.min_protocol, 0 | 12 | 13) {
        return Err(Error::BadEnum("tls.min_protocol"));
    }
    match AlgMode::from_u8(h.default_action) {
        Some(AlgMode::Deny | AlgMode::Audit | AlgMode::Allow) => {}
        _ => return Err(Error::BadEnum("default_action")),
    }
    for r in &p.rsa {
        RuleMode::from_u8(r.mode).ok_or(Error::BadEnum("rsa.mode"))?;
    }
    for r in &p.ec {
        RuleMode::from_u8(r.mode).ok_or(Error::BadEnum("ec.mode"))?;
    }
    for r in &p.dh {
        RuleMode::from_u8(r.mode).ok_or(Error::BadEnum("dh.mode"))?;
    }
    RuleMode::from_u8(p.pbkdf2.mode).ok_or(Error::BadEnum("pbkdf2.mode"))?;
    RuleMode::from_u8(p.hmac.mode).ok_or(Error::BadEnum("hmac.mode"))?;
    let backend = Backend::from_u8(h.backend).ok_or(Error::BadEnum("backend"))?;
    if backend != cx.loaded_backend {
        return Err(Error::BackendMismatch {
            policy: h.backend,
            loaded: cx.loaded_backend,
        });
    }
    if h.not_after.get() == 0 {
        return Err(Error::MissingExpiry);
    }
    if cx.now_unix < h.not_before.get() {
        return Err(Error::NotYetValid);
    }
    if cx.now_unix >= h.not_after.get() {
        return Err(Error::Expired);
    }
    if cx.openssl_version < h.min_openssl {
        return Err(Error::OpensslTooOld {
            required: h.min_openssl,
        });
    }
    Ok(())
}
