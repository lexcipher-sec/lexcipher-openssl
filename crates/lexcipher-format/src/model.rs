//! Typed views of the enum-like bytes in `policy.bin`.

/// Per-algorithm table mode. `Unspecified` resolves to the header's `default_action`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AlgMode {
    Unspecified = 0,
    Deny = 1,
    Audit = 2,
    Allow = 3,
}

impl AlgMode {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Unspecified,
            1 => Self::Deny,
            2 => Self::Audit,
            3 => Self::Allow,
            _ => return None,
        })
    }
}

/// Mode of a parameterised rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RuleMode {
    Off = 0,
    Audit = 1,
    Enforce = 2,
}

impl RuleMode {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Off,
            1 => Self::Audit,
            2 => Self::Enforce,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Backend {
    Fips = 1,
    Default = 2,
}

impl Backend {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Fips),
            2 => Some(Self::Default),
            _ => None,
        }
    }
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "fips" => Some(Self::Fips),
            "default" => Some(Self::Default),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Fips => "fips",
            Self::Default => "default",
        }
    }
}

/// Signature algorithm of the trailer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum SigAlg {
    /// Unsigned development policy. Only accepted by provider builds with the
    /// `dev-unsigned-policy` feature.
    None = 0,
    EcdsaP384Sha384 = 1,
    Ed25519 = 2,
    MlDsa65 = 3,
}

impl SigAlg {
    pub fn from_u16(v: u16) -> Option<Self> {
        Some(match v {
            0 => Self::None,
            1 => Self::EcdsaP384Sha384,
            2 => Self::Ed25519,
            3 => Self::MlDsa65,
            _ => return None,
        })
    }
}

/// Index into `Payload::rsa`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum RsaOp {
    Keygen = 0,
    Sign = 1,
    Verify = 2,
    AsymCipher = 3,
}

/// Index into `Payload::ec`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum EcOp {
    Keygen = 0,
    Sign = 1,
    Verify = 2,
    KeyExch = 3,
}

/// Index into `Payload::dh`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum DhOp {
    Keygen = 0,
    KeyExch = 1,
}

pub mod padding {
    pub const PSS: u8 = 1 << 0;
    pub const PKCS1: u8 = 1 << 1;
    pub const OAEP: u8 = 1 << 2;
    pub const NONE: u8 = 1 << 3;
    pub const X931: u8 = 1 << 4;
}
