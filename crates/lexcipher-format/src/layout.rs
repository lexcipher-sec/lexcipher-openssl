//! Byte layout of `policy.bin` v4.
//!
//! Every multi-byte integer is a `zerocopy::little_endian` type, so every struct has
//! alignment 1: no `#[repr(packed)]`, no unaligned references.

use zerocopy::little_endian::{I64, U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

pub const MAGIC: [u8; 4] = *b"LXCP";
pub const FORMAT_VERSION: u16 = 4;
/// v3: same length as v4, without `dh` (those bytes were reserved). Kept so `lexcipherctl`
/// can read the epoch of an installed v3 policy when upgrading.
pub const FORMAT_VERSION_V3: u16 = 3;
pub const FORMAT_VERSION_V2: u16 = 2;
pub const HEADER_LEN: u16 = 96;
pub const PAYLOAD_LEN: u32 = 1600;
pub const PAYLOAD_LEN_V2: u32 = 1408;
pub const TRAILER_HEADER_LEN: usize = 8;
pub const MAX_SIG_LEN: usize = 4096;
pub const MAX_FILE_LEN: usize = 8192;
pub const MIN_FILE_LEN: usize = PAYLOAD_LEN as usize + TRAILER_HEADER_LEN;

pub const FLAG_BREAK_GLASS: u32 = 1 << 0;

/// 256-bit set over the indices of one registry class (which class is implied by the
/// field: digests for `RsaRule::digests`, curves for `EcRule::curves`, …).
#[derive(
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Debug,
)]
#[repr(C)]
pub struct AlgSet(pub [u8; 32]);

impl AlgSet {
    pub const EMPTY: Self = Self([0; 32]);

    /// Index 0 is reserved across every registry class (and used as the unknown-algorithm
    /// sentinel by evaluators), so `contains(0)` is always `false`.
    pub fn contains(&self, id: u8) -> bool {
        id != 0 && self.0[usize::from(id / 8)] & (1 << (id % 8)) != 0
    }
    pub fn insert(&mut self, id: u8) {
        if id != 0 {
            self.0[usize::from(id / 8)] |= 1 << (id % 8);
        }
    }
    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|b| *b == 0)
    }
}

/// Modes for the 256 indices of one operation class, 2 bits each (`AlgMode` values;
/// every 2-bit value is valid). Entry `i` lives in byte `i / 4`, bits `2 * (i % 4)`.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Debug)]
#[repr(C)]
pub struct ModeTable(pub [u8; 64]);

impl ModeTable {
    pub fn get(&self, idx: u8) -> u8 {
        (self.0[usize::from(idx / 4)] >> (2 * (idx % 4))) & 0b11
    }
    pub fn set(&mut self, idx: u8, mode: u8) {
        let b = &mut self.0[usize::from(idx / 4)];
        let sh = 2 * (idx % 4);
        *b = (*b & !(0b11 << sh)) | ((mode & 0b11) << sh);
    }
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Debug)]
#[repr(C)]
pub struct Header {
    pub magic: [u8; 4],
    pub format_version: U16,
    pub header_len: U16,
    pub payload_len: U32,
    pub flags: U32,
    pub epoch: U64,
    pub not_before: I64,
    pub not_after: I64,
    pub backend: u8,
    pub default_action: u8,
    /// Minimum runtime OpenSSL as `major << 4 | minor` (0x35 = 3.5, 0x40 = 4.0);
    /// 0 = any. Packed so a 3.x minimum does not reject 4.0.
    pub min_openssl: u8,
    pub reserved0: u8,
    pub reserved1: [u8; 4],
    pub profile_id: [u8; 32],
    pub compiler_version: [u8; 16],
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Debug)]
#[repr(C)]
pub struct RsaRule {
    pub min_bits: U16,
    pub max_bits: U16,
    pub min_e: U32,
    pub padding_mask: u8,
    pub mode: u8,
    pub reserved: [u8; 6],
    pub digests: AlgSet,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Debug)]
#[repr(C)]
pub struct EcRule {
    pub curves: AlgSet,
    pub mode: u8,
    pub reserved: [u8; 15],
    pub digests: AlgSet,
}

/// Finite-field DH key size (`dh.keygen`, `dh.keyexch`). The size is the bit length of
/// the prime `p`. `max_bits = 0` = no upper bound.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Debug)]
#[repr(C)]
pub struct DhRule {
    pub min_bits: U16,
    pub max_bits: U16,
    pub mode: u8,
    pub reserved: [u8; 11],
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Debug)]
#[repr(C)]
pub struct Pbkdf2Rule {
    pub min_iterations: U32,
    pub min_salt_len: U16,
    pub mode: u8,
    pub reserved: [u8; 9],
    pub digests: AlgSet,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Debug)]
#[repr(C)]
pub struct HmacRule {
    pub min_digest_bits: U16,
    pub min_key_len: U16,
    pub mode: u8,
    pub reserved: [u8; 11],
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Debug)]
#[repr(C)]
pub struct AuditConfig {
    pub enabled: u8,
    pub reserved0: u8,
    pub dedup_window_sec: U16,
    pub max_events_per_min: U16,
    pub reserved: [u8; 10],
}

/// libssl capability filtering: TLS groups / signature algorithms the
/// provider advertises. Empty set + mode Off = advertise what the backend advertises.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Debug)]
#[repr(C)]
pub struct TlsRule {
    pub groups: AlgSet,
    pub sigalgs: AlgSet,
    /// 0 = unset, 12 = TLS 1.2, 13 = TLS 1.3.
    pub min_protocol: u8,
    pub mode: u8,
    pub reserved: [u8; 14],
}

/// Certificate-chain signature rule (`x509.chain_signature`).
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Debug)]
#[repr(C)]
pub struct X509Rule {
    pub chain_digests: AlgSet,
    pub mode: u8,
    pub reserved: [u8; 15],
}

/// The signed region: bytes `[0, PAYLOAD_LEN)`.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Debug)]
#[repr(C)]
pub struct Payload {
    pub header: Header,
    /// Per operation class (`AlgClass as usize`, first `OP_CLASSES`): mode for
    /// algorithms not listed in that class's table. 0 = use `header.default_action`.
    /// Entries `OP_CLASSES..16` are reserved.
    pub class_defaults: [u8; 16],
    /// One table per operation class, indexed by registry `idx`.
    pub alg_modes: [ModeTable; crate::registry::OP_CLASSES],
    pub rsa: [RsaRule; 4],
    pub ec: [EcRule; 4],
    pub pbkdf2: Pbkdf2Rule,
    pub hmac: HmacRule,
    pub audit: AuditConfig,
    pub tls: TlsRule,
    pub x509: X509Rule,
    /// v4. Indexed by `DhOp`.
    pub dh: [DhRule; 2],
    pub reserved: [u8; 32],
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Debug)]
#[repr(C)]
pub struct SigTrailerHeader {
    pub sig_alg: U16,
    pub sig_len: U16,
    pub reserved: U32,
}

const _: () = {
    use core::mem::{align_of, size_of};
    assert!(size_of::<AlgSet>() == 32);
    assert!(size_of::<Header>() == HEADER_LEN as usize);
    assert!(size_of::<RsaRule>() == 48);
    assert!(size_of::<EcRule>() == 80);
    assert!(size_of::<Pbkdf2Rule>() == 48);
    assert!(size_of::<HmacRule>() == 16);
    assert!(size_of::<AuditConfig>() == 16);
    assert!(size_of::<ModeTable>() == 64);
    assert!(size_of::<TlsRule>() == 80);
    assert!(size_of::<X509Rule>() == 48);
    assert!(size_of::<DhRule>() == 16);
    assert!(size_of::<Payload>() == PAYLOAD_LEN as usize);
    assert!(size_of::<SigTrailerHeader>() == TRAILER_HEADER_LEN);
    assert!(align_of::<Payload>() == 1);
};

impl Payload {
    /// All reserved bytes must be zero.
    pub fn reserved_is_zero(&self) -> bool {
        let z = |s: &[u8]| s.iter().all(|b| *b == 0);
        let h = &self.header;
        h.reserved0 == 0
            && z(&h.reserved1)
            && self.rsa.iter().all(|r| z(&r.reserved))
            && self.ec.iter().all(|r| z(&r.reserved))
            && z(&self.pbkdf2.reserved)
            && z(&self.hmac.reserved)
            && self.audit.reserved0 == 0
            && z(&self.audit.reserved)
            && z(&self.class_defaults[crate::registry::OP_CLASSES..])
            && z(&self.tls.reserved)
            && z(&self.x509.reserved)
            && self.dh.iter().all(|r| z(&r.reserved))
            && z(&self.reserved)
    }

    pub fn profile_id(&self) -> &str {
        nul_padded_str(&self.header.profile_id)
    }
}

pub fn nul_padded_str(b: &[u8]) -> &str {
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    core::str::from_utf8(&b[..end]).unwrap_or("<non-utf8>")
}
