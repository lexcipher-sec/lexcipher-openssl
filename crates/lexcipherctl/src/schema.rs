//! YAML schema v1.
//!
//! Every struct uses `deny_unknown_fields`: a typo in a policy is a build error, never a
//! silently ignored rule.

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub schema_version: u32,
    pub profile_id: String,
    /// Monotonic; `lexcipherctl apply` refuses lower epochs.
    pub epoch: u64,
    pub validity: Validity,
    pub backend: BackendName,
    /// Oldest OpenSSL runtime accepted, "MAJOR.MINOR" (e.g. "3.5"; 4.x also satisfies it).
    #[serde(default)]
    pub min_openssl: Option<String>,
    /// Mode for every algorithm not listed in `crypto.algorithms` and whose class has no
    /// `default` of its own — including algorithms a future OpenSSL adds.
    pub default_action: AlgModeName,
    /// Free text: which standard (and version) this profile implements.
    #[serde(default)]
    pub standard_ref: Option<String>,
    #[serde(default)]
    pub tls: Option<Tls>,
    #[serde(default)]
    pub x509: Option<X509>,
    pub crypto: Crypto,
    #[serde(default)]
    pub audit: Option<Audit>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Validity {
    /// RFC 3339 UTC (`2026-12-01T00:00:00Z`). Default: build time.
    #[serde(default)]
    pub not_before: Option<String>,
    /// RFC 3339 UTC. Exactly one of `not_after` / `days`.
    #[serde(default)]
    pub not_after: Option<String>,
    #[serde(default)]
    pub days: Option<u32>,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BackendName {
    Fips,
    Default,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AlgModeName {
    Allow,
    Audit,
    Deny,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RuleModeName {
    Off,
    Audit,
    Enforce,
}

/// libssl layer → generated openssl.cnf / crypto-policies.
/// Parsed and cross-checked against `crypto` now so inconsistent profiles fail early.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    /// Provider-side capability filtering of `groups` / `signature_algorithms`
    ///. `off`: lists are only cross-checked and recorded.
    #[serde(default = "rule_off")]
    pub mode: RuleModeName,
    pub min_protocol: String,
    #[serde(default)]
    pub max_protocol: Option<String>,
    #[serde(default)]
    pub tls13_ciphersuites: Vec<String>,
    #[serde(default)]
    pub tls12_ciphers: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub signature_algorithms: Vec<String>,
}

/// X.509 certificate verification layer (enforced by `lexcipher-guard` for OpenSSL
/// and Layer 1 / agent hooks for Java).
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct X509 {
    #[serde(default)]
    pub chain_signature: Option<X509ChainRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct X509ChainRule {
    /// Digests allowed for certificate-chain signatures (excluding the trust anchor).
    pub digests: Vec<String>,
    pub mode: RuleModeName,
    #[serde(default)]
    pub control: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AlgLists {
    /// Mode for every algorithm of this class not listed below (overrides the profile's
    /// `default_action` for this class only).
    #[serde(default)]
    pub default: Option<AlgModeName>,
    /// Names are registry names or aliases (`lexcipherctl registry list <class>`); `*` and `?`
    /// wildcards match every registered alias, e.g. `CAMELLIA-*`, `*-CBC-HMAC-*`.
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub audit: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

/// Table-level modes per OpenSSL operation class.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Algorithms {
    #[serde(default)]
    pub digests: AlgLists,
    #[serde(default)]
    pub ciphers: AlgLists,
    #[serde(default)]
    pub macs: AlgLists,
    #[serde(default)]
    pub kdfs: AlgLists,
    #[serde(default)]
    pub rand: AlgLists,
    #[serde(default)]
    pub keymgmt: AlgLists,
    #[serde(default)]
    pub key_exchange: AlgLists,
    #[serde(default)]
    pub signatures: AlgLists,
    #[serde(default)]
    pub asym_ciphers: AlgLists,
    #[serde(default)]
    pub kem: AlgLists,
    /// OpenSSL >= 3.5 opaque symmetric keys (EVP_SKEY).
    #[serde(default)]
    pub skeymgmt: AlgLists,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Crypto {
    #[serde(default)]
    pub algorithms: Algorithms,
    #[serde(default)]
    pub rsa: Option<RsaRules>,
    #[serde(default)]
    pub ec: Option<EcRules>,
    #[serde(default)]
    pub dh: Option<DhRules>,
    #[serde(default)]
    pub pbkdf2: Option<Pbkdf2Rule>,
    #[serde(default)]
    pub hmac: Option<HmacRule>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RsaRules {
    #[serde(default)]
    pub keygen: Option<RsaRule>,
    #[serde(default)]
    pub sign: Option<RsaRule>,
    #[serde(default)]
    pub verify: Option<RsaRule>,
    #[serde(default)]
    pub asym_cipher: Option<RsaRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsaRule {
    pub min_bits: u16,
    #[serde(default)]
    pub max_bits: Option<u16>,
    /// Minimum public exponent (keygen only).
    #[serde(default)]
    pub min_e: Option<u32>,
    /// pss | pkcs1 | oaep | none | x931. Empty = any.
    #[serde(default)]
    pub paddings: Vec<String>,
    /// Digests allowed with this operation. Empty = any digest the table allows.
    #[serde(default)]
    pub digests: Vec<String>,
    pub mode: RuleModeName,
    /// ID of the control (in the standard being implemented) this rule satisfies.
    #[serde(default)]
    pub control: Option<String>,
}

/// Finite-field DH key size (size of the prime `p`), outside and inside TLS.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DhRules {
    /// Key (and parameter) generation.
    #[serde(default)]
    pub keygen: Option<DhRule>,
    /// Key agreement (derive), including keys and parameters received from a peer.
    #[serde(default)]
    pub keyexch: Option<DhRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DhRule {
    pub min_bits: u16,
    /// Upper bound, mainly for `keyexch`: bounds the cost of parameters a peer sends.
    #[serde(default)]
    pub max_bits: Option<u16>,
    pub mode: RuleModeName,
    #[serde(default)]
    pub control: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct EcRules {
    #[serde(default)]
    pub keygen: Option<EcRule>,
    #[serde(default)]
    pub sign: Option<EcRule>,
    #[serde(default)]
    pub verify: Option<EcRule>,
    #[serde(default)]
    pub keyexch: Option<EcRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EcRule {
    pub curves: Vec<String>,
    /// Digests allowed with this operation (`sign` / `verify` only). Empty = any digest the table allows.
    #[serde(default)]
    pub digests: Vec<String>,
    pub mode: RuleModeName,
    #[serde(default)]
    pub control: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pbkdf2Rule {
    pub min_iterations: u32,
    #[serde(default)]
    pub min_salt_len: Option<u16>,
    #[serde(default)]
    pub digests: Vec<String>,
    pub mode: RuleModeName,
    #[serde(default)]
    pub control: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HmacRule {
    pub min_digest_bits: u16,
    #[serde(default)]
    pub min_key_len: Option<u16>,
    pub mode: RuleModeName,
    #[serde(default)]
    pub control: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Audit {
    pub enabled: bool,
    #[serde(default = "default_dedup")]
    pub dedup_window_sec: u16,
    #[serde(default = "default_rate")]
    pub max_events_per_min: u16,
}

fn rule_off() -> RuleModeName {
    RuleModeName::Off
}
fn default_dedup() -> u16 {
    300
}
fn default_rate() -> u16 {
    600
}

pub fn parse(text: &str) -> Result<Profile, String> {
    serde_saphyr::from_str::<Profile>(text).map_err(|e| e.to_string())
}
