//! Profile (YAML) → `Payload` (policy.bin), with schema-level and cross-layer validation
//!. All errors are collected so one run reports every problem.

use crate::schema::*;
use crate::time;
use lexcipher_format::builder::PolicyBuilder;
use lexcipher_format::layout::AlgSet;
use lexcipher_format::model::{DhOp, EcOp, padding};
use lexcipher_format::registry::{self, AlgClass, AlgDef};
use lexcipher_format::{AlgMode, Backend, Payload, RsaOp, RuleMode, Verdict};

pub struct Compiled {
    pub payload: Payload,
    pub warnings: Vec<String>,
}

#[derive(Default)]
struct Diag {
    errors: Vec<String>,
    warnings: Vec<String>,
}

impl Diag {
    fn err(&mut self, m: impl Into<String>) {
        self.errors.push(m.into());
    }
    fn warn(&mut self, m: impl Into<String>) {
        self.warnings.push(m.into());
    }
}

fn alg_mode(m: AlgModeName) -> AlgMode {
    match m {
        AlgModeName::Allow => AlgMode::Allow,
        AlgModeName::Audit => AlgMode::Audit,
        AlgModeName::Deny => AlgMode::Deny,
    }
}

fn rule_mode(m: RuleModeName) -> RuleMode {
    match m {
        RuleModeName::Off => RuleMode::Off,
        RuleModeName::Audit => RuleMode::Audit,
        RuleModeName::Enforce => RuleMode::Enforce,
    }
}

// ------------------------------------------------------------------------------------
// Name resolution

pub fn is_pattern(s: &str) -> bool {
    s.contains(['*', '?'])
}

/// Case-insensitive glob with `*` (any run) and `?` (one char).
pub fn glob(pat: &str, s: &str) -> bool {
    let (p, s): (Vec<u8>, Vec<u8>) = (
        pat.bytes().map(|b| b.to_ascii_lowercase()).collect(),
        s.bytes().map(|b| b.to_ascii_lowercase()).collect(),
    );
    let (mut pi, mut si, mut star, mut mark) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == b'*')
}

/// Every registry entry of `class` matched by `name` (exact alias or glob). Unknown or
/// empty matches are errors: a typo must never silently weaken a policy.
fn resolve(d: &mut Diag, class: AlgClass, name: &str, ctx: &str) -> Vec<&'static AlgDef> {
    let hits: Vec<_> = if is_pattern(name) {
        registry::in_class(class)
            .filter(|a| a.names.iter().any(|n| glob(name, n)))
            .collect()
    } else {
        registry::lookup(class, name).into_iter().collect()
    };
    if hits.is_empty() {
        d.err(format!(
            "{ctx}: {} '{name}' matches nothing in the registry \
             (see `lexcipherctl registry list {}`)",
            if is_pattern(name) {
                "pattern"
            } else {
                "unknown name"
            },
            class.label()
        ));
    }
    hits
}

fn set_of(d: &mut Diag, class: AlgClass, names: &[String], ctx: &str) -> AlgSet {
    let mut s = AlgSet::EMPTY;
    for n in names {
        for a in resolve(d, class, n, ctx) {
            s.insert(a.idx);
        }
    }
    s
}

fn padding_mask(d: &mut Diag, names: &[String], ctx: &str) -> u8 {
    names.iter().fold(0, |m, n| {
        m | match n.to_ascii_lowercase().as_str() {
            "pss" => padding::PSS,
            "pkcs1" => padding::PKCS1,
            "oaep" => padding::OAEP,
            "none" => padding::NONE,
            "x931" => padding::X931,
            _ => {
                d.err(format!(
                    "{ctx}: unknown padding '{n}' (pss|pkcs1|oaep|none|x931)"
                ));
                0
            }
        }
    })
}

fn parse_version(d: &mut Diag, v: &str) -> (u8, u8) {
    match v
        .split_once('.')
        .map(|(a, b)| (a.parse::<u8>(), b.parse::<u8>()))
    {
        Some((Ok(ma @ 3..=4), Ok(mi @ 0..=15))) => (ma, mi),
        _ => {
            d.err(format!(
                "min_openssl '{v}': expected \"3.N\" or \"4.N\" (N <= 15)"
            ));
            (0, 0)
        }
    }
}

// ------------------------------------------------------------------------------------

/// Denials that are valid policy but are known to break common software. Warnings only:
/// the policy author decides.
fn compat_warnings(d: &mut Diag, p: &Payload) {
    let denied = |class, name| {
        p.alg_mode(class, registry::lookup(class, name).map(|a| a.idx)) == AlgMode::Deny
    };
    if denied(AlgClass::Cipher, "AES-256-CBC") {
        d.warn(
            "AES-256-CBC denied: OpenSSL encrypts TLS session tickets with AES-256-CBC, so \
             TLS servers fail handshakes unless they disable tickets (SSL_OP_NO_TICKET)",
        );
    }
    if denied(AlgClass::Digest, "SHA1") {
        d.warn(
            "SHA1 denied: tools that use SHA-1 as an identifier rather than for security \
             (e.g. apk-tools 2.x package hashes, git object ids via OpenSSL) stop working; \
             consider `audit` for SHA1",
        );
    }
    if denied(AlgClass::Digest, "SHA2-224") {
        d.warn(
            "SHA2-224 denied: software that probes or uses SHA-224 (e.g. pip via \
             hashlib.sha224) fails; consider `audit` for SHA2-224",
        );
    }
}

pub fn compile(p: &Profile, now_unix: i64) -> Result<Compiled, Vec<String>> {
    let mut d = Diag::default();

    if p.schema_version != 1 {
        d.err(format!(
            "schema_version {} not supported (expected 1)",
            p.schema_version
        ));
    }
    if p.profile_id.is_empty() || !p.profile_id.is_ascii() || p.profile_id.len() > 31 {
        d.err("profile_id must be 1..=31 ASCII characters");
    }

    // ---- validity
    let not_before = match &p.validity.not_before {
        Some(s) => time::parse_rfc3339_utc(s).unwrap_or_else(|e| {
            d.err(format!("validity.not_before: {e}"));
            0
        }),
        None => now_unix - 300, // tolerate small clock skew between build and target
    };
    let not_after = match (&p.validity.not_after, p.validity.days) {
        (Some(s), None) => time::parse_rfc3339_utc(s).unwrap_or_else(|e| {
            d.err(format!("validity.not_after: {e}"));
            0
        }),
        (None, Some(days)) => not_before + i64::from(days) * 86_400,
        _ => {
            d.err("validity: set exactly one of not_after / days");
            0
        }
    };
    if not_after <= not_before {
        d.err("validity: not_after must be after not_before");
    } else if not_after - not_before > 400 * 86_400 {
        d.warn("validity longer than 400 days weakens rollback protection");
    }
    if not_after != 0 && not_after <= now_unix {
        d.err("validity: policy is already expired");
    }

    let (ma, mi) = p
        .min_openssl
        .as_deref()
        .map_or((0, 0), |v| parse_version(&mut d, v));

    let backend = match p.backend {
        BackendName::Fips => Backend::Fips,
        BackendName::Default => Backend::Default,
    };
    let id: String = p.profile_id.chars().take(31).collect();
    let mut b = PolicyBuilder::new(&id, p.epoch, backend)
        .map_err(|e| vec![format!("profile_id: {e:?}")])?
        .validity(not_before, not_after)
        .default_action(alg_mode(p.default_action))
        .min_openssl(ma, mi);

    // ---- algorithm tables: exact names first, then patterns (which never override an
    // exact entry, so `deny: ["CAMELLIA-*"]` + `allow: ["CAMELLIA-256-GCM"]` works).
    let a = &p.crypto.algorithms;
    let classes: [(&AlgLists, AlgClass, &str); 11] = [
        (&a.digests, AlgClass::Digest, "digests"),
        (&a.ciphers, AlgClass::Cipher, "ciphers"),
        (&a.macs, AlgClass::Mac, "macs"),
        (&a.kdfs, AlgClass::Kdf, "kdfs"),
        (&a.rand, AlgClass::Rand, "rand"),
        (&a.keymgmt, AlgClass::Keymgmt, "keymgmt"),
        (&a.key_exchange, AlgClass::KeyExch, "key_exchange"),
        (&a.signatures, AlgClass::Signature, "signatures"),
        (&a.asym_ciphers, AlgClass::AsymCipher, "asym_ciphers"),
        (&a.kem, AlgClass::Kem, "kem"),
        (&a.skeymgmt, AlgClass::Skeymgmt, "skeymgmt"),
    ];
    for (lists, class, label) in classes {
        if let Some(m) = lists.default {
            b = b
                .class_default(class, alg_mode(m))
                .expect("operation class");
        }
        // Per index: (mode, list it came from, set by a pattern?)
        let mut set: [Option<(AlgModeName, &str, bool)>; 256] = [None; 256];
        for patterns in [false, true] {
            for (names, mode, ml) in [
                (&lists.allow, AlgModeName::Allow, "allow"),
                (&lists.audit, AlgModeName::Audit, "audit"),
                (&lists.deny, AlgModeName::Deny, "deny"),
            ] {
                for n in names.iter().filter(|n| is_pattern(n) == patterns) {
                    let ctx = format!("crypto.algorithms.{label}.{ml}");
                    for def in resolve(&mut d, class, n, &ctx) {
                        let slot = &mut set[usize::from(def.idx)];
                        match *slot {
                            None => *slot = Some((mode, ml, patterns)),
                            Some((_, pl, _)) if !patterns => d.err(format!(
                                "{ctx}: '{}' already listed under '{pl}'",
                                def.canonical()
                            )),
                            Some((prev, pl, true)) if prev != mode => d.err(format!(
                                "{ctx}: pattern '{n}' and a pattern in '{pl}' both match \
                                 '{}' — list it explicitly",
                                def.canonical()
                            )),
                            Some(_) => {} // an exact entry beats a pattern
                        }
                    }
                }
            }
        }
        for (idx, s) in set.iter().enumerate() {
            if let Some((m, _, _)) = s {
                b = b
                    .alg_idx(class, idx as u8, alg_mode(*m))
                    .expect("operation class");
            }
        }
    }

    // ---- RSA rules
    if let Some(r) = &p.crypto.rsa {
        for (rule, op, label) in [
            (&r.keygen, RsaOp::Keygen, "keygen"),
            (&r.sign, RsaOp::Sign, "sign"),
            (&r.verify, RsaOp::Verify, "verify"),
            (&r.asym_cipher, RsaOp::AsymCipher, "asym_cipher"),
        ] {
            let Some(rule) = rule else { continue };
            let ctx = format!("crypto.rsa.{label}");
            let max = rule.max_bits.unwrap_or(0);
            if max != 0 && max < rule.min_bits {
                d.err(format!("{ctx}: max_bits < min_bits"));
            }
            if rule.min_e.is_some() && op != RsaOp::Keygen {
                d.err(format!("{ctx}: min_e only applies to keygen"));
            }
            let pads = padding_mask(&mut d, &rule.paddings, &ctx);
            let digests = set_of(
                &mut d,
                AlgClass::Digest,
                &rule.digests,
                &format!("{ctx}.digests"),
            );
            b = b
                .rsa(
                    op,
                    rule.min_bits,
                    max,
                    rule.min_e.unwrap_or(0),
                    pads,
                    rule_mode(rule.mode),
                )
                .rsa_digests(op, digests);
        }
    }

    // ---- EC rules
    if let Some(e) = &p.crypto.ec {
        for (rule, op, label) in [
            (&e.keygen, EcOp::Keygen, "keygen"),
            (&e.sign, EcOp::Sign, "sign"),
            (&e.verify, EcOp::Verify, "verify"),
            (&e.keyexch, EcOp::KeyExch, "keyexch"),
        ] {
            let Some(rule) = rule else { continue };
            let ctx = format!("crypto.ec.{label}");
            if rule.curves.is_empty() && rule.mode != RuleModeName::Off {
                d.err(format!(
                    "{ctx}: empty curve list with mode {:?} would block every curve",
                    rule.mode
                ));
            }
            if !rule.digests.is_empty() && !matches!(op, EcOp::Sign | EcOp::Verify) {
                d.err(format!("{ctx}: digests only applies to sign / verify"));
            }
            let set = set_of(&mut d, AlgClass::Curve, &rule.curves, &ctx);
            let digests = set_of(
                &mut d,
                AlgClass::Digest,
                &rule.digests,
                &format!("{ctx}.digests"),
            );
            b = b.ec(op, set, rule_mode(rule.mode)).ec_digests(op, digests);
        }
    }

    // ---- DH rules
    if let Some(r) = &p.crypto.dh {
        for (rule, op, label) in [
            (&r.keygen, DhOp::Keygen, "keygen"),
            (&r.keyexch, DhOp::KeyExch, "keyexch"),
        ] {
            let Some(rule) = rule else { continue };
            let max = rule.max_bits.unwrap_or(0);
            if max != 0 && max < rule.min_bits {
                d.err(format!("crypto.dh.{label}: max_bits < min_bits"));
            }
            b = b.dh(op, rule.min_bits, max, rule_mode(rule.mode));
        }
    }

    if let Some(k) = &p.crypto.pbkdf2 {
        let set = set_of(
            &mut d,
            AlgClass::Digest,
            &k.digests,
            "crypto.pbkdf2.digests",
        );
        b = b.pbkdf2(
            k.min_iterations,
            k.min_salt_len.unwrap_or(0),
            set,
            rule_mode(k.mode),
        );
    }
    if let Some(h) = &p.crypto.hmac {
        b = b.hmac(
            h.min_digest_bits,
            h.min_key_len.unwrap_or(0),
            rule_mode(h.mode),
        );
    }
    if let Some(au) = &p.audit {
        b = b.audit(au.enabled, au.dedup_window_sec, au.max_events_per_min);
    }

    // ---- TLS capability lists
    if let Some(t) = &p.tls {
        let groups = set_of(&mut d, AlgClass::TlsGroup, &t.groups, "tls.groups");
        let sigalgs = set_of(
            &mut d,
            AlgClass::TlsSigalg,
            &t.signature_algorithms,
            "tls.signature_algorithms",
        );
        let min = match t.min_protocol.as_str() {
            "TLSv1.2" => 12,
            "TLSv1.3" => 13,
            other => {
                d.err(format!(
                    "tls.min_protocol '{other}': only TLSv1.2 / TLSv1.3 are accepted"
                ));
                0
            }
        };
        match t.max_protocol.as_deref() {
            None | Some("TLSv1.3") => {}
            Some("TLSv1.2") if min == 12 => {}
            Some(other) => d.err(format!(
                "tls.max_protocol '{other}' is invalid or below min_protocol"
            )),
        }
        if t.mode != RuleModeName::Off && (groups.is_empty() || sigalgs.is_empty()) {
            d.err("tls: mode audit/enforce needs non-empty groups and signature_algorithms");
        }
        b = b.tls(groups, sigalgs, min, rule_mode(t.mode));
    }

    // ---- X.509 certificate-chain rules
    if let Some(x) = &p.x509
        && let Some(r) = &x.chain_signature
    {
        let ctx = "x509.chain_signature";
        if r.digests.is_empty() && r.mode != RuleModeName::Off {
            d.err(format!(
                "{ctx}: empty digest list with mode {:?} would reject every digest-signed chain",
                r.mode
            ));
        }
        let digests = set_of(
            &mut d,
            AlgClass::Digest,
            &r.digests,
            &format!("{ctx}.digests"),
        );
        b = b.x509_chain(digests, rule_mode(r.mode));
    }

    let payload = *b.payload();
    crosscheck(&mut d, p, &payload);
    compat_warnings(&mut d, &payload);

    if d.errors.is_empty() {
        Ok(Compiled {
            payload,
            warnings: d.warnings,
        })
    } else {
        Err(d.errors)
    }
}

// ------------------------------------------------------------------------------------
// Cross-layer checks: "don't brick sshd".

fn mode(p: &Payload, class: AlgClass, name: &str) -> AlgMode {
    p.alg_mode(class, registry::lookup(class, name).map(|a| a.idx))
}

fn need(d: &mut Diag, p: &Payload, class: AlgClass, name: &str, why: &str) {
    if mode(p, class, name) == AlgMode::Deny {
        d.err(format!(
            "{why} requires {} '{name}', but the policy denies it",
            class.label()
        ));
    }
}

fn digest_of(s: &str) -> Option<&'static str> {
    let s = s.to_ascii_lowercase();
    [
        ("sha1", "SHA1"),
        ("sha224", "SHA2-224"),
        ("sha256", "SHA2-256"),
        ("sha384", "SHA2-384"),
        ("sha512", "SHA2-512"),
    ]
    .into_iter()
    .find(|(suf, _)| s.ends_with(suf))
    .map(|(_, d)| d)
}

fn crosscheck(d: &mut Diag, prof: &Profile, p: &Payload) {
    // OpenSSL itself cannot work without a DRBG and a seed source.
    let drbgs = ["CTR-DRBG", "HASH-DRBG", "HMAC-DRBG"];
    if drbgs
        .iter()
        .all(|n| mode(p, AlgClass::Rand, n) == AlgMode::Deny)
    {
        d.err("rand: every DRBG is denied — nothing in OpenSSL (keygen, TLS) can work");
    }
    need(d, p, AlgClass::Rand, "SEED-SRC", "DRBG seeding");
    if mode(p, AlgClass::Rand, "CTR-DRBG") != AlgMode::Deny {
        need(
            d,
            p,
            AlgClass::Cipher,
            "AES-256-CTR",
            "CTR-DRBG (OpenSSL's default DRBG)",
        );
    }

    if p.x509.mode != RuleMode::Off as u8 && !p.x509.chain_digests.is_empty() {
        let mut allowed_any = false;
        let mut denied_names = Vec::new();
        for def in registry::in_class(AlgClass::Digest) {
            if !p.x509.chain_digests.contains(def.idx) {
                continue;
            }
            if p.alg_mode(AlgClass::Digest, Some(def.idx)) == AlgMode::Deny {
                denied_names.push(def.canonical());
            } else {
                allowed_any = true;
            }
        }
        if !allowed_any {
            d.err(
                "x509.chain_signature: every allowed digest is denied by crypto.algorithms.digests",
            );
        } else {
            for name in denied_names {
                d.warn(format!(
                    "x509.chain_signature: digest '{name}' is denied by crypto.algorithms.digests"
                ));
            }
        }
    }

    let Some(tls) = &prof.tls else { return };
    let rsa_sign = p.rsa[RsaOp::Sign as usize];
    let rsa_sign_enforced = rsa_sign.mode == RuleMode::Enforce as u8;
    let pad_excluded = |bit: u8| {
        rsa_sign_enforced && rsa_sign.padding_mask != 0 && rsa_sign.padding_mask & bit == 0
    };

    for s in &tls.tls13_ciphersuites {
        let why = format!("tls.tls13_ciphersuites '{s}'");
        let (cipher, digest) = match s.as_str() {
            "TLS_AES_256_GCM_SHA384" => ("AES-256-GCM", "SHA2-384"),
            "TLS_AES_128_GCM_SHA256" => ("AES-128-GCM", "SHA2-256"),
            "TLS_CHACHA20_POLY1305_SHA256" => ("ChaCha20-Poly1305", "SHA2-256"),
            "TLS_AES_128_CCM_SHA256" | "TLS_AES_128_CCM_8_SHA256" => ("AES-128-CCM", "SHA2-256"),
            _ => {
                d.err(format!("{why}: unknown TLS 1.3 ciphersuite"));
                continue;
            }
        };
        need(d, p, AlgClass::Cipher, cipher, &why);
        need(d, p, AlgClass::Digest, digest, &why);
        need(d, p, AlgClass::Kdf, "TLS13-KDF", &why);
        need(d, p, AlgClass::Kdf, "HKDF", &why);
        need(d, p, AlgClass::Mac, "HMAC", &why);
    }

    for c in &tls.tls12_ciphers {
        let why = format!("tls.tls12_ciphers '{c}'");
        need(d, p, AlgClass::Kdf, "TLS1-PRF", &why);
        need(d, p, AlgClass::Mac, "HMAC", &why);
        let cipher = [
            ("AES256-GCM", "AES-256-GCM"),
            ("AES128-GCM", "AES-128-GCM"),
            ("CHACHA20-POLY1305", "ChaCha20-Poly1305"),
            ("AES256-CCM", "AES-256-CCM"),
            ("AES128-CCM", "AES-128-CCM"),
        ]
        .into_iter()
        .find(|(k, _)| c.contains(k));
        let Some((_, cipher)) = cipher else {
            d.err(format!(
                "{why}: only AEAD suites are accepted (and cross-checked)"
            ));
            continue;
        };
        need(d, p, AlgClass::Cipher, cipher, &why);
        let digest = if c.ends_with("SHA384") {
            "SHA2-384"
        } else {
            "SHA2-256"
        };
        need(d, p, AlgClass::Digest, digest, &why);
        if c.starts_with("ECDHE-") {
            need(d, p, AlgClass::KeyExch, "ECDH", &why);
        } else if c.starts_with("DHE-") {
            need(d, p, AlgClass::KeyExch, "DH", &why);
        }
        if c.contains("-ECDSA-") {
            need(d, p, AlgClass::Signature, "ECDSA", &why);
        } else if c.contains("-RSA-") {
            need(d, p, AlgClass::Signature, "RSA", &why);
        }
    }

    let ec_kx = p.ec[EcOp::KeyExch as usize];
    for g in &tls.groups {
        let why = format!("tls.groups '{g}'");
        if registry::lookup(AlgClass::TlsGroup, g).is_none() {
            continue; // already reported by resolve()
        }
        let lg = g.to_ascii_lowercase();
        if lg.starts_with("ffdhe") {
            need(d, p, AlgClass::Keymgmt, "DH", &why);
            need(d, p, AlgClass::KeyExch, "DH", &why);
            if let Some(Ok(bits)) = lg.strip_prefix("ffdhe").map(str::parse::<u32>) {
                for (op, label) in [(DhOp::Keygen, "keygen"), (DhOp::KeyExch, "keyexch")] {
                    if let Verdict::Deny(v) = p.eval_dh(op, bits) {
                        d.err(format!(
                            "{why}: refused by crypto.dh.{label} ({:?}, {} bits against {})",
                            v.kind, v.observed, v.required
                        ));
                    }
                }
            }
        } else if let Some(k) = registry::lookup(AlgClass::Kem, g).filter(|k| {
            k.canonical().to_ascii_uppercase().contains("MLKEM")
                || k.canonical().starts_with("ML-KEM")
        }) {
            // ML-KEM and hybrids (X25519MLKEM768, SecP256r1MLKEM768, …)
            need(d, p, AlgClass::Kem, k.canonical(), &why);
            need(d, p, AlgClass::Keymgmt, k.canonical(), &why);
            // Hybrids fetch their components from the same libctx at run time.
            let ck = k.canonical().to_ascii_uppercase();
            if let Some(pos) = ck.find("MLKEM") {
                let pq = format!("ML-KEM-{}", &ck[pos + 5..]);
                if pos > 0 {
                    need(d, p, AlgClass::Kem, &pq, &why);
                    need(d, p, AlgClass::Keymgmt, &pq, &why);
                }
                match &ck[..pos] {
                    "" => {}
                    c @ ("X25519" | "X448") => {
                        need(d, p, AlgClass::Keymgmt, c, &why);
                        need(d, p, AlgClass::KeyExch, c, &why);
                    }
                    _ => {
                        need(d, p, AlgClass::Keymgmt, "EC", &why);
                        need(d, p, AlgClass::KeyExch, "ECDH", &why);
                    }
                }
            }
        } else if let Some(curve) = registry::lookup(AlgClass::Curve, lg.trim_end_matches("tls13"))
        {
            match curve.canonical() {
                c @ ("X25519" | "X448") => {
                    need(d, p, AlgClass::Keymgmt, c, &why);
                    need(d, p, AlgClass::KeyExch, c, &why);
                }
                _ => {
                    need(d, p, AlgClass::Keymgmt, "EC", &why);
                    need(d, p, AlgClass::KeyExch, "ECDH", &why);
                    if ec_kx.mode == RuleMode::Enforce as u8 && !ec_kx.curves.contains(curve.idx) {
                        d.err(format!(
                            "{why}: curve not in crypto.ec.keyexch.curves (enforce)"
                        ));
                    }
                }
            }
        } else {
            d.warn(format!("{why}: no cross-check rule for this group"));
        }
    }

    for s in &tls.signature_algorithms {
        let why = format!("tls.signature_algorithms '{s}'");
        if registry::lookup(AlgClass::TlsSigalg, s).is_none() {
            continue; // already reported by resolve()
        }
        if let Some(dg) = digest_of(s) {
            need(d, p, AlgClass::Digest, dg, &why);
        }
        let ls = s.to_ascii_lowercase();
        if ls.starts_with("rsa_pss_") {
            need(d, p, AlgClass::Signature, "RSA", &why);
            if ls.starts_with("rsa_pss_pss_") {
                need(d, p, AlgClass::Keymgmt, "RSA-PSS", &why);
            }
            if pad_excluded(padding::PSS) {
                d.err(format!("{why}: crypto.rsa.sign.paddings excludes pss"));
            }
        } else if ls.starts_with("rsa_pkcs1_") {
            need(d, p, AlgClass::Signature, "RSA", &why);
            if pad_excluded(padding::PKCS1) {
                d.warn(format!(
                    "{why}: local PKCS#1 v1.5 signing is denied by crypto.rsa.sign; \
                     only verification of peers will work"
                ));
            }
        } else if ls.starts_with("ecdsa_") {
            need(d, p, AlgClass::Signature, "ECDSA", &why);
        } else if ls.starts_with("dsa_") {
            need(d, p, AlgClass::Signature, "DSA", &why);
        } else if let Some(m) = registry::lookup(AlgClass::Signature, s) {
            need(d, p, AlgClass::Signature, m.canonical(), &why); // ed25519, mldsa65, …
        } else {
            d.warn(format!("{why}: no cross-check rule for this sigalg"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn build(yaml: &str) -> Result<Compiled, Vec<String>> {
        compile(&crate::schema::parse(yaml).expect("yaml"), NOW)
    }

    const BASE: &str = "
schema_version: 1
profile_id: t
epoch: 1
validity: { days: 30 }
backend: default
default_action: allow
";

    fn with(extra: &str) -> String {
        format!("{BASE}{extra}")
    }

    #[test]
    fn compatibility_warnings() {
        let c = build(&with(
            "crypto:\n  algorithms:\n    ciphers: { deny: [AES-256-CBC] }\n    digests: { deny: [SHA1, SHA2-224] }\n",
        ))
        .expect("compiles");
        let w = c.warnings.join("\n");
        assert!(w.contains("AES-256-CBC denied"), "{w}");
        assert!(w.contains("SHA1 denied"), "{w}");
        assert!(w.contains("SHA2-224 denied"), "{w}");
        let quiet = build(&with("crypto: {}\n")).expect("compiles");
        assert!(!quiet.warnings.iter().any(|w| w.contains(" denied:")));
    }

    #[test]
    fn glob_matching() {
        assert!(glob("CAMELLIA-*", "camellia-128-cbc"));
        assert!(glob("*-CBC-HMAC-*", "AES-128-CBC-HMAC-SHA1"));
        assert!(glob("AES-???-GCM", "AES-256-GCM"));
        assert!(!glob("AES-???-GCM", "AES-256-GCM-SIV"));
        assert!(glob("*", ""));
    }

    #[test]
    fn minimal_profile_compiles() {
        let c = build(&with("crypto: {}\n")).unwrap();
        assert_eq!(mode(&c.payload, AlgClass::Digest, "MD5"), AlgMode::Allow);
    }

    #[test]
    fn class_default_and_patterns() {
        let c = build(&with(
            "crypto:
  algorithms:
    ciphers:
      default: deny
      allow: [AES-256-GCM, AES-256-CTR, 'AES-128-*', CAMELLIA-256-CBC]
      deny: ['CAMELLIA-*', AES-128-ECB]
",
        ))
        .unwrap();
        let m = |n| mode(&c.payload, AlgClass::Cipher, n);
        assert_eq!(m("AES-256-GCM"), AlgMode::Allow);
        assert_eq!(m("AES-128-CBC"), AlgMode::Allow); // pattern
        assert_eq!(m("AES-128-ECB"), AlgMode::Deny); // exact beats pattern
        assert_eq!(m("CAMELLIA-256-CBC"), AlgMode::Allow); // exact beats pattern
        assert_eq!(m("CAMELLIA-128-CBC"), AlgMode::Deny); // pattern
        assert_eq!(m("AES-192-CBC"), AlgMode::Deny); // class default
        assert_eq!(mode(&c.payload, AlgClass::Digest, "MD5"), AlgMode::Allow); // other class
    }

    #[test]
    fn errors_are_collected() {
        let e = build(&with(
            "crypto:
  algorithms:
    digests: { deny: [MD5, NOPE-HASH], allow: [md5] }
    macs: { deny: ['ZZZ-*'] }
  rsa:
    sign: { min_bits: 4096, max_bits: 2048, min_e: 3, paddings: [pss, bogus], mode: enforce }
",
        ))
        .err()
        .unwrap()
        .join("\n");
        for needle in [
            "NOPE-HASH",
            "already listed",
            "ZZZ-*",
            "max_bits < min_bits",
            "min_e only applies",
            "bogus",
        ] {
            assert!(e.contains(needle), "missing '{needle}' in:\n{e}");
        }
    }

    #[test]
    fn unknown_yaml_field_is_an_error() {
        assert!(crate::schema::parse(&with("crypto: {}\nfoo: 1\n")).is_err());
        assert!(crate::schema::parse(&with("crypto: { algorithms: { digest: {} } }\n")).is_err());
    }

    #[test]
    fn tls_crosscheck_catches_bricking() {
        let e = build(&with(
            "tls:
  min_protocol: TLSv1.2
  tls13_ciphersuites: [TLS_AES_256_GCM_SHA384]
  groups: [secp384r1, X25519MLKEM768, nonsense-group]
  signature_algorithms: [rsa_pss_rsae_sha384]
crypto:
  algorithms:
    kdfs: { deny: [TLS13-KDF] }
    kem: { deny: [X25519MLKEM768] }
  rsa:
    sign: { min_bits: 3072, paddings: [pkcs1], mode: enforce }
",
        ))
        .err()
        .unwrap()
        .join("\n");
        assert!(e.contains("TLS13-KDF"), "{e}");
        assert!(e.contains("X25519MLKEM768"), "{e}");
        assert!(e.contains("excludes pss"), "{e}");
        assert!(e.contains("nonsense-group"), "{e}");
    }

    #[test]
    fn dh_rule_compiles_and_is_cross_checked() {
        let c = build(&with(
            "crypto:
  dh:
    keygen:  { min_bits: 3072, max_bits: 8192, mode: enforce, control: KM-2 }
    keyexch: { min_bits: 2048, mode: audit }
",
        ))
        .expect("compiles");
        let dh = &c.payload.dh;
        assert_eq!((dh[0].min_bits.get(), dh[0].max_bits.get()), (3072, 8192));
        assert_eq!(dh[0].mode, RuleMode::Enforce as u8);
        assert_eq!((dh[1].min_bits.get(), dh[1].max_bits.get()), (2048, 0));
        assert_eq!(dh[1].mode, RuleMode::Audit as u8);
        // No dh section: both rules off.
        let off = build(&with(
            "crypto: {}
",
        ))
        .unwrap();
        assert!(
            off.payload
                .dh
                .iter()
                .all(|r| r.mode == 0 && r.min_bits.get() == 0)
        );

        let e = build(&with(
            "crypto:
  dh:
    keyexch: { min_bits: 4096, max_bits: 2048, mode: enforce }
",
        ))
        .err()
        .unwrap()
        .join("\n");
        assert!(e.contains("crypto.dh.keyexch: max_bits < min_bits"), "{e}");
        assert!(
            crate::schema::parse(&with(
                "crypto: { dh: { derive: { min_bits: 1, mode: off } } }\n"
            ))
            .is_err()
        );

        // A TLS group the DH rule refuses would fail every handshake that picks it.
        let tls = |rule: &str| {
            build(&with(&format!(
                "tls:
  min_protocol: TLSv1.2
  groups: [ffdhe2048, ffdhe3072, ffdhe8192]
crypto:
  dh:
    {rule}
"
            )))
        };
        let e = tls("keyexch: { min_bits: 3072, max_bits: 4096, mode: enforce }")
            .err()
            .unwrap()
            .join("\n");
        assert!(
            e.contains("'ffdhe2048': refused by crypto.dh.keyexch (KeyTooSmall"),
            "{e}"
        );
        assert!(
            e.contains("'ffdhe8192': refused by crypto.dh.keyexch (KeyTooLarge"),
            "{e}"
        );
        assert!(!e.contains("ffdhe3072"), "{e}");
        assert!(tls("keygen: { min_bits: 3072, mode: enforce }").is_err());
        // audit only logs, so it does not break a handshake.
        tls("keyexch: { min_bits: 3072, mode: audit }").expect("audit compiles");
    }

    #[test]
    fn rand_cannot_be_bricked() {
        let e = build(&with(
            "crypto:\n  algorithms:\n    rand: { deny: ['*-DRBG'] }\n",
        ))
        .err()
        .unwrap();
        assert!(e.iter().any(|m| m.contains("every DRBG is denied")));
    }

    #[test]
    fn min_openssl_packing() {
        let c = build(&with("min_openssl: \"3.5\"\ncrypto: {}\n")).unwrap();
        assert_eq!(c.payload.header.min_openssl, 0x35);
        assert!(build(&with("min_openssl: \"2.9\"\ncrypto: {}\n")).is_err());
    }

    #[test]
    fn x509_chain_and_ec_digests() {
        let c = build(&with(
            "x509:
  chain_signature: { digests: [SHA2-384, SHA2-512], mode: enforce }
crypto:
  ec:
    verify: { curves: [P-256, P-384], digests: [SHA2-384, SHA2-512], mode: enforce }
    sign:   { curves: [P-384], digests: [SHA2-384], mode: audit }
",
        ))
        .expect("compiles");
        let d = |n| registry::lookup(AlgClass::Digest, n).unwrap().idx;
        assert_eq!(c.payload.x509.mode, RuleMode::Enforce as u8);
        assert!(c.payload.x509.chain_digests.contains(d("SHA2-384")));
        assert!(!c.payload.x509.chain_digests.contains(d("SHA2-256")));
        assert!(
            c.payload.ec[EcOp::Verify as usize]
                .digests
                .contains(d("SHA2-384"))
        );
        assert!(
            !c.payload.ec[EcOp::Verify as usize]
                .digests
                .contains(d("SHA2-256"))
        );
        assert!(
            c.payload.ec[EcOp::Sign as usize]
                .digests
                .contains(d("SHA2-384"))
        );

        let e = build(&with(
            "x509:
  chain_signature: { digests: [], mode: enforce }
crypto:
  ec:
    keygen: { curves: [P-384], digests: [SHA2-384], mode: enforce }
",
        ))
        .err()
        .unwrap()
        .join("\n");
        assert!(e.contains("empty digest list"), "{e}");
        assert!(e.contains("digests only applies to sign / verify"), "{e}");

        // Every x509.chain_signature digest denied in crypto.algorithms.digests → compile error.
        let e = build(&with(
            "x509:
  chain_signature: { digests: [SHA2-384], mode: enforce }
crypto:
  algorithms:
    digests: { deny: [SHA2-384] }
",
        ))
        .err()
        .unwrap()
        .join("\n");
        assert!(e.contains("every allowed digest is denied"), "{e}");
    }
}
