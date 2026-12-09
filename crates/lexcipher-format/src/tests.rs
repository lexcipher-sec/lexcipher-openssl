use crate::builder::PolicyBuilder;
use crate::layout::*;
use crate::model::padding;
use crate::parse::{self, Context, Error, SigVerifier};
use crate::registry::AlgClass;
use crate::*;

struct AcceptAll;
impl SigVerifier for AcceptAll {
    fn verify(&self, _: SigAlg, _: &[u8], sig: &[u8]) -> bool {
        sig == b"good"
    }
}

const ALL: &[SigAlg] = &[SigAlg::None, SigAlg::EcdsaP384Sha384];
const SIGNED_ONLY: &[SigAlg] = &[SigAlg::EcdsaP384Sha384];

fn cx(accepted: &'static [SigAlg]) -> Context {
    Context {
        now_unix: 1_800_000_000,
        loaded_backend: Backend::Default,
        openssl_version: 0x35,
        accepted_sig_algs: accepted,
    }
}

fn sample() -> PolicyBuilder {
    PolicyBuilder::new("test-profile", 7, Backend::Default)
        .unwrap()
        .validity(1_700_000_000, 1_900_000_000)
        .default_action(AlgMode::Allow)
        .alg(AlgClass::Digest, "MD5", AlgMode::Deny)
        .unwrap()
        .rsa(RsaOp::Keygen, 3072, 8192, 65537, 0, RuleMode::Enforce)
        .rsa(RsaOp::Sign, 3072, 0, 0, padding::PSS, RuleMode::Enforce)
        .rsa(
            RsaOp::Verify,
            2048,
            0,
            0,
            padding::PSS | padding::PKCS1,
            RuleMode::Audit,
        )
}

fn encode(b: &PolicyBuilder, alg: SigAlg, sig: &[u8]) -> ([u8; MAX_FILE_LEN], usize) {
    let mut buf = [0u8; MAX_FILE_LEN];
    let n = b.encode(alg, sig, &mut buf).unwrap();
    (buf, n)
}

#[test]
fn roundtrip_signed() {
    let (buf, n) = encode(&sample(), SigAlg::EcdsaP384Sha384, b"good");
    assert_eq!(n, PAYLOAD_LEN as usize + 8 + 4);
    let p = parse::parse_unverified(&buf[..n])
        .unwrap()
        .verify(&AcceptAll, &cx(SIGNED_ONLY))
        .unwrap();
    assert_eq!(p.profile_id(), "test-profile");
    assert_eq!(p.header.epoch.get(), 7);
}

#[test]
fn rejects_bad_signature() {
    let (buf, n) = encode(&sample(), SigAlg::EcdsaP384Sha384, b"evil");
    let e = parse::parse_unverified(&buf[..n])
        .unwrap()
        .verify(&AcceptAll, &cx(SIGNED_ONLY))
        .unwrap_err();
    assert_eq!(e, Error::BadSignature);
}

#[test]
fn unsigned_only_when_accepted() {
    let (buf, n) = encode(&sample(), SigAlg::None, b"");
    let u = parse::parse_unverified(&buf[..n]).unwrap();
    assert_eq!(
        u.verify(&AcceptAll, &cx(SIGNED_ONLY)).unwrap_err(),
        Error::SigAlgNotAccepted(SigAlg::None)
    );
    assert!(
        parse::parse_unverified(&buf[..n])
            .unwrap()
            .verify(&AcceptAll, &cx(ALL))
            .is_ok()
    );
}

#[test]
fn framing_errors() {
    let (mut buf, n) = encode(&sample(), SigAlg::None, b"");
    assert_eq!(
        parse::parse_unverified(&buf[..100]).err(),
        Some(Error::TooShort)
    );
    assert_eq!(
        parse::parse_unverified(&buf[..n + 1]).err(),
        Some(Error::LengthMismatch)
    );
    buf[0] = b'X';
    assert_eq!(
        parse::parse_unverified(&buf[..n]).err(),
        Some(Error::BadMagic)
    );
}

#[test]
fn tampered_payload_fails_signature_not_semantics() {
    // Flip a reserved byte: must be caught by the signature check first.
    let (mut buf, n) = encode(&sample(), SigAlg::EcdsaP384Sha384, b"good");
    buf[PAYLOAD_LEN as usize - 4] = 1;
    struct Strict([u8; PAYLOAD_LEN as usize]);
    impl SigVerifier for Strict {
        fn verify(&self, _: SigAlg, msg: &[u8], _: &[u8]) -> bool {
            msg == self.0
        }
    }
    let mut orig = [0u8; PAYLOAD_LEN as usize];
    orig.copy_from_slice(
        &encode(&sample(), SigAlg::EcdsaP384Sha384, b"good").0[..PAYLOAD_LEN as usize],
    );
    let e = parse::parse_unverified(&buf[..n])
        .unwrap()
        .verify(&Strict(orig), &cx(SIGNED_ONLY))
        .unwrap_err();
    assert_eq!(e, Error::BadSignature);
}

#[test]
fn semantic_checks() {
    let base = |b: PolicyBuilder| {
        let (buf, n) = encode(&b, SigAlg::None, b"");
        parse::parse_unverified(&buf[..n])
            .unwrap()
            .verify(&AcceptAll, &cx(ALL))
            .map(|_| ())
    };
    assert_eq!(base(sample().validity(0, 0)), Err(Error::MissingExpiry));
    assert_eq!(base(sample().validity(0, 1_000)), Err(Error::Expired));
    assert_eq!(
        base(sample().validity(1_850_000_000, 1_900_000_000)),
        Err(Error::NotYetValid)
    );
    assert_eq!(
        base(sample().min_openssl(3, 6)),
        Err(Error::OpensslTooOld { required: 0x36 })
    );
    // A 3.x minimum must not reject a 4.x runtime.
    let four = Context {
        openssl_version: 0x40,
        ..cx(ALL)
    };
    let (buf, n) = encode(&sample().min_openssl(3, 5), SigAlg::None, b"");
    assert!(
        parse::parse_unverified(&buf[..n])
            .unwrap()
            .verify(&AcceptAll, &four)
            .is_ok()
    );
    let fips = PolicyBuilder::new("x", 1, Backend::Fips)
        .unwrap()
        .validity(0, 1_900_000_000);
    assert!(matches!(base(fips), Err(Error::BackendMismatch { .. })));
}

#[test]
fn alg_table_and_default_action() {
    let p = *sample().payload();
    let d = AlgClass::Digest;
    let md5 = registry::lookup(d, "md5").map(|d| d.idx);
    let sha256 = registry::lookup(d, "SHA256").map(|d| d.idx);
    assert_eq!(p.alg_mode(d, md5), AlgMode::Deny);
    assert_eq!(p.alg_mode(d, sha256), AlgMode::Allow); // unspecified → default Allow
    assert_eq!(p.alg_mode(d, None), AlgMode::Allow);
    let strict = *sample().default_action(AlgMode::Deny).payload();
    assert_eq!(strict.alg_mode(d, None), AlgMode::Deny);
    // Same idx in another class is independent.
    assert_eq!(p.alg_mode(AlgClass::Cipher, md5), AlgMode::Allow);
}

#[test]
fn class_default_beats_global_default() {
    let c = AlgClass::Cipher;
    let gcm = registry::lookup(c, "AES-256-GCM").map(|d| d.idx);
    let cast = registry::lookup(c, "CAST5-CBC").map(|d| d.idx);
    let p = *sample()
        .class_default(c, AlgMode::Deny)
        .unwrap()
        .alg(c, "AES-256-GCM", AlgMode::Allow)
        .unwrap()
        .payload();
    assert_eq!(p.alg_mode(c, gcm), AlgMode::Allow);
    assert_eq!(p.alg_mode(c, cast), AlgMode::Deny);
    assert_eq!(p.alg_mode(c, None), AlgMode::Deny); // unregistered cipher
    assert_eq!(p.alg_mode(AlgClass::Mac, None), AlgMode::Allow); // other class: global
    assert!(
        sample()
            .class_default(AlgClass::Curve, AlgMode::Deny)
            .is_err()
    );
}

#[test]
fn mode_table_packing() {
    let mut t = ModeTable([0; 64]);
    for i in 0..=255u8 {
        t.set(i, i % 4);
    }
    for i in 0..=255u8 {
        assert_eq!(t.get(i), i % 4);
    }
    t.set(5, 0);
    assert_eq!((t.get(4), t.get(5), t.get(6)), (0, 0, 2));
}

#[test]
fn rsa_rules() {
    let p = *sample().payload();
    let f = |bits, e, pad| RsaFacts {
        bits,
        e,
        padding: pad,
        digest_idx: None,
    };
    assert!(
        matches!(p.eval_rsa(RsaOp::Keygen, &f(2048, Some(65537), None)), Verdict::Deny(v) if v.kind == ViolationKind::KeyTooSmall)
    );
    assert_eq!(
        p.eval_rsa(RsaOp::Keygen, &f(3072, Some(65537), None)),
        Verdict::Allow
    );
    assert!(
        matches!(p.eval_rsa(RsaOp::Keygen, &f(3072, Some(3), None)), Verdict::Deny(v) if v.kind == ViolationKind::ExponentTooSmall)
    );
    assert!(
        matches!(p.eval_rsa(RsaOp::Keygen, &f(16384, None, None)), Verdict::Deny(v) if v.kind == ViolationKind::KeyTooLarge)
    );
    assert!(
        matches!(p.eval_rsa(RsaOp::Sign, &f(3072, None, Some(padding::PKCS1))), Verdict::Deny(v) if v.kind == ViolationKind::PaddingNotAllowed)
    );
    assert_eq!(
        p.eval_rsa(RsaOp::Sign, &f(3072, None, Some(padding::PSS))),
        Verdict::Allow
    );
    assert!(matches!(
        p.eval_rsa(RsaOp::Verify, &f(1024, None, Some(padding::PKCS1))),
        Verdict::Audit(_)
    ));
    assert_eq!(
        p.eval_rsa(RsaOp::Verify, &f(2048, None, Some(padding::PKCS1))),
        Verdict::Allow
    );
    // Off rule never fires.
    assert_eq!(
        p.eval_rsa(RsaOp::AsymCipher, &f(512, None, None)),
        Verdict::Allow
    );
}

/// Golden: pins the byte layout of a known policy. If this changes, the format changed.
#[test]
fn golden_header_bytes() {
    let (buf, _) = encode(&sample(), SigAlg::None, b"");
    assert_eq!(&buf[0..4], b"LXCP");
    assert_eq!(&buf[4..6], &[4, 0]); // format_version LE
    assert_eq!(&buf[6..8], &[96, 0]); // header_len
    assert_eq!(&buf[8..12], &1600u32.to_le_bytes());
    assert_eq!(&buf[16..24], &7u64.to_le_bytes()); // epoch
    assert_eq!(buf[40], Backend::Default as u8);
    // class_defaults at 96..112; digest table at 112..176; MD5 = digest idx 1 → bits 2..3
    assert_eq!(buf[112], (AlgMode::Deny as u8) << 2);
    assert_eq!(&buf[816..818], &3072u16.to_le_bytes()); // rsa[keygen].min_bits (96+16+704)
    assert_eq!(&buf[1600..1602], &0u16.to_le_bytes()); // trailer sig_alg = None
    // dh[keygen] at 1536 (after x509), dh[keyexch] at 1552, reserved 1568..1600.
    let (dh, _) = encode(
        &sample().dh(DhOp::Keygen, 3072, 8192, RuleMode::Enforce).dh(
            DhOp::KeyExch,
            2048,
            0,
            RuleMode::Audit,
        ),
        SigAlg::None,
        b"",
    );
    assert_eq!(
        &dh[1536..1541],
        &[0x00, 0x0c, 0x00, 0x20, RuleMode::Enforce as u8]
    );
    assert_eq!(
        &dh[1552..1557],
        &[0x00, 0x08, 0x00, 0x00, RuleMode::Audit as u8]
    );
    assert!(dh[1568..1600].iter().all(|b| *b == 0));
}

#[test]
fn dh_rule() {
    let b = sample().dh(DhOp::Keygen, 3072, 8192, RuleMode::Enforce).dh(
        DhOp::KeyExch,
        2048,
        0,
        RuleMode::Audit,
    );
    let p = b.payload();
    let too_small = |v: Verdict, bits: u64, min: u64| {
        matches!(v, Verdict::Deny(x) | Verdict::Audit(x)
            if x.kind == ViolationKind::KeyTooSmall && x.observed == bits && x.required == min)
    };
    assert!(too_small(p.eval_dh(DhOp::Keygen, 2048), 2048, 3072));
    assert!(matches!(p.eval_dh(DhOp::Keygen, 2048), Verdict::Deny(_)));
    assert_eq!(p.eval_dh(DhOp::Keygen, 3072), Verdict::Allow);
    assert_eq!(p.eval_dh(DhOp::Keygen, 8192), Verdict::Allow);
    assert!(matches!(p.eval_dh(DhOp::Keygen, 8193),
        Verdict::Deny(v) if v.kind == ViolationKind::KeyTooLarge && v.required == 8192));
    // Unknown size (0) is below any minimum.
    assert!(too_small(p.eval_dh(DhOp::Keygen, 0), 0, 3072));
    // keyexch: audit mode, no upper bound.
    assert!(matches!(p.eval_dh(DhOp::KeyExch, 1024), Verdict::Audit(_)));
    assert_eq!(p.eval_dh(DhOp::KeyExch, 16384), Verdict::Allow);
    // An unset rule (mode Off) never fires.
    let off = sample();
    assert_eq!(off.payload().eval_dh(DhOp::Keygen, 512), Verdict::Allow);
    assert_eq!(off.payload().eval_dh(DhOp::KeyExch, 512), Verdict::Allow);
}

#[test]
fn dh_bad_mode_and_reserved_rejected() {
    let check = |p: &Payload| {
        let mut buf = [0u8; MAX_FILE_LEN];
        let n = builder::encode(p, SigAlg::None, b"", &mut buf).unwrap();
        parse::parse_unverified(&buf[..n])
            .unwrap()
            .verify(&AcceptAll, &cx(ALL))
            .map(|_| ())
    };
    let good = *sample()
        .dh(DhOp::KeyExch, 2048, 0, RuleMode::Enforce)
        .payload();
    assert_eq!(check(&good), Ok(()));
    let mut bad = good;
    bad.dh[1].mode = 7;
    assert_eq!(check(&bad), Err(Error::BadEnum("dh.mode")));
    let mut bad = good;
    bad.dh[0].reserved[3] = 1;
    assert_eq!(check(&bad), Err(Error::ReservedNotZero));
}

#[test]
fn ec_pbkdf2_hmac_rules() {
    use crate::layout::AlgSet;
    let c = |n| registry::lookup(AlgClass::Curve, n).unwrap().idx;
    let d = |n| registry::lookup(AlgClass::Digest, n).unwrap().idx;
    let mut curves = AlgSet::EMPTY;
    curves.insert(c("P-384"));
    let mut digests = AlgSet::EMPTY;
    digests.insert(d("SHA2-256"));
    let mut strong = AlgSet::EMPTY;
    strong.insert(d("SHA2-384"));
    let p = *sample()
        .ec(EcOp::Keygen, curves, RuleMode::Enforce)
        .ec(EcOp::Verify, curves, RuleMode::Audit)
        .ec_digests(EcOp::Verify, strong)
        .pbkdf2(10_000, 16, digests, RuleMode::Enforce)
        .hmac(256, 16, RuleMode::Enforce)
        .payload();
    let ef = |curve, digest| EcFacts {
        curve_idx: curve,
        digest_idx: digest,
    };
    assert_eq!(
        p.eval_ec(EcOp::Keygen, &ef(Some(c("secp384r1")), None)),
        Verdict::Allow
    );
    assert!(
        matches!(p.eval_ec(EcOp::Keygen, &ef(Some(c("secp256k1")), None)), Verdict::Deny(v) if v.kind == ViolationKind::CurveNotAllowed)
    );
    assert!(matches!(
        p.eval_ec(EcOp::Keygen, &ef(None, None)),
        Verdict::Deny(_)
    ));
    assert!(matches!(
        p.eval_ec(EcOp::Verify, &ef(Some(c("P-256")), Some(d("SHA2-384")))),
        Verdict::Audit(v) if v.kind == ViolationKind::CurveNotAllowed
    ));
    assert_eq!(
        p.eval_ec(EcOp::Verify, &ef(Some(c("P-384")), Some(d("SHA2-384")))),
        Verdict::Allow
    );
    assert!(matches!(
        p.eval_ec(EcOp::Verify, &ef(Some(c("P-384")), Some(d("SHA2-256")))),
        Verdict::Audit(v) if v.kind == ViolationKind::DigestNotAllowed
    ));
    // Raw pre-hashed verify (no digest observed) is not blocked by `digests`; unknown sentinel 0 is.
    assert_eq!(
        p.eval_ec(EcOp::Verify, &ef(Some(c("P-384")), None)),
        Verdict::Allow
    );
    assert!(matches!(
        p.eval_ec(EcOp::Verify, &ef(Some(c("P-384")), Some(0))),
        Verdict::Audit(v) if v.kind == ViolationKind::DigestNotAllowed && v.observed == 0
    ));
    assert_eq!(p.eval_ec(EcOp::Sign, &ef(None, None)), Verdict::Allow); // rule off

    let k = |iterations, salt_len, digest| Pbkdf2Facts {
        iterations,
        salt_len,
        digest_idx: digest,
    };
    assert_eq!(
        p.eval_pbkdf2(&k(Some(10_000), Some(16), Some(d("SHA256")))),
        Verdict::Allow
    );
    assert!(
        matches!(p.eval_pbkdf2(&k(None, Some(16), Some(d("SHA256")))), Verdict::Deny(v) if v.kind == ViolationKind::IterationsTooLow && v.observed == 2048)
    );
    assert!(
        matches!(p.eval_pbkdf2(&k(Some(20_000), Some(8), Some(d("SHA256")))), Verdict::Deny(v) if v.kind == ViolationKind::SaltTooShort)
    );
    assert!(
        matches!(p.eval_pbkdf2(&k(Some(20_000), Some(16), Some(d("SHA1")))), Verdict::Deny(v) if v.kind == ViolationKind::DigestNotAllowed)
    );

    let h = |bits, key| HmacFacts {
        digest_bits: bits,
        key_len: key,
    };
    assert_eq!(p.eval_hmac(&h(Some(256), Some(32))), Verdict::Allow);
    assert!(
        matches!(p.eval_hmac(&h(Some(160), Some(32))), Verdict::Deny(v) if v.kind == ViolationKind::DigestTooWeak)
    );
    assert!(
        matches!(p.eval_hmac(&h(Some(384), Some(8))), Verdict::Deny(v) if v.kind == ViolationKind::KeyTooShort)
    );
}

#[test]
fn x509_chain_and_sentinel_zero() {
    use crate::layout::AlgSet;
    let d = |n| registry::lookup(AlgClass::Digest, n).unwrap().idx;
    let mut allowed = AlgSet::EMPTY;
    allowed.insert(d("SHA2-384"));
    allowed.insert(d("SHA2-512"));

    // Off rule always allows.
    let off = *sample().payload();
    assert_eq!(off.eval_x509_chain(Some(d("SHA2-256"))), Verdict::Allow);
    assert_eq!(off.eval_x509_chain(None), Verdict::Allow);

    // Enforce mode.
    let enf = *sample().x509_chain(allowed, RuleMode::Enforce).payload();
    assert_eq!(enf.eval_x509_chain(Some(d("SHA2-384"))), Verdict::Allow);
    assert_eq!(enf.eval_x509_chain(Some(d("SHA2-512"))), Verdict::Allow);
    assert!(matches!(
        enf.eval_x509_chain(Some(d("SHA2-256"))),
        Verdict::Deny(v) if v.kind == ViolationKind::DigestNotAllowed && v.observed == u64::from(d("SHA2-256"))
    ));
    assert!(matches!(
        enf.eval_x509_chain(None),
        Verdict::Deny(v) if v.kind == ViolationKind::DigestNotAllowed && v.observed == 0
    ));
    assert!(matches!(
        enf.eval_x509_chain(Some(0)),
        Verdict::Deny(v) if v.kind == ViolationKind::DigestNotAllowed && v.observed == 0
    ));

    // Audit mode.
    let aud = *sample().x509_chain(allowed, RuleMode::Audit).payload();
    assert!(matches!(
        aud.eval_x509_chain(Some(d("SHA2-256"))),
        Verdict::Audit(v) if v.kind == ViolationKind::DigestNotAllowed
    ));

    // Sentinel 0 can NEVER match any AlgSet, even a malformed all-ones bitmask.
    let all_ones = AlgSet([0xff; 32]);
    assert!(!all_ones.contains(0));
    let mut p = *sample()
        .rsa_digests(RsaOp::Verify, all_ones)
        .ec(EcOp::Verify, all_ones, RuleMode::Enforce)
        .ec_digests(EcOp::Verify, all_ones)
        .x509_chain(all_ones, RuleMode::Enforce)
        .payload();
    p.rsa[RsaOp::Verify as usize].mode = RuleMode::Enforce as u8;
    let rsa_unknown = RsaFacts {
        bits: 3072,
        e: None,
        padding: Some(padding::PSS),
        digest_idx: Some(0),
    };
    assert!(matches!(
        p.eval_rsa(RsaOp::Verify, &rsa_unknown),
        Verdict::Deny(v) if v.kind == ViolationKind::DigestNotAllowed
    ));
    assert!(matches!(
        p.eval_ec(
            EcOp::Verify,
            &EcFacts {
                curve_idx: Some(1),
                digest_idx: Some(0),
            }
        ),
        Verdict::Deny(v) if v.kind == ViolationKind::DigestNotAllowed
    ));
    assert!(matches!(
        p.eval_x509_chain(Some(0)),
        Verdict::Deny(v) if v.kind == ViolationKind::DigestNotAllowed
    ));

    // Invalid x509.mode rejected by semantic validation.
    let mut bad = *sample().payload();
    bad.x509.mode = 99;
    let mut buf = [0u8; MAX_FILE_LEN];
    let n = builder::encode(&bad, SigAlg::None, b"", &mut buf).unwrap();
    assert_eq!(
        parse::parse_unverified(&buf[..n])
            .unwrap()
            .verify(&AcceptAll, &cx(ALL))
            .unwrap_err(),
        Error::BadEnum("x509.mode")
    );
}

#[test]
fn v2_rejected_at_runtime_but_readable_for_migration() {
    use zerocopy::IntoBytes;
    use zerocopy::little_endian::{U16, U32};

    // Build a valid v2 binary (96-byte header identical to v4, 1408-byte payload + 8-byte trailer + 4-byte sig).
    const V2_LEN: usize = PAYLOAD_LEN_V2 as usize + TRAILER_HEADER_LEN + 4;
    let (v4, _) = encode(&sample(), SigAlg::EcdsaP384Sha384, b"good");
    let mut v2 = [0u8; V2_LEN];
    v2[..HEADER_LEN as usize].copy_from_slice(&v4[..HEADER_LEN as usize]);
    v2[4..6].copy_from_slice(&FORMAT_VERSION_V2.to_le_bytes());
    v2[8..12].copy_from_slice(&PAYLOAD_LEN_V2.to_le_bytes());
    let trailer = SigTrailerHeader {
        sig_alg: U16::new(SigAlg::EcdsaP384Sha384 as u16),
        sig_len: U16::new(4),
        reserved: U32::new(0),
    };
    let pl = PAYLOAD_LEN_V2 as usize;
    v2[pl..pl + TRAILER_HEADER_LEN].copy_from_slice(trailer.as_bytes());
    v2[pl + TRAILER_HEADER_LEN..].copy_from_slice(b"good");

    // Runtime parser fails closed on v2 (too short for v4, or UnsupportedVersion when padded).
    assert_eq!(parse::parse_unverified(&v2).err(), Some(Error::TooShort));
    let mut padded = [0u8; MIN_FILE_LEN];
    padded[..V2_LEN].copy_from_slice(&v2);
    assert_eq!(
        parse::parse_unverified(&padded).err(),
        Some(Error::UnsupportedVersion(2))
    );

    // Header parser supports v2 (for lexcipherctl apply/status upgrades).
    let h2 = parse::parse_header(&v2).expect("v2 header readable");
    assert_eq!(h2.header.format_version.get(), 2);
    assert_eq!(h2.profile_id(), "test-profile");
    assert_eq!(h2.header.epoch.get(), 7);
    assert_eq!(h2.sig_alg, SigAlg::EcdsaP384Sha384);
    assert_eq!(h2.sig_len, 4);

    // Corrupted length / unsupported v1 still fail closed in parse_header.
    assert_eq!(
        parse::parse_header(&v2[..V2_LEN - 1]).err(),
        Some(Error::LengthMismatch)
    );
    let mut v1 = v2;
    v1[4..6].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(
        parse::parse_header(&v1).err(),
        Some(Error::UnsupportedVersion(1))
    );

    // v4 succeeds in parse_header.
    let (v4_buf, v4_len) = encode(&sample(), SigAlg::EcdsaP384Sha384, b"good");
    let h4 = parse::parse_header(&v4_buf[..v4_len]).expect("v4 header readable");
    assert_eq!(h4.header.format_version.get(), 4);
    assert_eq!(h4.header.epoch.get(), 7);
}

/// v3 has the v4 length (the `dh` bytes were reserved). The runtime must refuse it rather
/// than read it as a v4 policy with no DH rule; `lexcipherctl` still reads its header.
#[test]
fn v3_rejected_at_runtime_but_readable_for_migration() {
    let (mut v3, n) = encode(&sample(), SigAlg::EcdsaP384Sha384, b"good");
    v3[4..6].copy_from_slice(&FORMAT_VERSION_V3.to_le_bytes());
    assert_eq!(
        parse::parse_unverified(&v3[..n]).err(),
        Some(Error::UnsupportedVersion(3))
    );
    let h3 = parse::parse_header(&v3[..n]).expect("v3 header readable");
    assert_eq!(h3.header.format_version.get(), 3);
    assert_eq!(h3.header.epoch.get(), 7);
    // A version after this one is refused by both.
    v3[4..6].copy_from_slice(&5u16.to_le_bytes());
    assert_eq!(
        parse::parse_header(&v3[..n]).err(),
        Some(Error::UnsupportedVersion(5))
    );
    assert_eq!(
        parse::parse_unverified(&v3[..n]).err(),
        Some(Error::UnsupportedVersion(5))
    );
}
