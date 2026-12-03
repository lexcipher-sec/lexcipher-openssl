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
    assert_eq!(&buf[4..6], &[2, 0]); // format_version LE
    assert_eq!(&buf[6..8], &[96, 0]); // header_len
    assert_eq!(&buf[8..12], &1408u32.to_le_bytes());
    assert_eq!(&buf[16..24], &7u64.to_le_bytes()); // epoch
    assert_eq!(buf[40], Backend::Default as u8);
    // class_defaults at 96..112; digest table at 112..176; MD5 = digest idx 1 → bits 2..3
    assert_eq!(buf[112], (AlgMode::Deny as u8) << 2);
    assert_eq!(&buf[816..818], &3072u16.to_le_bytes()); // rsa[keygen].min_bits (96+16+704)
    assert_eq!(&buf[1408..1410], &0u16.to_le_bytes()); // trailer sig_alg = None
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
    let p = *sample()
        .ec(EcOp::Keygen, curves, RuleMode::Enforce)
        .ec(EcOp::Verify, curves, RuleMode::Audit)
        .pbkdf2(10_000, 16, digests, RuleMode::Enforce)
        .hmac(256, 16, RuleMode::Enforce)
        .payload();
    assert_eq!(
        p.eval_ec(EcOp::Keygen, Some(c("secp384r1"))),
        Verdict::Allow
    );
    assert!(
        matches!(p.eval_ec(EcOp::Keygen, Some(c("secp256k1"))), Verdict::Deny(v) if v.kind == ViolationKind::CurveNotAllowed)
    );
    assert!(matches!(p.eval_ec(EcOp::Keygen, None), Verdict::Deny(_)));
    assert!(matches!(
        p.eval_ec(EcOp::Verify, Some(c("P-256"))),
        Verdict::Audit(_)
    ));
    assert_eq!(p.eval_ec(EcOp::Sign, None), Verdict::Allow); // rule off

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
