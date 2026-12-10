use super::*;

#[test]
fn table_is_sorted_and_unique() {
    for w in table::LEGACY.windows(2) {
        assert!(w[0].0 < w[1].0, "{} !< {}", w[0].0, w[1].0);
    }
}

#[test]
fn table_names_are_registered() {
    for (sym, u) in table::LEGACY {
        match *u {
            U::Alg(c, n) => assert!(registry::lookup(c, n).is_some(), "{sym}: {c:?} {n}"),
            U::Cipher(p) => assert!(
                registry::in_class(C::Cipher).any(|d| d.canonical().starts_with(p)),
                "{sym}: no cipher starts with {p}"
            ),
            U::Outside(_) => {}
        }
    }
}

#[test]
fn symbol_map() {
    assert_eq!(lookup("MD5_Init"), Some(U::Alg(C::Digest, "MD5")));
    assert_eq!(lookup("MD4"), Some(U::Alg(C::Digest, "MD4")));
    assert_eq!(lookup("SHA1_Update"), Some(U::Alg(C::Digest, "SHA1")));
    assert_eq!(lookup("AES_set_encrypt_key"), Some(U::Cipher("AES-")));
    assert_eq!(lookup("RSA_sign"), Some(U::Alg(C::Signature, "RSA")));
    assert_eq!(
        lookup("RSA_public_encrypt"),
        Some(U::Alg(C::AsymCipher, "RSA"))
    );
    assert_eq!(lookup("DH_compute_key"), Some(U::Alg(C::KeyExch, "DH")));
    assert_eq!(lookup("ECDSA_do_sign"), Some(U::Alg(C::Signature, "ECDSA")));
    assert_eq!(lookup("HMAC_Init_ex"), Some(U::Alg(C::Mac, "HMAC")));
    assert_eq!(lookup("CMAC_Init"), Some(U::Alg(C::Mac, "CMAC")));
    assert_eq!(lookup("ENGINE_by_id"), Some(U::Outside("ENGINE")));
    // Not deprecated / go through the providers.
    assert_eq!(lookup("EVP_DigestInit_ex"), None);
    assert_eq!(lookup("SHA256"), None);
    assert_eq!(lookup("HMAC"), None);
    assert_eq!(lookup("RSA_size"), None);
    assert_eq!(lookup("OSSL_PROVIDER_load"), None);
}

fn strict() -> Box<Payload> {
    let yaml = include_str!("../../../../examples/strict.yaml");
    let profile = crate::schema::parse(yaml).expect("parse strict.yaml");
    let c = crate::compile::compile(&profile, crate::now()).expect("compile strict.yaml");
    Box::new(c.payload)
}

#[test]
fn decisions_under_strict() {
    let p = strict();
    let d = |u| decide(Some(&p), u);
    assert_eq!(d(U::Alg(C::Digest, "MD5")), Decision::Deny);
    assert_eq!(d(U::Alg(C::Digest, "SHA1")), Decision::Audit);
    assert_eq!(d(U::Alg(C::Digest, "SHA2-256")), Decision::Allow);
    assert_eq!(d(U::Cipher("AES-")), Decision::Allow);
    assert_eq!(d(U::Cipher("DES-")), Decision::Deny);
    // Allowed, but the policy has size rules a static scan cannot check.
    assert_eq!(d(U::Alg(C::Signature, "RSA")), Decision::Audit);
    assert_eq!(d(U::Alg(C::Mac, "HMAC")), Decision::Audit);
    assert_eq!(d(U::Alg(C::Mac, "CMAC")), Decision::Allow);
    assert_eq!(d(U::Alg(C::KeyExch, "DH")), Decision::Deny);
    assert_eq!(d(U::Outside("ENGINE")), Decision::Deny);
    assert_eq!(decide(None, U::Alg(C::Digest, "MD5")), Decision::Unknown);
}

#[test]
fn actions() {
    use Action as A;
    use Decision as D;
    assert_eq!(action(D::Deny, Owner::Rpm, None), A::Block);
    assert_eq!(action(D::Deny, Owner::Deb, Some("x.service")), A::Block);
    assert_eq!(action(D::Deny, Owner::None, Some("x.service")), A::Guard);
    assert_eq!(action(D::Deny, Owner::None, None), A::Relink);
    for d in [D::Audit, D::Allow, D::Unknown] {
        assert_eq!(action(d, Owner::Rpm, Some("x.service")), A::Audit);
    }
}

#[test]
fn judge_kinds() {
    let p = strict();
    let info = elf::Info {
        imports: vec![
            "MD5_Init".into(),
            "MD5_Final".into(),
            "SHA1_Init".into(),
            "OSSL_PROVIDER_load".into(),
            "printf".into(),
        ],
        static_crypto: None,
        static_markers: vec![],
    };
    let f = judge("/usr/bin/x", &info, Some(&p));
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].kind, Kind::LegacyImport);
    assert_eq!(f[0].symbols, ["MD5_Final", "MD5_Init", "SHA1_Init"]);
    assert_eq!(f[0].algorithms, ["digest:MD5", "digest:SHA1"]);
    assert_eq!(f[0].decision, Decision::Deny);
    assert_eq!(f[1].kind, Kind::LoadsProviders);
    assert_eq!(f[1].decision, Decision::Unknown);

    let clean = elf::Info {
        imports: vec!["EVP_DigestInit_ex".into()],
        ..Default::default()
    };
    assert!(judge("/usr/bin/y", &clean, Some(&p)).is_empty());
}

#[test]
fn banners() {
    let b = |s: &[u8]| elf::find_banner(s).map(|(w, _)| w);
    assert_eq!(b(b"xx\0OpenSSL 3.5.1 1 Jul 2025\0"), Some("OpenSSL"));
    assert_eq!(b(b"OpenSSL 1.1.1w  11 Sep 2023\0"), None);
    assert_eq!(b(b"\0OpenSSL 1.1.1w 11 Sep 2023\0"), Some("OpenSSL"));
    assert_eq!(b(b"using OpenSSL/%s\0"), None);
    assert_eq!(b(b"LibreSSL 4.0.0\0"), Some("LibreSSL"));
    assert_eq!(b(b"plain text\0"), None);
}

#[test]
fn units_and_usr_merge() {
    assert_eq!(usr_merged("/bin/foo"), "/usr/bin/foo");
    assert_eq!(usr_merged("/usr/sbin/foo"), "/usr/sbin/foo");
    let dir = std::env::temp_dir().join(format!("lexcipher-scan-units-{}", std::process::id()));
    let sys = dir.join("etc/systemd/system");
    std::fs::create_dir_all(&sys).unwrap();
    std::fs::write(
        sys.join("app.service"),
        "[Service]\nExecStart=-/sbin/app --serve\n",
    )
    .unwrap();
    std::fs::write(sys.join("other.conf"), "ExecStart=/usr/bin/nope\n").unwrap();
    let m = units(&dir);
    assert_eq!(
        m.get("/usr/sbin/app").map(String::as_str),
        Some("app.service")
    );
    assert!(!m.contains_key("/usr/bin/nope"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn banner_needs_sources() {
    assert!(elf::has_sources(b"x\0../crypto/evp/digest.c\0"));
    assert!(!elf::has_sources(b"OpenSSL 3.5.1 1 Jul 2025\0"));
}
