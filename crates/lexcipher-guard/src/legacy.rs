//! Legacy low-level APIs. Each wrapper checks the policy, then forwards to libcrypto's
//! own definition unchanged. A denied call fails the way that API reports failure and
//! leaves a `lexcipher-guard` entry on the OpenSSL error queue.
//!
//! Prototypes follow the OpenSSL 3.x / 4.x headers; opaque structs are `P`.

use crate::ossl::{self, P};
use crate::policy::{Call, abort_denied, curve_idx, digest_idx};
use crate::sym::real;
use core::ffi::{c_int, c_uchar, c_uint, c_ulong, c_void};
use core::ptr::null_mut;
use lexcipher_format::model::padding;
use lexcipher_format::registry::AlgClass;
use lexcipher_format::{DhOp, EcFacts, EcOp, HmacFacts, RsaFacts, RsaOp};

/// `hook!{ fn NAME(args) -> RET; deny EXPR; op "x"; check |call| EXPR }`
macro_rules! hook {
    ($(fn $name:ident($($arg:ident : $ty:ty),* $(,)?) -> $ret:ty; deny $deny:expr; op $op:literal; check |$c:ident| $check:expr;)+) => {$(
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name($($arg: $ty),*) -> $ret {
            let $c = Call { api: crate::cstr!(stringify!($name)), op: $op };
            if !crate::shield(false, || $check) {
                return $deny;
            }
            match real!(@id $name; fn($($ty),*) -> $ret) {
                // SAFETY: the caller's arguments, forwarded unchanged.
                Some(f) => unsafe { f($($arg),*) },
                None => $deny,
            }
        }
    )+};
}

/// Same for `void` functions: a denied call aborts the process.
macro_rules! hook_void {
    ($(fn $name:ident($($arg:ident : $ty:ty),* $(,)?); op $op:literal; check |$c:ident| $check:expr;)+) => {$(
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name($($arg: $ty),*) {
            let $c = Call { api: crate::cstr!(stringify!($name)), op: $op };
            if !crate::shield(false, || $check) {
                abort_denied($c.api);
            }
            match real!(@id $name; fn($($ty),*)) {
                // SAFETY: the caller's arguments, forwarded unchanged.
                Some(f) => unsafe { f($($arg),*) },
                None => abort_denied($c.api),
            }
        }
    )+};
}

// ---------------------------------------------------------------- digests

hook! {
    fn MD4_Init(c: P) -> c_int; deny 0; op "digest"; check |k| k.alg(AlgClass::Digest, "MD4");
    fn MD5_Init(c: P) -> c_int; deny 0; op "digest"; check |k| k.alg(AlgClass::Digest, "MD5");
    fn MDC2_Init(c: P) -> c_int; deny 0; op "digest"; check |k| k.alg(AlgClass::Digest, "MDC2");
    fn RIPEMD160_Init(c: P) -> c_int; deny 0; op "digest"; check |k| k.alg(AlgClass::Digest, "RIPEMD-160");
    fn SHA1_Init(c: P) -> c_int; deny 0; op "digest"; check |k| k.alg(AlgClass::Digest, "SHA1");
    fn SHA224_Init(c: P) -> c_int; deny 0; op "digest"; check |k| k.alg(AlgClass::Digest, "SHA2-224");
    fn SHA256_Init(c: P) -> c_int; deny 0; op "digest"; check |k| k.alg(AlgClass::Digest, "SHA2-256");
    fn SHA384_Init(c: P) -> c_int; deny 0; op "digest"; check |k| k.alg(AlgClass::Digest, "SHA2-384");
    fn SHA512_Init(c: P) -> c_int; deny 0; op "digest"; check |k| k.alg(AlgClass::Digest, "SHA2-512");
    fn WHIRLPOOL_Init(c: P) -> c_int; deny 0; op "digest"; check |k| k.alg(AlgClass::Digest, "WHIRLPOOL");

    fn MD4(d: *const c_uchar, n: usize, md: *mut c_uchar) -> *mut c_uchar; deny null_mut(); op "digest"; check |k| k.alg(AlgClass::Digest, "MD4");
    fn MD5(d: *const c_uchar, n: usize, md: *mut c_uchar) -> *mut c_uchar; deny null_mut(); op "digest"; check |k| k.alg(AlgClass::Digest, "MD5");
    fn MDC2(d: *const c_uchar, n: usize, md: *mut c_uchar) -> *mut c_uchar; deny null_mut(); op "digest"; check |k| k.alg(AlgClass::Digest, "MDC2");
    fn RIPEMD160(d: *const c_uchar, n: usize, md: *mut c_uchar) -> *mut c_uchar; deny null_mut(); op "digest"; check |k| k.alg(AlgClass::Digest, "RIPEMD-160");
    fn SHA1(d: *const c_uchar, n: usize, md: *mut c_uchar) -> *mut c_uchar; deny null_mut(); op "digest"; check |k| k.alg(AlgClass::Digest, "SHA1");
    fn SHA224(d: *const c_uchar, n: usize, md: *mut c_uchar) -> *mut c_uchar; deny null_mut(); op "digest"; check |k| k.alg(AlgClass::Digest, "SHA2-224");
    fn SHA256(d: *const c_uchar, n: usize, md: *mut c_uchar) -> *mut c_uchar; deny null_mut(); op "digest"; check |k| k.alg(AlgClass::Digest, "SHA2-256");
    fn SHA384(d: *const c_uchar, n: usize, md: *mut c_uchar) -> *mut c_uchar; deny null_mut(); op "digest"; check |k| k.alg(AlgClass::Digest, "SHA2-384");
    fn SHA512(d: *const c_uchar, n: usize, md: *mut c_uchar) -> *mut c_uchar; deny null_mut(); op "digest"; check |k| k.alg(AlgClass::Digest, "SHA2-512");
    fn WHIRLPOOL(d: *const c_void, n: usize, md: *mut c_uchar) -> *mut c_uchar; deny null_mut(); op "digest"; check |k| k.alg(AlgClass::Digest, "WHIRLPOOL");
}

// ---------------------------------------------------------------- HMAC_CTX

/// `HMAC_Init*`: digest table mode + the `hmac` rule (digest size, key length). A NULL
/// key re-uses the context's key (already checked when it was set).
fn hmac_ok(k: &Call, ctx: P, key: *const c_void, len: c_int, md: P) -> bool {
    let md = if md.is_null() {
        ossl::hmac_ctx_md(ctx)
    } else {
        md
    };
    let Some((name, bits)) = ossl::md_info(md) else {
        // Neither a new digest nor an initialised context: libcrypto will fail anyway.
        return true;
    };
    if !k.alg(AlgClass::Digest, name) {
        return false;
    }
    if key.is_null() {
        return true;
    }
    let f = HmacFacts {
        digest_bits: Some(bits).filter(|b| *b != 0),
        key_len: Some(len.max(0) as usize),
    };
    k.rule(name, "hmac", |p| p.eval_hmac(&f))
}

hook! {
    fn HMAC_Init_ex(ctx: P, key: *const c_void, len: c_int, md: P, e: P) -> c_int; deny 0; op "mac";
        check |k| hmac_ok(&k, ctx, key, len, md);
    fn HMAC_Init(ctx: P, key: *const c_void, len: c_int, md: P) -> c_int; deny 0; op "mac";
        check |k| hmac_ok(&k, ctx, key, len, md);
}

// ---------------------------------------------------------------- symmetric key setup

fn bits_family(k: &Call, family: &str, bits: c_int) -> bool {
    k.cipher_family(&format!("{family}-{bits}-"))
}

hook! {
    fn AES_set_encrypt_key(key: *const c_uchar, bits: c_int, ks: P) -> c_int; deny -1; op "cipher";
        check |k| bits_family(&k, "AES", bits);
    fn AES_set_decrypt_key(key: *const c_uchar, bits: c_int, ks: P) -> c_int; deny -1; op "cipher";
        check |k| bits_family(&k, "AES", bits);
    fn Camellia_set_key(key: *const c_uchar, bits: c_int, ks: P) -> c_int; deny -1; op "cipher";
        check |k| bits_family(&k, "CAMELLIA", bits);
    fn DES_set_key(key: P, ks: P) -> c_int; deny -2; op "cipher"; check |k| k.cipher_family("DES-");
    fn DES_set_key_checked(key: P, ks: P) -> c_int; deny -2; op "cipher"; check |k| k.cipher_family("DES-");
    fn DES_key_sched(key: P, ks: P) -> c_int; deny -2; op "cipher"; check |k| k.cipher_family("DES-");
}

hook_void! {
    fn DES_set_key_unchecked(key: P, ks: P); op "cipher"; check |k| k.cipher_family("DES-");
    fn RC4_set_key(ks: P, len: c_int, data: *const c_uchar); op "cipher"; check |k| k.cipher_family("RC4");
    fn BF_set_key(ks: P, len: c_int, data: *const c_uchar); op "cipher"; check |k| k.cipher_family("BF-");
    fn CAST_set_key(ks: P, len: c_int, data: *const c_uchar); op "cipher"; check |k| k.cipher_family("CAST5-");
    fn RC2_set_key(ks: P, len: c_int, data: *const c_uchar, bits: c_int); op "cipher"; check |k| k.cipher_family("RC2-");
    fn IDEA_set_encrypt_key(key: *const c_uchar, ks: P); op "cipher"; check |k| k.cipher_family("IDEA-");
    fn SEED_set_key(key: *const c_uchar, ks: P); op "cipher"; check |k| k.cipher_family("SEED-");
}

// ---------------------------------------------------------------- RSA

fn rsa_pad(p: c_int) -> Option<u8> {
    Some(match p {
        1 => padding::PKCS1,
        3 => padding::NONE,
        4 => padding::OAEP,
        5 => padding::X931,
        6 => padding::PSS,
        _ => return None,
    })
}

fn rsa_check(k: &Call, class: AlgClass, op: RsaOp, rule: &str, f: RsaFacts) -> bool {
    k.alg(class, "RSA") && k.rule("RSA", rule, |p| p.eval_rsa(op, &f))
}

fn rsa_keygen(k: &Call, bits: c_int, e: Option<u64>) -> bool {
    let f = RsaFacts {
        bits: bits.max(0) as u32,
        e,
        ..Default::default()
    };
    rsa_check(k, AlgClass::Keymgmt, RsaOp::Keygen, "rsa.keygen", f)
}

fn rsa_digest_sig(k: &Call, op: RsaOp, rule: &str, nid: c_int, rsa: P) -> bool {
    let f = RsaFacts {
        bits: ossl::rsa_bits(rsa),
        e: ossl::rsa_e(rsa),
        padding: Some(padding::PKCS1),
        digest_idx: ossl::nid_name(nid).and_then(digest_idx),
    };
    rsa_check(k, AlgClass::Signature, op, rule, f)
}

fn rsa_raw(k: &Call, class: AlgClass, op: RsaOp, rule: &str, rsa: P, pad: c_int) -> bool {
    let f = RsaFacts {
        bits: ossl::rsa_bits(rsa),
        e: ossl::rsa_e(rsa),
        padding: rsa_pad(pad),
        digest_idx: None,
    };
    rsa_check(k, class, op, rule, f)
}

hook! {
    fn RSA_generate_key_ex(rsa: P, bits: c_int, e: P, cb: P) -> c_int; deny 0; op "keygen";
        check |k| rsa_keygen(&k, bits, ossl::bn_word(e));
    fn RSA_generate_multi_prime_key(rsa: P, bits: c_int, primes: c_int, e: P, cb: P) -> c_int; deny 0; op "keygen";
        check |k| rsa_keygen(&k, bits, ossl::bn_word(e));
    fn RSA_generate_key(bits: c_int, e: c_ulong, cb: P, arg: P) -> P; deny null_mut(); op "keygen";
        check |k| rsa_keygen(&k, bits, Some(e as u64));
    fn RSA_sign(nid: c_int, m: *const c_uchar, mlen: c_uint, sig: *mut c_uchar, siglen: *mut c_uint, rsa: P) -> c_int;
        deny 0; op "sign"; check |k| rsa_digest_sig(&k, RsaOp::Sign, "rsa.sign", nid, rsa);
    fn RSA_verify(nid: c_int, m: *const c_uchar, mlen: c_uint, sig: *const c_uchar, siglen: c_uint, rsa: P) -> c_int;
        deny 0; op "verify"; check |k| rsa_digest_sig(&k, RsaOp::Verify, "rsa.verify", nid, rsa);
    fn RSA_private_encrypt(flen: c_int, from: *const c_uchar, to: *mut c_uchar, rsa: P, pad: c_int) -> c_int;
        deny -1; op "sign"; check |k| rsa_raw(&k, AlgClass::Signature, RsaOp::Sign, "rsa.sign", rsa, pad);
    fn RSA_public_decrypt(flen: c_int, from: *const c_uchar, to: *mut c_uchar, rsa: P, pad: c_int) -> c_int;
        deny -1; op "verify"; check |k| rsa_raw(&k, AlgClass::Signature, RsaOp::Verify, "rsa.verify", rsa, pad);
    fn RSA_public_encrypt(flen: c_int, from: *const c_uchar, to: *mut c_uchar, rsa: P, pad: c_int) -> c_int;
        deny -1; op "asym_cipher"; check |k| rsa_raw(&k, AlgClass::AsymCipher, RsaOp::AsymCipher, "rsa.asym_cipher", rsa, pad);
    fn RSA_private_decrypt(flen: c_int, from: *const c_uchar, to: *mut c_uchar, rsa: P, pad: c_int) -> c_int;
        deny -1; op "asym_cipher"; check |k| rsa_raw(&k, AlgClass::AsymCipher, RsaOp::AsymCipher, "rsa.asym_cipher", rsa, pad);
}

// ---------------------------------------------------------------- EC

fn ec_check(k: &Call, class: AlgClass, alg: &str, op: EcOp, rule: &str, key: P) -> bool {
    let curve = ossl::ec_curve(key);
    let facts = EcFacts {
        curve_idx: curve_idx(curve),
        // Legacy ECDSA_sign/verify ignore their `type` argument (callers pass 0).
        digest_idx: None,
    };
    k.alg(class, alg)
        && k.rule(curve.unwrap_or("explicit-curve"), rule, |p| {
            p.eval_ec(op, &facts)
        })
}

hook! {
    fn EC_KEY_generate_key(key: P) -> c_int; deny 0; op "keygen";
        check |k| ec_check(&k, AlgClass::Keymgmt, "EC", EcOp::Keygen, "ec.keygen", key);
    fn ECDSA_sign(t: c_int, d: *const c_uchar, dlen: c_int, sig: *mut c_uchar, siglen: *mut c_uint, key: P) -> c_int;
        deny 0; op "sign"; check |k| ec_check(&k, AlgClass::Signature, "ECDSA", EcOp::Sign, "ec.sign", key);
    fn ECDSA_sign_ex(t: c_int, d: *const c_uchar, dlen: c_int, sig: *mut c_uchar, siglen: *mut c_uint, kinv: P, r: P, key: P) -> c_int;
        deny 0; op "sign"; check |k| ec_check(&k, AlgClass::Signature, "ECDSA", EcOp::Sign, "ec.sign", key);
    fn ECDSA_do_sign(d: *const c_uchar, dlen: c_int, key: P) -> P;
        deny null_mut(); op "sign"; check |k| ec_check(&k, AlgClass::Signature, "ECDSA", EcOp::Sign, "ec.sign", key);
    fn ECDSA_do_sign_ex(d: *const c_uchar, dlen: c_int, kinv: P, r: P, key: P) -> P;
        deny null_mut(); op "sign"; check |k| ec_check(&k, AlgClass::Signature, "ECDSA", EcOp::Sign, "ec.sign", key);
    fn ECDSA_verify(t: c_int, d: *const c_uchar, dlen: c_int, sig: *const c_uchar, siglen: c_int, key: P) -> c_int;
        deny -1; op "verify"; check |k| ec_check(&k, AlgClass::Signature, "ECDSA", EcOp::Verify, "ec.verify", key);
    fn ECDSA_do_verify(d: *const c_uchar, dlen: c_int, sig: P, key: P) -> c_int;
        deny -1; op "verify"; check |k| ec_check(&k, AlgClass::Signature, "ECDSA", EcOp::Verify, "ec.verify", key);
    fn ECDH_compute_key(out: *mut c_void, outlen: usize, pubkey: P, key: P, kdf: P) -> c_int;
        deny -1; op "keyexch"; check |k| ec_check(&k, AlgClass::KeyExch, "ECDH", EcOp::KeyExch, "ec.keyexch", key);
}

// ---------------------------------------------------------------- DH

fn dh_check(k: &Call, class: AlgClass, op: DhOp, rule: &str, bits: u32) -> bool {
    k.alg(class, "DH") && k.rule("DH", rule, |p| p.eval_dh(op, bits))
}

hook! {
    fn DH_generate_parameters_ex(dh: P, prime_len: c_int, generator: c_int, cb: P) -> c_int; deny 0; op "keygen";
        check |k| dh_check(&k, AlgClass::Keymgmt, DhOp::Keygen, "dh.keygen", prime_len.max(0) as u32);
    fn DH_generate_key(dh: P) -> c_int; deny 0; op "keygen";
        check |k| dh_check(&k, AlgClass::Keymgmt, DhOp::Keygen, "dh.keygen", ossl::dh_bits(dh));
    fn DH_compute_key(key: *mut c_uchar, pubkey: P, dh: P) -> c_int; deny -1; op "keyexch";
        check |k| dh_check(&k, AlgClass::KeyExch, DhOp::KeyExch, "dh.keyexch", ossl::dh_bits(dh));
    fn DH_compute_key_padded(key: *mut c_uchar, pubkey: P, dh: P) -> c_int; deny -1; op "keyexch";
        check |k| dh_check(&k, AlgClass::KeyExch, DhOp::KeyExch, "dh.keyexch", ossl::dh_bits(dh));
}

// ---------------------------------------------------------------- DSA (table modes only)

hook! {
    fn DSA_generate_key(dsa: P) -> c_int; deny 0; op "keygen"; check |k| k.alg(AlgClass::Keymgmt, "DSA");
    fn DSA_sign(t: c_int, d: *const c_uchar, dlen: c_int, sig: *mut c_uchar, siglen: *mut c_uint, dsa: P) -> c_int;
        deny 0; op "sign"; check |k| k.alg(AlgClass::Signature, "DSA");
    fn DSA_do_sign(d: *const c_uchar, dlen: c_int, dsa: P) -> P; deny null_mut(); op "sign"; check |k| k.alg(AlgClass::Signature, "DSA");
    fn DSA_verify(t: c_int, d: *const c_uchar, dlen: c_int, sig: *const c_uchar, siglen: c_int, dsa: P) -> c_int;
        deny -1; op "verify"; check |k| k.alg(AlgClass::Signature, "DSA");
    fn DSA_do_verify(d: *const c_uchar, dlen: c_int, sig: P, dsa: P) -> c_int; deny -1; op "verify"; check |k| k.alg(AlgClass::Signature, "DSA");
}

// ---------------------------------------------------------------- ENGINE

hook! {
    // Engines run their own implementations outside every provider.
    fn ENGINE_by_id(id: *const core::ffi::c_char) -> P; deny null_mut(); op "engine";
        check |k| k.refuse("ENGINE", "engines are disabled by lexcipher-guard");
}
