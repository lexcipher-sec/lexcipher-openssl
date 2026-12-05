//! `policy.bin` parsing, semantic checks and rule evaluation on arbitrary bytes.
//!
//! The parser runs in every OpenSSL process before the signature is checked, so it must
//! never panic or read out of bounds on any input. The fake verifier accepts every
//! signature so the fuzzer also reaches the semantic checks and the evaluators.
#![no_main]

use lexcipher_format::model::{EcOp, RsaOp, SigAlg};
use lexcipher_format::parse::{self, Context, SigVerifier};
use lexcipher_format::registry::{self, AlgClass};
use lexcipher_format::{Backend, EcFacts, HmacFacts, Pbkdf2Facts, RsaFacts};
use libfuzzer_sys::fuzz_target;

struct AcceptAll;
impl SigVerifier for AcceptAll {
    fn verify(&self, _: SigAlg, _: &[u8], _: &[u8]) -> bool {
        true
    }
}

const ALL_SIG_ALGS: &[SigAlg] = &[SigAlg::None, SigAlg::EcdsaP384Sha384];

fuzz_target!(|data: &[u8]| {
    let _ = parse::parse_header(data);
    let Ok(u) = parse::parse_unverified(data) else {
        return;
    };
    let h = &u.payload_unauthenticated().header;
    let backend = Backend::from_u8(h.backend).unwrap_or(Backend::Default);
    let cx = Context {
        // Inside the policy's own validity window, so seeds reach the evaluators.
        now_unix: h.not_before.get(),
        loaded_backend: backend,
        openssl_version: 0x35,
        accepted_sig_algs: ALL_SIG_ALGS,
    };
    let Ok(p) = u.verify(&AcceptAll, &cx) else {
        return;
    };
    // Exercise every evaluator with facts derived from the input.
    let b = |i: usize| data.get(i).copied().unwrap_or(0);
    for class in AlgClass::ALL {
        let _ = p.alg_mode(class, Some(b(0)));
        let _ = p.alg_mode(class, None);
        for d in registry::in_class(class).take(8) {
            let _ = p.alg_mode(class, Some(d.idx));
        }
    }
    for op in [RsaOp::Keygen, RsaOp::Sign, RsaOp::Verify, RsaOp::AsymCipher] {
        let f = RsaFacts {
            bits: u32::from_le_bytes([b(1), b(2), b(3), b(4)]),
            e: Some(u64::from(b(5)) << 16 | 1),
            padding: Some(b(6)),
            digest_idx: Some(b(7)),
        };
        let _ = p.eval_rsa(op, &f);
        let _ = p.eval_rsa(op, &RsaFacts::default());
    }
    for op in [EcOp::Keygen, EcOp::Sign, EcOp::Verify, EcOp::KeyExch] {
        let _ = p.eval_ec(
            op,
            &EcFacts {
                curve_idx: Some(b(8)),
                digest_idx: Some(b(14)),
            },
        );
        let _ = p.eval_ec(op, &EcFacts::default());
    }
    let _ = p.eval_x509_chain(Some(b(15)));
    let _ = p.eval_x509_chain(None);
    let _ = p.eval_pbkdf2(&Pbkdf2Facts {
        iterations: Some(u64::from(b(9)) * 1000),
        salt_len: Some(usize::from(b(10))),
        digest_idx: Some(b(11)),
    });
    let _ = p.eval_pbkdf2(&Pbkdf2Facts::default());
    let _ = p.eval_hmac(&HmacFacts {
        digest_bits: Some(u16::from(b(12)) * 8),
        key_len: Some(usize::from(b(13))),
    });
    let _ = p.profile_id();
});
