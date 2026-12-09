//! `lexcipher-format` — the single definition of `policy.bin` shared by the compiler (`lexcipherctl`)
//! and the runtime provider. `no_std`, no allocation, one dependency.
#![no_std]
#![forbid(unsafe_code)]

pub mod builder;
pub mod eval;
pub mod layout;
pub mod model;
pub mod parse;
pub mod registry;

pub use eval::{EcFacts, HmacFacts, Pbkdf2Facts, RsaFacts, Verdict, Violation, ViolationKind};
pub use layout::Payload;
pub use model::{AlgMode, Backend, DhOp, EcOp, RsaOp, RuleMode, SigAlg};

#[cfg(test)]
mod tests;
