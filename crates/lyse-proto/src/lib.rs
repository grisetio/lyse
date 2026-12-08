#![deny(unsafe_code)]

//! Closed wire protocol, token IR, canonical identities, claims overlay types,
//! attestations, capability matrix, and Unix socket FD/credential primitives for `lyse`.
//!
//! Only `libc` is permitted in `[dependencies]` (INV-CLI-1), and `unsafe` is
//! strictly isolated to [`scm`] for `SCM_RIGHTS` and peer credentials.

pub mod attest;
pub mod caps;
pub mod claim;
pub mod exit_code;
pub mod handle;
pub mod hash;
pub mod id;
pub mod manifest;
pub mod scm;
pub mod token;
pub mod wire;

pub use wire::{
    FN_FLAG_BITMIX, FN_FLAG_CRYPTO_CONST, FN_FLAG_CRYPTO_ISA, FN_FLAG_LABELS, FN_FLAG_LOOP,
    FN_FLAG_RODATA_REF, FN_FLAG_SWITCH, FN_FLAGS_KNOWN, HandleFacts, SymRecord, fn_flags_labels,
    format_fn_flags,
};
