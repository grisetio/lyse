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

pub use wire::SymRecord;
