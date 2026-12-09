#![forbid(unsafe_code)]

//! `w-kuna`: the lyse T2 fast on-demand decompiler adapter (§8.2).
//!
//! It keeps one persistent pinned `kuna serve` process per sample, inside a
//! bounded pool of `kuna` CLI processes ([`pool`]), and
//! translates their output into the closed Token IR of `lyse-proto`
//! ([`translate`]), so no target-derived text reaches the host (INV-RED-2,
//! INV-RED-3, INV-RED-5, INV-RED-7). [`simplify`] then removes decompiler noise
//! (unused declarations, `+ 0` identities, stacked identical casts) from the
//! tokens without changing what the code means. [`worker`] speaks the
//! `lyse_proto::wire` worker protocol over stdin and stdout.

pub mod json;
pub mod pool;
pub mod simplify;
pub mod translate;
pub mod worker;

#[cfg(test)]
mod leak_tests;
#[cfg(test)]
mod testutil;
