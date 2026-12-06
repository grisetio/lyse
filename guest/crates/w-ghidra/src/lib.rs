#![forbid(unsafe_code)]

//! `w-ghidra`: the lyse T3 adapter (§8.2) around headless Ghidra 12.2.
//!
//! - [`launch`] builds the `analyzeHeadless` command, optionally inside
//!   `lyse-jail --profile jvm-decompiler`, with a tmpfs scratch project.
//! - [`rpc`] keeps one persistent JSON-RPC session per binary with
//!   `java/LyseDecompileRpc.java`.
//! - [`translate`] turns Ghidra's token stream into the closed
//!   [`lyse_proto::token::Token`] IR (INV-RED-2, INV-RED-3).
//! - [`service`] answers `WorkerRequest::DecompileT3` over the closed wire
//!   protocol, in `lysed`'s centrality order ([`queue`]).
//!
//! Clean-room component 6 of §8.3; see `PROVENANCE.md`.

pub mod cli;
pub mod json;
pub mod launch;
pub mod queue;
pub mod rpc;
pub mod service;
pub mod translate;

#[cfg(test)]
mod tests;
