#![forbid(unsafe_code)]

//! `w-native`: Zone 2A native binary analyzer, mechanical-check worker, and
//! Clean-room Component #3 (`docs/ARCHITECTURE.md` §3.6, §4.4, §6, §8.1-8.3).
//!
//! Modules:
//! - [`slice`]: Thin ELF/Mach-O/PE and Universal Mach-O 32/64-bit fat slice scanner.
//! - [`macho_cleanroom`]: Clean-room Component #3 (`LC_DYLD_CHAINED_FIXUPS`, PAC pointer
//!   formats, `LC_FUNCTION_STARTS`, and `LC_CODE_SIGNATURE` SuperBlob parser).
//! - [`demangle`]: Trait-based Rust/C++/Swift demangler strictly for internal allowlist
//!   and no-return matching (`INV-RED-2/3`).
//! - [`t0`]: T0 fast indexing (segments, imports, strings, symbols, unwind tables,
//!   packer/entropy heuristics, `auditable-info` provenance count).
//! - [`flirt`]: FLIRT `.pat`/`.sig` library matcher (`lancelot-flirt`).
//! - [`t1`]: T1 disassembly via `lyse-disasm`, library tagging, `fn_content_hash` v1,
//!   and closed `Token` IR generation.
//! - [`semantics`]: T1 immediate-constant, algorithm-family, and arithmetic-profile extraction.
//! - [`bounds`]: T1 conservative static stack-frame and write-bounds analyzer.
//! - [`mech_check`]: Write-time mechanical checks (`sig`, `type`, `const`).
//! - [`worker`]: `lyse_proto::wire` request dispatcher and stdio loop.

pub mod bounds;
pub mod demangle;
pub mod flirt;
pub mod macho_cleanroom;
pub mod mech_check;
pub mod semantics;
pub mod slice;
pub mod t0;
pub mod t1;
pub mod worker;

#[cfg(test)]
mod tests;
