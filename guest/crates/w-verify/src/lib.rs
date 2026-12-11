#![deny(unsafe_op_in_unsafe_fn)]

//! `w-verify`: Zone 2B ephemeral verification worker for `lyse`.
//!
//! Implements Clean-room component #1 (`docs/ARCHITECTURE.md` §5.6, §7, §8.3):
//! - Slice extraction and `fn_content_hash` v1 recomputation via `lyse-disasm` (`INV-2B-7`)
//! - `bytes` mode for `const` and `impl` claims (`§7.4`)
//! - 3-process candidate isolation (`harness`, `target-emu`, `candidate-emu`) (`INV-2B-5`, `INV-2B-6`)
//! - `proptest` HMAC-seeded 1,024-case + boundary differential `equiv` checking (`§7.3`), with
//!   coverage-guided greybox mutation toward the root function's own constants
//! - Closure-mode target execution: in-binary callees run natively; only imports, `--stub`
//!   addresses, and system calls are external
//! - Simplest-first boundary corpus and a bounded deterministic counterexample minimizer
//!   ([`shrink`]), so a failure reports a root-cause input such as `0x80000000`
//! - Stingy failure feedback (`INV-ATT-5`)

pub mod abi;
pub mod binary;
pub mod bytes_mode;
pub mod compile;
pub mod coordinator;
pub mod crypto_isa;
pub mod dictionary;
pub mod emu;
pub mod harness;
pub mod ipc;
pub mod sat;
pub mod shrink;
pub mod solve;
pub mod z2a_emu;

pub use coordinator::{
    DEFAULT_INSN_BUDGET, VerifierConfig, VerifyError, VerifyRequest, default_sleigh_processors_dir,
    run_verify_check,
};
pub use ipc::EmuRole;
