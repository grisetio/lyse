#![deny(unsafe_op_in_unsafe_fn)]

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
