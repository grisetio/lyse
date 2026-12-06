#![forbid(unsafe_code)]

//! `lyse run ...` (§3.1, §3.9, INV-OUT-3).
//!
//! In Wave 1, dynamic trace execution (Zone 3) is unsupported. `lyse run` returns
//! exit code 4 with a typed reason without contacting `lysed`, falling under G-READ.

use lyse_proto::exit_code::ExitCode;

use crate::error::CliError;

pub fn execute(_parser: &mut lexopt::Parser, _ws_flag: &mut Option<String>) -> Result<ExitCode, CliError> {
    Err(CliError::unsupported(
        "E_UNSUPPORTED(run): dynamic trace execution (Zone 3) is unsupported in Wave 1",
    ))
}
