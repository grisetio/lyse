#![forbid(unsafe_code)]

//! Framed stdio worker binary for `w-smt` (INV-LIC-6).
//!
//! Reads length-prefixed [`SmtRequest`] frames from stdin, executes `z3 -in -smt2`
//! out-of-process over pipes, and writes length-prefixed [`SmtResponse`] frames
//! to stdout. Zero raw solver diagnostics or target strings ever cross stdout.

use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use lyse_proto::wire::{ErrorCode, TypedError};

use w_smt::proto::{MAX_WSMT_FRAME_LEN, SmtResponse, read_request, write_response};
use w_smt::solver::{DEFAULT_MAX_OUTPUT_BYTES, SolverConfig, solve};

fn main() -> ExitCode {
    let mut cfg = SolverConfig::default();
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--z3" => match args.next() {
                Some(p) => cfg.z3_bin = PathBuf::from(p),
                None => return ExitCode::from(2),
            },
            "--max-output-bytes" => match args.next().and_then(|s| s.parse::<usize>().ok()) {
                Some(n) if n > 0 && n <= DEFAULT_MAX_OUTPUT_BYTES * 16 => cfg.max_output_bytes = n,
                _ => return ExitCode::from(2),
            },
            "--help" | "-h" => {
                let _ = io::Write::write_all(
                    &mut io::stdout(),
                    b"w-smt [--z3 <path>] [--max-output-bytes <n>]\n",
                );
                return ExitCode::SUCCESS;
            }
            _ => return ExitCode::from(2),
        }
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    loop {
        match read_request(&mut reader, MAX_WSMT_FRAME_LEN) {
            Ok(Some(req)) => {
                let resp = solve(&cfg, &req);
                if write_response(&mut writer, &resp).is_err() {
                    return ExitCode::from(1);
                }
            }
            Ok(None) => return ExitCode::SUCCESS,
            Err(_) => {
                let err_resp = SmtResponse::Error(TypedError::new(ErrorCode::InvalidRequest, 2));
                let _ = write_response(&mut writer, &err_resp);
                return ExitCode::from(1);
            }
        }
    }
}
