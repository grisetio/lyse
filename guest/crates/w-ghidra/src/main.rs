#![forbid(unsafe_code)]

//! `w-ghidra` binary: closed wire frames on stdin/stdout, nothing on stderr
//! except fixed usage text (INV-RED-5).

use std::fs;
use std::io::{self, Write};
use std::process::ExitCode;

use lyse_proto::id::SliceSha256;
use w_ghidra::cli::{self, CliError, USAGE};
use w_ghidra::service::{Service, ServiceConfig, ghidra_spawner, serve};

fn main() -> ExitCode {
    let parsed = match cli::parse(std::env::args_os().skip(1)) {
        Ok(c) => c,
        Err(CliError::Help) => {
            let _ = io::stdout().write_all(USAGE.as_bytes());
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            let _ = writeln!(io::stderr(), "{}\n\n{USAGE}", e.message());
            return ExitCode::from(2);
        }
    };
    let slice = match parsed.slice {
        Some(s) => s,
        None => match fs::read(&parsed.launch.sample) {
            Ok(bytes) => SliceSha256::digest(&bytes),
            Err(_) => {
                let _ = writeln!(io::stderr(), "w-ghidra: cannot read the sample");
                return ExitCode::from(2);
            }
        },
    };
    let mut cfg = ServiceConfig::new(slice);
    cfg.link_base = parsed.link_base;
    cfg.timeout_s = parsed.timeout_s;
    cfg.limits = parsed.limits;
    let mut service = Service::new(cfg, ghidra_spawner(parsed.launch));
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    match serve(stdin, &mut stdout, &mut service) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(1),
    }
}
