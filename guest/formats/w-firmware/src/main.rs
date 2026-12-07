#![forbid(unsafe_code)]

//! `w-firmware` CLI binary: parses SquashFS and UEFI firmware volumes/capsules
//! into closed handle-only summaries on stdout, with typed error codes only on
//! stderr.

use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use w_firmware::unblob::{UnblobHookConfig, run_unblob_sidecar};
use w_firmware::{FirmwareLimits, analyze_bytes, format_closed_report};

const USAGE: &str = "\
usage: w-firmware --sample <path> [--unblob-bin <path>] [--timeout-ms <ms>]
";

struct Opts {
    sample: PathBuf,
    unblob_bin: Option<PathBuf>,
    timeout_ms: u64,
}

enum Cmd {
    Run(Opts),
    Help,
    Version,
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Cmd, &'static str> {
    let mut sample: Option<PathBuf> = None;
    let mut unblob_bin: Option<PathBuf> = None;
    let mut timeout_ms = 30_000u64;

    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let flag = arg.to_str().unwrap_or("");
        match flag {
            "--help" | "-h" => return Ok(Cmd::Help),
            "--version" | "-V" => return Ok(Cmd::Version),
            "--sample" => sample = Some(it.next().ok_or("missing --sample value")?.into()),
            "--unblob-bin" => {
                unblob_bin = Some(it.next().ok_or("missing --unblob-bin value")?.into());
            }
            "--timeout-ms" => {
                let v = it.next().ok_or("missing --timeout-ms value")?;
                timeout_ms = v
                    .to_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or("invalid --timeout-ms")?;
            }
            _ => return Err("unknown option"),
        }
    }
    let sample = sample.ok_or("missing --sample")?;
    Ok(Cmd::Run(Opts {
        sample,
        unblob_bin,
        timeout_ms,
    }))
}

fn main() -> ExitCode {
    let opts = match parse_args(std::env::args_os().skip(1)) {
        Ok(Cmd::Run(o)) => o,
        Ok(Cmd::Help) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Cmd::Version) => {
            println!("w-firmware {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            eprintln!("w-firmware: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    if opts.unblob_bin.is_some() {
        let cfg = UnblobHookConfig {
            binary: opts.unblob_bin,
            timeout: Duration::from_millis(opts.timeout_ms.max(1)),
            limits: FirmwareLimits::default(),
        };
        match run_unblob_sidecar(&cfg, &opts.sample) {
            Ok(rep) => {
                println!("unblob_artifacts={}", rep.artifacts.len());
                for a in &rep.artifacts {
                    println!(
                        "artifact\tpath={}\tsize={}\tsha256={}",
                        a.relative_path_handle,
                        a.size,
                        lyse_proto::hash::hex_encode(&a.sha256),
                    );
                }
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(4);
            }
        }
    }

    let bytes = match fs::read(&opts.sample) {
        Ok(b) => b,
        Err(_) => {
            eprintln!("E_NOT_FOUND(1)");
            return ExitCode::from(5);
        }
    };

    match analyze_bytes(&bytes, &FirmwareLimits::default()) {
        Ok(report) => {
            print!("{}", format_closed_report(&report, &bytes));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}
