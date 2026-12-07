#![forbid(unsafe_code)]

//! `w-dex` CLI binary: analyzes APK/DEX/AXML/ARSC files and writes strictly
//! closed handle-only summaries to stdout, with typed error codes only on stderr.

use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use w_dex::decompile::{DecompilerConfig, DexDecompilerKind, decompile_to_tokens};
use w_dex::{DexLimits, analyze_bytes, format_closed_report};

const USAGE: &str = "\
usage: w-dex --sample <path> [--decompile jadx|ddc] [--decompiler-bin <path>] [--timeout-ms <ms>]
";

struct Opts {
    sample: PathBuf,
    decompile: Option<DexDecompilerKind>,
    decompiler_bin: Option<PathBuf>,
    timeout_ms: u64,
}

enum Cmd {
    Run(Opts),
    Help,
    Version,
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Cmd, &'static str> {
    let mut sample: Option<PathBuf> = None;
    let mut decompile: Option<DexDecompilerKind> = None;
    let mut decompiler_bin: Option<PathBuf> = None;
    let mut timeout_ms = 10_000u64;

    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let flag = arg.to_str().unwrap_or("");
        match flag {
            "--help" | "-h" => return Ok(Cmd::Help),
            "--version" | "-V" => return Ok(Cmd::Version),
            "--sample" => sample = Some(it.next().ok_or("missing --sample value")?.into()),
            "--decompile" => {
                let v = it.next().ok_or("missing --decompile value")?;
                decompile = match v.to_str() {
                    Some("jadx") => Some(DexDecompilerKind::Jadx),
                    Some("ddc") => Some(DexDecompilerKind::Ddc),
                    _ => return Err("unknown --decompile engine"),
                };
            }
            "--decompiler-bin" => {
                decompiler_bin = Some(it.next().ok_or("missing --decompiler-bin value")?.into());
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
        decompile,
        decompiler_bin,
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
            println!("w-dex {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            eprintln!("w-dex: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    if let Some(kind) = opts.decompile {
        let mut cfg = match kind {
            DexDecompilerKind::Jadx => DecompilerConfig::jadx(opts.decompiler_bin),
            DexDecompilerKind::Ddc => DecompilerConfig::ddc(opts.decompiler_bin),
        };
        cfg.timeout = Duration::from_millis(opts.timeout_ms.max(1));
        match decompile_to_tokens(&cfg, &opts.sample) {
            Ok(tokens) => {
                println!("tokens={}", tokens.len());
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

    match analyze_bytes(&bytes, &DexLimits::default()) {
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
