#![forbid(unsafe_code)]

//! `w-jvm` CLI binary: analyzes `.class` and `.jar` files into closed
//! handle-only summaries on stdout, with typed error codes only on stderr.

use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use w_jvm::decompile::{VineflowerConfig, decompile_java_to_tokens};
use w_jvm::{JvmLimits, analyze_bytes, format_closed_report};

const USAGE: &str = "\
usage: w-jvm --sample <path> [--decompile] [--vineflower-bin <path>] [--vineflower-jar <path>] [--timeout-ms <ms>]
";

struct Opts {
    sample: PathBuf,
    decompile: bool,
    vineflower_bin: Option<PathBuf>,
    vineflower_jar: Option<PathBuf>,
    timeout_ms: u64,
}

enum Cmd {
    Run(Opts),
    Help,
    Version,
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Cmd, &'static str> {
    let mut sample: Option<PathBuf> = None;
    let mut decompile = false;
    let mut vineflower_bin: Option<PathBuf> = None;
    let mut vineflower_jar: Option<PathBuf> = None;
    let mut timeout_ms = 10_000u64;

    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let flag = arg.to_str().unwrap_or("");
        match flag {
            "--help" | "-h" => return Ok(Cmd::Help),
            "--version" | "-V" => return Ok(Cmd::Version),
            "--sample" => sample = Some(it.next().ok_or("missing --sample value")?.into()),
            "--decompile" => decompile = true,
            "--vineflower-bin" => {
                vineflower_bin = Some(it.next().ok_or("missing --vineflower-bin value")?.into());
            }
            "--vineflower-jar" => {
                vineflower_jar = Some(it.next().ok_or("missing --vineflower-jar value")?.into());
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
        vineflower_bin,
        vineflower_jar,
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
            println!("w-jvm {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            eprintln!("w-jvm: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    if opts.decompile {
        let mut cfg = VineflowerConfig::new(opts.vineflower_bin);
        cfg.jar_path = opts.vineflower_jar;
        cfg.timeout = Duration::from_millis(opts.timeout_ms.max(1));
        match decompile_java_to_tokens(&cfg, &opts.sample) {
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

    match analyze_bytes(&bytes, &JvmLimits::default()) {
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
