#![forbid(unsafe_code)]

//! `w-yara` CLI binary: isolated YARA rule matcher emitting strictly
//! handle-only match records (`str@fo:0x<off>#<hash12>`) on stdout and typed
//! error codes only on stderr.

use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use w_yara::{CompiledRuleSet, YaraLimits, format_closed_report};

const USAGE: &str = "\
usage: w-yara --rules <path> --sample <path> [--timeout-ms <ms>] [--max-matches <n>]
";

struct Opts {
    rules: PathBuf,
    sample: PathBuf,
    timeout_ms: u64,
    max_matches: Option<usize>,
}

enum Cmd {
    Run(Opts),
    Help,
    Version,
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Cmd, &'static str> {
    let mut rules: Option<PathBuf> = None;
    let mut sample: Option<PathBuf> = None;
    let mut timeout_ms = 10_000u64;
    let mut max_matches: Option<usize> = None;

    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let flag = arg.to_str().unwrap_or("");
        match flag {
            "--help" | "-h" => return Ok(Cmd::Help),
            "--version" | "-V" => return Ok(Cmd::Version),
            "--rules" => rules = Some(it.next().ok_or("missing --rules value")?.into()),
            "--sample" => sample = Some(it.next().ok_or("missing --sample value")?.into()),
            "--timeout-ms" => {
                let v = it.next().ok_or("missing --timeout-ms value")?;
                timeout_ms = v
                    .to_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or("invalid --timeout-ms")?;
            }
            "--max-matches" => {
                let v = it.next().ok_or("missing --max-matches value")?;
                max_matches = Some(
                    v.to_str()
                        .and_then(|s| s.parse().ok())
                        .ok_or("invalid --max-matches")?,
                );
            }
            _ => return Err("unknown option"),
        }
    }
    let rules = rules.ok_or("missing --rules")?;
    let sample = sample.ok_or("missing --sample")?;
    Ok(Cmd::Run(Opts {
        rules,
        sample,
        timeout_ms,
        max_matches,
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
            println!("w-yara {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            eprintln!("w-yara: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    let rules_src = match fs::read_to_string(&opts.rules) {
        Ok(s) => s,
        Err(_) => {
            eprintln!("E_NOT_FOUND(1)");
            return ExitCode::from(5);
        }
    };
    let sample = match fs::read(&opts.sample) {
        Ok(b) => b,
        Err(_) => {
            eprintln!("E_NOT_FOUND(2)");
            return ExitCode::from(5);
        }
    };

    let mut limits = YaraLimits {
        timeout: Duration::from_millis(opts.timeout_ms.max(1)),
        ..Default::default()
    };
    if let Some(cap) = opts.max_matches {
        limits.max_total_matches = cap;
    }

    let compiled = match CompiledRuleSet::compile(&rules_src, &limits) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };

    match compiled.scan(&sample, &limits) {
        Ok(report) => {
            print!("{}", format_closed_report(&report, &sample));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}
