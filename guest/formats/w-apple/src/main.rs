#![forbid(unsafe_code)]

//! `w-apple` binary.
//!
//! Stdout carries one closed JSON report. Stderr carries only fixed usage text
//! and typed error codes; it never echoes an argument, a path, or target
//! bytes (INV-RED-5).

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use w_apple::out::JsonOut;
use w_apple::{analyze, ipsw, read_target};

const USAGE: &str = "\
usage: w-apple analyze <file>
       w-apple ipsw [--bin <path>] [--timeout-ms <ms>] [--max-output <bytes>] <file>
       w-apple --help | --version

Writes one closed JSON report to stdout: enum names, numbers, SHA-256
digests, and canonical str@/sym@ handles only.
";

enum Cmd {
    Analyze(PathBuf),
    Ipsw(ipsw::Config, PathBuf),
    Help,
    Version,
}

fn num<T: std::str::FromStr>(v: Option<OsString>, msg: &'static str) -> Result<T, &'static str> {
    v.and_then(|v| v.to_str()?.parse().ok()).ok_or(msg)
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Cmd, &'static str> {
    let mut it = args.into_iter();
    let verb = it.next().ok_or("missing command")?;
    let mut file = None;
    match verb.to_str() {
        Some("--help" | "-h") => Ok(Cmd::Help),
        Some("--version" | "-V") => Ok(Cmd::Version),
        Some("analyze") => {
            for a in it.by_ref() {
                match a.to_str() {
                    Some(s) if s.starts_with("--") => return Err("unknown option"),
                    _ if file.is_none() => file = Some(PathBuf::from(a)),
                    _ => return Err("too many arguments"),
                }
            }
            Ok(Cmd::Analyze(file.ok_or("missing file")?))
        }
        Some("ipsw") => {
            let mut cfg = ipsw::Config::default();
            while let Some(a) = it.next() {
                match a.to_str() {
                    Some("--bin") => cfg.bin = it.next().ok_or("--bin needs a path")?.into(),
                    Some("--timeout-ms") => {
                        let ms: u64 = num(it.next(), "--timeout-ms needs a number")?;
                        cfg.timeout = Duration::from_millis(ms.max(1));
                    }
                    Some("--max-output") => {
                        cfg.max_output = num(it.next(), "--max-output needs a number")?
                    }
                    Some(s) if s.starts_with("--") => return Err("unknown option"),
                    _ if file.is_none() => file = Some(PathBuf::from(a)),
                    _ => return Err("too many arguments"),
                }
            }
            Ok(Cmd::Ipsw(cfg, file.ok_or("missing file")?))
        }
        _ => Err("unknown command"),
    }
}

fn main() -> ExitCode {
    let cmd = match parse_args(std::env::args_os().skip(1)) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("w-apple: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let result = match cmd {
        Cmd::Help => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Cmd::Version => {
            println!("w-apple {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Cmd::Analyze(path) => read_target(&path).map(|b| analyze(&b).to_json()),
        Cmd::Ipsw(cfg, path) => ipsw::run(&cfg, &path).map(|r| {
            let mut j = JsonOut::new();
            r.write_json(&mut j);
            j.into_string()
        }),
    };
    match result {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("w-apple: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_commands() {
        assert!(matches!(
            parse_args(args(&["analyze", "x"])),
            Ok(Cmd::Analyze(_))
        ));
        assert!(matches!(
            parse_args(args(&["ipsw", "--bin", "/b", "--timeout-ms", "7", "x"])),
            Ok(Cmd::Ipsw(c, _)) if c.timeout == Duration::from_millis(7)
        ));
        assert!(parse_args(args(&["analyze"])).is_err());
        assert!(parse_args(args(&["analyze", "--quota", "f"])).is_err());
        assert!(parse_args(args(&["analyze", "a", "b"])).is_err());
        assert!(parse_args(args(&["nope"])).is_err());
    }
}
