#![forbid(unsafe_code)]

//! `w-py` binary.
//!
//! Stdout carries one closed JSON report. Stderr carries only fixed usage text
//! and typed error codes; it never echoes an argument, a path, or target
//! bytes (INV-RED-5).

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use w_py::out::JsonOut;
use w_py::pyinstaller::DEFAULT_QUOTA;
use w_py::{analyze, pycdc, read_target};

const USAGE: &str = "\
usage: w-py analyze [--quota <bytes>] <file>
       w-py pycdc [--bin <path>] [--timeout-ms <ms>] [--max-output <bytes>] <file.pyc>
       w-py --help | --version

Writes one closed JSON report to stdout: enum names, numbers, SHA-256
digests, and canonical str@/sym@ handles only.
";

enum Cmd {
    Analyze(u64, PathBuf),
    Pycdc(pycdc::Config, PathBuf),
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
            let mut quota = DEFAULT_QUOTA;
            while let Some(a) = it.next() {
                match a.to_str() {
                    Some("--quota") => quota = num(it.next(), "--quota needs a number")?,
                    Some(s) if s.starts_with("--") => return Err("unknown option"),
                    _ if file.is_none() => file = Some(PathBuf::from(a)),
                    _ => return Err("too many arguments"),
                }
            }
            Ok(Cmd::Analyze(quota, file.ok_or("missing file")?))
        }
        Some("pycdc") => {
            let mut cfg = pycdc::Config::default();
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
            Ok(Cmd::Pycdc(cfg, file.ok_or("missing file")?))
        }
        _ => Err("unknown command"),
    }
}

fn main() -> ExitCode {
    let cmd = match parse_args(std::env::args_os().skip(1)) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("w-py: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let result = match cmd {
        Cmd::Help => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Cmd::Version => {
            println!("w-py {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Cmd::Analyze(quota, path) => read_target(&path).map(|b| analyze(&b, quota).to_json()),
        Cmd::Pycdc(cfg, path) => pycdc::run(&cfg, &path).map(|r| {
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
            eprintln!("w-py: {e}");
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
            parse_args(args(&["analyze", "--quota", "10", "x"])),
            Ok(Cmd::Analyze(10, _))
        ));
        assert!(matches!(
            parse_args(args(&["pycdc", "--bin", "/b", "--timeout-ms", "7", "x.pyc"])),
            Ok(Cmd::Pycdc(c, _)) if c.timeout == Duration::from_millis(7)
        ));
        assert!(parse_args(args(&["analyze"])).is_err());
        assert!(parse_args(args(&["analyze", "--quota", "x", "f"])).is_err());
        assert!(parse_args(args(&["nope"])).is_err());
    }
}
