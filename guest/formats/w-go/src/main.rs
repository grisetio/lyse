#![forbid(unsafe_code)]

//! `w-go` binary.
//!
//! Stdout carries one closed JSON report. Stderr carries only fixed usage text
//! and typed error codes; it never echoes an argument, a path, or target
//! bytes (INV-RED-5).

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use w_go::{DEFAULT_MAX_FUNCS, analyze, read_target};

const USAGE: &str = "\
usage: w-go analyze [--max-funcs <n>] <file>
       w-go --help | --version

Writes one closed JSON report to stdout: enum names, numbers, SHA-256
digests, and canonical str@/sym@ handles only.
";

enum Cmd {
    Analyze(usize, PathBuf),
    Help,
    Version,
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Cmd, &'static str> {
    let mut it = args.into_iter();
    match it.next().as_ref().and_then(|v| v.to_str()) {
        Some("--help" | "-h") => Ok(Cmd::Help),
        Some("--version" | "-V") => Ok(Cmd::Version),
        Some("analyze") => {
            let mut max = DEFAULT_MAX_FUNCS;
            let mut file = None;
            while let Some(a) = it.next() {
                match a.to_str() {
                    Some("--max-funcs") => {
                        max = it
                            .next()
                            .and_then(|v| v.to_str()?.parse().ok())
                            .ok_or("--max-funcs needs a number")?;
                    }
                    Some(s) if s.starts_with("--") => return Err("unknown option"),
                    _ if file.is_none() => file = Some(PathBuf::from(a)),
                    _ => return Err("too many arguments"),
                }
            }
            Ok(Cmd::Analyze(max, file.ok_or("missing file")?))
        }
        _ => Err("unknown command"),
    }
}

fn main() -> ExitCode {
    match parse_args(std::env::args_os().skip(1)) {
        Ok(Cmd::Help) => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Cmd::Version) => {
            println!("w-go {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Cmd::Analyze(max, path)) => match read_target(&path) {
            Ok(bytes) => {
                println!("{}", analyze(&bytes).to_json(max));
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("w-go: {e}");
                ExitCode::from(1)
            }
        },
        Err(msg) => {
            eprintln!("w-go: {msg}\n{USAGE}");
            ExitCode::from(2)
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
            parse_args(args(&["analyze", "--max-funcs", "5", "x"])),
            Ok(Cmd::Analyze(5, _))
        ));
        assert!(matches!(parse_args(args(&["--version"])), Ok(Cmd::Version)));
        assert!(parse_args(args(&["analyze"])).is_err());
        assert!(parse_args(args(&["analyze", "--max-funcs"])).is_err());
        assert!(parse_args(args(&["bogus"])).is_err());
    }
}
