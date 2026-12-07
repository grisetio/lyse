#![forbid(unsafe_code)]

//! `w-wasm` binary.
//!
//! Stdout carries one closed JSON report. Stderr carries only fixed usage text
//! and typed error codes; it never echoes an argument, a path, or target
//! bytes (INV-RED-5).

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use w_wasm::{analyze_to_json, read_target};

const USAGE: &str = "\
usage: w-wasm analyze <file>
       w-wasm --help | --version

Writes one closed JSON report to stdout: enum names, numbers, SHA-256
digests, and canonical str@/sym@ handles only.
";

enum Cmd {
    Analyze(PathBuf),
    Help,
    Version,
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Cmd, &'static str> {
    let mut it = args.into_iter();
    match it.next().as_ref().and_then(|v| v.to_str()) {
        Some("--help" | "-h") => Ok(Cmd::Help),
        Some("--version" | "-V") => Ok(Cmd::Version),
        Some("analyze") => {
            let file = it.next().ok_or("missing file")?;
            if file.to_str().is_some_and(|s| s.starts_with("--")) {
                return Err("unknown option");
            }
            if it.next().is_some() {
                return Err("too many arguments");
            }
            Ok(Cmd::Analyze(PathBuf::from(file)))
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
            println!("w-wasm {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Cmd::Analyze(path)) => match read_target(&path) {
            Ok(bytes) => {
                println!("{}", analyze_to_json(&bytes));
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("w-wasm: {e}");
                ExitCode::from(1)
            }
        },
        Err(msg) => {
            eprintln!("w-wasm: {msg}\n{USAGE}");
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
            parse_args(args(&["analyze", "x.wasm"])),
            Ok(Cmd::Analyze(_))
        ));
        assert!(parse_args(args(&["analyze"])).is_err());
        assert!(parse_args(args(&["analyze", "--x"])).is_err());
        assert!(parse_args(args(&["analyze", "a", "b"])).is_err());
        assert!(parse_args(args(&["x"])).is_err());
    }
}
