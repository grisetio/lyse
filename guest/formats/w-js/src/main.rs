#![forbid(unsafe_code)]

//! `w-js` binary.
//!
//! Stdout carries one closed JSON report. Stderr carries only fixed usage text
//! and typed error codes such as `E_UNSUPPORTED(1)`; it never echoes an
//! argument, a path, or target bytes (INV-RED-5).

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use lyse_proto::wire::TypedError;
use w_js::out::JsonOut;
use w_js::subprocess::{Tool, ToolConfig};
use w_js::{Options, analyze, read_target};

const USAGE: &str = "\
usage: w-js analyze [--tokens] [--max-tokens <n>] <file>
       w-js tool <wakaru|webcrack> [--bin <path>] [--timeout-ms <ms>] [--max-output <bytes>] <file>
       w-js --help | --version

Writes one closed JSON report to stdout: enum names, numbers, SHA-256
digests, and canonical str@/sym@ handles only.
";

enum Cmd {
    Analyze(Options, PathBuf),
    Tool(ToolConfig, PathBuf),
    Help,
    Version,
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Cmd, &'static str> {
    let mut it = args.into_iter();
    let verb = it.next().ok_or("missing command")?;
    match verb.to_str() {
        Some("--help" | "-h") => Ok(Cmd::Help),
        Some("--version" | "-V") => Ok(Cmd::Version),
        Some("analyze") => {
            let mut opts = Options::default();
            let mut file = None;
            while let Some(a) = it.next() {
                match a.to_str() {
                    Some("--tokens") => opts.tokens = true,
                    Some("--max-tokens") => {
                        opts.max_tokens = it
                            .next()
                            .and_then(|v| v.to_str()?.parse().ok())
                            .ok_or("--max-tokens needs a number")?;
                    }
                    Some(s) if s.starts_with("--") => return Err("unknown option"),
                    _ if file.is_none() => file = Some(PathBuf::from(a)),
                    _ => return Err("too many arguments"),
                }
            }
            Ok(Cmd::Analyze(opts, file.ok_or("missing file")?))
        }
        Some("tool") => {
            let tool = match it.next().as_ref().and_then(|t| t.to_str()) {
                Some("wakaru") => Tool::Wakaru,
                Some("webcrack") => Tool::Webcrack,
                _ => return Err("tool must be wakaru or webcrack"),
            };
            let mut cfg = ToolConfig::new(tool);
            let mut file = None;
            while let Some(a) = it.next() {
                match a.to_str() {
                    Some("--bin") => cfg.bin = it.next().ok_or("--bin needs a path")?.into(),
                    Some("--timeout-ms") => {
                        let ms: u64 = it
                            .next()
                            .and_then(|v| v.to_str()?.parse().ok())
                            .ok_or("--timeout-ms needs a number")?;
                        cfg.timeout = Duration::from_millis(ms.max(1));
                    }
                    Some("--max-output") => {
                        cfg.max_output = it
                            .next()
                            .and_then(|v| v.to_str()?.parse().ok())
                            .ok_or("--max-output needs a number")?;
                    }
                    Some(s) if s.starts_with("--") => return Err("unknown option"),
                    _ if file.is_none() => file = Some(PathBuf::from(a)),
                    _ => return Err("too many arguments"),
                }
            }
            Ok(Cmd::Tool(cfg, file.ok_or("missing file")?))
        }
        _ => Err("unknown command"),
    }
}

fn fail(e: TypedError) -> ExitCode {
    eprintln!("w-js: {e}");
    ExitCode::from(1)
}

fn main() -> ExitCode {
    let cmd = match parse_args(std::env::args_os().skip(1)) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("w-js: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match cmd {
        Cmd::Help => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Cmd::Version => {
            println!("w-js {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Cmd::Analyze(opts, path) => match read_target(&path) {
            Ok(bytes) => {
                println!("{}", analyze(&bytes, &opts).to_json());
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        Cmd::Tool(cfg, path) => match w_js::subprocess::run(&cfg, &path) {
            Ok(r) => {
                let mut j = JsonOut::new();
                r.write_json(&mut j);
                println!("{}", j.into_string());
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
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
        assert!(
            matches!(parse_args(args(&["analyze", "--tokens", "x.js"])), Ok(Cmd::Analyze(o, _)) if o.tokens)
        );
        assert!(matches!(
            parse_args(args(&["tool", "webcrack", "--bin", "/b", "--timeout-ms", "5", "x.js"])),
            Ok(Cmd::Tool(c, _)) if c.tool == Tool::Webcrack && c.timeout == Duration::from_millis(5)
        ));
        assert!(parse_args(args(&["tool", "other", "x"])).is_err());
        assert!(parse_args(args(&["analyze"])).is_err());
        assert!(parse_args(args(&["analyze", "--bogus", "x"])).is_err());
        assert!(parse_args(args(&[])).is_err());
    }
}
