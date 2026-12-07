#![forbid(unsafe_code)]

//! Optional single-tool `lyse(command)` MCP / JSON-RPC 2.0 stdio binary (`ARCHITECTURE.md` §3.1, §9.4).

use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use lyse_shim::{DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT, ShimConfig, ShimServer};

const USAGE: &str = "\
lyse-shim 0.1.0 — optional single-tool lyse(command) MCP JSON-RPC 2.0 stdio shim

USAGE:
  lyse-shim [--lyse-bin <path>] [--timeout-secs <n>] [--max-output-bytes <n>]

OPTIONS:
  --lyse-bin <path>         Path to the `lyse` binary (default: $LYSE_BIN, sibling `lyse`, or `lyse`)
  --timeout-secs <n>        Per-invocation timeout in seconds (1..=600, default: 30)
  --max-output-bytes <n>    Per-stream output cap in bytes (256..=1048576, default: 32768)
  -h, --help                Show this help text
  -V, --version             Show version
";

fn main() -> ExitCode {
    let config = match parse_cli_args() {
        Ok(Some(cfg)) => cfg,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "{msg}");
            return ExitCode::from(2);
        }
    };

    let server = ShimServer::new(config);
    let stdin = io::stdin();
    let stdout = io::stdout();
    if let Err(err) = server.serve_stdio(stdin.lock(), stdout.lock()) {
        let _ = writeln!(io::stderr(), "E_INTERNAL: shim stdio error: {}", err.kind());
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn default_lyse_bin() -> PathBuf {
    if let Some(p) = env::var_os("LYSE_BIN").filter(|v| !v.is_empty()) {
        return PathBuf::from(p);
    }
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("lyse");
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from("lyse")
}

fn parse_cli_args() -> Result<Option<ShimConfig>, String> {
    let mut lyse_bin = default_lyse_bin();
    let mut timeout = DEFAULT_TIMEOUT;
    let mut max_output_bytes = DEFAULT_MAX_OUTPUT_BYTES;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                let _ = io::stdout().write_all(USAGE.as_bytes());
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("lyse-shim {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--lyse-bin" => {
                let v = args
                    .next()
                    .ok_or_else(|| "E_INVALID_REQUEST: --lyse-bin requires a path".to_string())?;
                if v.is_empty() {
                    return Err("E_INVALID_REQUEST: --lyse-bin must not be empty".to_string());
                }
                lyse_bin = PathBuf::from(v);
            }
            "--timeout-secs" => {
                let v = args.next().ok_or_else(|| {
                    "E_INVALID_REQUEST: --timeout-secs requires an integer".to_string()
                })?;
                let secs: u64 = v.parse().map_err(|_| {
                    format!("E_INVALID_REQUEST: invalid --timeout-secs '{v}'")
                })?;
                if !(1..=600).contains(&secs) {
                    return Err(
                        "E_INVALID_REQUEST: --timeout-secs must be in 1..=600".to_string()
                    );
                }
                timeout = Duration::from_secs(secs);
            }
            "--max-output-bytes" => {
                let v = args.next().ok_or_else(|| {
                    "E_INVALID_REQUEST: --max-output-bytes requires an integer".to_string()
                })?;
                let bytes: usize = v.parse().map_err(|_| {
                    format!("E_INVALID_REQUEST: invalid --max-output-bytes '{v}'")
                })?;
                if !(256..=1_048_576).contains(&bytes) {
                    return Err(
                        "E_INVALID_REQUEST: --max-output-bytes must be in 256..=1048576"
                            .to_string(),
                    );
                }
                max_output_bytes = bytes;
            }
            other => {
                return Err(format!("E_INVALID_REQUEST: unexpected argument '{other}'"));
            }
        }
    }

    Ok(Some(ShimConfig {
        lyse_bin,
        timeout,
        max_output_bytes,
    }))
}
