#![forbid(unsafe_code)]

//! Subcommand implementations for all 8 `lyse` verbs (§3.1).

pub mod check;
pub mod claim;
pub mod claim_spec;
pub mod mem;
pub mod open;
pub mod query;
pub mod run;
pub mod status;
pub mod view;

use lyse_proto::attest::IsolationTier;
use lyse_proto::claim::ClaimTier;

use crate::error::CliError;

/// Parse a `0x...` hex virtual address strictly.
pub fn parse_hex_va(s: &str) -> Result<u64, CliError> {
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or_else(|| {
            CliError::usage(format!("E_INVALID_REQUEST: expected 0x<hex> VA, got '{s}'"))
        })?;
    if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CliError::usage(format!(
            "E_INVALID_REQUEST: invalid hex VA '{s}'"
        )));
    }
    u64::from_str_radix(hex, 16)
        .map_err(|_| CliError::usage(format!("E_INVALID_REQUEST: invalid hex VA '{s}'")))
}

/// Parse an unsigned 64-bit integer accepting either `0x...` hex or decimal.
pub fn parse_u64_any(s: &str) -> Result<u64, CliError> {
    if s.starts_with("0x") || s.starts_with("0X") {
        parse_hex_va(s)
    } else {
        s.parse::<u64>()
            .map_err(|_| CliError::usage(format!("E_INVALID_REQUEST: invalid integer '{s}'")))
    }
}

/// Parse a numeric claim ID accepting either `<u64>` or `claim@<u64>`.
pub fn parse_claim_id_u64(s: &str) -> Result<u64, CliError> {
    let raw = s.strip_prefix("claim@").unwrap_or(s);
    raw.parse::<u64>()
        .map_err(|_| CliError::usage(format!("E_INVALID_REQUEST: invalid claim_id '{s}'")))
}

/// Parse a stored claim tier string (case-insensitive to support both `Guess` and `guess`).
pub fn parse_claim_tier(s: &str) -> ClaimTier {
    match s.to_ascii_lowercase().as_str() {
        "human" => ClaimTier::Human,
        "verified" => ClaimTier::Verified,
        "evidenced" => ClaimTier::Evidenced,
        _ => ClaimTier::Guess,
    }
}

/// Parse an optional stored isolation tier string.
pub fn parse_isolation_tier(s: Option<&str>) -> Option<IsolationTier> {
    s.and_then(|v| v.parse::<IsolationTier>().ok())
}

/// Parse `--timeout <s>` flag value.
pub fn parse_timeout_secs(s: &str) -> Result<u32, CliError> {
    s.parse::<u32>()
        .map_err(|_| CliError::usage(format!("E_INVALID_REQUEST: invalid timeout '{s}'")))
}

/// Parse `--max-bytes <n>` flag value against INV-RED-6 hard cap (4096).
pub fn parse_max_bytes(s: &str) -> Result<usize, CliError> {
    let n = s
        .parse::<usize>()
        .map_err(|_| CliError::usage(format!("E_INVALID_REQUEST: invalid --max-bytes '{s}'")))?;
    if n == 0 || n > lyse_frame::HARD_MAX_BYTES {
        return Err(CliError::usage(format!(
            "E_INVALID_REQUEST: --max-bytes must be 1..={}",
            lyse_frame::HARD_MAX_BYTES
        )));
    }
    Ok(n)
}

/// Read the string value of the current lexopt flag.
pub fn flag_value(parser: &mut lexopt::Parser) -> Result<String, CliError> {
    use lexopt::ValueExt as _;
    parser
        .value()
        .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
        .string()
        .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))
}

/// Print `usage` for `lyse <verb> --help` and exit 0.
pub fn print_verb_help(usage: &str) -> Result<lyse_proto::exit_code::ExitCode, CliError> {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(usage.as_bytes());
    if !usage.ends_with('\n') {
        let _ = out.write_all(b"\n");
    }
    Ok(lyse_proto::exit_code::ExitCode::Success)
}
