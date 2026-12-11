#![forbid(unsafe_code)]

//! Subcommand implementations for every `lyse` verb (§3.1).

pub mod alg_annotate;
pub mod audit;
pub mod calc;
pub mod check;
pub mod claim;
pub mod claim_spec;
pub mod compile_diag;
pub mod data_bind;
pub mod diff;
pub mod dossier;
pub mod eval;
pub mod mem;
pub mod open;
pub mod outline;
pub mod query;
pub mod rodata;
pub mod run;
pub mod semantics;
pub mod solve;
pub mod status;
pub mod view;

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use lyse_proto::attest::IsolationTier;
use lyse_proto::claim::ClaimTier;
use lyse_proto::wire::{DaemonRequest, DaemonResponse, MAX_FRAME_LEN, read_frame, write_frame};

use crate::daemon::DEFAULT_WAIT_TIMEOUT_SECS;
use crate::error::CliError;
use crate::output::Budget;

/// Implicit wait bound for `lyse view --c|--asm` misses (cold T2 decompilation).
pub const VIEW_DEFAULT_WAIT_SECS: u32 = 15;
/// Implicit wait bound for `lyse view --t3` (T3 `w-ghidra` decompilation is slower).
pub const VIEW_T3_DEFAULT_WAIT_SECS: u32 = 120;
/// Implicit wait bound for `lyse claim` submission and `lyse check` / `claim --check`.
pub const CHECK_DEFAULT_WAIT_SECS: u32 = 30;

/// How a verb waits on the daemon job it starts.
///
/// Verbs block by default with a short bound so a cold job never costs the agent a
/// separate round trip. `--wait` keeps its historical meaning (block, default timeout
/// [`DEFAULT_WAIT_TIMEOUT_SECS`], timeout is an error) and `--no-wait` restores the
/// asynchronous path (print the job ID and return).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitMode {
    /// No flag: block up to the verb's implicit bound.
    Default,
    /// `--wait`.
    Explicit,
    /// `--no-wait`.
    NoWait,
}

impl WaitMode {
    /// Apply `--wait` (`explicit = true`) or `--no-wait`; giving both is a usage error.
    pub fn set(&mut self, explicit: bool) -> Result<(), CliError> {
        let want = if explicit {
            Self::Explicit
        } else {
            Self::NoWait
        };
        if *self != Self::Default && *self != want {
            return Err(CliError::usage(
                "E_INVALID_REQUEST: --wait and --no-wait conflict; pass one",
            ));
        }
        *self = want;
        Ok(())
    }

    pub fn blocks(self) -> bool {
        self != Self::NoWait
    }

    /// Seconds to wait: `--timeout` when given, else `--wait`'s historical default,
    /// else the verb's implicit bound (`0` for `--no-wait`).
    pub fn timeout_secs(self, flag: Option<u32>, implicit_secs: u32) -> u32 {
        match (flag, self) {
            (Some(t), _) => t,
            (None, Self::Explicit) => DEFAULT_WAIT_TIMEOUT_SECS,
            (None, Self::Default) => implicit_secs,
            (None, Self::NoWait) => 0,
        }
    }
}

/// Usage error for an unexpected argument plus a one-line hint naming the verb's flags.
pub fn unexpected_arg(verb: &str, arg: lexopt::Arg<'_>, valid: &str) -> CliError {
    CliError::usage(format!(
        "E_INVALID_REQUEST: unexpected argument to `{verb}`: {}\n# hint: lyse {verb} {valid}",
        arg.unexpected()
    ))
}

/// Usage error for a `lexopt` parse failure plus the same one-line flag hint.
pub fn parse_err(verb: &str, e: lexopt::Error, valid: &str) -> CliError {
    CliError::usage(format!(
        "E_INVALID_REQUEST: {e}\n# hint: lyse {verb} {valid}"
    ))
}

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

/// Read timeout of one synchronous `w-sleigh` request (`lyse solve`, `lyse eval`): above
/// `lysed`'s Zone 2A worker RPC bound (120 s) plus a cold VM connect (15 s), so `lysed`
/// always answers first, with a result or a typed timeout.
pub const SLEIGH_RPC_TIMEOUT_SECS: u64 = 150;

/// Send one `SolveTransform` / `EvalFn` request to `lysed.sock` and read its reply. The
/// request is answered on the connection, without a job row, so the read waits for the
/// whole solve or emulation.
pub fn send_sleigh_request(
    sock_path: &Path,
    req: &DaemonRequest,
) -> Result<DaemonResponse, CliError> {
    let mut stream = UnixStream::connect(sock_path).map_err(|_| {
        CliError::daemon_unavailable(format!(
            "E_DAEMON_UNAVAILABLE: cannot connect to {}",
            sock_path.display()
        ))
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(SLEIGH_RPC_TIMEOUT_SECS)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    write_frame(&mut stream, req).map_err(|_| {
        CliError::daemon_unavailable("E_DAEMON_UNAVAILABLE: failed to write request to lysed")
    })?;
    read_frame(&mut stream, MAX_FRAME_LEN).map_err(|e| {
        if matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ) {
            CliError::timeout("E_TIMEOUT: lysed did not answer in time")
        } else {
            CliError::daemon_unavailable("E_DAEMON_UNAVAILABLE: failed to read response from lysed")
        }
    })
}

/// `E_UNSUPPORTED(reason,...)`, or `E_UNSUPPORTED` when `lysed` named no reason.
pub fn unsupported_code(reasons: &[&str]) -> String {
    if reasons.is_empty() {
        "E_UNSUPPORTED".to_string()
    } else {
        format!("E_UNSUPPORTED({})", reasons.join(","))
    }
}

/// Parse a hex byte string (optional `0x`, even length, either case) for `what`.
pub fn parse_hex_bytes(s: &str, what: &str) -> Result<Vec<u8>, CliError> {
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let digit = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return Err(CliError::usage(format!(
            "E_INVALID_REQUEST: {what}: expected an even number of hex digits, got '{s}'"
        )));
    }
    hex.as_bytes()
        .chunks(2)
        .map(|pair| match (digit(pair[0]), digit(pair[1])) {
            (Some(hi), Some(lo)) => Ok((hi << 4) | lo),
            _ => Err(CliError::usage(format!(
                "E_INVALID_REQUEST: {what}: invalid hex '{s}'"
            ))),
        })
        .collect()
}

/// Lines held back for the omission note of [`bounded_groups`].
const GROUP_NOTE_RESERVE: Budget = Budget {
    lines: 1,
    bytes: 128,
};

/// `INV-OUT-1` for output made of indivisible line groups (a hex line and the untrusted
/// frame that decodes it): whole groups in order while they fit `max_lines` and
/// `max_bytes` (newlines included), then one note naming how many groups were left out.
/// A group is never split, so a frame is never cut open.
pub fn bounded_groups(groups: &[Vec<String>], max_lines: usize, max_bytes: usize) -> String {
    let cap = Budget {
        lines: max_lines,
        bytes: max_bytes,
    };
    let room = cap.saturating_sub(GROUP_NOTE_RESERVE);
    let mut out = String::new();
    let mut used = Budget { lines: 0, bytes: 0 };
    for (i, g) in groups.iter().enumerate() {
        let cost = Budget::of_lines(g);
        let fits_all =
            |b: Budget| used.lines + cost.lines <= b.lines && used.bytes + cost.bytes <= b.bytes;
        // The last group may use the note's reserve: no note follows it.
        let limit = if i + 1 == groups.len() { cap } else { room };
        if !fits_all(limit) {
            out.push_str(&format!(
                "# output capped (INV-OUT-1): {} more line group(s) omitted\n",
                groups.len() - i
            ));
            return out;
        }
        for line in g {
            out.push_str(line);
            out.push('\n');
        }
        used.lines += cost.lines;
        used.bytes += cost.bytes;
    }
    out
}

/// The `[hex line, frame...]` group of `bytes`: the hex line always, and with `ascii` the
/// bytes again inside a `mem-ascii` untrusted frame (INV-RED-6). The frame escapes every
/// byte outside printable ASCII, plus `\`, `<`, and `>`, so target bytes can never forge
/// or close it.
pub fn hex_with_frame(hex_line: String, bytes: &[u8], ascii: bool) -> Vec<String> {
    let mut group = vec![hex_line];
    if ascii
        && let Ok(framed) = lyse_frame::frame(
            lyse_frame::FrameKind::MemAscii,
            bytes,
            lyse_frame::HARD_MAX_BYTES,
        )
    {
        group.extend(framed.rendered.lines().map(str::to_string));
    }
    group
}
