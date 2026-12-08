#![forbid(unsafe_code)]

//! `lyse check <claim_id|j-JOB> --mode bytes|equiv [--wait] [--timeout <s>]` (§3.1, §3.8, §7.2).

use std::io::{self, Write};

use lexopt::prelude::*;
use lyse_proto::attest::CheckMode;
use lyse_proto::exit_code::ExitCode;
use lyse_proto::id::{JobId, JobState};
use lyse_proto::wire::{DaemonRequest, DaemonResponse, ErrorCode, TypedError};

use crate::cmds::{parse_claim_id_u64, parse_timeout_secs};
use crate::daemon::{
    DEFAULT_WAIT_TIMEOUT_SECS, TerminalJob, job_status_once, send_request, wait_for_job,
};
use crate::db::{
    CheckRow, load_attested_checks_for_request, load_job_outcome, open_immutable_ro,
    read_claims_seq,
};
use crate::env::LyseEnv;
use crate::error::CliError;

pub fn execute(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<ExitCode, CliError> {
    let mut claim_arg: Option<String> = None;
    let mut mode: Option<CheckMode> = None;
    let mut wait = false;
    let mut timeout_secs: Option<u32> = None;

    while let Some(arg) = parser
        .next()
        .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
    {
        match arg {
            Short('h') | Long("help") => return crate::cmds::print_verb_help(USAGE),
            Long("ws") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                *ws_flag = Some(v);
            }
            Long("mode") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                mode = Some(v.parse::<CheckMode>().map_err(|_| {
                    CliError::usage(format!(
                        "E_INVALID_REQUEST: invalid --mode '{v}' (expected 'bytes' or 'equiv')"
                    ))
                })?);
            }
            Long("wait") => wait = true,
            Long("timeout") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                timeout_secs = Some(parse_timeout_secs(&v)?);
            }
            Value(val) if claim_arg.is_none() => {
                let s = val
                    .into_string()
                    .map_err(|_| CliError::usage("E_INVALID_REQUEST: non-UTF-8 claim id"))?;
                claim_arg = Some(s);
            }
            _ => {
                return Err(CliError::usage(format!(
                    "E_INVALID_REQUEST: unexpected argument to `check`: {}",
                    arg.unexpected()
                )));
            }
        }
    }

    let claim_str =
        claim_arg.ok_or_else(|| CliError::usage(format!("E_INVALID_REQUEST: {USAGE}")))?;
    let mode = mode.ok_or_else(|| {
        CliError::usage("E_INVALID_REQUEST: --mode bytes|equiv is required for `check`")
    })?;

    let env = LyseEnv::from_process(ws_flag.clone());
    let claim_id = if claim_str.starts_with("j-") {
        let job_id: JobId = claim_str
            .parse()
            .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
        resolve_claim_job(&env, job_id, wait, timeout_secs)?
    } else {
        parse_claim_id_u64(&claim_str)?
    };
    run_check_for_claim(&env, claim_id, mode, wait, timeout_secs)
}

const USAGE: &str =
    "usage: lyse check <claim_id|claim@ID|j-JOB> --mode bytes|equiv [--wait] [--timeout <s>]";

/// Resolve the `claim_id` produced by a `lyse claim` job (`j-...`).
///
/// Reads the published `pub/jobs.db` first, then asks `lysed`; with `--wait` it blocks
/// until the claim job finishes.
fn resolve_claim_job(
    env: &LyseEnv,
    job_id: JobId,
    wait: bool,
    timeout_secs: Option<u32>,
) -> Result<u64, CliError> {
    if let Some((state, Some(rid), _)) = load_job_outcome(&env.jobs_db(), &job_id)
        && state == "done"
    {
        return Ok(rid);
    }
    let sock = env.daemon_sock();
    let terminal = if wait {
        Some(wait_for_job(
            &sock,
            job_id,
            timeout_secs.unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS),
        )?)
    } else {
        job_status_once(&sock, job_id)?
    };
    let Some(terminal) = terminal else {
        return Err(CliError::new(
            ExitCode::Miss,
            format!("# claim job {job_id} still running; pass --wait to block on it"),
        ));
    };
    match (terminal.state, terminal.result_id) {
        (JobState::Done, Some(rid)) => Ok(rid),
        (JobState::Done, None) => Err(CliError::not_found(format!(
            "E_NOT_FOUND: job {job_id} produced no claim id"
        ))),
        (_, _) => Err(match terminal.error {
            Some(err) => CliError::job_failed(format!("job {job_id} failed: {err}")),
            None => CliError::job_failed(format!("job {job_id} failed")),
        }),
    }
}

/// Request a `bytes`/`equiv` check of `claim_id` and, with `wait`, map the attested
/// verdict to the §3.8 exit code. Shared by `lyse check` and `lyse claim --check`.
pub fn run_check_for_claim(
    env: &LyseEnv,
    claim_id: u64,
    mode: CheckMode,
    wait: bool,
    timeout_secs: Option<u32>,
) -> Result<ExitCode, CliError> {
    let sock = env.daemon_sock();
    let t_secs = timeout_secs.unwrap_or(if wait { DEFAULT_WAIT_TIMEOUT_SECS } else { 0 });
    let req = DaemonRequest::Check {
        claim_id,
        mode,
        wait,
        timeout_secs: t_secs,
    };

    // Snapshot the claims head BEFORE the request so `--wait` only accepts attestations
    // committed by this check, never older rows for the same claim.
    let seq_before = if wait { claims_seq_now(env) } else { 0 };

    let resp = send_request(&sock, &req)?;
    let mut out = io::stdout().lock();

    match resp {
        DaemonResponse::JobAccepted { job_id, .. } => {
            writeln!(out, "{job_id}").map_err(io_err)?;
            if !wait {
                return Ok(ExitCode::Success);
            }

            let terminal = wait_for_job(&sock, job_id, t_secs)?;
            if let Some(err) = terminal.error
                && is_unsupported(err)
            {
                writeln!(out, "verdict=unsupported").map_err(io_err)?;
                return Err(CliError::from_typed_error(err));
            }
            match terminal.state {
                JobState::Done => {
                    resolve_verdict_exit(env, claim_id, mode, seq_before, &terminal, &mut out)
                }
                JobState::Failed | JobState::Canceled => {
                    if let Some(err) = terminal.error {
                        Err(CliError::job_failed(format!("job {job_id} failed: {err}")))
                    } else {
                        Err(CliError::job_failed(format!("job {job_id} failed")))
                    }
                }
                _ => Err(CliError::internal(
                    "E_INTERNAL: non-terminal state after wait",
                )),
            }
        }
        DaemonResponse::Unsupported { reasons } => {
            let rs: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
            Err(CliError::unsupported(format!(
                "E_UNSUPPORTED({})",
                rs.join(",")
            )))
        }
        DaemonResponse::Error(err) => Err(CliError::from_typed_error(err)),
        DaemonResponse::JobStatus { .. } => Err(CliError::internal(
            "E_INTERNAL: unexpected JobStatus response to check",
        )),
    }
}

fn is_unsupported(err: TypedError) -> bool {
    matches!(
        err.code,
        ErrorCode::Unsupported | ErrorCode::TierUnavailable
    )
}

fn claims_seq_now(env: &LyseEnv) -> u64 {
    let claims_path = env.claims_db();
    if !claims_path.is_file() {
        return 0;
    }
    open_immutable_ro(&claims_path)
        .map(|conn| read_claims_seq(&conn))
        .unwrap_or(0)
}

/// Map the completed check verdict to exact §3.8 exit codes:
/// `0 = pass`, `4 = unsupported`, `10 = fail`, `11 = inconclusive`.
///
/// The verdict comes ONLY from an attested `"check"` row of the requested `mode`
/// committed after `seq_before`. Write-time `mode = 'mech'` rows and rows of the other
/// mode never count. `lysed` encodes the verdict's exit code in `result_id`; when it is
/// present, the attested row must agree with it. Without a matching attestation (for
/// example INV-TIER-3 on a single-UID install, where `lyse-trust` signs nothing) the
/// verdict is `unsupported`, never `pass`.
fn resolve_verdict_exit<W: Write>(
    env: &LyseEnv,
    claim_id: u64,
    mode: CheckMode,
    seq_before: u64,
    terminal: &TerminalJob,
    out: &mut W,
) -> Result<ExitCode, CliError> {
    let daemon_code = terminal.result_id.and_then(exit_code_from_result_id);
    let Some(row) = find_attested_check(env, claim_id, mode, seq_before, daemon_code) else {
        writeln!(out, "verdict=unsupported").map_err(io_err)?;
        return Ok(ExitCode::Unsupported);
    };

    writeln!(out, "{}", verdict_line(&row)).map_err(io_err)?;
    let code = verdict_str_to_exit(&row.verdict);
    if code == ExitCode::CheckFail {
        // INV-ATT-5: stingy failure feedback only.
        if let Some(ref obs) = row.fail_observable {
            writeln!(out, "fail_observable={obs}").map_err(io_err)?;
        }
        if let Some(pc) = row.fail_pc {
            writeln!(out, "fail_pc=0x{pc:x}").map_err(io_err)?;
        }
        if let Some(ref inp) = row.fail_input_hex {
            writeln!(out, "fail_input_hex={inp}").map_err(io_err)?;
        }
    }
    Ok(code)
}

/// `att@ID verdict=V [coverage=H/T] [tier=T]`, with `inconclusive(reason)` when known.
///
/// Every field is a closed enum, an ID, or a number (INV-ATT-5, INV-RED-5).
fn verdict_line(row: &CheckRow) -> String {
    let mut line = format!("att@{} verdict=", row.att_id);
    match row.reason.as_deref().filter(|r| is_closed_token(r)) {
        Some(reason) if row.verdict.eq_ignore_ascii_case("inconclusive") => {
            line.push_str(&format!("inconclusive({reason})"));
        }
        _ => line.push_str(&row.verdict),
    }
    if let (Some(hit), Some(total)) = (row.coverage_hit, row.coverage_total) {
        line.push_str(&format!(" coverage={hit}/{total}"));
    }
    if let Some(tier) = row.isolation_tier.as_deref().filter(|t| is_closed_token(t)) {
        line.push_str(&format!(" tier={tier}"));
    }
    line
}

/// Stored enum labels (`compile_error`, `microvm-strict`, ...): short and closed charset.
fn is_closed_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 48
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Latest attested row for this request; when `lysed` reported a verdict, only a row
/// with that same verdict qualifies.
fn find_attested_check(
    env: &LyseEnv,
    claim_id: u64,
    mode: CheckMode,
    seq_before: u64,
    daemon_code: Option<ExitCode>,
) -> Option<CheckRow> {
    let claims_path = env.claims_db();
    if !claims_path.is_file() {
        return None;
    }
    let conn = open_immutable_ro(&claims_path).ok()?;
    let rows =
        load_attested_checks_for_request(&conn, &claim_id.to_string(), mode.as_str(), seq_before)
            .ok()?;
    rows.into_iter()
        .rev()
        .find(|row| daemon_code.is_none_or(|code| verdict_str_to_exit(&row.verdict) == code))
}

/// `lysed` encodes the §3.8 verdict exit code of a finished check in `result_id`.
fn exit_code_from_result_id(result_id: u64) -> Option<ExitCode> {
    match result_id {
        0 => Some(ExitCode::Success),
        4 => Some(ExitCode::Unsupported),
        10 => Some(ExitCode::CheckFail),
        11 => Some(ExitCode::CheckInconclusive),
        _ => None,
    }
}

fn verdict_str_to_exit(verdict: &str) -> ExitCode {
    let lower = verdict.to_ascii_lowercase();
    if lower == "pass" {
        ExitCode::Success
    } else if lower == "fail" {
        ExitCode::CheckFail
    } else if lower == "unsupported" {
        ExitCode::Unsupported
    } else if lower.starts_with("inconclusive") {
        ExitCode::CheckInconclusive
    } else {
        ExitCode::InternalError
    }
}

fn io_err(e: io::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: stdout write failed: {}", e.kind()))
}
