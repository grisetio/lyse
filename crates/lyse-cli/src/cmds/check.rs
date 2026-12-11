#![forbid(unsafe_code)]

//! `lyse check <claim_id|j-JOB> --mode bytes|equiv [--wait|--no-wait] [--timeout <s>]`
//! (§3.1, §3.8, §7.2). Blocks by default, up to [`CHECK_DEFAULT_WAIT_SECS`].

use std::io::{self, Write};

use lexopt::prelude::*;
use lyse_proto::attest::CheckMode;
use lyse_proto::claim::{DomainParamType, InputParamDomain};
use lyse_proto::exit_code::ExitCode;
use lyse_proto::hash::hex_encode;
use lyse_proto::id::{JobId, JobState, SliceSha256};
use lyse_proto::wire::{DaemonRequest, DaemonResponse, ErrorCode, TypedError};

use crate::cmds::{
    CHECK_DEFAULT_WAIT_SECS, WaitMode, compile_diag, parse_claim_id_u64, parse_timeout_secs,
};
use crate::daemon::{TerminalJob, job_status_once, send_request, wait_for_job};
use crate::db::{
    CheckRow, WorkspaceSnapshot, load_attested_checks_for_request, load_claim_by_id,
    load_claim_input_domain, load_impl_candidate_source, load_job_outcome, open_immutable_ro,
    read_claims_seq,
};
use crate::env::LyseEnv;
use crate::error::CliError;

/// Flag summary printed after a parse error (one line).
const FLAGS_HINT: &str = "<claim_id|j-JOB> --mode bytes|equiv [--wait|--no-wait] [--timeout <s>]";

pub fn execute(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<ExitCode, CliError> {
    let mut claim_arg: Option<String> = None;
    let mut mode: Option<CheckMode> = None;
    let mut wait = WaitMode::Default;
    let mut timeout_secs: Option<u32> = None;

    while let Some(arg) = parser
        .next()
        .map_err(|e| crate::cmds::parse_err("check", e, FLAGS_HINT))?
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
            Long("wait") => wait.set(true)?,
            Long("no-wait") => wait.set(false)?,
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
            _ => return Err(crate::cmds::unexpected_arg("check", arg, FLAGS_HINT)),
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
    run_check_for_claim(&env, claim_id, mode, wait, timeout_secs, None)
}

const USAGE: &str = "usage: lyse check <claim_id|claim@ID|j-JOB> --mode bytes|equiv [--no-wait | --wait] [--timeout <s>]
  blocks by default (up to 30 s) and maps the verdict to the exit code; --no-wait prints the job ID";

/// After the implicit wait bound, a timeout names the still-running job and how to
/// keep waiting. `--wait` and `--timeout` keep the plain `E_TIMEOUT` error.
pub fn still_running_error(e: CliError, wait: WaitMode, job_id: JobId) -> CliError {
    if e.code != ExitCode::Timeout || wait != WaitMode::Default {
        return e;
    }
    CliError::timeout(format!(
        "{}\n# hint: {job_id} keeps running; rerun the same command with --timeout <s> (e.g. 300) to wait longer",
        e.message
    ))
}

/// Resolve the `claim_id` produced by a `lyse claim` job (`j-...`).
///
/// Reads the published `pub/jobs.db` first, then asks `lysed`; with `--wait` it blocks
/// until the claim job finishes.
fn resolve_claim_job(
    env: &LyseEnv,
    job_id: JobId,
    wait: WaitMode,
    timeout_secs: Option<u32>,
) -> Result<u64, CliError> {
    if let Some((state, Some(rid), _)) = load_job_outcome(&env.jobs_db(), &job_id)
        && state == "done"
    {
        return Ok(rid);
    }
    let sock = env.daemon_sock();
    let terminal = if wait.blocks() {
        let t = wait.timeout_secs(timeout_secs, CHECK_DEFAULT_WAIT_SECS);
        Some(wait_for_job(&sock, job_id, t).map_err(|e| still_running_error(e, wait, job_id))?)
    } else {
        job_status_once(&sock, job_id)?
    };
    let Some(terminal) = terminal else {
        return Err(CliError::new(
            ExitCode::Miss,
            format!("# claim job {job_id} still running; drop --no-wait to block on it"),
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

/// Request a `bytes`/`equiv` check of `claim_id` and, unless `--no-wait`, map the
/// attested verdict to the §3.8 exit code. Shared by `lyse check` and `lyse claim --check`.
///
/// `candidate_src` is the `impl` source just submitted by `lyse claim impl`, if any; a
/// `compile_error` verdict is explained from it (else from the claim's stored source).
pub fn run_check_for_claim(
    env: &LyseEnv,
    claim_id: u64,
    mode: CheckMode,
    wait_mode: WaitMode,
    timeout_secs: Option<u32>,
    candidate_src: Option<&str>,
) -> Result<ExitCode, CliError> {
    let sock = env.daemon_sock();
    let wait = wait_mode.blocks();
    let t_secs = wait_mode.timeout_secs(timeout_secs, CHECK_DEFAULT_WAIT_SECS);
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

            let terminal = wait_for_job(&sock, job_id, t_secs)
                .map_err(|e| still_running_error(e, wait_mode, job_id))?;
            if let Some(err) = terminal.error
                && is_unsupported(err)
            {
                writeln!(out, "verdict=unsupported").map_err(io_err)?;
                return Err(CliError::from_typed_error(err));
            }
            match terminal.state {
                JobState::Done => resolve_verdict_exit(
                    env,
                    claim_id,
                    mode,
                    seq_before,
                    &terminal,
                    candidate_src,
                    &mut out,
                ),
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
        DaemonResponse::SolveTransform(_) | DaemonResponse::EvalFn(_) => Err(CliError::internal(
            "E_INTERNAL: unexpected solver response to check",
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
    candidate_src: Option<&str>,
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
            // Decoded client-side from the claim's own input domain; never target outputs.
            if let Some(args) = fail_args_for_claim(env, &row.claim_id, inp) {
                writeln!(out, "fail_args: {args}").map_err(io_err)?;
            }
        }
        if mode == CheckMode::Equiv
            && let Some(scope) = fail_scope_line(row.checked_items)
        {
            writeln!(out, "{scope}").map_err(io_err)?;
        }
    }
    if code == ExitCode::CheckInconclusive {
        match row.reason.as_deref() {
            Some("unstubbed_call") => {
                let targets = stub_targets_for_claim(env, &row.claim_id);
                let mut hint = "# hint: stub external callees with --stub <safe_token_or_0xva>:<arity>:const(0)".to_string();
                if !targets.is_empty() {
                    hint.push_str(&format!(" (callees: {})", targets.join(" ")));
                }
                writeln!(out, "{hint}").map_err(io_err)?;
            }
            Some("compile_error") => {
                writeln!(out, "{COMPILE_ERROR_HINT}").map_err(io_err)?;
                out.flush().map_err(io_err)?;
                // F12 / INV-ATT-5: only the candidate's own C source is compiled locally.
                let stored;
                let source = match candidate_src {
                    Some(s) => Some(s),
                    None => {
                        stored = impl_source_for_claim(env, &row.claim_id);
                        stored.as_deref()
                    }
                };
                if let Some(source) = source {
                    let lines = compile_diag::candidate_diagnostics(source);
                    if !lines.is_empty() {
                        // INV-CLM-1 / INV-RED-6: compiler diagnostics can echo untrusted
                        // `claim_impl.source` bytes (identifiers, `_Static_assert` messages),
                        // so emit them inside an authenticated `claim-impl` frame.
                        let body = lines.join("\n");
                        if let Ok(framed) = lyse_frame::frame(
                            lyse_frame::FrameKind::ClaimImpl,
                            body.as_bytes(),
                            lyse_frame::HARD_MAX_BYTES,
                        ) {
                            let mut err = io::stderr().lock();
                            let _ = writeln!(err, "{}", framed.rendered);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(code)
}

const COMPILE_ERROR_HINT: &str = "# hint: candidate must be freestanding C17 (stdint.h/stddef.h/stdbool.h/limits.h available; no libc headers or globals)";

/// Most callees listed in an `unstubbed_call` hint.
const MAX_STUB_HINTS: usize = 6;

/// `fail_args` for a failing check of `claim_id`, or `None` when the claim's input
/// domain is unknown or does not match the input bytes.
pub fn fail_args_for_claim(env: &LyseEnv, claim_id: &str, input_hex: &str) -> Option<String> {
    let claims_path = env.claims_db();
    if !claims_path.is_file() {
        return None;
    }
    let conn = open_immutable_ro(&claims_path).ok()?;
    let domain = load_claim_input_domain(&conn, claim_id)?;
    decode_fail_args(&domain, input_hex)
}

/// The candidate C source stored with an `impl` claim (the agent's own text).
fn impl_source_for_claim(env: &LyseEnv, claim_id: &str) -> Option<String> {
    let claims_path = env.claims_db();
    if !claims_path.is_file() {
        return None;
    }
    let conn = open_immutable_ro(&claims_path).ok()?;
    load_impl_candidate_source(&conn, claim_id)
}

/// Stub targets (`safe_token` or `0x<va>`) for the callees of the claimed function.
fn stub_targets_for_claim(env: &LyseEnv, claim_id: &str) -> Vec<String> {
    let lookup = || -> Option<Vec<String>> {
        let conn = open_immutable_ro(&env.claims_db()).ok()?;
        let claim = load_claim_by_id(&conn, claim_id).ok()??;
        let slice: SliceSha256 = claim.slice_sha256.parse().ok()?;
        let ws_dir = env.ws_root().join(slice.to_string());
        let snap = WorkspaceSnapshot::open_dir(slice, ws_dir).ok()?;
        snap.load_stub_targets(claim.entry_va, MAX_STUB_HINTS).ok()
    };
    lookup().unwrap_or_default()
}

/// Decode a `w-verify` failing input (`fail_input_hex`) into `argN=value` pairs using the
/// claim's input domain, parameters in `param_index` order.
///
/// `w-verify` writes every integer as 8 little-endian bytes and every pointer buffer as a
/// 1-byte present flag plus, when present, a 4-byte little-endian length and the bytes.
/// A width-packed layout (1/2/4/8 bytes per integer) is accepted as a fallback. Returns
/// `None` unless one layout consumes the input exactly.
pub fn decode_fail_args(domain: &[InputParamDomain], input_hex: &str) -> Option<String> {
    if domain.is_empty() {
        return None;
    }
    let bytes = hex_decode(input_hex)?;
    let mut params: Vec<&InputParamDomain> = domain.iter().collect();
    params.sort_by_key(|p| p.param_index);
    decode_fail_layout(&params, &bytes, true).or_else(|| decode_fail_layout(&params, &bytes, false))
}

/// Bytes of a buffer argument shown in `fail_args`.
const FAIL_ARG_BUF_PREVIEW: usize = 32;

fn decode_fail_layout(params: &[&InputParamDomain], bytes: &[u8], wide: bool) -> Option<String> {
    let mut pos = 0usize;
    let mut parts = Vec::with_capacity(params.len());
    for p in params {
        let value = match int_shape(p.param_type) {
            None => match *bytes.get(pos)? {
                0 => {
                    pos += 1;
                    "null".to_string()
                }
                1 => {
                    let len_bytes: [u8; 4] = bytes.get(pos + 1..pos + 5)?.try_into().ok()?;
                    let len = u32::from_le_bytes(len_bytes) as usize;
                    let data = bytes.get(pos + 5..(pos + 5).checked_add(len)?)?;
                    pos += 5 + len;
                    let shown = &data[..len.min(FAIL_ARG_BUF_PREVIEW)];
                    let more = if len > FAIL_ARG_BUF_PREVIEW { ".." } else { "" };
                    format!("buf({len}):{}{more}", hex_encode(shown))
                }
                _ => return None,
            },
            Some((width, signed)) => {
                let n = if wide { 8 } else { width };
                let raw = bytes.get(pos..pos + n)?;
                pos += n;
                let mut le = [0u8; 8];
                le[..n].copy_from_slice(raw);
                format_int_arg(u64::from_le_bytes(le), width, signed)?
            }
        };
        parts.push(format!("arg{}={value}", p.param_index));
    }
    (pos == bytes.len()).then(|| parts.join(" "))
}

/// `(byte width, signed)` of an integer parameter type; `None` for pointer buffers.
fn int_shape(t: DomainParamType) -> Option<(usize, bool)> {
    match t {
        DomainParamType::U8 => Some((1, false)),
        DomainParamType::I8 => Some((1, true)),
        DomainParamType::U16 => Some((2, false)),
        DomainParamType::I16 => Some((2, true)),
        DomainParamType::U32 => Some((4, false)),
        DomainParamType::I32 => Some((4, true)),
        DomainParamType::U64 => Some((8, false)),
        DomainParamType::I64 => Some((8, true)),
        DomainParamType::PtrConstBuf | DomainParamType::PtrMutBuf => None,
    }
}

/// Unsigned values print as hex, signed values as decimal. A value that does not fit
/// its type (a wrong layout guess) yields `None`.
fn format_int_arg(v: u64, width: usize, signed: bool) -> Option<String> {
    let bits = (width * 8) as u32;
    if signed {
        let shift = 64 - bits;
        let sv = ((v << shift) as i64) >> shift;
        (sv as u64 == v || (bits < 64 && v >> bits == 0)).then(|| sv.to_string())
    } else {
        (bits == 64 || v >> bits == 0).then(|| format!("0x{v:x}"))
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// `att@ID verdict=V [coverage=H/T] [cases=N] [tier=T]`, with `inconclusive(reason)` when known.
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
    if row.verdict.eq_ignore_ascii_case("pass")
        && let Some(cases) = row.checked_items.filter(|&n| n > 0)
    {
        line.push_str(&format!(" cases={cases}"));
    }
    if let Some(tier) = row.isolation_tier.as_deref().filter(|t| is_closed_token(t)) {
        line.push_str(&format!(" tier={tier}"));
    }
    line
}

/// `# fail_scope: ...` for a failing `equiv` check: whether the candidate diverged on
/// the very first input or only after passing earlier ones.
///
/// `checked_items` is the attested `cases_run` count, which on `fail` includes the
/// diverging case and never shrink probes. Only that closed integer is used: no target
/// output byte reaches this line (INV-ATT-5).
fn fail_scope_line(checked_items: Option<u64>) -> Option<String> {
    match checked_items? {
        0 | 1 => Some(
            "# fail_scope: diverged on first input (likely logic/constant/ABI mismatch)"
                .to_string(),
        ),
        n => Some(format!(
            "# fail_scope: passed {} cases before diverging (likely edge-case/sign/boundary bug)",
            n - 1
        )),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn int(param_index: u8, param_type: DomainParamType) -> InputParamDomain {
        InputParamDomain {
            param_index,
            param_type,
            min_val: i64::from(i32::MIN),
            max_val: i64::from(i32::MAX),
            allow_null: false,
            boundary_values: Vec::new(),
        }
    }

    fn buf(param_index: u8, param_type: DomainParamType) -> InputParamDomain {
        InputParamDomain {
            param_index,
            param_type,
            min_val: 0,
            max_val: 64,
            allow_null: true,
            boundary_values: Vec::new(),
        }
    }

    fn wide(v: i64) -> String {
        hex_encode(&v.to_le_bytes())
    }

    #[test]
    fn decodes_w_verify_wide_layout_in_param_index_order() {
        // Declared out of order: decoding follows `param_index`, as `w-verify` packs it.
        let domain = vec![
            buf(3, DomainParamType::PtrMutBuf),
            int(0, DomainParamType::U32),
            buf(2, DomainParamType::PtrConstBuf),
            int(1, DomainParamType::I32),
        ];
        let hex = format!(
            "{}{}01{}deadbe00",
            wide(0x2a),
            wide(-7),
            hex_encode(&3u32.to_le_bytes())
        );
        assert_eq!(
            decode_fail_args(&domain, &hex).as_deref(),
            Some("arg0=0x2a arg1=-7 arg2=buf(3):deadbe arg3=null")
        );
    }

    #[test]
    fn falls_back_to_width_packed_layout() {
        let domain = vec![
            int(0, DomainParamType::U8),
            int(1, DomainParamType::I16),
            int(2, DomainParamType::U32),
        ];
        // u8 0xff, i16 -2, u32 0x01020304
        let hex = "fffeff04030201";
        assert_eq!(
            decode_fail_args(&domain, hex).as_deref(),
            Some("arg0=0xff arg1=-2 arg2=0x1020304")
        );
        // The trust-store fixture value `deadbeef` is one packed u32.
        assert_eq!(
            decode_fail_args(&[int(0, DomainParamType::U32)], "deadbeef").as_deref(),
            Some("arg0=0xefbeadde")
        );
    }

    #[test]
    fn long_buffers_are_previewed_and_mismatches_are_omitted() {
        let domain = vec![buf(0, DomainParamType::PtrConstBuf)];
        let data = vec![0xabu8; 40];
        let hex = format!(
            "01{}{}",
            hex_encode(&40u32.to_le_bytes()),
            hex_encode(&data)
        );
        let args = decode_fail_args(&domain, &hex).unwrap();
        assert_eq!(args, format!("arg0=buf(40):{}..", "ab".repeat(32)));

        let u32_only = [int(0, DomainParamType::U32)];
        // Wrong length for either layout, trailing bytes, bad hex, empty domain.
        assert_eq!(decode_fail_args(&u32_only, "dead"), None);
        assert_eq!(decode_fail_args(&u32_only, &format!("{}00", wide(1))), None);
        assert_eq!(decode_fail_args(&u32_only, "zz"), None);
        assert_eq!(decode_fail_args(&[], "00"), None);
        // A wide value outside the parameter type is not mistaken for it.
        assert_eq!(
            decode_fail_args(&u32_only, &wide(0x1_0000_0000)),
            None,
            "u32 cannot hold 2^32"
        );
        // Truncated buffer.
        assert_eq!(
            decode_fail_args(&domain, &format!("01{}ab", hex_encode(&4u32.to_le_bytes()))),
            None
        );
    }

    #[test]
    fn integer_formatting_respects_width_and_sign() {
        assert_eq!(format_int_arg(u64::MAX, 8, true).as_deref(), Some("-1"));
        assert_eq!(
            format_int_arg(u64::MAX, 8, false).as_deref(),
            Some("0xffffffffffffffff")
        );
        assert_eq!(format_int_arg(0x80, 1, true).as_deref(), Some("-128"));
        assert_eq!(
            format_int_arg((-128i64) as u64, 1, true).as_deref(),
            Some("-128")
        );
        assert_eq!(format_int_arg(0x1ff, 1, false), None);
        assert_eq!(format_int_arg(0x1_0000_0005, 4, true), None);
    }

    #[test]
    fn verdict_line_includes_cases_when_nonzero() {
        let mut row = CheckRow {
            att_id: "1".to_string(),
            claim_id: "1".to_string(),
            verdict: "pass".to_string(),
            payload: None,
            signature: None,
            isolation_tier: Some("process-jailed-degraded".to_string()),
            fn_hash_alg: None,
            fn_content_hash: None,
            assumptions_count: None,
            fail_input_hex: None,
            fail_observable: None,
            fail_pc: None,
            reason: None,
            coverage_hit: Some(1),
            coverage_total: Some(1),
            checked_items: Some(1024),
        };
        assert_eq!(
            verdict_line(&row),
            "att@1 verdict=pass coverage=1/1 cases=1024 tier=process-jailed-degraded"
        );
        row.verdict = "fail".to_string();
        assert_eq!(
            verdict_line(&row),
            "att@1 verdict=fail coverage=1/1 tier=process-jailed-degraded"
        );
        row.verdict = "pass".to_string();
        row.checked_items = Some(0);
        assert_eq!(
            verdict_line(&row),
            "att@1 verdict=pass coverage=1/1 tier=process-jailed-degraded"
        );
        row.checked_items = None;
        assert_eq!(
            verdict_line(&row),
            "att@1 verdict=pass coverage=1/1 tier=process-jailed-degraded"
        );
    }

    #[test]
    fn fail_scope_separates_first_input_from_edge_case_divergence() {
        let first = "# fail_scope: diverged on first input (likely logic/constant/ABI mismatch)";
        assert_eq!(fail_scope_line(Some(0)).as_deref(), Some(first));
        assert_eq!(fail_scope_line(Some(1)).as_deref(), Some(first));
        assert_eq!(
            fail_scope_line(Some(2)).as_deref(),
            Some(
                "# fail_scope: passed 1 cases before diverging (likely edge-case/sign/boundary bug)"
            )
        );
        assert_eq!(
            fail_scope_line(Some(538)).as_deref(),
            Some(
                "# fail_scope: passed 537 cases before diverging (likely edge-case/sign/boundary bug)"
            )
        );
        assert_eq!(fail_scope_line(None), None);

        // The verdict line on `fail` stays free of `cases=`; the scope is its own line.
        let row = CheckRow {
            att_id: "8".to_string(),
            claim_id: "3".to_string(),
            verdict: "fail".to_string(),
            payload: None,
            signature: None,
            isolation_tier: None,
            fn_hash_alg: None,
            fn_content_hash: None,
            assumptions_count: None,
            fail_input_hex: Some("0000008000000000".to_string()),
            fail_observable: Some("return_value".to_string()),
            fail_pc: Some(0x1000),
            reason: None,
            coverage_hit: None,
            coverage_total: None,
            checked_items: Some(538),
        };
        assert_eq!(verdict_line(&row), "att@8 verdict=fail");
    }
}
