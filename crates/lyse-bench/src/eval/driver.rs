//! LLM driver invocations (`Claude`, `Codex`, `Replay`, `Print`), balanced
//! Latin-square arm ordering, MCP catalog calibration, and hard process-group
//! wall-clock enforcement.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::anon::gzip_decompress;
use super::arms::{Arm, ArmManifest, ToolMode};
use super::json::{JsonValue, escape_json_str, parse_json};
use super::stack::{kill_process_group, run_capture_pg};
use super::stats::SplitMix64;
use super::usage::{
    ParsedTranscript, Usage, is_codex_stream, is_refusal, parse_claude_stream, parse_codex_stream,
};
use crate::util::{Captured, Result, err, run_capture};

/// Execution driver for evaluation attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Driver {
    Claude,
    Codex,
    Replay,
    Print,
}

impl Driver {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "claude" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "replay" => Ok(Self::Replay),
            "print" => Ok(Self::Print),
            other => Err(err(format!(
                "unknown driver {other:?} (expected claude, codex, replay, or print)"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Replay => "replay",
            Self::Print => "print",
        }
    }
}

/// Runtime task protocol (`--protocol v1|v2`).
///
/// `v1` is the frozen protocol of `tests/eval/holdout.lock`: the arm's prompt runs as is,
/// and an attempt that exhausts its turns without an answer scores no answer. `v2` appends
/// a budget disclosure to the runtime prompt ([`budget_disclosure`]) and, when an attempt
/// ends at its turn cap with no final answer, runs one zero-tool synthesis turn over the
/// agent's own notes ([`run_forced_final_answer`]). Neither version edits the prompt files
/// under `scripts/eval-arms/prompts/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Protocol {
    #[default]
    V1,
    V2,
}

impl Protocol {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "v1" => Ok(Self::V1),
            "v2" => Ok(Self::V2),
            other => Err(err(format!(
                "unknown protocol {other:?} (expected v1 or v2)"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
        }
    }
}

/// The Protocol v2 budget line appended to the runtime task prompt.
pub fn budget_disclosure(budget: &Budget) -> String {
    format!(
        "Budget: max_turns={}, wall_ms={}, max_tokens={}. Submit your final answer JSON before exhausting turns.",
        budget.max_turns, budget.wall_ms, budget.max_tokens
    )
}

/// The runtime prompt of `protocol`: `prompt` itself under v1, `prompt` plus the
/// [`budget_disclosure`] line under v2.
pub fn protocol_prompt(protocol: Protocol, prompt: &str, budget: &Budget) -> String {
    match protocol {
        Protocol::V1 => prompt.to_string(),
        Protocol::V2 => format!("{}\n\n{}", prompt.trim_end(), budget_disclosure(budget)),
    }
}

/// The Claude CLI executable: `$LYSE_CLAUDE_BIN`, else `claude`. A wrapper that serves a
/// local model behind the same CLI (stream-json output) works without code changes.
pub fn claude_bin() -> String {
    env_override(env::var("LYSE_CLAUDE_BIN").ok(), "claude")
}

/// The `--setting-sources` value of every Claude invocation:
/// `$LYSE_CLAUDE_SETTING_SOURCES`, else `project`.
pub fn claude_setting_sources() -> String {
    env_override(env::var("LYSE_CLAUDE_SETTING_SOURCES").ok(), "project")
}

/// The `--effort` value of every Claude invocation: `$LYSE_CLAUDE_EFFORT` (for example
/// `low`, `medium`, `high`, `max`), else `None` and no `--effort` flag, so the CLI
/// default applies.
pub fn claude_effort() -> Option<String> {
    env_value(env::var("LYSE_CLAUDE_EFFORT").ok())
}

/// An environment override: `value` when set and not blank, else `default`.
fn env_override(value: Option<String>, default: &str) -> String {
    env_value(value).unwrap_or_else(|| default.to_string())
}

/// `value` trimmed, or `None` when unset or blank.
fn env_value(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Identical budget enforced across every arm in a run.
#[derive(Debug, Clone)]
pub struct Budget {
    pub model: Option<String>,
    pub max_turns: u32,
    pub max_tokens: u64,
    pub wall_ms: u64,
    pub setup_ms_max: u64,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            model: None,
            max_turns: 40,
            max_tokens: 500_000,
            wall_ms: 300_000,
            setup_ms_max: 120_000,
        }
    }
}

/// Closed attempt outcome vocabulary. Every non-`Solved` outcome sets `solved = false`
/// and charges full or budget-cap tokens (never zero-cost failures).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Solved,
    Wrong,
    NoAnswer,
    Refused,
    Timeout,
    TokenBudgetExceeded,
    TurnBudgetExceeded,
    DriverCrash,
    BackendCrash,
    SetupFailed,
    MalformedAnswer,
    /// The oracle itself failed (ground truth that does not compile, a missing, crashing,
    /// or non-JSON `command` oracle, an unparsable `expected`): the attempt has no verdict.
    /// Never counted as a wrong answer.
    OracleError,
}

impl Outcome {
    /// Every outcome in `summary.json` histogram order.
    pub const ALL: [Self; 12] = [
        Self::Solved,
        Self::Wrong,
        Self::MalformedAnswer,
        Self::TurnBudgetExceeded,
        Self::Timeout,
        Self::TokenBudgetExceeded,
        Self::Refused,
        Self::SetupFailed,
        Self::DriverCrash,
        Self::BackendCrash,
        Self::OracleError,
        Self::NoAnswer,
    ];

    /// Key of this outcome in the per-arm `outcomes` histogram of `summary.json` and
    /// `scorecard.md`.
    pub const fn histogram_key(self) -> &'static str {
        match self {
            Self::Solved => "passed",
            Self::Wrong => "wrong_answer",
            Self::MalformedAnswer => "malformed_answer",
            Self::TurnBudgetExceeded => "turn_budget_exceeded",
            Self::Timeout => "wall_timeout",
            Self::TokenBudgetExceeded => "token_budget_exceeded",
            Self::Refused => "refused",
            Self::SetupFailed => "setup_failed",
            Self::DriverCrash => "driver_crash",
            Self::BackendCrash => "backend_crash",
            Self::OracleError => "oracle_error",
            Self::NoAnswer => "no_answer",
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Solved => "solved",
            Self::Wrong => "wrong",
            Self::NoAnswer => "no_answer",
            Self::Refused => "refused",
            Self::Timeout => "timeout",
            Self::TokenBudgetExceeded => "token_budget_exceeded",
            Self::TurnBudgetExceeded => "turn_budget_exceeded",
            Self::DriverCrash => "driver_crash",
            Self::BackendCrash => "backend_crash",
            Self::SetupFailed => "setup_failed",
            Self::MalformedAnswer => "malformed_answer",
            Self::OracleError => "oracle_error",
        }
    }
}

/// Calibration measurement recorded in `calibration.json` once per `(arm, driver, model)`.
#[derive(Debug, Clone, Default)]
pub struct CalibrationRecord {
    pub arm: String,
    pub driver: String,
    pub model: String,
    pub tool_mode: String,
    pub control_input_tokens: u64,
    pub arm_input_tokens: u64,
    pub catalog_tokens: u64,
    pub mcp_tool_count: Option<u32>,
    pub mcp_tools_list_bytes: Option<u64>,
    pub mcp_lazy_startup: bool,
    pub note: String,
}

impl CalibrationRecord {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("arm", JsonValue::from(self.arm.as_str())),
            ("driver", JsonValue::from(self.driver.as_str())),
            ("model", JsonValue::from(self.model.as_str())),
            ("tool_mode", JsonValue::from(self.tool_mode.as_str())),
            (
                "control_input_tokens",
                JsonValue::from(self.control_input_tokens),
            ),
            ("arm_input_tokens", JsonValue::from(self.arm_input_tokens)),
            ("catalog_tokens", JsonValue::from(self.catalog_tokens)),
            (
                "mcp_tool_count",
                JsonValue::opt_u64(self.mcp_tool_count.map(u64::from)),
            ),
            (
                "mcp_tools_list_bytes",
                JsonValue::opt_u64(self.mcp_tools_list_bytes),
            ),
            ("mcp_lazy_startup", JsonValue::from(self.mcp_lazy_startup)),
            ("note", JsonValue::from(self.note.as_str())),
        ])
    }
}

/// Raw result of executing one driver run.
#[derive(Debug, Clone)]
pub struct DriverRun {
    pub raw_stream: String,
    pub stderr: String,
    pub parsed: ParsedTranscript,
    pub task_ms: u64,
    pub timed_out: bool,
    pub exit_code: i32,
    /// Protocol v2 ran one zero-tool final-answer turn after the attempt hit its turn cap
    /// ([`run_forced_final_answer`]); `parsed` and `task_ms` cover both runs.
    pub forced_final: bool,
}

/// Balanced Latin-square arm ordering per `(task_index, seed)`.
///
/// Shuffles arm indices deterministically from `rng_seed`, then rotates by
/// `(task_index + seed as usize) % num_arms` so every arm appears equally in
/// every position across `(task, seed)` pairs.
pub fn latin_square_arm_order(
    num_arms: usize,
    task_index: usize,
    seed: u32,
    rng_seed: u64,
) -> Vec<usize> {
    if num_arms == 0 {
        return Vec::new();
    }
    let mut base: Vec<usize> = (0..num_arms).collect();
    let mut rng = SplitMix64::new(rng_seed ^ ((seed as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)));
    rng.shuffle(&mut base);
    let shift = (task_index + seed as usize) % num_arms;
    base.rotate_left(shift);
    base
}

/// Query installed driver version string (stored in `receipt.json` and `AttemptRecord`).
pub fn detect_driver_version(driver: Driver) -> String {
    match driver {
        Driver::Claude => {
            query_version(&claude_bin(), &["--version"]).unwrap_or_else(|| "claude-unknown".into())
        }
        Driver::Codex => {
            query_version("codex", &["--version"]).unwrap_or_else(|| "codex-unknown".into())
        }
        Driver::Replay => "replay-v1".into(),
        Driver::Print => "print-v1".into(),
    }
}

fn query_version(bin: &str, args: &[&str]) -> Option<String> {
    let cap = run_capture(Command::new(bin).args(args), None, Duration::from_secs(10)).ok()?;
    let out = String::from_utf8_lossy(&cap.stdout).trim().to_string();
    if !out.is_empty() {
        return Some(out.lines().next().unwrap_or(&out).trim().to_string());
    }
    let err_out = String::from_utf8_lossy(&cap.stderr).trim().to_string();
    (!err_out.is_empty()).then(|| {
        err_out
            .lines()
            .next()
            .unwrap_or(&err_out)
            .trim()
            .to_string()
    })
}

/// Build the `PATH` value with `path_prepend` directories ahead of the inherited `PATH`.
fn build_path_env(prepend: &[String]) -> String {
    let existing = env::var("PATH").unwrap_or_default();
    if prepend.is_empty() {
        return existing;
    }
    if existing.is_empty() {
        prepend.join(":")
    } else {
        format!("{}:{existing}", prepend.join(":"))
    }
}

/// Build the exact Claude CLI command (verified on Claude 2.1.336 by Track 1D).
///
/// The executable is [`claude_bin`], `--setting-sources` is [`claude_setting_sources`],
/// and `--effort` is [`claude_effort`] when set.
/// Notice the mandatory `--` separator before `<prompt>` because `--mcp-config` is variadic!
pub fn build_claude_command(
    manifest: &ArmManifest,
    budget: &Budget,
    run_dir: &Path,
    prompt_override: Option<&str>,
    max_turns_override: Option<u32>,
    zero_tool_control: bool,
) -> Command {
    claude_command_with_effort(
        manifest,
        budget,
        run_dir,
        prompt_override,
        max_turns_override,
        zero_tool_control,
        claude_effort().as_deref(),
    )
}

/// [`build_claude_command`] with the `--effort` value passed in rather than read from
/// the environment.
fn claude_command_with_effort(
    manifest: &ArmManifest,
    budget: &Budget,
    run_dir: &Path,
    prompt_override: Option<&str>,
    max_turns_override: Option<u32>,
    zero_tool_control: bool,
    effort: Option<&str>,
) -> Command {
    let mut cmd = Command::new(claude_bin());
    cmd.args([
        "-p",
        "--output-format",
        "stream-json",
        "--verbose",
        "--no-session-persistence",
        "--setting-sources",
    ])
    .arg(claude_setting_sources())
    .args(["--strict-mcp-config", "--permission-mode", "default"]);

    if zero_tool_control {
        cmd.args(["--tools", ""]);
    } else {
        match manifest.tool_mode {
            ToolMode::Cli => {
                cmd.args(["--tools", "Bash"]);
                if !manifest.allowed_tools.is_empty() {
                    cmd.arg("--allowedTools")
                        .arg(manifest.allowed_tools.join(","));
                }
            }
            ToolMode::Mcp => {
                cmd.args(["--tools", ""]);
                if let Some(mcp_cfg) = &manifest.mcp_config {
                    cmd.arg("--mcp-config").arg(mcp_cfg);
                }
                if !manifest.allowed_tools.is_empty() {
                    cmd.arg("--allowedTools")
                        .arg(manifest.allowed_tools.join(","));
                }
            }
        }
    }

    let turns = max_turns_override.unwrap_or(budget.max_turns);
    cmd.arg("--max-turns").arg(turns.to_string());
    if let Some(model) = &budget.model {
        cmd.arg("--model").arg(model);
    }
    if let Some(effort) = effort {
        cmd.arg("--effort").arg(effort);
    }
    let prompt = prompt_override.unwrap_or(&manifest.prompt);
    cmd.arg("--").arg(prompt);

    cmd.current_dir(run_dir);
    cmd.env("PATH", build_path_env(&manifest.path_prepend));
    for (k, v) in &manifest.env {
        cmd.env(k, v);
    }
    cmd
}

/// Capability whose lease routes every Claude invocation through the latch reverse
/// proxy: `$LYSE_LATCH_CAP` (for example `sparks.dsgb10`), else `None`, and Claude runs
/// exactly as configured.
pub fn latch_cap() -> Option<String> {
    env_value(env::var("LYSE_LATCH_CAP").ok())
}

/// Lifetime asked of every lease (`latch request --ttl`); latch caps it at the
/// capability's default.
const LATCH_LEASE_TTL_SECS: u64 = 10_800;

/// Proxy variables removed from a Claude invocation that talks to a loopback reverse
/// proxy, so an inherited proxy never intercepts `127.0.0.1`.
const PROXY_ENV_VARS: [&str; 6] = [
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// The process-wide lease of [`latch_cap`]: the proxy base URL and the current lease
/// token. One lock serializes `latch request`, so concurrent attempts share one lease and
/// a revoked lease is replaced once. The token is never logged or serialized.
struct LatchLease {
    base_url: Option<String>,
    token: Option<String>,
}

static LATCH_LEASE: Mutex<LatchLease> = Mutex::new(LatchLease {
    base_url: None,
    token: None,
});

/// The base URL and a lease token for `cap`. `stale` is the token a rejected call used:
/// when it is still the held one, it is dropped and a fresh lease is requested; when
/// another attempt already replaced it, the replacement is returned.
fn latch_lease(cap: &str, stale: Option<&str>) -> Result<(String, String)> {
    let mut held = LATCH_LEASE.lock().unwrap_or_else(PoisonError::into_inner);
    if held.base_url.is_none() {
        held.base_url = Some(latch_base_url(cap)?);
    }
    if stale.is_some() && held.token.as_deref() == stale {
        held.token = None;
    }
    if held.token.is_none() {
        held.token = Some(request_latch_lease(cap)?);
    }
    match (&held.base_url, &held.token) {
        (Some(base), Some(token)) => Ok((base.clone(), token.clone())),
        _ => Err(err("latch lease state is incomplete")),
    }
}

/// With [`latch_cap`] set, resolve the reverse proxy and obtain the first lease now, so a
/// missing proxy or a refused lease fails the run before calibration or any checkpoint
/// is written; later calls share this lease. Without it, a no-op.
pub(super) fn ensure_latch_lease() -> Result<()> {
    match latch_cap() {
        Some(cap) => latch_lease(&cap, None).map(|_| ()),
        None => Ok(()),
    }
}

/// `$ANTHROPIC_BASE_URL` when set, else the reverse proxy path of `cap` from
/// `latch status --json`.
fn latch_base_url(cap: &str) -> Result<String> {
    if let Some(url) = env_value(env::var("ANTHROPIC_BASE_URL").ok()) {
        return Ok(url);
    }
    let out = run_capture(
        Command::new("latch").args(["status", "--json"]),
        None,
        Duration::from_secs(30),
    )
    .map_err(|e| {
        err(format!(
            "LYSE_LATCH_CAP={cap}: cannot run `latch status`: {e}"
        ))
    })?;
    latch_reverse_proxy_url(&String::from_utf8_lossy(&out.stdout), cap)
}

/// `http://<reverse_proxy_addr>/<cap with dots as dashes>` from `latch status --json`.
pub fn latch_reverse_proxy_url(status_json: &str, cap: &str) -> Result<String> {
    let v = parse_json(status_json.trim())
        .map_err(|e| err(format!("`latch status --json` is not JSON: {e}")))?;
    if let Some(code) = v.get("code").and_then(JsonValue::as_str)
        && code != "ok"
    {
        return Err(latch_error("status", &v, code));
    }
    let addr = v
        .get_path(&["payload", "reverse_proxy_addr"])
        .and_then(JsonValue::as_str)
        .filter(|a| !a.trim().is_empty())
        .ok_or_else(|| err("`latch status --json` reports no reverse_proxy_addr"))?;
    Ok(format!("http://{}/{}", addr.trim(), cap.replace('.', "-")))
}

/// Run `latch request <cap> --json` and return the granted lease token. Fails on every
/// other answer (`denied`, `broker_down`, `needs_approval`, ...) with latch's own code
/// and message; the output is never echoed, so a token cannot leak into an error.
fn request_latch_lease(cap: &str) -> Result<String> {
    let ttl = LATCH_LEASE_TTL_SECS.to_string();
    let out = run_capture(
        Command::new("latch").args([
            "request",
            cap,
            "--ttl",
            &ttl,
            "--why",
            "lyse-bench eval",
            "--json",
        ]),
        None,
        Duration::from_secs(60),
    )
    .map_err(|e| {
        err(format!(
            "LYSE_LATCH_CAP={cap}: cannot run `latch request`: {e}"
        ))
    })?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    if stdout.trim().is_empty() {
        let stderr = out.stderr_lossy();
        let line = stderr.lines().map(str::trim).find(|l| !l.is_empty());
        return Err(err(format!(
            "LYSE_LATCH_CAP={cap}: `latch request` printed no lease ({})",
            line.unwrap_or("no output")
        )));
    }
    parse_latch_lease(&stdout).map_err(|e| err(format!("LYSE_LATCH_CAP={cap}: {e}")))
}

/// The `payload.lease_token` of a `lease_granted` answer of `latch request --json`.
pub fn parse_latch_lease(json: &str) -> Result<String> {
    let v = parse_json(json.trim()).map_err(|e| err(format!("latch answer is not JSON: {e}")))?;
    let code = v.get("code").and_then(JsonValue::as_str).unwrap_or("");
    if code != "ok" {
        return Err(latch_error("request", &v, code));
    }
    let kind = v
        .get_path(&["payload", "kind"])
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    if kind != "lease_granted" {
        return Err(err(format!(
            "latch request answered {kind:?}, not lease_granted"
        )));
    }
    v.get_path(&["payload", "lease_token"])
        .and_then(JsonValue::as_str)
        .filter(|t| !t.trim().is_empty())
        .map(|t| t.trim().to_string())
        .ok_or_else(|| err("latch lease_granted answer has no lease_token"))
}

/// A failed latch answer as an error: its code, message and, for `needs_approval`, the
/// request to wait on.
fn latch_error(what: &str, v: &JsonValue, code: &str) -> crate::util::BenchError {
    let message = v.get("message").and_then(JsonValue::as_str).unwrap_or("");
    let request_id = v
        .get("request_id")
        .or_else(|| v.get_path(&["payload", "request_id"]))
        .and_then(JsonValue::as_str);
    let mut text = format!(
        "latch {what} failed: {}",
        if code.is_empty() { "no code" } else { code }
    );
    if !message.is_empty() {
        text.push_str(": ");
        text.push_str(message);
    }
    if let Some(id) = request_id {
        text.push_str(&format!(
            " (approve with `latch wait {id}`, then rerun with --resume)"
        ));
    }
    err(text)
}

/// True when `text` reports that the latch proxy refused a lease that is revoked or
/// expired (`lease_revoked`, `lease_expired`, `latch: expired`). Other refusals such as
/// `path_denied` or `denied` are not stale leases, and a fresh lease would not help.
pub fn is_latch_lease_revoked_error(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    t.contains("lease_revoked") || t.contains("lease_expired") || t.contains("latch: expired")
}

/// True when a finished Claude invocation failed because the proxy refused its lease.
fn claude_lease_rejected(cap: &Captured) -> bool {
    if cap.timed_out {
        return false;
    }
    let parsed = parse_claude_stream(&String::from_utf8_lossy(&cap.stdout));
    let failed = parsed.driver_failed || parsed.is_error || cap.code() != 0;
    failed
        && (is_latch_lease_revoked_error(&cap.stderr_lossy())
            || parsed
                .failure_reason
                .as_deref()
                .is_some_and(is_latch_lease_revoked_error)
            || is_latch_lease_revoked_error(&parsed.final_text))
}

/// Point `cmd` at the latch reverse proxy with `token` in `X-Latch-Lease`. Toward a
/// loopback proxy, inherited proxy variables are removed.
fn apply_latch_env(cmd: &mut Command, base_url: &str, token: &str) {
    cmd.env("ANTHROPIC_BASE_URL", base_url)
        .env("ANTHROPIC_AUTH_TOKEN", "latch-proxied")
        .env(
            "ANTHROPIC_CUSTOM_HEADERS",
            format!("X-Latch-Lease: {token}"),
        )
        .env_remove("ANTHROPIC_API_KEY");
    if is_loopback_url(base_url) {
        for var in PROXY_ENV_VARS {
            cmd.env_remove(var);
        }
    }
}

/// True when the host of `url` is a loopback address (`127.x.x.x`, `localhost`, `::1`).
fn is_loopback_url(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(v6) = host_port.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Run one Claude CLI invocation built by `build` under a hard process-group timeout;
/// returns the capture and its wall time in ms. With [`latch_cap`] set, the invocation
/// goes through the latch reverse proxy, and one that fails on a revoked or expired lease
/// is run once more with a fresh lease. Without it, this is exactly `run_capture_pg`.
fn capture_claude(
    build: impl Fn() -> Command,
    timeout: Duration,
    on_spawn: Option<&(dyn Fn(u32) + Sync)>,
) -> Result<(Captured, u64)> {
    let run = |cmd: &mut Command| -> Result<(Captured, u64)> {
        let t0 = Instant::now();
        let cap = run_capture_pg(cmd, None, timeout, on_spawn)?;
        Ok((cap, t0.elapsed().as_millis() as u64))
    };
    let Some(latch) = latch_cap() else {
        return run(&mut build());
    };
    let (base_url, token) = latch_lease(&latch, None)?;
    let mut cmd = build();
    apply_latch_env(&mut cmd, &base_url, &token);
    let first = run(&mut cmd)?;
    if !claude_lease_rejected(&first.0) {
        return Ok(first);
    }
    eprintln!(
        "eval: the latch lease of {latch} was revoked or expired; retrying once with a fresh lease"
    );
    let (base_url, fresh) = latch_lease(&latch, Some(&token))?;
    let mut cmd = build();
    apply_latch_env(&mut cmd, &base_url, &fresh);
    run(&mut cmd)
}

/// Build the exact Codex CLI command (verified on Codex 0.172.0 by Track 1D).
/// Prompt is sent via stdin (`-`).
pub fn build_codex_command(
    manifest: &ArmManifest,
    budget: &Budget,
    run_dir: &Path,
    zero_tool_control: bool,
) -> Result<Command> {
    let mut cmd = Command::new("codex");
    cmd.args([
        "exec",
        "--json",
        "--skip-git-repo-check",
        "--ephemeral",
        "--ignore-user-config",
        "-s",
        "read-only",
        "-C",
    ])
    .arg(run_dir);

    if let Some(model) = &budget.model {
        cmd.arg("-m").arg(model);
    }

    if !zero_tool_control
        && manifest.tool_mode == ToolMode::Mcp
        && let Some(cfg_ref) = &manifest.mcp_config
    {
        for flag in codex_mcp_config_flags(cfg_ref)? {
            cmd.arg("-c").arg(flag);
        }
    }

    cmd.arg("-");
    cmd.current_dir(run_dir);
    cmd.env("PATH", build_path_env(&manifest.path_prepend));
    for (k, v) in &manifest.env {
        cmd.env(k, v);
    }
    Ok(cmd)
}

/// Convert a Claude-style `mcp_config` file path or inline JSON string
/// (`{"mcpServers": {"<name>": {"command": "...", "args": [...], "env": {...}}}}`)
/// into Codex `-c mcp_servers.<name>.*` override strings.
///
/// `codex exec` runs with approval policy `never`, under which Codex 0.172.0 rejects every
/// MCP tool call whose server is in the default `auto` approval mode ("MCP tool call requires
/// approval, but approval policy is never"). The arm's own servers are the tools under test,
/// so each one is set to `default_tools_approval_mode="approve"` (valid values: `auto`,
/// `prompt`, `writes`, `approve`); the shell sandbox stays `read-only`.
pub fn codex_mcp_config_flags(cfg_path_or_json: &str) -> Result<Vec<String>> {
    let raw = if cfg_path_or_json.trim_start().starts_with('{') {
        cfg_path_or_json.to_string()
    } else {
        fs::read_to_string(cfg_path_or_json)
            .map_err(|e| err(format!("cannot read mcp_config {cfg_path_or_json:?}: {e}")))?
    };
    let doc = parse_json(&raw).map_err(|e| err(format!("invalid mcp_config JSON: {e}")))?;
    let Some(servers) = doc.get("mcpServers").and_then(JsonValue::as_object) else {
        return Ok(Vec::new());
    };
    let mut flags = Vec::new();
    for (name, spec) in servers {
        if let Some(command) = spec.get("command").and_then(JsonValue::as_str) {
            flags.push(format!(
                "mcp_servers.{name}.command={}",
                escape_json_str(command)
            ));
        }
        if let Some(args) = spec.get("args").and_then(JsonValue::as_array) {
            let rendered: Vec<String> = args
                .iter()
                .filter_map(JsonValue::as_str)
                .map(escape_json_str)
                .collect();
            flags.push(format!("mcp_servers.{name}.args=[{}]", rendered.join(",")));
        }
        if let Some(env_map) = spec.get("env").and_then(JsonValue::as_object)
            && !env_map.is_empty()
        {
            let pairs: Vec<String> = env_map
                .iter()
                .filter_map(|(k, v)| {
                    v.as_str()
                        .map(|vs| format!("{}={}", escape_json_str(k), escape_json_str(vs)))
                })
                .collect();
            flags.push(format!("mcp_servers.{name}.env={{{}}}", pairs.join(",")));
        }
        flags.push(format!(
            "mcp_servers.{name}.default_tools_approval_mode=\"approve\""
        ));
    }
    Ok(flags)
}

/// Probe an MCP stdio server directly with `initialize` + `notifications/initialized` + `tools/list`
/// to measure exact wire `tools/list` JSON bytes and exposed tool count.
pub fn probe_mcp_tools_list(cfg_path_or_json: &str) -> Option<(u32, u64)> {
    let raw = if cfg_path_or_json.trim_start().starts_with('{') {
        cfg_path_or_json.to_string()
    } else {
        fs::read_to_string(cfg_path_or_json).ok()?
    };
    let doc = parse_json(&raw).ok()?;
    let servers = doc.get("mcpServers").and_then(JsonValue::as_object)?;
    let mut total_tools = 0u32;
    let mut total_bytes = 0u64;
    let mut probed_any = false;

    for spec in servers.values() {
        let Some(command) = spec.get("command").and_then(JsonValue::as_str) else {
            continue;
        };
        let args: Vec<&str> = spec
            .get("args")
            .and_then(JsonValue::as_array)
            .map(|a| a.iter().filter_map(JsonValue::as_str).collect())
            .unwrap_or_default();
        let mut cmd = Command::new(command);
        cmd.args(&args)
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(env_map) = spec.get("env").and_then(JsonValue::as_object) {
            for (k, v) in env_map {
                if let Some(vs) = v.as_str() {
                    cmd.env(k, vs);
                }
            }
        }
        let Ok(mut child) = cmd.spawn() else {
            continue;
        };
        let pgid = child.id();
        let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            kill_process_group(pgid);
            let _ = child.wait();
            continue;
        };
        let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"lyse-bench","version":"0.1.0"}}}"#;
        let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let list_req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
        let _ = writeln!(stdin, "{init_req}");
        let _ = writeln!(stdin, "{notif}");
        let _ = writeln!(stdin, "{list_req}");
        let _ = stdin.flush();
        drop(stdin);

        let reader = BufReader::new(stdout);
        let deadline = Instant::now() + Duration::from_secs(10);
        for line in reader.lines().map_while(std::result::Result::ok) {
            if Instant::now() >= deadline {
                break;
            }
            let trimmed = line.trim();
            if !trimmed.starts_with('{') {
                continue;
            }
            if let Ok(msg) = parse_json(trimmed)
                && msg.get("id").and_then(JsonValue::as_u64) == Some(2)
                && let Some(tools) = msg
                    .get_path(&["result", "tools"])
                    .and_then(JsonValue::as_array)
            {
                total_tools = total_tools.saturating_add(tools.len() as u32);
                total_bytes = total_bytes.saturating_add(trimmed.len() as u64);
                probed_any = true;
                break;
            }
        }
        kill_process_group(pgid);
        let _ = child.kill();
        let _ = child.wait();
    }
    probed_any.then_some((total_tools, total_bytes))
}

/// Measure 0-tool control Turn-1 input tokens once per `(driver, model)` using
/// a 1-turn `"Reply with OK."` probe.
pub fn calibrate_zero_tool_control(driver: Driver, budget: &Budget, run_dir: &Path) -> Result<u64> {
    let probe = "Reply with OK.";
    let empty_manifest = ArmManifest::synthetic(&Arm::PlainCli, probe.into());
    match driver {
        Driver::Claude => {
            let (cap, _) = capture_claude(
                || {
                    build_claude_command(
                        &empty_manifest,
                        budget,
                        run_dir,
                        Some(probe),
                        Some(1),
                        true,
                    )
                },
                Duration::from_secs(90),
                None,
            )?;
            let parsed = parse_claude_stream(&String::from_utf8_lossy(&cap.stdout));
            Ok(parsed
                .first_turn_input_total
                .unwrap_or_else(|| parsed.usage.total_input()))
        }
        Driver::Codex => {
            let mut cmd = build_codex_command(&empty_manifest, budget, run_dir, true)?;
            let cap = run_capture_pg(
                &mut cmd,
                Some(probe.as_bytes()),
                Duration::from_secs(90),
                None,
            )?;
            let parsed = parse_codex_stream(&String::from_utf8_lossy(&cap.stdout));
            Ok(parsed
                .first_turn_input_total
                .unwrap_or_else(|| parsed.usage.total_input()))
        }
        Driver::Replay | Driver::Print => Ok(0),
    }
}

/// Calibrate exact catalog tokens for one arm against `control_input_tokens`,
/// plus direct MCP `tools/list` wire bytes when `manifest.tool_mode == ToolMode::Mcp`.
pub fn calibrate_arm(
    driver: Driver,
    manifest: &ArmManifest,
    budget: &Budget,
    run_dir: &Path,
    control_input_tokens: u64,
) -> Result<CalibrationRecord> {
    let probe = "Reply with OK.";
    let model = budget.model.clone().unwrap_or_else(|| "default".into());
    let (mcp_tool_count, mcp_tools_list_bytes) = if manifest.tool_mode == ToolMode::Mcp {
        manifest
            .mcp_config
            .as_deref()
            .and_then(probe_mcp_tools_list)
            .map(|(c, b)| (Some(c), Some(b)))
            .unwrap_or((None, None))
    } else {
        (None, None)
    };

    match driver {
        Driver::Claude => {
            let (cap, _) = capture_claude(
                || build_claude_command(manifest, budget, run_dir, Some(probe), Some(1), false),
                Duration::from_secs(120),
                None,
            )?;
            let parsed = parse_claude_stream(&String::from_utf8_lossy(&cap.stdout));
            let arm_input = parsed
                .first_turn_input_total
                .unwrap_or_else(|| parsed.usage.total_input());
            let delta = arm_input.saturating_sub(control_input_tokens);
            Ok(CalibrationRecord {
                arm: manifest.arm.clone(),
                driver: driver.as_str().into(),
                model: parsed.model_reported.unwrap_or(model),
                tool_mode: manifest.tool_mode.as_str().into(),
                control_input_tokens,
                arm_input_tokens: arm_input,
                catalog_tokens: delta,
                mcp_tool_count,
                mcp_tools_list_bytes,
                mcp_lazy_startup: false,
                note: "1-turn calibration probe vs 0-tool control".into(),
            })
        }
        Driver::Codex => {
            let mut cmd = build_codex_command(manifest, budget, run_dir, false)?;
            let cap = run_capture_pg(
                &mut cmd,
                Some(probe.as_bytes()),
                Duration::from_secs(120),
                None,
            )?;
            let parsed = parse_codex_stream(&String::from_utf8_lossy(&cap.stdout));
            let arm_input = parsed
                .first_turn_input_total
                .unwrap_or_else(|| parsed.usage.total_input());
            let delta = arm_input.saturating_sub(control_input_tokens);
            Ok(CalibrationRecord {
                arm: manifest.arm.clone(),
                driver: driver.as_str().into(),
                model,
                tool_mode: manifest.tool_mode.as_str().into(),
                control_input_tokens,
                arm_input_tokens: arm_input,
                catalog_tokens: delta,
                mcp_tool_count,
                mcp_tools_list_bytes,
                mcp_lazy_startup: false,
                note: "codex calibration probe (deferred_tool_world_state may defer schemas until first tool call; wire tools/list bytes recorded separately)".into(),
            })
        }
        Driver::Replay | Driver::Print => Ok(CalibrationRecord {
            arm: manifest.arm.clone(),
            driver: driver.as_str().into(),
            model,
            tool_mode: manifest.tool_mode.as_str().into(),
            control_input_tokens: 0,
            arm_input_tokens: 0,
            catalog_tokens: 0,
            mcp_tool_count,
            mcp_tools_list_bytes,
            mcp_lazy_startup: false,
            note: format!("no LLM calibration for {} driver", driver.as_str()),
        }),
    }
}

/// Execute one driver attempt with hard `budget.wall_ms` process-group kill.
/// `on_spawn` receives the PID of a spawned `claude` / `codex` CLI.
#[allow(clippy::too_many_arguments)]
pub fn run_driver(
    driver: Driver,
    manifest: &ArmManifest,
    budget: &Budget,
    run_dir: &Path,
    task_id: &str,
    seed: u32,
    replay_dir: Option<&Path>,
    on_spawn: Option<&(dyn Fn(u32) + Sync)>,
) -> Result<DriverRun> {
    let wall = Duration::from_millis(budget.wall_ms.max(100));
    match driver {
        Driver::Claude => {
            let (cap, task_ms) = capture_claude(
                || build_claude_command(manifest, budget, run_dir, None, None, false),
                wall,
                on_spawn,
            )?;
            let raw_stream = String::from_utf8_lossy(&cap.stdout).into_owned();
            let parsed = parse_claude_stream(&raw_stream);
            Ok(DriverRun {
                raw_stream,
                stderr: cap.stderr_lossy(),
                parsed,
                task_ms: if cap.timed_out {
                    budget.wall_ms
                } else {
                    task_ms
                },
                timed_out: cap.timed_out,
                exit_code: cap.code(),
                forced_final: false,
            })
        }
        Driver::Codex => {
            let mut cmd = build_codex_command(manifest, budget, run_dir, false)?;
            let t0 = Instant::now();
            let cap = run_capture_pg(&mut cmd, Some(manifest.prompt.as_bytes()), wall, on_spawn)?;
            let task_ms = t0.elapsed().as_millis() as u64;
            let raw_stream = String::from_utf8_lossy(&cap.stdout).into_owned();
            let parsed = parse_codex_stream(&raw_stream);
            Ok(DriverRun {
                raw_stream,
                stderr: cap.stderr_lossy(),
                parsed,
                task_ms: if cap.timed_out {
                    budget.wall_ms
                } else {
                    task_ms
                },
                timed_out: cap.timed_out,
                exit_code: cap.code(),
                forced_final: false,
            })
        }
        Driver::Replay => run_replay(replay_dir, task_id, &manifest.arm, seed),
        Driver::Print => {
            println!(
                "=== [print] task={task_id} arm={} seed={seed} ===",
                manifest.arm
            );
            println!("tool_mode: {}", manifest.tool_mode.as_str());
            if let Some(mcp) = &manifest.mcp_config {
                println!("mcp_config: {mcp}");
            }
            if !manifest.allowed_tools.is_empty() {
                println!("allowed_tools: {}", manifest.allowed_tools.join(", "));
            }
            println!(
                "prompt_template_sha256: {}",
                manifest.prompt_template_sha256
            );
            println!("--- prompt ---\n{}\n--- end prompt ---", manifest.prompt);
            Ok(DriverRun {
                raw_stream: String::new(),
                stderr: String::new(),
                parsed: ParsedTranscript::default(),
                task_ms: 0,
                timed_out: false,
                exit_code: 0,
                forced_final: false,
            })
        }
    }
}

/// Longest tail of the agent's own text handed to the forced final-answer turn.
const FORCED_FINAL_NOTES_MAX_CHARS: usize = 24_000;

/// True when `answer` holds a final answer: a fenced block or a JSON value.
pub fn has_final_answer(answer: &str) -> bool {
    let t = answer.trim();
    !t.is_empty() && (t.contains("```") || super::oracle::extract_json_block(t).is_some())
}

/// True when Protocol v2 owes `run` one forced final-answer turn: a Claude or Codex
/// attempt stopped at its turn cap (`error_max_turns`, or `turns >= max_turns`) and its
/// last message holds no final answer. A timeout, refusal, or driver failure never
/// qualifies, and neither does Protocol v1.
pub fn needs_forced_final(
    protocol: Protocol,
    driver: Driver,
    run: &DriverRun,
    budget: &Budget,
) -> bool {
    let at_turn_cap = run.parsed.turns >= budget.max_turns
        || run
            .parsed
            .result_subtype
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("error_max_turns"));
    protocol == Protocol::V2
        && matches!(driver, Driver::Claude | Driver::Codex)
        && !run.timed_out
        && !run.forced_final
        && !run.parsed.driver_failed
        && !is_refusal(&run.parsed)
        && at_turn_cap
        && !has_final_answer(&run.parsed.final_text)
}

/// The prompt of the forced final-answer turn: the task prompt, then the tail of the
/// agent's own text from the attempt (its notes and last message).
pub fn forced_final_prompt(task_prompt: &str, prior: &ParsedTranscript, budget: &Budget) -> String {
    let notes = if prior.assistant_text.trim().is_empty() {
        prior.final_text.as_str()
    } else {
        prior.assistant_text.as_str()
    };
    let notes = notes.trim();
    let skip = notes
        .chars()
        .count()
        .saturating_sub(FORCED_FINAL_NOTES_MAX_CHARS);
    let tail: String = notes.chars().skip(skip).collect();
    format!(
        "{}\n\nYou have used all {} turns of this attempt, and tools are no longer available. \
         Below are your own notes and last messages from the attempt. Using only this \
         information, give your best final answer now, in exactly the answer format the task \
         requires.\n\n--- your notes ---\n{}\n--- end notes ---",
        task_prompt.trim_end(),
        budget.max_turns,
        if tail.is_empty() { "(none)" } else { &tail }
    )
}

/// Run the Protocol v2 forced final-answer turn after `prior` hit its turn cap: one
/// zero-tool turn (`max_turns_override: Some(1)`, `zero_tool_control: true`) that sees the
/// agent's collected notes, so partial work is scored rather than discarded. The result
/// merges both runs ([`merge_forced_final`]). Replay and Print return `prior` unchanged.
pub fn run_forced_final_answer(
    driver: Driver,
    manifest: &ArmManifest,
    budget: &Budget,
    run_dir: &Path,
    prior: DriverRun,
    on_spawn: Option<&(dyn Fn(u32) + Sync)>,
) -> Result<DriverRun> {
    let prompt = forced_final_prompt(&manifest.prompt, &prior.parsed, budget);
    let wall = Duration::from_millis(budget.wall_ms.max(100));
    let (cap, parsed, task_ms) = match driver {
        Driver::Claude => {
            let (cap, ms) = capture_claude(
                || build_claude_command(manifest, budget, run_dir, Some(&prompt), Some(1), true),
                wall,
                on_spawn,
            )?;
            let parsed = parse_claude_stream(&String::from_utf8_lossy(&cap.stdout));
            (cap, parsed, ms)
        }
        Driver::Codex => {
            let mut cmd = build_codex_command(manifest, budget, run_dir, true)?;
            let t0 = Instant::now();
            let cap = run_capture_pg(&mut cmd, Some(prompt.as_bytes()), wall, on_spawn)?;
            let ms = t0.elapsed().as_millis() as u64;
            let parsed = parse_codex_stream(&String::from_utf8_lossy(&cap.stdout));
            (cap, parsed, ms)
        }
        Driver::Replay | Driver::Print => return Ok(prior),
    };
    let synth = DriverRun {
        raw_stream: String::from_utf8_lossy(&cap.stdout).into_owned(),
        stderr: cap.stderr_lossy(),
        parsed,
        task_ms: if cap.timed_out {
            budget.wall_ms
        } else {
            task_ms
        },
        timed_out: cap.timed_out,
        exit_code: cap.code(),
        forced_final: false,
    };
    Ok(merge_forced_final(prior, synth))
}

/// One [`DriverRun`] covering an attempt and its forced final-answer turn: usage, turns,
/// tool calls, wall time, and streams add up; the answer and stop state are the
/// synthesis turn's.
pub fn merge_forced_final(prior: DriverRun, synth: DriverRun) -> DriverRun {
    let mut p = prior.parsed;
    let s = synth.parsed;
    p.usage = Usage {
        uncached_input: p
            .usage
            .uncached_input
            .saturating_add(s.usage.uncached_input),
        cache_write_input: p
            .usage
            .cache_write_input
            .saturating_add(s.usage.cache_write_input),
        cache_read_input: p
            .usage
            .cache_read_input
            .saturating_add(s.usage.cache_read_input),
        output: p.usage.output.saturating_add(s.usage.output),
        thinking: p.usage.thinking.saturating_add(s.usage.thinking),
        catalog: p.usage.catalog.max(s.usage.catalog),
        known: p.usage.known && s.usage.known,
    };
    p.turns = p.turns.saturating_add(s.turns.max(1));
    p.tool_calls = p.tool_calls.saturating_add(s.tool_calls);
    for (name, n) in s.tool_calls_by_name {
        *p.tool_calls_by_name.entry(name).or_default() += n;
    }
    // The synthesis turn is the attempt's final answer, even when it gives none.
    p.final_text = s.final_text;
    if !s.assistant_text.is_empty() {
        if !p.assistant_text.is_empty() {
            p.assistant_text.push('\n');
        }
        p.assistant_text.push_str(&s.assistant_text);
    }
    p.tool_outputs.extend(s.tool_outputs);
    p.tool_commands.extend(s.tool_commands);
    p.stop_reason = s.stop_reason;
    p.terminal_reason = s.terminal_reason;
    p.result_subtype = s.result_subtype;
    p.is_error = s.is_error;
    p.driver_failed = s.driver_failed;
    p.failure_reason = s.failure_reason;
    p.total_cost_usd = match (p.total_cost_usd, s.total_cost_usd) {
        (Some(a), Some(b)) => Some(a + b),
        (a, b) => a.or(b),
    };
    p.model_reported = p.model_reported.or(s.model_reported);
    let mut raw_stream = prior.raw_stream;
    if !raw_stream.is_empty() && !raw_stream.ends_with('\n') {
        raw_stream.push('\n');
    }
    raw_stream.push_str(&synth.raw_stream);
    let stderr = match (
        prior.stderr.trim().is_empty(),
        synth.stderr.trim().is_empty(),
    ) {
        (_, true) => prior.stderr,
        (true, false) => synth.stderr,
        (false, false) => format!("{}\n{}", prior.stderr, synth.stderr),
    };
    DriverRun {
        raw_stream,
        stderr,
        parsed: p,
        task_ms: prior.task_ms.saturating_add(synth.task_ms),
        timed_out: synth.timed_out,
        exit_code: synth.exit_code,
        forced_final: true,
    }
}

/// Replay a recorded JSONL stream fixture from `replay_dir` (checking `index.tsv`,
/// then direct `.jsonl`/`.jsonl.gz` paths), falling back to synthetic recorded built-in
/// profiles when no file is present.
fn run_replay(replay_dir: Option<&Path>, task_id: &str, arm: &str, seed: u32) -> Result<DriverRun> {
    if let Some(dir) = replay_dir {
        let idx_path = dir.join("index.tsv");
        if idx_path.is_file()
            && let Some((fixture_rel, timed_out)) =
                lookup_replay_index(&idx_path, task_id, arm, seed, false)
            && let Some(run) = load_replay_fixture(&dir.join(&fixture_rel), timed_out)?
        {
            return Ok(run);
        }

        let candidates = [
            dir.join(task_id).join(arm).join(format!("{seed}.jsonl")),
            dir.join(task_id).join(arm).join(format!("{seed}.jsonl.gz")),
            dir.join(task_id).join(format!("{arm}.jsonl")),
            dir.join(task_id).join(format!("{arm}.jsonl.gz")),
            dir.join(format!("{task_id}_{arm}_{seed}.jsonl")),
            dir.join(format!("{task_id}_{arm}.jsonl")),
        ];
        for cand in candidates {
            if let Some(run) = load_replay_fixture(&cand, false)? {
                return Ok(run);
            }
        }
    }

    // Fallback to synthetic built-in recorded profiles so `eval --driver replay`
    // and `--mode dry-run` always work offline with zero external fixtures.
    let (cand, tokens, lat_ms) = super::legacy_recorded(arm, task_id);
    if !cand.is_empty() {
        let input_tok = (tokens * 8) / 10;
        let output_tok = tokens.saturating_sub(input_tok);
        let raw_stream = format!(
            "{}\n{}\n",
            JsonValue::obj([
                ("type", JsonValue::from("assistant")),
                (
                    "message",
                    JsonValue::obj([
                        (
                            "id",
                            JsonValue::from(format!("replay_{arm}_{task_id}_{seed}"))
                        ),
                        ("model", JsonValue::from("replay-recorded")),
                        (
                            "content",
                            JsonValue::Array(vec![JsonValue::obj([
                                ("type", JsonValue::from("text")),
                                ("text", JsonValue::from(format!("```c\n{cand}\n```"))),
                            ])]),
                        ),
                        (
                            "usage",
                            JsonValue::obj([
                                ("input_tokens", JsonValue::from(input_tok)),
                                ("cache_creation_input_tokens", JsonValue::from(0u64)),
                                ("cache_read_input_tokens", JsonValue::from(0u64)),
                                ("output_tokens", JsonValue::from(output_tok)),
                            ]),
                        ),
                    ]),
                ),
            ])
            .to_compact_string(),
            JsonValue::obj([
                ("type", JsonValue::from("result")),
                ("subtype", JsonValue::from("success")),
                ("is_error", JsonValue::from(false)),
                ("result", JsonValue::from(format!("```c\n{cand}\n```"))),
                ("num_turns", JsonValue::from(1u64)),
                ("duration_ms", JsonValue::from(lat_ms)),
                (
                    "usage",
                    JsonValue::obj([
                        ("input_tokens", JsonValue::from(input_tok)),
                        ("cache_creation_input_tokens", JsonValue::from(0u64)),
                        ("cache_read_input_tokens", JsonValue::from(0u64)),
                        ("output_tokens", JsonValue::from(output_tok)),
                    ]),
                ),
            ])
            .to_compact_string()
        );
        let parsed = parse_claude_stream(&raw_stream);
        return Ok(DriverRun {
            raw_stream,
            stderr: String::new(),
            parsed,
            task_ms: lat_ms,
            timed_out: false,
            exit_code: 0,
            forced_final: false,
        });
    }

    // Fallback to wildcard rows in `index.tsv` when neither exact fixture nor
    // legacy built-in profile matched.
    if let Some(dir) = replay_dir {
        let idx_path = dir.join("index.tsv");
        if idx_path.is_file()
            && let Some((fixture_rel, timed_out)) =
                lookup_replay_index(&idx_path, task_id, arm, seed, true)
            && let Some(run) = load_replay_fixture(&dir.join(&fixture_rel), timed_out)?
        {
            return Ok(run);
        }
    }

    Ok(DriverRun {
        raw_stream: String::new(),
        stderr: format!("no replay fixture for task={task_id} arm={arm} seed={seed}"),
        parsed: ParsedTranscript {
            usage: Usage {
                known: false,
                ..Usage::default()
            },
            ..ParsedTranscript::default()
        },
        task_ms: 0,
        timed_out: false,
        exit_code: 1,
        forced_final: false,
    })
}

fn load_replay_fixture(path: &Path, timed_out: bool) -> Result<Option<DriverRun>> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw_bytes = fs::read(path)?;
    let text_bytes = if path.extension().is_some_and(|e| e == "gz") {
        gzip_decompress(&raw_bytes)?
    } else {
        raw_bytes
    };
    let raw_stream = String::from_utf8_lossy(&text_bytes).into_owned();
    let parsed = parse_replay_stream(&raw_stream);
    let replay_ms = extract_replay_duration_ms(&raw_stream).unwrap_or(50);
    Ok(Some(DriverRun {
        raw_stream,
        stderr: String::new(),
        parsed,
        task_ms: replay_ms,
        timed_out,
        exit_code: if timed_out { -1 } else { 0 },
        forced_final: false,
    }))
}

fn lookup_replay_index(
    idx_path: &Path,
    task_id: &str,
    arm: &str,
    seed: u32,
    allow_task_wildcard: bool,
) -> Option<(String, bool)> {
    let text = fs::read_to_string(idx_path).ok()?;
    let seed_s = seed.to_string();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("driver\t") {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 6 {
            continue;
        }
        let row_task = cols[1];
        let row_arm = cols[2];
        let row_seed = cols[3];
        let fixture = cols[4];
        let end = cols[5];
        let task_ok = row_task == task_id || (allow_task_wildcard && row_task == "*");
        if task_ok && (row_arm == "*" || row_arm == arm) && (row_seed == "*" || row_seed == seed_s)
        {
            return Some((fixture.to_string(), end == "timeout"));
        }
    }
    None
}

fn parse_replay_stream(raw: &str) -> ParsedTranscript {
    // Auto-detect Codex vs Claude JSONL format.
    if is_codex_stream(raw) {
        parse_codex_stream(raw)
    } else {
        parse_claude_stream(raw)
    }
}

fn extract_replay_duration_ms(raw: &str) -> Option<u64> {
    for line in raw.lines().rev() {
        let t = line.trim();
        if !t.starts_with('{') {
            continue;
        }
        if let Ok(doc) = parse_json(t)
            && let Some(ms) = doc.get("duration_ms").and_then(JsonValue::as_u64)
        {
            return Some(ms);
        }
    }
    None
}

fn is_token_cap_stop(parsed: &ParsedTranscript) -> bool {
    let matches_cap = |s: &str| {
        s.eq_ignore_ascii_case("max_tokens")
            || s.eq_ignore_ascii_case("max_budget_usd")
            || s.eq_ignore_ascii_case("error_max_tokens")
            || s.eq_ignore_ascii_case("error_max_budget_usd")
    };
    parsed.stop_reason.as_deref().is_some_and(matches_cap)
        || parsed.terminal_reason.as_deref().is_some_and(matches_cap)
        || parsed.result_subtype.as_deref().is_some_and(matches_cap)
}

/// Classify a driver run's pre-oracle outcome (timeout, backend crash, refusal,
/// driver crash, turn/token stop without an answer, no answer). Returns `None`
/// when the answer should proceed to deterministic oracle scoring.
///
/// A completed run that produced an answer is never short-circuited to
/// `TokenBudgetExceeded`: oracle correctness (`solved`) and budget compliance
/// (`within_budget`) are tracked separately on `AttemptRecord`.
pub fn classify_pre_oracle_outcome(
    run: &DriverRun,
    budget: &Budget,
    backend_healthy: bool,
) -> Option<Outcome> {
    if run.timed_out {
        return Some(Outcome::Timeout);
    }
    if !backend_healthy {
        return Some(Outcome::BackendCrash);
    }
    if is_refusal(&run.parsed) {
        return Some(Outcome::Refused);
    }
    // An API/quota failure ends the attempt: text emitted before it is not an answer and
    // must never reach an oracle.
    if run.parsed.driver_failed {
        return Some(Outcome::DriverCrash);
    }
    let has_answer = !run.parsed.final_text.trim().is_empty();
    if !has_answer {
        if is_token_cap_stop(&run.parsed)
            || (run.parsed.usage.known
                && run.parsed.usage.effective_billed_tokens() > budget.max_tokens)
        {
            return Some(Outcome::TokenBudgetExceeded);
        }
        // The forced final-answer turn ran because the attempt hit its turn cap; with
        // still no answer, the turn cap is the outcome.
        if run.forced_final
            || run.parsed.turns > budget.max_turns
            || run
                .parsed
                .result_subtype
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("error_max_turns"))
        {
            return Some(Outcome::TurnBudgetExceeded);
        }
        if run.exit_code != 0 || run.parsed.is_error {
            return Some(Outcome::DriverCrash);
        }
        return Some(Outcome::NoAnswer);
    }
    // Protocol v2 allows exactly one zero-tool synthesis turn past the cap.
    if run.parsed.turns > budget.max_turns && !run.forced_final {
        return Some(Outcome::TurnBudgetExceeded);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_overrides_fall_back_to_the_frozen_defaults() {
        assert_eq!(env_override(None, "claude"), "claude");
        assert_eq!(env_override(Some("  ".into()), "claude"), "claude");
        assert_eq!(
            env_override(Some(" /opt/heretic/claude ".into()), "claude"),
            "/opt/heretic/claude"
        );
        assert_eq!(
            env_override(Some("user,project".into()), "project"),
            "user,project"
        );
    }

    #[test]
    fn protocol_v1_keeps_the_prompt_and_v2_discloses_the_budget() {
        assert_eq!(Protocol::parse("v1").unwrap(), Protocol::V1);
        assert_eq!(Protocol::parse("v2").unwrap(), Protocol::V2);
        assert!(Protocol::parse("v3").is_err());
        assert_eq!(Protocol::default(), Protocol::V1);
        let b = Budget {
            max_turns: 12,
            wall_ms: 90_000,
            max_tokens: 250_000,
            ..Budget::default()
        };
        assert_eq!(protocol_prompt(Protocol::V1, "Task.\n", &b), "Task.\n");
        assert_eq!(
            protocol_prompt(Protocol::V2, "Task.\n", &b),
            "Task.\n\nBudget: max_turns=12, wall_ms=90000, max_tokens=250000. Submit your final answer JSON before exhausting turns."
        );
    }

    fn claude_run(raw: &str) -> DriverRun {
        DriverRun {
            raw_stream: raw.into(),
            stderr: String::new(),
            parsed: parse_claude_stream(raw),
            task_ms: 1_000,
            timed_out: false,
            exit_code: 0,
            forced_final: false,
        }
    }

    const MAX_TURNS_NO_ANSWER: &str = concat!(
        r#"{"type":"assistant","message":{"id":"m1","model":"x","content":[{"type":"text","text":"The helper at 0x401100 xors with 0x33; still checking the loop."}],"usage":{"input_tokens":100,"output_tokens":20}}}"#,
        "\n",
        r#"{"type":"result","subtype":"error_max_turns","is_error":true,"num_turns":3,"usage":{"input_tokens":100,"output_tokens":20}}"#,
    );

    #[test]
    fn forced_final_runs_only_under_v2_at_the_turn_cap_without_an_answer() {
        let b = Budget {
            max_turns: 3,
            ..Budget::default()
        };
        let run = claude_run(MAX_TURNS_NO_ANSWER);
        assert!(needs_forced_final(Protocol::V2, Driver::Claude, &run, &b));
        assert!(!needs_forced_final(Protocol::V1, Driver::Claude, &run, &b));
        assert!(!needs_forced_final(Protocol::V2, Driver::Replay, &run, &b));
        let timed_out = DriverRun {
            timed_out: true,
            ..run.clone()
        };
        assert!(!needs_forced_final(
            Protocol::V2,
            Driver::Claude,
            &timed_out,
            &b
        ));
        // A last message with an answer needs no synthesis.
        let mut answered = run.clone();
        answered.parsed.final_text = "```json\n{\"addresses\": []}\n```".into();
        assert!(!needs_forced_final(
            Protocol::V2,
            Driver::Claude,
            &answered,
            &b
        ));

        // The forced turn's prompt carries the agent's own notes.
        let p = forced_final_prompt("Find it.", &run.parsed, &b);
        assert!(p.starts_with("Find it.\n\n"), "{p}");
        assert!(p.contains("xors with 0x33"), "{p}");
    }

    #[test]
    fn merged_forced_final_is_scored_and_adds_up_costs() {
        let b = Budget {
            max_turns: 3,
            ..Budget::default()
        };
        let synth = claude_run(concat!(
            r#"{"type":"assistant","message":{"id":"m2","model":"x","content":[{"type":"text","text":"```c\nuint64_t f(uint64_t a) { return a ^ 0x33; }\n```"}],"usage":{"input_tokens":50,"output_tokens":30}}}"#,
            "\n",
            r#"{"type":"result","subtype":"success","is_error":false,"result":"```c\nuint64_t f(uint64_t a) { return a ^ 0x33; }\n```","num_turns":1,"usage":{"input_tokens":50,"output_tokens":30}}"#,
        ));
        let merged = merge_forced_final(claude_run(MAX_TURNS_NO_ANSWER), synth);
        assert!(merged.forced_final);
        assert_eq!(merged.parsed.turns, 4);
        assert_eq!(merged.parsed.usage.total_tokens(), 200);
        assert_eq!(merged.task_ms, 2_000);
        assert!(merged.parsed.final_text.contains("return a ^ 0x33"));
        // One synthesis turn past the cap still reaches the oracle.
        assert_eq!(classify_pre_oracle_outcome(&merged, &b, true), None);
        assert!(!needs_forced_final(
            Protocol::V2,
            Driver::Claude,
            &merged,
            &b
        ));

        // A synthesis turn that still gives no answer is the turn cap.
        let empty = claude_run(
            r#"{"type":"result","subtype":"success","is_error":false,"result":"","num_turns":1,"usage":{"input_tokens":5,"output_tokens":0}}"#,
        );
        let merged = merge_forced_final(claude_run(MAX_TURNS_NO_ANSWER), empty);
        assert_eq!(
            classify_pre_oracle_outcome(&merged, &b, true),
            Some(Outcome::TurnBudgetExceeded)
        );
    }

    #[test]
    fn outcome_histogram_keys_are_complete_and_distinct() {
        let keys: Vec<&str> = Outcome::ALL.iter().map(|o| o.histogram_key()).collect();
        assert_eq!(
            keys,
            [
                "passed",
                "wrong_answer",
                "malformed_answer",
                "turn_budget_exceeded",
                "wall_timeout",
                "token_budget_exceeded",
                "refused",
                "setup_failed",
                "driver_crash",
                "backend_crash",
                "oracle_error",
                "no_answer",
            ]
        );
        assert_eq!(Outcome::OracleError.as_str(), "oracle_error");
        assert_ne!(Outcome::OracleError.as_str(), Outcome::Wrong.as_str());
    }

    #[test]
    fn latin_square_balances_arm_positions() {
        let n = 4;
        let mut counts = vec![vec![0usize; n]; n];
        for task_idx in 0..n {
            let order = latin_square_arm_order(n, task_idx, 0, 42);
            assert_eq!(order.len(), n);
            for (pos, &arm_idx) in order.iter().enumerate() {
                counts[arm_idx][pos] += 1;
            }
        }
        // Every arm appears exactly once in every position across 4 tasks!
        for arm_counts in counts {
            assert_eq!(arm_counts, vec![1, 1, 1, 1]);
        }
    }

    #[test]
    fn codex_mcp_flags_convert_mcp_servers_json() {
        let cfg = r#"{
            "mcpServers": {
                "lyse": {
                    "command": "/opt/lyse-shim",
                    "args": ["--lyse-bin", "/opt/lyse"],
                    "env": {"LYSE_STATE": "/tmp/s"}
                }
            }
        }"#;
        let flags = codex_mcp_config_flags(cfg).unwrap();
        assert!(flags.contains(&r#"mcp_servers.lyse.command="/opt/lyse-shim""#.to_string()));
        assert!(flags.contains(&r#"mcp_servers.lyse.args=["--lyse-bin","/opt/lyse"]"#.to_string()));
        assert!(flags.contains(&r#"mcp_servers.lyse.env={"LYSE_STATE"="/tmp/s"}"#.to_string()));
        assert!(
            flags
                .contains(&r#"mcp_servers.lyse.default_tools_approval_mode="approve""#.to_string())
        );
    }

    #[test]
    fn codex_mcp_invocation_preapproves_every_arm_server_without_ignored_flags() {
        let cfg = r#"{"mcpServers": {
            "lyse-shim": {"command": "/opt/lyse-shim", "args": []},
            "ghidra-mcp": {"command": "/opt/ghidra-mcp"}
        }}"#;
        let mut m = ArmManifest::synthetic(&Arm::LyseShim, "Analyze binary".into());
        m.mcp_config = Some(cfg.into());
        let cmd = build_codex_command(&m, &Budget::default(), Path::new("/tmp"), false).unwrap();
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for server in ["lyse-shim", "ghidra-mcp"] {
            let flag = format!("mcp_servers.{server}.default_tools_approval_mode=\"approve\"");
            let idx = args.iter().position(|a| *a == flag).expect(&flag);
            assert_eq!(args[idx - 1], "-c", "args={args:?}");
        }
        // Codex 0.172.0 reports a top-level `mcp_lazy_stdio_startup` as an ignored setting.
        assert!(
            !args.iter().any(|a| a.contains("mcp_lazy_stdio_startup")),
            "args={args:?}"
        );
        // The shell sandbox stays read-only, and approvals are never bypassed wholesale.
        let s_idx = args.iter().position(|a| a == "-s").unwrap();
        assert_eq!(args[s_idx + 1], "read-only");
        assert!(!args.iter().any(|a| a.contains("dangerously")));
        assert_eq!(args.last().map(String::as_str), Some("-"));

        // CLI arms and the zero-tool control get no MCP servers at all.
        let cmd = build_codex_command(&m, &Budget::default(), Path::new("/tmp"), true).unwrap();
        assert!(
            !cmd.get_args()
                .any(|a| a.to_string_lossy().contains("mcp_servers"))
        );
    }

    #[test]
    fn driver_failure_is_a_crash_before_any_oracle_even_with_narration() {
        let raw = concat!(
            r#"{"type":"thread.started","thread_id":"th"}"#,
            "\n",
            r#"{"type":"item.completed","item":{"type":"agent_message","text":"I'll begin by listing functions."}}"#,
            "\n",
            r#"{"type":"turn.failed","error":{"message":"quota exceeded"}}"#,
        );
        let run = DriverRun {
            raw_stream: raw.into(),
            stderr: String::new(),
            parsed: parse_codex_stream(raw),
            task_ms: 10,
            timed_out: false,
            exit_code: 0,
            forced_final: false,
        };
        assert!(!run.parsed.final_text.is_empty());
        assert_eq!(
            classify_pre_oracle_outcome(&run, &Budget::default(), true),
            Some(Outcome::DriverCrash)
        );

        // A refusal still wins over a driver failure flag.
        let mut refused = run.parsed.clone();
        refused.stop_reason = Some("refusal".into());
        let run = DriverRun {
            parsed: refused,
            ..run
        };
        assert_eq!(
            classify_pre_oracle_outcome(&run, &Budget::default(), true),
            Some(Outcome::Refused)
        );
    }

    #[test]
    fn claude_command_places_double_dash_before_prompt() {
        let mut m = ArmManifest::synthetic(&Arm::ZwordMcp, "Analyze binary".into());
        m.mcp_config = Some("/tmp/mcp.json".into());
        m.allowed_tools = vec!["mcp__zword__*".into()];
        let cmd =
            build_claude_command(&m, &Budget::default(), Path::new("/tmp"), None, None, false);
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let mcp_idx = args.iter().position(|a| a == "--mcp-config").unwrap();
        let dd_idx = args.iter().position(|a| a == "--").unwrap();
        assert!(mcp_idx < dd_idx, "args={args:?}");
        assert_eq!(args[dd_idx + 1], "Analyze binary");
    }

    #[test]
    fn claude_command_forwards_effort_only_when_set() {
        let m = ArmManifest::synthetic(&Arm::ZwordMcp, "Analyze binary".into());
        let args_with = |effort: Option<&str>| -> Vec<String> {
            claude_command_with_effort(
                &m,
                &Budget::default(),
                Path::new("/tmp"),
                None,
                None,
                false,
                effort,
            )
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
        };
        let args = args_with(Some("low"));
        let effort_idx = args.iter().position(|a| a == "--effort").unwrap();
        let dd_idx = args.iter().position(|a| a == "--").unwrap();
        assert_eq!(args[effort_idx + 1], "low");
        assert!(effort_idx < dd_idx, "args={args:?}");
        assert_eq!(args[dd_idx + 1], "Analyze binary");

        let args = args_with(None);
        assert!(!args.iter().any(|a| a == "--effort"), "args={args:?}");

        // A blank LYSE_CLAUDE_EFFORT counts as unset; a padded one is trimmed.
        assert_eq!(env_value(Some("  ".into())), None);
        assert_eq!(env_value(None), None);
        assert_eq!(env_value(Some(" high\n".into())).as_deref(), Some("high"));
    }

    #[test]
    fn completed_run_with_answer_always_reaches_oracle_even_over_token_budget() {
        let budget = Budget {
            max_tokens: 500_000,
            ..Budget::default()
        };
        // Heavy cache reads push raw total_tokens over max_tokens, while effective_billed stays under.
        let cached_heavy = DriverRun {
            raw_stream: String::new(),
            stderr: String::new(),
            parsed: ParsedTranscript {
                usage: Usage {
                    uncached_input: 20_000,
                    cache_write_input: 30_000,
                    cache_read_input: 700_000,
                    output: 5_000,
                    thinking: 0,
                    catalog: 0,
                    known: true,
                },
                turns: 5,
                final_text: "```c\nuint64_t f(uint64_t a) { return a; }\n```".into(),
                ..ParsedTranscript::default()
            },
            task_ms: 1000,
            timed_out: false,
            exit_code: 0,
            forced_final: false,
        };
        assert!(cached_heavy.parsed.usage.total_tokens() > budget.max_tokens);
        assert!(cached_heavy.parsed.usage.effective_billed_tokens() <= budget.max_tokens);
        assert_eq!(
            classify_pre_oracle_outcome(&cached_heavy, &budget, true),
            None
        );

        // Even when effective_billed_tokens exceeds max_tokens, a completed run with an answer
        // still reaches the oracle (within_budget records the budget violation separately).
        let mut over_effective = cached_heavy.clone();
        over_effective.parsed.usage.uncached_input = 600_000;
        assert!(over_effective.parsed.usage.effective_billed_tokens() > budget.max_tokens);
        assert_eq!(
            classify_pre_oracle_outcome(&over_effective, &budget, true),
            None
        );

        // Only when the driver stopped WITHOUT producing an answer due to a token cap
        // does Outcome::TokenBudgetExceeded apply.
        let no_answer_cap = DriverRun {
            raw_stream: String::new(),
            stderr: String::new(),
            parsed: ParsedTranscript {
                usage: Usage {
                    uncached_input: 100_000,
                    known: true,
                    ..Usage::default()
                },
                stop_reason: Some("max_tokens".into()),
                turns: 3,
                final_text: String::new(),
                ..ParsedTranscript::default()
            },
            task_ms: 500,
            timed_out: false,
            exit_code: 0,
            forced_final: false,
        };
        assert_eq!(
            classify_pre_oracle_outcome(&no_answer_cap, &budget, true),
            Some(Outcome::TokenBudgetExceeded)
        );
    }

    #[test]
    fn latch_lease_answer_parses_to_its_token_and_failures_name_their_code() {
        let granted = r#"{"v":1,"id":"cli-1","code":"ok","payload":{"kind":"lease_granted","lease":{"lease_id":"lease_000012","cap_id":"sparks.dsgb10","verb":"http_proxy","remaining_ttl_secs":10800},"lease_token":"tok-abc123"}}"#;
        assert_eq!(parse_latch_lease(granted).unwrap(), "tok-abc123");

        let denied = r#"{"v":1,"id":"cli-1","code":"denied","message":"policy refused"}"#;
        let e = parse_latch_lease(denied).unwrap_err().to_string();
        assert!(e.contains("denied") && e.contains("policy refused"), "{e}");
        let down = r#"{"v":1,"id":"cli-1","code":"broker_down","message":"latchd is locked"}"#;
        assert!(
            parse_latch_lease(down)
                .unwrap_err()
                .to_string()
                .contains("broker_down")
        );
        let approval = r#"{"v":1,"code":"needs_approval","payload":{"request_id":"req_7"}}"#;
        let e = parse_latch_lease(approval).unwrap_err().to_string();
        assert!(
            e.contains("needs_approval") && e.contains("latch wait req_7"),
            "{e}"
        );
        let tokenless = r#"{"code":"ok","payload":{"kind":"lease_granted","lease_token":""}}"#;
        assert!(parse_latch_lease(tokenless).is_err());
        let other = r#"{"code":"ok","payload":{"kind":"status"}}"#;
        assert!(parse_latch_lease(other).is_err());
        assert!(parse_latch_lease("not json").is_err());

        let status = r#"{"v":1,"code":"ok","payload":{"kind":"status","locked":false,"reverse_proxy_addr":"127.0.0.1:18851"}}"#;
        assert_eq!(
            latch_reverse_proxy_url(status, "sparks.dsgb10").unwrap(),
            "http://127.0.0.1:18851/sparks-dsgb10"
        );
        assert!(latch_reverse_proxy_url(r#"{"code":"ok","payload":{}}"#, "x").is_err());
        assert!(latch_reverse_proxy_url(down, "x").is_err());
    }

    #[test]
    fn latch_revocation_is_detected_only_in_a_failed_claude_run() {
        assert!(is_latch_lease_revoked_error(
            "API Error: 403 latch: lease_revoked: lease lease_000012 was revoked"
        ));
        assert!(is_latch_lease_revoked_error(
            "latch: expired: lease expired"
        ));
        assert!(is_latch_lease_revoked_error("403 latch: lease_expired"));
        // A refusal that is not about the lease's lifetime is not retried.
        assert!(!is_latch_lease_revoked_error("403 latch: path_denied"));
        assert!(!is_latch_lease_revoked_error(
            "API Error: 403 latch: denied"
        ));
        assert!(!is_latch_lease_revoked_error("API Error: 529 overloaded"));
        assert!(!is_latch_lease_revoked_error("latch: denied"));

        let capture = |stdout: &str, stderr: &str| Captured {
            status: None,
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            timed_out: false,
            elapsed: Duration::ZERO,
        };
        let revoked = r#"{"type":"result","subtype":"success","is_error":true,"result":"API Error: 403 {\"error\":\"latch: lease_revoked\"}","num_turns":1}"#;
        assert!(claude_lease_rejected(&capture(revoked, "")));
        assert!(claude_lease_rejected(&capture(
            "",
            "Error: 403 latch: expired"
        )));
        // A run that succeeded is never retried, even when its answer quotes the error.
        let ok = r#"{"type":"result","subtype":"success","is_error":false,"result":"the log said latch: lease_revoked","num_turns":1,"usage":{"input_tokens":5,"output_tokens":5}}"#;
        let mut ok_cap = capture(ok, "");
        ok_cap.status = Some(std::process::ExitStatus::default());
        assert!(!claude_lease_rejected(&ok_cap));
        // Other failures and timeouts are not lease failures.
        let overloaded = r#"{"type":"result","subtype":"success","is_error":true,"result":"API Error: 529 overloaded","num_turns":1}"#;
        assert!(!claude_lease_rejected(&capture(overloaded, "")));
        assert!(!claude_lease_rejected(&capture(
            "",
            "Error: 403 latch: path_denied"
        )));
        let mut timed_out = capture(revoked, "");
        timed_out.timed_out = true;
        assert!(!claude_lease_rejected(&timed_out));
    }

    #[test]
    fn latch_env_routes_claude_to_the_proxy_and_drops_loopback_proxies() {
        let env_of = |cmd: &Command, key: &str| -> Option<Option<String>> {
            cmd.get_envs()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()))
        };
        let mut cmd = Command::new("claude");
        apply_latch_env(&mut cmd, "http://127.0.0.1:18851/sparks-dsgb10", "tok");
        assert_eq!(
            env_of(&cmd, "ANTHROPIC_BASE_URL"),
            Some(Some("http://127.0.0.1:18851/sparks-dsgb10".into()))
        );
        assert_eq!(
            env_of(&cmd, "ANTHROPIC_CUSTOM_HEADERS"),
            Some(Some("X-Latch-Lease: tok".into()))
        );
        assert_eq!(
            env_of(&cmd, "ANTHROPIC_AUTH_TOKEN"),
            Some(Some("latch-proxied".into()))
        );
        assert_eq!(env_of(&cmd, "ANTHROPIC_API_KEY"), Some(None));
        for var in PROXY_ENV_VARS {
            assert_eq!(env_of(&cmd, var), Some(None), "{var}");
        }

        let mut remote = Command::new("claude");
        apply_latch_env(
            &mut remote,
            "https://proxy.example.com/sparks-dsgb10",
            "tok",
        );
        assert_eq!(env_of(&remote, "ANTHROPIC_API_KEY"), Some(None));
        assert_eq!(env_of(&remote, "HTTPS_PROXY"), None);

        assert!(is_loopback_url("http://localhost:8080/x"));
        assert!(is_loopback_url("http://127.0.0.1:18851/sparks-dsgb10"));
        assert!(is_loopback_url("http://[::1]:9/x"));
        assert!(!is_loopback_url("https://api.anthropic.com"));
        assert!(!is_loopback_url("http://127.evil.example/x"));
    }
}
