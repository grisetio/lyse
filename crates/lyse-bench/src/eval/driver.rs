//! LLM driver invocations (`Claude`, `Codex`, `Replay`, `Print`), balanced
//! Latin-square arm ordering, MCP catalog calibration, and hard process-group
//! wall-clock enforcement.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::anon::gzip_decompress;
use super::arms::{Arm, ArmManifest, ToolMode};
use super::json::{JsonValue, escape_json_str, parse_json};
use super::stack::{kill_process_group, run_capture_pg};
use super::stats::SplitMix64;
use super::usage::{
    ParsedTranscript, Usage, is_codex_stream, is_refusal, parse_claude_stream, parse_codex_stream,
};
use crate::util::{Result, err, run_capture};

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
}

impl Outcome {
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
            query_version("claude", &["--version"]).unwrap_or_else(|| "claude-unknown".into())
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
/// Notice the mandatory `--` separator before `<prompt>` because `--mcp-config` is variadic!
pub fn build_claude_command(
    manifest: &ArmManifest,
    budget: &Budget,
    run_dir: &Path,
    prompt_override: Option<&str>,
    max_turns_override: Option<u32>,
    zero_tool_control: bool,
) -> Command {
    let mut cmd = Command::new("claude");
    cmd.args([
        "-p",
        "--output-format",
        "stream-json",
        "--verbose",
        "--no-session-persistence",
        "--setting-sources",
        "project",
        "--strict-mcp-config",
        "--permission-mode",
        "default",
    ]);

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
    let prompt = prompt_override.unwrap_or(&manifest.prompt);
    cmd.arg("--").arg(prompt);

    cmd.current_dir(run_dir);
    cmd.env("PATH", build_path_env(&manifest.path_prepend));
    for (k, v) in &manifest.env {
        cmd.env(k, v);
    }
    cmd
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
            let mut cmd =
                build_claude_command(&empty_manifest, budget, run_dir, Some(probe), Some(1), true);
            let cap = run_capture_pg(&mut cmd, None, Duration::from_secs(90), None)?;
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
            let mut cmd =
                build_claude_command(manifest, budget, run_dir, Some(probe), Some(1), false);
            let cap = run_capture_pg(&mut cmd, None, Duration::from_secs(120), None)?;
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
            let mut cmd = build_claude_command(manifest, budget, run_dir, None, None, false);
            let t0 = Instant::now();
            let cap = run_capture_pg(&mut cmd, None, wall, on_spawn)?;
            let task_ms = t0.elapsed().as_millis() as u64;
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
            })
        }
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
        if run.parsed.turns > budget.max_turns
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
    if run.parsed.turns > budget.max_turns {
        return Some(Outcome::TurnBudgetExceeded);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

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
        };
        assert_eq!(
            classify_pre_oracle_outcome(&no_answer_cap, &budget, true),
            Some(Outcome::TokenBudgetExceeded)
        );
    }
}
