//! Arm definitions and two-phase `setup` / `teardown` arm-script contract.
//!
//! Matches Track 2C's `ArmManifest` JSON schema verbatim:
//! ```json
//! {
//!   "arm": "lyse",
//!   "tool_mode": "cli",
//!   "path_prepend": ["/abs/path/.arm-bin"],
//!   "allowed_tools": ["Bash(/abs/path/.arm-bin/lyse:*)"],
//!   "mcp_config": null,
//!   "prompt": "full rendered prompt text...",
//!   "prompt_template_sha256": "...",
//!   "backend_pgids": [],
//!   "env": {"KEY": "VAL"},
//!   "versions": {"lyse": "0.1.0"}
//! }
//! ```

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use lyse_proto::id::Sha256;

use super::json::{JsonValue, parse_json};
use super::rss::apply_single_core_env;
use super::stack::{kill_process_group, run_capture_pg};
use super::suite::EvalTask;
use crate::util::{Result, err};

/// Evaluation arm identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Arm {
    Lyse,
    LyseShim,
    ZwordCli,
    ZwordMcp,
    GhidraMcp,
    ReaMcp,
    PlainCli,
    Custom(String),
}

impl Arm {
    pub fn parse(name: &str) -> Self {
        match name {
            "lyse" => Self::Lyse,
            "lyse-shim" => Self::LyseShim,
            "zword-cli" => Self::ZwordCli,
            "zword-mcp" => Self::ZwordMcp,
            "ghidra-mcp" => Self::GhidraMcp,
            "rea-mcp" => Self::ReaMcp,
            "plain-cli" => Self::PlainCli,
            other => Self::Custom(other.to_string()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Lyse => "lyse",
            Self::LyseShim => "lyse-shim",
            Self::ZwordCli => "zword-cli",
            Self::ZwordMcp => "zword-mcp",
            Self::GhidraMcp => "ghidra-mcp",
            Self::ReaMcp => "rea-mcp",
            Self::PlainCli => "plain-cli",
            Self::Custom(s) => s.as_str(),
        }
    }

    /// True for `lyse` and `lyse-shim` (both run over a live `LyseStack`).
    pub fn is_lyse_family(&self) -> bool {
        matches!(self, Self::Lyse | Self::LyseShim)
    }

    /// True for baseline arms compared against `lyse` in Step 7 gates.
    pub fn is_baseline(&self) -> bool {
        !self.is_lyse_family()
    }
}

/// Configured arm specification (`--arm NAME=SCRIPT`).
#[derive(Debug, Clone)]
pub struct ArmSpec {
    pub arm: Arm,
    pub script: String,
}

/// Tool framing mode returned by `<arm_script> setup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolMode {
    Cli,
    Mcp,
}

impl ToolMode {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "cli" => Ok(Self::Cli),
            "mcp" => Ok(Self::Mcp),
            other => Err(err(format!(
                "ArmManifest tool_mode must be \"cli\" or \"mcp\", got {other:?}"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Mcp => "mcp",
        }
    }
}

/// Manifest emitted on stdout by `<arm_script> setup`.
#[derive(Debug, Clone)]
pub struct ArmManifest {
    pub arm: String,
    pub tool_mode: ToolMode,
    pub path_prepend: Vec<String>,
    pub allowed_tools: Vec<String>,
    pub mcp_config: Option<String>,
    pub prompt: String,
    pub prompt_template_sha256: String,
    pub backend_pgids: Vec<u32>,
    pub env: BTreeMap<String, String>,
    pub versions: BTreeMap<String, String>,
}

impl ArmManifest {
    /// Parse strictly from the JSON output of `<arm_script> setup`.
    pub fn from_json_str(raw: &str, expected_arm: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let doc = parse_json(trimmed).map_err(|e| {
            err(format!(
                "arm {expected_arm} setup emitted invalid JSON: {e}"
            ))
        })?;
        let arm = doc
            .get("arm")
            .and_then(JsonValue::as_str)
            .unwrap_or(expected_arm)
            .to_string();
        let tool_mode = ToolMode::parse(
            doc.get("tool_mode")
                .and_then(JsonValue::as_str)
                .unwrap_or("cli"),
        )?;
        let path_prepend = json_str_vec(doc.get("path_prepend"));
        let allowed_tools = json_str_vec(doc.get("allowed_tools"));
        let mcp_config = doc
            .get("mcp_config")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let prompt = doc
            .get("prompt")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let prompt_template_sha256 = doc
            .get("prompt_template_sha256")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| Sha256::digest(prompt.as_bytes()).to_hex());
        let backend_pgids = doc
            .get("backend_pgids")
            .and_then(JsonValue::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(JsonValue::as_u64)
                    .filter_map(|v| u32::try_from(v).ok())
                    .collect()
            })
            .unwrap_or_default();
        let env = json_str_map(doc.get("env"));
        let versions = json_str_map(doc.get("versions"));

        Ok(Self {
            arm,
            tool_mode,
            path_prepend,
            allowed_tools,
            mcp_config,
            prompt,
            prompt_template_sha256,
            backend_pgids,
            env,
            versions,
        })
    }

    /// Synthesize a minimal CLI manifest for replay/dry-run when no arm script is invoked.
    pub fn synthetic(arm: &Arm, prompt: String) -> Self {
        let hash = Sha256::digest(prompt.as_bytes()).to_hex();
        Self {
            arm: arm.as_str().to_string(),
            tool_mode: match arm {
                Arm::LyseShim | Arm::ZwordMcp | Arm::GhidraMcp | Arm::ReaMcp => ToolMode::Mcp,
                _ => ToolMode::Cli,
            },
            path_prepend: Vec::new(),
            allowed_tools: Vec::new(),
            mcp_config: None,
            prompt,
            prompt_template_sha256: hash,
            backend_pgids: Vec::new(),
            env: BTreeMap::new(),
            versions: BTreeMap::new(),
        }
    }
}

fn json_str_vec(val: Option<&JsonValue>) -> Vec<String> {
    val.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn json_str_map(val: Option<&JsonValue>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(obj) = val.and_then(JsonValue::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_string());
            } else {
                out.insert(k.clone(), v.to_compact_string());
            }
        }
    }
    out
}

/// Environment passed to both `<arm_script> setup` and `<arm_script> teardown`.
pub struct ArmInvocationEnv<'a> {
    pub arm: &'a Arm,
    pub task: &'a EvalTask,
    pub run_dir: &'a Path,
    pub binary_path: &'a Path,
    pub task_json_path: &'a Path,
    pub task_json_bytes: &'a [u8],
    pub extra_env: &'a [(String, String)],
}

fn apply_arm_env(cmd: &mut Command, env: &ArmInvocationEnv<'_>) {
    apply_single_core_env(cmd);
    cmd.env("LYSE_EVAL_ARM", env.arm.as_str())
        .env("LYSE_EVAL_TASK", &env.task.id)
        .env("LYSE_EVAL_TASK_KIND", env.task.kind.as_str())
        .env("LYSE_EVAL_RUN_DIR", env.run_dir)
        .env("LYSE_EVAL_BINARY", env.binary_path)
        .env("LYSE_EVAL_FN", &env.task.function)
        .env("LYSE_EVAL_ARITY", env.task.arity.to_string())
        .env("LYSE_EVAL_TASK_JSON", env.task_json_path)
        .current_dir(env.run_dir);
    for (k, v) in env.extra_env {
        cmd.env(k, v);
    }
}

/// Build command for `<arm_script> <phase>`, supporting either a direct script path
/// or a shell command string.
fn build_arm_phase_cmd(script: &str, phase: &str) -> Command {
    if Path::new(script).is_file() {
        let mut cmd = Command::new(script);
        cmd.arg(phase);
        cmd
    } else {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(format!("{script} {phase}"));
        cmd
    }
}

/// Run phase 1: `<arm_script> setup`. Measures setup wall time separately from `task_ms`.
pub fn run_arm_setup(
    script: &str,
    env: &ArmInvocationEnv<'_>,
    timeout: Duration,
) -> Result<(ArmManifest, u64)> {
    let mut cmd = build_arm_phase_cmd(script, "setup");
    apply_arm_env(&mut cmd, env);
    let t0 = Instant::now();
    let cap = run_capture_pg(&mut cmd, Some(env.task_json_bytes), timeout, None)?;
    let setup_ms = t0.elapsed().as_millis() as u64;
    if cap.timed_out {
        return Err(err(format!(
            "arm {} setup timed out after {} ms",
            env.arm.as_str(),
            timeout.as_millis()
        )));
    }
    if !cap.ok() {
        return Err(err(format!(
            "arm {} setup failed (exit {}): {}",
            env.arm.as_str(),
            cap.code(),
            cap.stderr_lossy().trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&cap.stdout);
    let manifest = ArmManifest::from_json_str(&stdout, env.arm.as_str())?;
    Ok((manifest, setup_ms))
}

/// Run phase 2: `<arm_script> teardown`, then unconditionally kill any remaining
/// backend process groups reported in `manifest.backend_pgids`.
pub fn run_arm_teardown(script: &str, env: &ArmInvocationEnv<'_>, backend_pgids: &[u32]) {
    let mut cmd = build_arm_phase_cmd(script, "teardown");
    apply_arm_env(&mut cmd, env);
    let _ = run_capture_pg(&mut cmd, None, Duration::from_secs(15), None);
    for &pgid in backend_pgids {
        kill_process_group(pgid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_arm_manifest_contract() {
        let raw = r#"{
            "arm": "lyse",
            "tool_mode": "cli",
            "path_prepend": ["/abs/path/.arm-bin"],
            "allowed_tools": ["Bash(/abs/path/.arm-bin/lyse:*)"],
            "mcp_config": null,
            "prompt": "full rendered prompt text...",
            "prompt_template_sha256": "deadbeef",
            "backend_pgids": [12345],
            "env": {"KEY": "VAL"},
            "versions": {"lyse": "0.1.0"}
        }"#;
        let m = ArmManifest::from_json_str(raw, "lyse").unwrap();
        assert_eq!(m.arm, "lyse");
        assert_eq!(m.tool_mode, ToolMode::Cli);
        assert_eq!(m.path_prepend, vec!["/abs/path/.arm-bin"]);
        assert_eq!(m.allowed_tools, vec!["Bash(/abs/path/.arm-bin/lyse:*)"]);
        assert!(m.mcp_config.is_none());
        assert_eq!(m.prompt_template_sha256, "deadbeef");
        assert_eq!(m.backend_pgids, vec![12345]);
        assert_eq!(m.env.get("KEY").map(String::as_str), Some("VAL"));
        assert_eq!(m.versions.get("lyse").map(String::as_str), Some("0.1.0"));
    }

    #[test]
    fn arm_family_classification() {
        assert!(Arm::parse("lyse").is_lyse_family());
        assert!(Arm::parse("lyse-shim").is_lyse_family());
        assert!(!Arm::parse("zword-cli").is_lyse_family());
        assert!(Arm::parse("zword-mcp").is_baseline());
        assert!(Arm::parse("ghidra-mcp").is_baseline());
        assert!(Arm::parse("rea-mcp").is_baseline());
        assert!(Arm::parse("plain-cli").is_baseline());
    }
}
