#![forbid(unsafe_code)]

//! State root, trust public key path, and workspace selection (§3.1, §4.1).

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use lyse_proto::id::SliceSha256;

use crate::error::CliError;

/// Resolved host paths and workspace override for one CLI invocation.
#[derive(Debug, Clone)]
pub struct LyseEnv {
    pub state_dir: PathBuf,
    pub trust_pub_path: PathBuf,
    pub ws_override: Option<String>,
}

impl LyseEnv {
    pub fn from_process(ws_flag: Option<String>) -> Self {
        let state_dir = env::var_os("LYSE_STATE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_state_dir);

        let trust_pub_path = env::var_os("LYSE_TRUST_PUB")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/etc/lyse/trust.pub"));

        let ws_override = ws_flag.or_else(|| env::var("LYSE_WS").ok().filter(|s| !s.is_empty()));

        Self {
            state_dir,
            trust_pub_path,
            ws_override,
        }
    }

    pub fn daemon_sock(&self) -> PathBuf {
        self.state_dir.join("run").join("lysed.sock")
    }

    pub fn claims_db(&self) -> PathBuf {
        self.state_dir.join("trust-pub").join("claims.db")
    }

    pub fn jobs_db(&self) -> PathBuf {
        self.state_dir.join("pub").join("jobs.db")
    }

    pub fn caps_tsv(&self) -> PathBuf {
        self.state_dir.join("pub").join("caps.tsv")
    }

    pub fn sample_path(&self, slice: &SliceSha256) -> PathBuf {
        self.state_dir.join("samples").join(slice.to_string())
    }

    pub fn ws_root(&self) -> PathBuf {
        self.state_dir.join("ws")
    }

    /// Resolve workspace by `--ws <prefix>`, `LYSE_WS`, or cwd inside `<state>/ws/<slice_sha256>/`.
    pub fn resolve_workspace(&self) -> Result<(SliceSha256, PathBuf), CliError> {
        let ws_root = self.ws_root();

        if let Some(ref raw_prefix) = self.ws_override {
            let prefix = normalize_ws_prefix(raw_prefix)?;
            if prefix.len() == 64 {
                let slice = prefix
                    .parse::<SliceSha256>()
                    .map_err(|_| CliError::usage("E_INVALID_REQUEST: invalid workspace sha256"))?;
                let dir = ws_root.join(&prefix);
                if dir.is_dir() {
                    return Ok((slice, dir));
                }
                return Err(CliError::not_found(format!(
                    "E_NOT_FOUND: workspace {prefix} does not exist"
                )));
            }

            let entries = fs::read_dir(&ws_root).map_err(|_| {
                CliError::not_found(format!(
                    "E_NOT_FOUND: workspace directory {} not found",
                    ws_root.display()
                ))
            })?;

            let mut matched: Option<(SliceSha256, PathBuf)> = None;
            let mut match_count = 0usize;
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                if name_str.len() != 64 || !name_str.starts_with(&prefix) {
                    continue;
                }
                if let Ok(slice) = name_str.parse::<SliceSha256>()
                    && entry.path().is_dir()
                {
                    match_count += 1;
                    if match_count > 1 {
                        return Err(CliError::usage(format!(
                            "E_INVALID_REQUEST: ambiguous workspace prefix '{prefix}'"
                        )));
                    }
                    matched = Some((slice, entry.path()));
                }
            }

            return matched.ok_or_else(|| {
                CliError::not_found(format!(
                    "E_NOT_FOUND: no workspace matching prefix '{prefix}'"
                ))
            });
        }

        // Fall back to current working directory inside `<state>/ws/<slice_sha256>[/...]`.
        let cwd = env::current_dir().map_err(|_| {
            CliError::not_found("E_NOT_FOUND: cannot determine cwd for workspace selection")
        })?;

        if let Some(found) = extract_ws_from_cwd(&ws_root, &cwd) {
            return Ok(found);
        }

        // Handle symlinks such as `/var` -> `/private/var` on macOS.
        if let (Ok(canon_root), Ok(canon_cwd)) =
            (fs::canonicalize(&ws_root), fs::canonicalize(&cwd))
            && let Some((slice, _)) = extract_ws_from_cwd(&canon_root, &canon_cwd)
        {
            let dir = ws_root.join(slice.to_string());
            if dir.is_dir() {
                return Ok((slice, dir));
            }
            return Ok((slice, canon_root.join(slice.to_string())));
        }

        Err(CliError::not_found(
            "E_NOT_FOUND: no workspace selected (use --ws, LYSE_WS, or run inside ws/<slice>)",
        ))
    }
}

fn default_state_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/var/db/lyse")
    }
    #[cfg(not(target_os = "macos"))]
    {
        PathBuf::from("/var/lib/lyse")
    }
}

fn normalize_ws_prefix(raw: &str) -> Result<String, CliError> {
    if raw.is_empty() || raw.len() > 64 {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: workspace prefix must be 1..=64 hex characters",
        ));
    }
    if !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: workspace prefix must contain only hex digits",
        ));
    }
    Ok(raw.to_ascii_lowercase())
}

fn extract_ws_from_cwd(ws_root: &Path, cwd: &Path) -> Option<(SliceSha256, PathBuf)> {
    let rel = cwd.strip_prefix(ws_root).ok()?;
    let mut comps = rel.components();
    let Component::Normal(first) = comps.next()? else {
        return None;
    };
    let name = first.to_str()?;
    let slice = name.parse::<SliceSha256>().ok()?;
    let dir = ws_root.join(name);
    if dir.is_dir() {
        Some((slice, dir))
    } else {
        None
    }
}
