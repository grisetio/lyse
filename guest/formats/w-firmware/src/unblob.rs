#![forbid(unsafe_code)]

//! Optional out-of-process hook to `sidecars/unblob` (`INV-LIC-6`).
//!
//! `unblob` is NEVER linked into any lyse crate and is disabled by default.
//! It is invoked only when explicitly enabled by path, runs out-of-process
//! with strict timeout, stderr suppression (INV-RED-5), path-traversal guards,
//! and emits ONLY canonical handles and SHA-256 hashes of extracted slices.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::sha256;
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::FirmwareLimits;
use crate::path_guard::validate_relative_path;

/// Configuration for the optional out-of-process `unblob` sidecar (`INV-LIC-6`).
#[derive(Debug, Clone)]
pub struct UnblobHookConfig {
    /// Explicit path to `unblob` sidecar binary (`None` = disabled).
    pub binary: Option<PathBuf>,
    pub timeout: Duration,
    pub limits: FirmwareLimits,
}

impl Default for UnblobHookConfig {
    fn default() -> Self {
        Self {
            binary: None,
            timeout: Duration::from_secs(30),
            limits: FirmwareLimits::default(),
        }
    }
}

/// Redacted fact for one extracted artifact produced by the `unblob` sidecar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnblobArtifactFact {
    pub relative_path_handle: Handle,
    pub size: u64,
    pub sha256: [u8; 32],
}

/// Closed report from an explicit `unblob` sidecar run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnblobReport {
    pub artifacts: Vec<UnblobArtifactFact>,
}

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new() -> Result<Self, TypedError> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "lyse_unblob_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).map_err(|_| TypedError::new(ErrorCode::Internal, 960))?;
        Ok(Self(path))
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Invoke the optional `unblob` sidecar out-of-process if explicitly enabled.
/// Returns `E_UNSUPPORTED` when disabled or absent.
pub fn run_unblob_sidecar(
    cfg: &UnblobHookConfig,
    sample_path: &Path,
) -> Result<UnblobReport, TypedError> {
    let bin = cfg
        .binary
        .as_ref()
        .filter(|p| p.is_file())
        .ok_or_else(|| TypedError::new(ErrorCode::Unsupported, 950))?;

    let scratch = ScratchDir::new()?;
    let mut cmd = Command::new(bin);
    cmd.arg("--extract-dir")
        .arg(&scratch.0)
        .arg(sample_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null()) // INV-RED-5: never expose unblob stdout/stderr
        .stderr(Stdio::null());

    let mut child = cmd
        .spawn()
        .map_err(|_| TypedError::new(ErrorCode::Unsupported, 950))?;

    let deadline = Instant::now() + cfg.timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(TypedError::new(ErrorCode::Timeout, 951));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(TypedError::new(ErrorCode::WorkerFailed, 952));
            }
        }
    };

    if !status.success() {
        return Err(TypedError::new(
            ErrorCode::WorkerFailed,
            status.code().unwrap_or(-1) as u64,
        ));
    }

    let mut artifacts = Vec::new();
    let mut total_bytes = 0usize;
    collect_artifacts(
        &scratch.0,
        &scratch.0,
        0,
        &cfg.limits,
        &mut total_bytes,
        &mut artifacts,
    )?;

    Ok(UnblobReport { artifacts })
}

fn collect_artifacts(
    root: &Path,
    dir: &Path,
    depth: usize,
    limits: &FirmwareLimits,
    total_bytes: &mut usize,
    out: &mut Vec<UnblobArtifactFact>,
) -> Result<(), TypedError> {
    if depth > limits.max_depth {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 953));
    }
    let entries = fs::read_dir(dir).map_err(|_| TypedError::new(ErrorCode::WorkerFailed, 954))?;
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| TypedError::new(ErrorCode::WorkerFailed, 954))?;
        paths.push(entry.path());
    }
    paths.sort();

    for path in paths {
        let meta =
            fs::symlink_metadata(&path).map_err(|_| TypedError::new(ErrorCode::WorkerFailed, 954))?;
        // Never follow symlinks created by an untrusted extractor!
        if meta.file_type().is_symlink() {
            return Err(TypedError::new(ErrorCode::ValidationFailed, 955));
        }
        let rel = path
            .strip_prefix(root)
            .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 955))?;
        let rel_bytes = rel.as_os_str().as_encoded_bytes();
        validate_relative_path(rel_bytes)?;

        if meta.is_dir() {
            collect_artifacts(root, &path, depth + 1, limits, total_bytes, out)?;
        } else if meta.is_file() {
            if out.len() >= limits.max_files {
                return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 956));
            }
            let size = meta.len();
            if size as usize > limits.max_member_bytes {
                return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 957));
            }
            *total_bytes = total_bytes.saturating_add(size as usize);
            if *total_bytes > limits.max_total_bytes {
                return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 958));
            }
            let bytes = fs::read(&path).map_err(|_| TypedError::new(ErrorCode::WorkerFailed, 954))?;
            let handle = Handle::from_raw_bytes(
                HandleKind::Str,
                HandleLoc::FileOff(out.len() as u64),
                rel_bytes,
            );
            out.push(UnblobArtifactFact {
                relative_path_handle: handle,
                size,
                sha256: sha256(&bytes),
            });
        }
    }

    Ok(())
}
