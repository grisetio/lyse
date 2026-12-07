#![forbid(unsafe_code)]

//! Subprocess adapters for the pinned `wakaru` and `webcrack` CLIs.
//!
//! - A missing binary, or one whose `--version` does not report the pinned
//!   version, yields a typed `E_UNSUPPORTED`.
//! - `webcrack` runs with `--no-deobfuscate`: its deobfuscation step evaluates
//!   target-defined decoder functions, which is forbidden outside Zone 3. Only
//!   the static unpack and unminify passes run.
//! - The child gets an empty environment, a fresh working directory, no stdin,
//!   a wall-clock timeout, and output caps. Its stdout and stderr are counted
//!   and discarded, never parsed or forwarded (INV-RED-5).
//! - Produced files are read back with size and count caps and reported as
//!   size, SHA-256, and a token summary from the in-process JS lexer. Their
//!   names, which the tool derives from the target, are never reported.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use lyse_proto::hash::sha256;
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::js_ast;
use crate::out::JsonOut;

pub const WAKARU_VERSION: &str = "1.17.0";
pub const WEBCRACK_VERSION: &str = "2.16.0";
pub const DEFAULT_WAKARU_BIN: &str = "/usr/bin/wakaru";
pub const DEFAULT_WEBCRACK_BIN: &str = "/usr/bin/webcrack";
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_MAX_OUTPUT: usize = 1 << 20;
pub const MAX_FILES: usize = 10_000;
pub const MAX_FILE_BYTES: u64 = 64 << 20;
pub const MAX_TOTAL_BYTES: u64 = 512 << 20;
const MAX_WALK_DEPTH: usize = 32;

/// `E_UNSUPPORTED` details.
pub const UNSUPPORTED_ABSENT: u64 = 1;
pub const UNSUPPORTED_VERSION: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Wakaru,
    Webcrack,
}

impl Tool {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wakaru => "wakaru",
            Self::Webcrack => "webcrack",
        }
    }

    pub const fn pinned_version(self) -> &'static str {
        match self {
            Self::Wakaru => WAKARU_VERSION,
            Self::Webcrack => WEBCRACK_VERSION,
        }
    }

    pub const fn default_bin(self) -> &'static str {
        match self {
            Self::Wakaru => DEFAULT_WAKARU_BIN,
            Self::Webcrack => DEFAULT_WEBCRACK_BIN,
        }
    }

    /// Arguments for a static run on `input` writing to `outdir`.
    fn args(self, input: &Path, outdir: &Path) -> Vec<std::ffi::OsString> {
        let mut a: Vec<std::ffi::OsString> = Vec::new();
        match self {
            Self::Wakaru => {
                a.push(input.into());
                a.push("--output".into());
                a.push(outdir.into());
            }
            Self::Webcrack => {
                a.push(input.into());
                a.push("--no-deobfuscate".into());
                a.push("--output".into());
                a.push(outdir.into());
            }
        }
        a
    }
}

#[derive(Debug, Clone)]
pub struct ToolConfig {
    pub tool: Tool,
    pub bin: PathBuf,
    pub timeout: Duration,
    pub max_output: usize,
}

impl ToolConfig {
    pub fn new(tool: Tool) -> Self {
        Self {
            tool,
            bin: PathBuf::from(tool.default_bin()),
            timeout: DEFAULT_TIMEOUT,
            max_output: DEFAULT_MAX_OUTPUT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunStatus {
    Ok,
    NonZeroExit,
    Signaled,
}

impl RunStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::NonZeroExit => "nonzero_exit",
            Self::Signaled => "signaled",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutFile {
    pub size: u64,
    pub sha256: [u8; 32],
    pub summary: js_ast::Summary,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolReport {
    pub tool: Tool,
    pub status: RunStatus,
    pub exit_code: Option<i32>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub output_truncated: bool,
    /// Sorted by SHA-256 so the order does not depend on target-chosen names.
    pub files: Vec<OutFile>,
    pub skipped_files: u64,
    pub elapsed_ms: u64,
}

/// A directory that is removed on drop.
pub struct WorkDir(PathBuf);

static COUNTER: AtomicUsize = AtomicUsize::new(0);

impl WorkDir {
    pub fn new(tag: &str) -> std::io::Result<Self> {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let p =
            std::env::temp_dir().join(format!("lyse-wjs-{tag}-{}-{nanos}-{n}", std::process::id()));
        fs::create_dir(&p)?;
        Ok(Self(p))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn err(code: ErrorCode, detail: u64) -> TypedError {
    TypedError::new(code, detail)
}

/// Drain a pipe in a thread, keeping at most `cap` bytes and counting the rest.
fn drain<R: Read + Send + 'static>(
    mut r: R,
    cap: usize,
) -> thread::JoinHandle<(Vec<u8>, u64, bool)> {
    thread::spawn(move || {
        let mut kept = Vec::new();
        let mut total = 0u64;
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total += n as u64;
                    let room = cap.saturating_sub(kept.len());
                    kept.extend_from_slice(&buf[..n.min(room)]);
                }
            }
        }
        let truncated = total > cap as u64;
        (kept, total, truncated)
    })
}

struct Finished {
    status: std::process::ExitStatus,
    stdout: (Vec<u8>, u64, bool),
    stderr: (Vec<u8>, u64, bool),
}

fn wait_bounded(mut child: Child, timeout: Duration, cap: usize) -> Result<Finished, TypedError> {
    let out = child.stdout.take().map(|p| drain(p, cap));
    let errp = child.stderr.take().map(|p| drain(p, cap));
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err(ErrorCode::Timeout, timeout.as_millis() as u64));
            }
            Ok(None) => thread::sleep(Duration::from_millis(5)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err(ErrorCode::WorkerFailed, 1));
            }
        }
    };
    let join = |h: Option<thread::JoinHandle<(Vec<u8>, u64, bool)>>| {
        h.and_then(|h| h.join().ok()).unwrap_or_default()
    };
    Ok(Finished {
        status,
        stdout: join(out),
        stderr: join(errp),
    })
}

fn command(cfg: &ToolConfig, cwd: &Path) -> Command {
    let mut c = Command::new(&cfg.bin);
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("NO_COLOR", "1")
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

fn spawn_retry(c: &mut Command) -> std::io::Result<Child> {
    for _ in 0..20 {
        match c.spawn() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                thread::sleep(Duration::from_millis(5));
            }
            other => return other,
        }
    }
    c.spawn()
}

/// Check that the configured binary exists and reports the pinned version.
pub fn probe(cfg: &ToolConfig) -> Result<(), TypedError> {
    let meta =
        fs::metadata(&cfg.bin).map_err(|_| err(ErrorCode::Unsupported, UNSUPPORTED_ABSENT))?;
    if !meta.is_file() {
        return Err(err(ErrorCode::Unsupported, UNSUPPORTED_ABSENT));
    }
    let wd = WorkDir::new("probe").map_err(|_| err(ErrorCode::Internal, 1))?;
    let mut c = command(cfg, wd.path());
    c.arg("--version");
    let child = spawn_retry(&mut c).map_err(|_| err(ErrorCode::Unsupported, UNSUPPORTED_ABSENT))?;
    let f = wait_bounded(child, Duration::from_secs(10).min(cfg.timeout), 4096)?;
    let want = cfg.tool.pinned_version().as_bytes();
    let reported = f.stdout.0.windows(want.len()).any(|w| w == want);
    if f.status.success() && reported {
        Ok(())
    } else {
        Err(err(ErrorCode::Unsupported, UNSUPPORTED_VERSION))
    }
}

fn collect(dir: &Path, depth: usize, files: &mut Vec<OutFile>, skipped: &mut u64, total: &mut u64) {
    if depth > MAX_WALK_DEPTH {
        *skipped += 1;
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        let path = ent.path();
        if ft.is_dir() {
            collect(&path, depth + 1, files, skipped, total);
        } else if ft.is_file() {
            let size = ent.metadata().map_or(u64::MAX, |m| m.len());
            if files.len() >= MAX_FILES
                || size > MAX_FILE_BYTES
                || total.saturating_add(size) > MAX_TOTAL_BYTES
            {
                *skipped += 1;
                continue;
            }
            let Ok(f) = fs::File::open(&path) else {
                *skipped += 1;
                continue;
            };
            let mut data = Vec::new();
            if f.take(MAX_FILE_BYTES).read_to_end(&mut data).is_err() {
                *skipped += 1;
                continue;
            }
            *total += data.len() as u64;
            let (lx, d) = js_ast::lex(&data);
            files.push(OutFile {
                size: data.len() as u64,
                sha256: sha256(&data),
                summary: js_ast::summarize(&data, &lx, d),
            });
        } else {
            // Symlinks and special files are never followed.
            *skipped += 1;
        }
    }
}

/// Run the tool on `input` (a target file inside the guest).
pub fn run(cfg: &ToolConfig, input: &Path) -> Result<ToolReport, TypedError> {
    probe(cfg)?;
    let input = fs::canonicalize(input).map_err(|_| err(ErrorCode::NotFound, 1))?;
    let wd = WorkDir::new(cfg.tool.as_str()).map_err(|_| err(ErrorCode::Internal, 2))?;
    let outdir = wd.path().join("out");
    fs::create_dir(&outdir).map_err(|_| err(ErrorCode::Internal, 3))?;
    let started = Instant::now();
    let mut c = command(cfg, wd.path());
    c.args(cfg.tool.args(&input, &outdir));
    let child = spawn_retry(&mut c).map_err(|_| err(ErrorCode::Unsupported, UNSUPPORTED_ABSENT))?;
    let f = wait_bounded(child, cfg.timeout, cfg.max_output)?;
    let status = if f.status.success() {
        RunStatus::Ok
    } else if f.status.code().is_some() {
        RunStatus::NonZeroExit
    } else {
        RunStatus::Signaled
    };
    let mut files = Vec::new();
    let (mut skipped, mut total) = (0u64, 0u64);
    collect(&outdir, 0, &mut files, &mut skipped, &mut total);
    files.sort_by_key(|a| a.sha256);
    Ok(ToolReport {
        tool: cfg.tool,
        status,
        exit_code: f.status.code(),
        stdout_bytes: f.stdout.1,
        stderr_bytes: f.stderr.1,
        output_truncated: f.stdout.2 || f.stderr.2,
        files,
        skipped_files: skipped,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

impl ToolReport {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_name("tool", self.tool.as_str());
        j.field_name("pinned_version", self.tool.pinned_version());
        j.field_name("status", self.status.as_str());
        j.key("exit_code");
        match self.exit_code {
            Some(c) => j.i64(i64::from(c)),
            None => j.null(),
        }
        j.field_u64("stdout_bytes", self.stdout_bytes);
        j.field_u64("stderr_bytes", self.stderr_bytes);
        j.field_bool("output_truncated", self.output_truncated);
        j.field_u64("skipped_files", self.skipped_files);
        j.field_u64("elapsed_ms", self.elapsed_ms);
        j.key("files");
        j.begin_arr();
        for f in &self.files {
            j.begin_obj();
            j.field_u64("size", f.size);
            j.field_digest("sha256", &f.sha256);
            j.key("summary");
            f.summary.write_json(j);
            j.end_obj();
        }
        j.end_arr();
        j.end_obj();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    pub(crate) fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&p)
            .unwrap();
        f.write_all(body.as_bytes()).unwrap();
        f.sync_all().unwrap();
        p
    }

    #[test]
    fn absent_binary_is_unsupported() {
        let mut cfg = ToolConfig::new(Tool::Wakaru);
        cfg.bin = PathBuf::from("/nonexistent/lyse/wakaru");
        let e = run(&cfg, Path::new("/dev/null")).unwrap_err();
        assert_eq!(
            (e.code, e.detail),
            (ErrorCode::Unsupported, UNSUPPORTED_ABSENT)
        );
    }

    #[test]
    fn wrong_version_is_unsupported() {
        let wd = WorkDir::new("t-ver").unwrap();
        let bin = script(wd.path(), "webcrack", "#!/bin/sh\necho 2.15.9\n");
        let mut cfg = ToolConfig::new(Tool::Webcrack);
        cfg.bin = bin;
        let e = probe(&cfg).unwrap_err();
        assert_eq!(
            (e.code, e.detail),
            (ErrorCode::Unsupported, UNSUPPORTED_VERSION)
        );
    }

    #[test]
    fn runs_static_mode_and_reports_files() {
        let wd = WorkDir::new("t-run").unwrap();
        let body = "#!/bin/sh\n\
            if [ \"$1\" = --version ]; then echo 2.16.0; exit 0; fi\n\
            for a in \"$@\"; do [ \"$a\" = --no-deobfuscate ] && ok=1; done\n\
            [ -n \"$ok\" ] || exit 9\n\
            out=\"$4\"\n\
            echo 'var a = 1;' > \"$out/one.js\"\n\
            mkdir \"$out/sub\" && echo 'function f(){}' > \"$out/sub/two.js\"\n\
            ln -s /etc/passwd \"$out/link.js\"\n\
            echo noise; echo noise >&2\n";
        let bin = script(wd.path(), "webcrack", body);
        let input = wd.path().join("in.js");
        fs::write(&input, "var x=1").unwrap();
        let mut cfg = ToolConfig::new(Tool::Webcrack);
        cfg.bin = bin;
        let r = run(&cfg, &input).unwrap();
        assert_eq!(r.status, RunStatus::Ok);
        assert_eq!(r.files.len(), 2);
        assert_eq!(r.skipped_files, 1);
        assert_eq!(r.stdout_bytes, 6);
        assert_eq!(r.stderr_bytes, 6);
        assert_eq!(r.files.iter().map(|f| f.summary.functions).sum::<u64>(), 1);
    }

    #[test]
    fn timeout_kills_child() {
        let wd = WorkDir::new("t-timeout").unwrap();
        let body =
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 1.17.0; exit 0; fi\nexec sleep 30\n";
        let bin = script(wd.path(), "wakaru", body);
        let mut cfg = ToolConfig::new(Tool::Wakaru);
        cfg.bin = bin;
        cfg.timeout = Duration::from_millis(200);
        let input = wd.path().join("in.js");
        fs::write(&input, "1").unwrap();
        let started = Instant::now();
        let e = run(&cfg, &input).unwrap_err();
        assert_eq!(e.code, ErrorCode::Timeout);
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
