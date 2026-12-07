#![forbid(unsafe_code)]

//! Subprocess adapter for the pinned `pycdc` decompiler (ejfkdev Rust port,
//! `0.8.4`).
//!
//! - A missing binary, or one whose `--version` lacks the pinned version,
//!   yields a typed `E_UNSUPPORTED`.
//! - The child gets an empty environment, a fresh working directory, no stdin,
//!   a wall-clock timeout, and output caps.
//! - Its stdout (decompiled Python, derived from the target) is never
//!   forwarded. The adapter reports the byte count, a SHA-256, and closed
//!   syntax counts from a small Python scanner. Stderr is counted and dropped
//!   (INV-RED-5).

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use lyse_proto::hash::sha256;
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::out::JsonOut;

pub const PYCDC_VERSION: &str = "0.8.4";
pub const DEFAULT_PYCDC_BIN: &str = "/usr/bin/pycdc";
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_MAX_OUTPUT: usize = 16 << 20;

pub const UNSUPPORTED_ABSENT: u64 = 1;
pub const UNSUPPORTED_VERSION: u64 = 2;

#[derive(Debug, Clone)]
pub struct Config {
    pub bin: PathBuf,
    pub timeout: Duration,
    pub max_output: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bin: PathBuf::from(DEFAULT_PYCDC_BIN),
            timeout: DEFAULT_TIMEOUT,
            max_output: DEFAULT_MAX_OUTPUT,
        }
    }
}

/// Closed counts over decompiled Python text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PySummary {
    pub lines: u64,
    pub defs: u64,
    pub classes: u64,
    pub imports: u64,
    pub lambdas: u64,
    pub strings: u64,
    pub comments: u64,
    pub identifiers: u64,
    pub incomplete_markers: u64,
}

/// Count Python syntax without keeping any text.
pub fn summarize_python(src: &[u8]) -> PySummary {
    let mut s = PySummary {
        lines: src.iter().filter(|&&c| c == b'\n').count() as u64,
        ..PySummary::default()
    };
    let mut i = 0;
    while i < src.len() {
        let c = src[i];
        if c == b'#' {
            let end = src[i..]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(src.len(), |n| i + n);
            if src[i..end].windows(10).any(|w| w == b"Decompyle ")
                || src[i..end].starts_with(b"# WARNING")
            {
                s.incomplete_markers += 1;
            }
            s.comments += 1;
            i = end;
        } else if c == b'"' || c == b'\'' {
            let triple = src.get(i..i + 3).is_some_and(|t| t[1] == c && t[2] == c);
            let q = if triple { 3 } else { 1 };
            let mut j = i + q;
            while j < src.len() {
                if src[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if triple {
                    if src.get(j..j + 3).is_some_and(|t| t.iter().all(|&x| x == c)) {
                        j += 3;
                        break;
                    }
                } else if src[j] == c || src[j] == b'\n' {
                    j += 1;
                    break;
                }
                j += 1;
            }
            s.strings += 1;
            i = j.min(src.len());
        } else if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 {
            let start = i;
            while i < src.len()
                && (src[i].is_ascii_alphanumeric() || src[i] == b'_' || src[i] >= 0x80)
            {
                i += 1;
            }
            match &src[start..i] {
                b"def" => s.defs += 1,
                b"class" => s.classes += 1,
                b"import" => s.imports += 1,
                b"lambda" => s.lambdas += 1,
                // String prefixes (r, b, f, u, rb, ...) glued to a quote.
                w if w.len() <= 2 && src.get(i).is_some_and(|&q| q == b'"' || q == b'\'') => {}
                _ => s.identifiers += 1,
            }
        } else {
            i += 1;
        }
    }
    s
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
pub struct Report {
    pub status: RunStatus,
    pub exit_code: Option<i32>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub output_truncated: bool,
    /// SHA-256 of the kept (capped) stdout.
    pub output_sha256: [u8; 32],
    pub summary: PySummary,
    pub elapsed_ms: u64,
}

struct WorkDir(PathBuf);

static COUNTER: AtomicUsize = AtomicUsize::new(0);

impl WorkDir {
    fn new() -> std::io::Result<Self> {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let p =
            std::env::temp_dir().join(format!("lyse-wpy-pycdc-{}-{nanos}-{n}", std::process::id()));
        fs::create_dir(&p)?;
        Ok(Self(p))
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

type Drained = (Vec<u8>, u64, bool);

fn drain<R: Read + Send + 'static>(mut r: R, cap: usize) -> thread::JoinHandle<Drained> {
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
        (kept, total, total > cap as u64)
    })
}

fn wait_bounded(
    mut child: Child,
    timeout: Duration,
    cap: usize,
) -> Result<(std::process::ExitStatus, Drained, Drained), TypedError> {
    let out = child.stdout.take().map(|p| drain(p, cap));
    let errp = child.stderr.take().map(|p| drain(p, cap));
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(TypedError::new(
                    ErrorCode::Timeout,
                    timeout.as_millis() as u64,
                ));
            }
            Ok(None) => thread::sleep(Duration::from_millis(5)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(TypedError::new(ErrorCode::WorkerFailed, 1));
            }
        }
    };
    let join =
        |h: Option<thread::JoinHandle<Drained>>| h.and_then(|h| h.join().ok()).unwrap_or_default();
    Ok((status, join(out), join(errp)))
}

fn command(cfg: &Config, cwd: &Path) -> Command {
    let mut c = Command::new(&cfg.bin);
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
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

/// Check that the binary exists and reports the pinned version.
pub fn probe(cfg: &Config) -> Result<(), TypedError> {
    let unsupported = |d| TypedError::new(ErrorCode::Unsupported, d);
    if !fs::metadata(&cfg.bin).is_ok_and(|m| m.is_file()) {
        return Err(unsupported(UNSUPPORTED_ABSENT));
    }
    let wd = WorkDir::new().map_err(|_| TypedError::new(ErrorCode::Internal, 1))?;
    let mut c = command(cfg, &wd.0);
    c.arg("--version");
    let child = spawn_retry(&mut c).map_err(|_| unsupported(UNSUPPORTED_ABSENT))?;
    let (status, out, _) = wait_bounded(child, Duration::from_secs(10).min(cfg.timeout), 4096)?;
    let want = PYCDC_VERSION.as_bytes();
    if status.success() && out.0.windows(want.len()).any(|w| w == want) {
        Ok(())
    } else {
        Err(unsupported(UNSUPPORTED_VERSION))
    }
}

/// Decompile one `.pyc` file.
pub fn run(cfg: &Config, input: &Path) -> Result<Report, TypedError> {
    probe(cfg)?;
    let input = fs::canonicalize(input).map_err(|_| TypedError::new(ErrorCode::NotFound, 1))?;
    let wd = WorkDir::new().map_err(|_| TypedError::new(ErrorCode::Internal, 2))?;
    let started = Instant::now();
    let mut c = command(cfg, &wd.0);
    c.arg(&input);
    let child = spawn_retry(&mut c)
        .map_err(|_| TypedError::new(ErrorCode::Unsupported, UNSUPPORTED_ABSENT))?;
    let (status, out, err) = wait_bounded(child, cfg.timeout, cfg.max_output)?;
    let run_status = if status.success() {
        RunStatus::Ok
    } else if status.code().is_some() {
        RunStatus::NonZeroExit
    } else {
        RunStatus::Signaled
    };
    Ok(Report {
        status: run_status,
        exit_code: status.code(),
        stdout_bytes: out.1,
        stderr_bytes: err.1,
        output_truncated: out.2 || err.2,
        output_sha256: sha256(&out.0),
        summary: summarize_python(&out.0),
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

impl Report {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_name("tool", "pycdc");
        j.field_name("pinned_version", PYCDC_VERSION);
        j.field_name("status", self.status.as_str());
        j.key("exit_code");
        match self.exit_code {
            Some(c) => j.i64(i64::from(c)),
            None => j.null(),
        }
        j.field_u64("stdout_bytes", self.stdout_bytes);
        j.field_u64("stderr_bytes", self.stderr_bytes);
        j.field_bool("output_truncated", self.output_truncated);
        j.field_digest("output_sha256", &self.output_sha256);
        j.field_u64("elapsed_ms", self.elapsed_ms);
        let s = &self.summary;
        j.key("summary");
        j.begin_obj();
        for (k, v) in [
            ("lines", s.lines),
            ("defs", s.defs),
            ("classes", s.classes),
            ("imports", s.imports),
            ("lambdas", s.lambdas),
            ("strings", s.strings),
            ("comments", s.comments),
            ("identifiers", s.identifiers),
            ("incomplete_markers", s.incomplete_markers),
        ] {
            j.field_u64(k, v);
        }
        j.end_obj();
        j.end_obj();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    fn script(dir: &Path, body: &str) -> PathBuf {
        let p = dir.join("pycdc");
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
    fn python_summary_counts() {
        let s = summarize_python(
            b"# Source Generated with Decompyle++\nimport os\nclass A:\n    def f(self, x='#no'):\n        return lambda y: b\"\"\"t\"\"\"\n# WARNING: Decompyle incomplete\n",
        );
        assert_eq!((s.defs, s.classes, s.imports, s.lambdas), (1, 1, 1, 1));
        assert_eq!(s.strings, 2);
        assert_eq!(s.comments, 2);
        assert_eq!(s.incomplete_markers, 1);
        assert_eq!(s.lines, 6);
    }

    #[test]
    fn absent_and_wrong_version() {
        let cfg = Config {
            bin: PathBuf::from("/nonexistent/lyse/pycdc"),
            ..Config::default()
        };
        let e = run(&cfg, Path::new("/dev/null")).unwrap_err();
        assert_eq!(
            (e.code, e.detail),
            (ErrorCode::Unsupported, UNSUPPORTED_ABSENT)
        );
        let wd = WorkDir::new().unwrap();
        let cfg = Config {
            bin: script(&wd.0, "#!/bin/sh\necho 0.8.3\n"),
            ..Config::default()
        };
        assert_eq!(probe(&cfg).unwrap_err().detail, UNSUPPORTED_VERSION);
    }

    #[test]
    fn runs_with_timeout_and_caps() {
        let wd = WorkDir::new().unwrap();
        let input = wd.0.join("m.pyc");
        fs::write(&input, b"x").unwrap();
        let cfg = Config {
            bin: script(
                &wd.0,
                "#!/bin/sh\nif [ \"$1\" = --version ]; then echo pycdc 0.8.4; exit 0; fi\necho 'def f(): pass'\necho err >&2\nexit 1\n",
            ),
            ..Config::default()
        };
        let r = run(&cfg, &input).unwrap();
        assert_eq!(r.status, RunStatus::NonZeroExit);
        assert_eq!(r.summary.defs, 1);
        assert_eq!(r.stderr_bytes, 4);

        let wd2 = WorkDir::new().unwrap();
        let cfg = Config {
            bin: script(
                &wd2.0,
                "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 0.8.4; exit 0; fi\nexec sleep 30\n",
            ),
            timeout: Duration::from_millis(200),
            ..Config::default()
        };
        assert_eq!(run(&cfg, &input).unwrap_err().code, ErrorCode::Timeout);
    }
}
