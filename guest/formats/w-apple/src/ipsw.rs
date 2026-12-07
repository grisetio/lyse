#![forbid(unsafe_code)]

//! Subprocess adapter for the pinned `ipsw` tool (`3.1.758`), used for
//! `ipsw class-dump`.
//!
//! - A missing binary, or one whose `version` output lacks the pinned
//!   version, yields a typed `E_UNSUPPORTED`.
//! - The child gets an empty environment, a fresh working directory, no stdin,
//!   a wall-clock timeout, and output caps.
//! - Its stdout (Objective-C headers built from target names) is never
//!   forwarded. The adapter reports byte counts, a SHA-256, and closed
//!   declaration counts. Stderr is counted and dropped (INV-RED-5).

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

pub const IPSW_VERSION: &str = "3.1.758";
pub const DEFAULT_IPSW_BIN: &str = "/usr/bin/ipsw";
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_MAX_OUTPUT: usize = 64 << 20;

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
            bin: PathBuf::from(DEFAULT_IPSW_BIN),
            timeout: DEFAULT_TIMEOUT,
            max_output: DEFAULT_MAX_OUTPUT,
        }
    }
}

/// Closed counts over class-dump output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DumpSummary {
    pub lines: u64,
    pub interfaces: u64,
    pub protocols: u64,
    pub categories: u64,
    pub instance_methods: u64,
    pub class_methods: u64,
    pub properties: u64,
    pub ivar_blocks: u64,
}

/// Count Objective-C declarations line by line without keeping any text.
pub fn summarize_dump(src: &[u8]) -> DumpSummary {
    let mut s = DumpSummary::default();
    for line in src.split(|&c| c == b'\n') {
        if line.is_empty() {
            continue;
        }
        s.lines += 1;
        let t = line.trim_ascii_start();
        if t.starts_with(b"@interface") {
            s.interfaces += 1;
            // `@interface Name (Category)` declares a category.
            if t.contains(&b'(') && !t.contains(&b':') {
                s.categories += 1;
            }
            if t.ends_with(b"{") {
                s.ivar_blocks += 1;
            }
        } else if t.starts_with(b"@protocol") && !t.ends_with(b";") {
            s.protocols += 1;
        } else if t.starts_with(b"@property") {
            s.properties += 1;
        } else if t.starts_with(b"- (") || t.starts_with(b"-(") {
            s.instance_methods += 1;
        } else if t.starts_with(b"+ (") || t.starts_with(b"+(") {
            s.class_methods += 1;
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
    pub summary: DumpSummary,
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
        let p = std::env::temp_dir().join(format!(
            "lyse-wapple-ipsw-{}-{nanos}-{n}",
            std::process::id()
        ));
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
    c.arg("version");
    let child = spawn_retry(&mut c).map_err(|_| unsupported(UNSUPPORTED_ABSENT))?;
    let (status, out, _) = wait_bounded(child, Duration::from_secs(10).min(cfg.timeout), 4096)?;
    if status.success() && version_matches(&out.0) {
        Ok(())
    } else {
        Err(unsupported(UNSUPPORTED_VERSION))
    }
}

/// The pinned version must appear as a whole token (`3.1.758`, not
/// `3.1.7580`).
fn version_matches(out: &[u8]) -> bool {
    let want = IPSW_VERSION.as_bytes();
    out.windows(want.len()).enumerate().any(|(i, w)| {
        w == want
            && !out
                .get(i + want.len())
                .is_some_and(|c| c.is_ascii_digit() || *c == b'.')
            && !(i > 0 && out[i - 1].is_ascii_digit())
    })
}

/// Run `ipsw class-dump` on one Mach-O file.
pub fn run(cfg: &Config, input: &Path) -> Result<Report, TypedError> {
    probe(cfg)?;
    let input = fs::canonicalize(input).map_err(|_| TypedError::new(ErrorCode::NotFound, 1))?;
    let wd = WorkDir::new().map_err(|_| TypedError::new(ErrorCode::Internal, 2))?;
    let started = Instant::now();
    let mut c = command(cfg, &wd.0);
    c.env("HOME", &wd.0).arg("class-dump").arg(&input);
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
        summary: summarize_dump(&out.0),
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

impl Report {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_name("tool", "ipsw");
        j.field_name("subcommand", "class-dump");
        j.field_name("pinned_version", IPSW_VERSION);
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
            ("interfaces", s.interfaces),
            ("protocols", s.protocols),
            ("categories", s.categories),
            ("instance_methods", s.instance_methods),
            ("class_methods", s.class_methods),
            ("properties", s.properties),
            ("ivar_blocks", s.ivar_blocks),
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
        let p = dir.join("ipsw");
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
    fn dump_summary_counts() {
        let s = summarize_dump(
            b"@protocol P;\n@protocol Q <NSObject>\n- (void)q;\n@end\n\n@interface A : NSObject {\n    int _x;\n}\n@property (nonatomic) int x;\n+ (id)shared;\n- (void)run:(id)a;\n-(int)x;\n@end\n@interface A (Extra)\n- (void)more;\n@end\n",
        );
        assert_eq!((s.interfaces, s.protocols, s.categories), (2, 1, 1));
        assert_eq!(
            (
                s.instance_methods,
                s.class_methods,
                s.properties,
                s.ivar_blocks
            ),
            (4, 1, 1, 1)
        );
        assert_eq!(s.lines, 15);
    }

    #[test]
    fn version_must_match_whole_token() {
        assert!(version_matches(b"Version: 3.1.758, BuildCommit: abc\n"));
        assert!(!version_matches(b"3.1.7580"));
        assert!(!version_matches(b"13.1.758"));
        assert!(!version_matches(b"3.1.75"));
    }

    #[test]
    fn absent_and_wrong_version() {
        let cfg = Config {
            bin: PathBuf::from("/nonexistent/lyse/ipsw"),
            ..Config::default()
        };
        let e = run(&cfg, Path::new("/dev/null")).unwrap_err();
        assert_eq!(
            (e.code, e.detail),
            (ErrorCode::Unsupported, UNSUPPORTED_ABSENT)
        );
        assert_eq!(e.to_string(), "E_UNSUPPORTED(1)");
        let wd = WorkDir::new().unwrap();
        let cfg = Config {
            bin: script(&wd.0, "#!/bin/sh\necho 3.1.757\n"),
            ..Config::default()
        };
        assert_eq!(probe(&cfg).unwrap_err().detail, UNSUPPORTED_VERSION);
    }

    #[test]
    fn runs_with_timeout_and_caps() {
        let wd = WorkDir::new().unwrap();
        let input = wd.0.join("bin");
        fs::write(&input, b"x").unwrap();
        let cfg = Config {
            bin: script(
                &wd.0,
                "#!/bin/sh\nif [ \"$1\" = version ]; then echo 'Version: 3.1.758'; exit 0; fi\n[ \"$1\" = class-dump ] || exit 9\necho '@interface A : NSObject'\necho '- (void)f;'\necho err >&2\nexit 1\n",
            ),
            ..Config::default()
        };
        let r = run(&cfg, &input).unwrap();
        assert_eq!(r.status, RunStatus::NonZeroExit);
        assert_eq!(r.exit_code, Some(1));
        assert_eq!((r.summary.interfaces, r.summary.instance_methods), (1, 1));
        assert_eq!(r.stderr_bytes, 4);

        let wd2 = WorkDir::new().unwrap();
        let cfg = Config {
            bin: script(
                &wd2.0,
                "#!/bin/sh\nif [ \"$1\" = version ]; then echo 3.1.758; exit 0; fi\nwhile :; do :; done\n",
            ),
            timeout: Duration::from_millis(200),
            ..Config::default()
        };
        assert_eq!(run(&cfg, &input).unwrap_err().code, ErrorCode::Timeout);
    }
}
