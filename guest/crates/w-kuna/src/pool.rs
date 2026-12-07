#![forbid(unsafe_code)]

//! Bounded pool of pinned `kuna` CLI subprocesses (§8.2 T2, INV-2A-5, INV-RED-5).
//!
//! `kuna` v1.1013 has no server mode, so each job is one `kuna decompile ... --json`
//! process. The pool bounds how many run at once, enforces a per-function
//! wall-clock timeout and a stdout byte cap, and kills runaway processes.
//!
//! When a jail binary is configured, every process starts as
//! `lyse-jail --profile strict-rust [jail args] -- kuna ...`. `lyse-jail` arms
//! `PR_SET_PDEATHSIG` for its child, so killing the launcher also kills `kuna`.
//!
//! Subprocess stderr is read inside this process only. It is reduced to a closed
//! [`StderrClass`] for exit diagnostics and its bytes are dropped; they never
//! reach the host (INV-RED-5).

use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use lyse_proto::wire::{ErrorCode, TypedError};

/// Default `kuna` path inside the Zone 2A analysis image.
pub const DEFAULT_KUNA_BIN: &str = "/usr/bin/kuna";
/// Default per-function wall-clock timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default cap on one process's stdout.
pub const DEFAULT_MAX_OUTPUT: usize = 4 * 1024 * 1024;
/// Smallest and largest default pool size.
pub const MIN_DEFAULT_POOL: usize = 2;
pub const MAX_DEFAULT_POOL: usize = 4;
/// Hard upper bound on a configured pool size.
pub const MAX_POOL_SIZE: usize = 64;
/// Bytes of stderr kept in memory for classification. The rest is drained and dropped.
const MAX_STDERR_CAPTURE: usize = 64 * 1024;
/// Environment variables passed through to `kuna`. Everything else is cleared.
pub const ENV_PASSTHROUGH: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "XDG_CACHE_HOME",
    "KUNA_SPECS",
    "KUNA_DECOMP_DBG",
];
/// `ETXTBSY` on Linux and macOS.
const ETXTBSY: i32 = 26;

/// Pool size from the host CPU count, clamped to 2..=4.
pub fn default_pool_size() -> usize {
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(MIN_DEFAULT_POOL)
        .clamp(MIN_DEFAULT_POOL, MAX_DEFAULT_POOL)
}

/// Pool configuration.
#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// The pinned `kuna` binary.
    pub kuna_bin: PathBuf,
    /// Optional `lyse-jail` launcher. When set, `kuna` runs under `--profile strict-rust`.
    pub jail_bin: Option<PathBuf>,
    /// Extra `lyse-jail` options placed before `--` (for example `--ro <path>`).
    pub jail_args: Vec<OsString>,
    /// Maximum number of concurrent `kuna` processes.
    pub size: usize,
    /// Per-function wall-clock timeout.
    pub timeout: Duration,
    /// Stdout byte cap per process.
    pub max_output: usize,
    /// The complete environment given to `kuna`.
    pub env: Vec<(OsString, OsString)>,
}

impl PoolConfig {
    /// Defaults with the [`ENV_PASSTHROUGH`] variables copied from this process.
    pub fn new(kuna_bin: impl Into<PathBuf>) -> Self {
        Self {
            kuna_bin: kuna_bin.into(),
            jail_bin: None,
            jail_args: Vec::new(),
            size: default_pool_size(),
            timeout: DEFAULT_TIMEOUT,
            max_output: DEFAULT_MAX_OUTPUT,
            env: default_env(),
        }
    }
}

/// The passthrough variables from this process, plus `KUNA_DECODE_JOBS=1` so a
/// pooled process never fans out its own decode lanes.
pub fn default_env() -> Vec<(OsString, OsString)> {
    let mut env: Vec<(OsString, OsString)> = ENV_PASSTHROUGH
        .iter()
        .filter_map(|k| std::env::var_os(k).map(|v| (OsString::from(k), v)))
        .collect();
    env.push(("KUNA_DECODE_JOBS".into(), "1".into()));
    env
}

/// How a finished process exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitInfo {
    Code(i32),
    Signal(i32),
    Unknown,
}

impl ExitInfo {
    fn from_status(st: ExitStatus) -> Self {
        if let Some(c) = st.code() {
            return Self::Code(c);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            if let Some(s) = st.signal() {
                return Self::Signal(s);
            }
        }
        Self::Unknown
    }

    pub fn success(self) -> bool {
        self == Self::Code(0)
    }

    /// Numeric detail for a [`TypedError`]: the exit code, or 128 + signal.
    pub fn detail(self) -> u64 {
        match self {
            Self::Code(c) => u64::from(c.unsigned_abs()),
            Self::Signal(s) => 128 + u64::from(s.unsigned_abs()),
            Self::Unknown => 0,
        }
    }
}

/// Closed classification of a process's stderr. The bytes themselves are dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StderrClass {
    Empty,
    /// `kuna` reported its per-function decompile budget was exceeded.
    BudgetExceeded,
    /// `kuna` reported its per-function memory limit was exceeded.
    MemoryLimit,
    Other,
}

impl StderrClass {
    /// Classify engine text (stderr or a JSON `error` field) into a closed class.
    pub fn classify(bytes: &[u8]) -> Self {
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Self::Empty;
        }
        if contains(bytes, b"budget exceeded") {
            Self::BudgetExceeded
        } else if contains(bytes, b"memory limit exceeded") {
            Self::MemoryLimit
        } else {
            Self::Other
        }
    }

    /// The error code a failed run with this stderr maps to.
    pub fn error_code(self) -> ErrorCode {
        match self {
            Self::BudgetExceeded => ErrorCode::Timeout,
            Self::MemoryLimit => ErrorCode::SizeLimitExceeded,
            Self::Empty | Self::Other => ErrorCode::WorkerFailed,
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Output of a process that finished inside its budget.
#[derive(Debug)]
pub struct KunaOutput {
    pub stdout: Vec<u8>,
    pub exit: ExitInfo,
    pub stderr_class: StderrClass,
}

/// Arguments for one `kuna decompile` call. `kuna`'s own cooperative deadline
/// (`--max-fn-seconds`) is set to the pool timeout, rounded up to whole seconds.
pub fn kuna_decompile_args(sample: &Path, entry_va: u64, timeout: Duration) -> Vec<OsString> {
    let secs = timeout.as_secs() + u64::from(timeout.subsec_nanos() > 0);
    vec![
        "decompile".into(),
        sample.as_os_str().to_owned(),
        format!("0x{entry_va:x}").into(),
        "--addr".into(),
        "--json".into(),
        "--omit".into(),
        "aliases,ranges,line_mappings,types".into(),
        "--max-fn-seconds".into(),
        secs.max(1).to_string().into(),
    ]
}

#[derive(Default)]
struct Slots {
    in_flight: usize,
    peak: usize,
}

/// A bounded pool of `kuna` subprocesses. Safe to share across threads.
pub struct KunaPool {
    cfg: PoolConfig,
    slots: Mutex<Slots>,
    cv: Condvar,
}

struct SlotGuard<'a>(&'a KunaPool);

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        let mut s = self.0.slots.lock().unwrap_or_else(|e| e.into_inner());
        s.in_flight -= 1;
        drop(s);
        self.0.cv.notify_one();
    }
}

enum ReadOutcome {
    Done(Vec<u8>),
    Overflow,
    Failed,
}

impl KunaPool {
    pub fn new(mut cfg: PoolConfig) -> Self {
        cfg.size = cfg.size.clamp(1, MAX_POOL_SIZE);
        Self {
            cfg,
            slots: Mutex::new(Slots::default()),
            cv: Condvar::new(),
        }
    }

    pub fn config(&self) -> &PoolConfig {
        &self.cfg
    }

    /// Highest number of processes that ran at once since the pool was created.
    pub fn peak_in_flight(&self) -> usize {
        self.slots.lock().unwrap_or_else(|e| e.into_inner()).peak
    }

    /// Processes running right now. Zero whenever no request is in progress:
    /// every slot is released when its request ends, however it ends.
    pub fn in_flight(&self) -> usize {
        self.slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .in_flight
    }

    /// Decompile one function of `sample` at `entry_va`.
    pub fn decompile(&self, sample: &Path, entry_va: u64) -> Result<KunaOutput, TypedError> {
        self.run(&kuna_decompile_args(sample, entry_va, self.cfg.timeout))
    }

    fn acquire(&self) -> SlotGuard<'_> {
        let mut s = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        while s.in_flight >= self.cfg.size {
            s = self.cv.wait(s).unwrap_or_else(|e| e.into_inner());
        }
        s.in_flight += 1;
        s.peak = s.peak.max(s.in_flight);
        SlotGuard(self)
    }

    fn command(&self, args: &[OsString]) -> Command {
        let mut cmd = match &self.cfg.jail_bin {
            Some(jail) => {
                let mut c = Command::new(jail);
                c.arg("--profile").arg("strict-rust");
                c.args(&self.cfg.jail_args);
                c.arg("--").arg(&self.cfg.kuna_bin);
                c
            }
            None => Command::new(&self.cfg.kuna_bin),
        };
        cmd.args(args)
            .env_clear()
            .envs(
                self.cfg
                    .env
                    .iter()
                    .map(|(k, v)| (k.as_os_str(), v.as_os_str())),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    fn spawn(&self, args: &[OsString]) -> Result<Child, TypedError> {
        let mut attempt = 0;
        loop {
            match self.command(args).spawn() {
                Ok(c) => return Ok(c),
                // A concurrent fork can briefly hold a freshly written binary open.
                Err(e) if e.raw_os_error() == Some(ETXTBSY) && attempt < 20 => {
                    attempt += 1;
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(TypedError::new(ErrorCode::TierUnavailable, 0));
                }
                Err(e) => {
                    let errno = e.raw_os_error().unwrap_or(0);
                    return Err(TypedError::new(
                        ErrorCode::WorkerFailed,
                        u64::from(errno.unsigned_abs()),
                    ));
                }
            }
        }
    }

    /// Run `kuna <args>` in a pool slot. A process that exits within the budget
    /// returns `Ok` whatever its exit status, because `kuna` writes its JSON
    /// document even when a function fails.
    pub fn run(&self, args: &[OsString]) -> Result<KunaOutput, TypedError> {
        let _slot = self.acquire();
        let deadline = Instant::now() + self.cfg.timeout;
        let mut child = self.spawn(args)?;

        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            kill(&mut child);
            return Err(TypedError::new(ErrorCode::Internal, 0));
        };

        let cap = self.cfg.max_output;
        let (out_tx, out_rx) = mpsc::channel();
        // Reader threads are detached: a killed process can leave a grandchild
        // holding a pipe open, and the pool must not wait for it.
        thread::spawn(move || {
            let _ = out_tx.send(read_capped(stdout, cap));
        });
        let (err_tx, err_rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = err_tx.send(read_stderr(stderr));
        });

        let timeout_err = TypedError::new(ErrorCode::Timeout, millis(self.cfg.timeout));
        let stdout = match out_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(ReadOutcome::Done(b)) => b,
            Ok(ReadOutcome::Overflow) => {
                kill(&mut child);
                return Err(TypedError::new(ErrorCode::SizeLimitExceeded, cap as u64));
            }
            Ok(ReadOutcome::Failed) | Err(RecvTimeoutError::Disconnected) => {
                kill(&mut child);
                return Err(TypedError::new(ErrorCode::WorkerFailed, 0));
            }
            Err(RecvTimeoutError::Timeout) => {
                kill(&mut child);
                return Err(timeout_err);
            }
        };

        let status = match wait_until(&mut child, deadline) {
            Some(st) => st,
            None => {
                kill(&mut child);
                return Err(timeout_err);
            }
        };

        // The process is gone. Give stderr a short grace period; a grandchild
        // that still holds the pipe just leaves the class unknown.
        let stderr_class = err_rx
            .recv_timeout(Duration::from_millis(100))
            .map(|b| StderrClass::classify(&b))
            .unwrap_or(StderrClass::Other);

        Ok(KunaOutput {
            stdout,
            exit: ExitInfo::from_status(status),
            stderr_class,
        })
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn kill(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Poll for exit until `deadline`, backing off from 1 ms to 10 ms.
fn wait_until(child: &mut Child, deadline: Instant) -> Option<ExitStatus> {
    let mut nap = Duration::from_millis(1);
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return Some(st),
            Ok(None) => {}
            Err(_) => return None,
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        thread::sleep(nap.min(deadline - now));
        nap = (nap * 2).min(Duration::from_millis(10));
    }
}

fn read_capped(mut r: impl Read, cap: usize) -> ReadOutcome {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        match r.read(&mut chunk) {
            Ok(0) => return ReadOutcome::Done(buf),
            Ok(n) => {
                if buf.len() + n > cap {
                    return ReadOutcome::Overflow;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return ReadOutcome::Failed,
        }
    }
}

/// Keep the first [`MAX_STDERR_CAPTURE`] bytes and drain the rest, so a chatty
/// process never blocks on a full stderr pipe.
fn read_stderr(mut r: impl Read) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match r.read(&mut chunk) {
            Ok(0) => return kept,
            Ok(n) => {
                let room = MAX_STDERR_CAPTURE.saturating_sub(kept.len());
                kept.extend_from_slice(&chunk[..n.min(room)]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return kept,
        }
    }
}

/// Convenience for building argument vectors in tests and callers.
pub fn os_args<I, S>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    args.into_iter().map(|a| a.as_ref().to_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{TempDir, write_script};
    use std::sync::Arc;

    fn pool(script: &Path, size: usize, timeout_ms: u64, cap: usize) -> KunaPool {
        let mut cfg = PoolConfig::new(script);
        cfg.size = size;
        cfg.timeout = Duration::from_millis(timeout_ms);
        cfg.max_output = cap;
        KunaPool::new(cfg)
    }

    /// A mock `kuna` whose behaviour depends on the address argument (`$3`).
    const MOCK: &str = r#"#!/bin/sh
case "$3" in
  0x1000) printf '{"ok":true}' ;;
  0x2000) exec sleep 30 ;;
  0x2001) sleep 30; echo late ;;
  0x3000) exec yes AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ;;
  0x4000) echo 'boom' >&2; kill -SEGV $$ ;;
  0x5000) echo 'error: per-function decompile budget exceeded (5 s) in heritage' >&2; exit 1 ;;
  0x6000) sleep 0.3; printf '{"slow":true}' ;;
  0x7000) printf '%s|%s|%s|%s|%s|%s|%s|%s|%s' "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9"; printf '|%s' "$KUNA_DECODE_JOBS" "$LYSE_SECRET_ENV" ;;
  *) exit 2 ;;
esac
"#;

    fn mock() -> (TempDir, PathBuf) {
        let dir = TempDir::new("pool");
        let path = write_script(&dir, "kuna", MOCK);
        (dir, path)
    }

    #[test]
    fn decompile_args_shape() {
        let args =
            kuna_decompile_args(Path::new("/s/a.out"), 0x401000, Duration::from_millis(5200));
        assert_eq!(
            args,
            os_args([
                "decompile",
                "/s/a.out",
                "0x401000",
                "--addr",
                "--json",
                "--omit",
                "aliases,ranges,line_mappings,types",
                "--max-fn-seconds",
                "6",
            ])
        );
    }

    #[test]
    fn passes_args_and_scrubbed_env() {
        let (_d, kuna) = mock();
        let p = pool(&kuna, 2, 5000, 1 << 20);
        let out = p.decompile(Path::new("/tmp/sample.bin"), 0x7000).unwrap();
        assert!(out.exit.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            s,
            "decompile|/tmp/sample.bin|0x7000|--addr|--json|--omit|aliases,ranges,line_mappings,types|--max-fn-seconds|5|1|"
        );
    }

    #[test]
    fn success_returns_stdout() {
        let (_d, kuna) = mock();
        let p = pool(&kuna, 2, 5000, 1 << 20);
        let out = p.decompile(Path::new("/x"), 0x1000).unwrap();
        assert_eq!(out.stdout, br#"{"ok":true}"#);
        assert_eq!(out.exit, ExitInfo::Code(0));
        assert_eq!(out.stderr_class, StderrClass::Empty);
    }

    #[test]
    fn timeout_kills_runaway() {
        let (_d, kuna) = mock();
        let p = pool(&kuna, 1, 300, 1 << 20);
        let t = Instant::now();
        let err = p.decompile(Path::new("/x"), 0x2000).unwrap_err();
        assert_eq!(err.code, ErrorCode::Timeout);
        assert_eq!(err.detail, 300);
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "took {:?}",
            t.elapsed()
        );
    }

    #[test]
    fn timeout_returns_even_when_grandchild_holds_pipe() {
        let (_d, kuna) = mock();
        let p = pool(&kuna, 1, 300, 1 << 20);
        let t = Instant::now();
        let err = p.decompile(Path::new("/x"), 0x2001).unwrap_err();
        assert_eq!(err.code, ErrorCode::Timeout);
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "took {:?}",
            t.elapsed()
        );
        // The slot was released: the next job runs.
        assert!(p.decompile(Path::new("/x"), 0x1000).is_ok());
    }

    #[test]
    fn output_cap_kills_flood() {
        let (_d, kuna) = mock();
        let p = pool(&kuna, 1, 5000, 4096);
        let err = p.decompile(Path::new("/x"), 0x3000).unwrap_err();
        assert_eq!(err.code, ErrorCode::SizeLimitExceeded);
        assert_eq!(err.detail, 4096);
    }

    #[test]
    fn crash_is_reported_and_pool_recovers() {
        let (_d, kuna) = mock();
        let p = pool(&kuna, 1, 5000, 1 << 20);
        let out = p.decompile(Path::new("/x"), 0x4000).unwrap();
        assert_eq!(out.exit, ExitInfo::Signal(11));
        assert_eq!(out.exit.detail(), 139);
        assert_eq!(out.stderr_class, StderrClass::Other);
        for _ in 0..3 {
            let ok = p.decompile(Path::new("/x"), 0x1000).unwrap();
            assert!(ok.exit.success());
        }
    }

    #[test]
    fn budget_stderr_is_classified() {
        let (_d, kuna) = mock();
        let p = pool(&kuna, 1, 5000, 1 << 20);
        let out = p.decompile(Path::new("/x"), 0x5000).unwrap();
        assert_eq!(out.exit, ExitInfo::Code(1));
        assert_eq!(out.stderr_class, StderrClass::BudgetExceeded);
        assert_eq!(out.stderr_class.error_code(), ErrorCode::Timeout);
    }

    #[test]
    fn missing_binary_is_tier_unavailable() {
        let p = pool(Path::new("/nonexistent/lyse/kuna"), 1, 1000, 1024);
        let err = p.decompile(Path::new("/x"), 0x1000).unwrap_err();
        assert_eq!(err.code, ErrorCode::TierUnavailable);
    }

    #[test]
    fn concurrent_dispatch_is_bounded() {
        let (_d, kuna) = mock();
        let p = Arc::new(pool(&kuna, 2, 10_000, 1 << 20));
        let t = Instant::now();
        let handles: Vec<_> = (0..6)
            .map(|_| {
                let p = Arc::clone(&p);
                thread::spawn(move || p.decompile(Path::new("/x"), 0x6000))
            })
            .collect();
        for h in handles {
            let out = h.join().unwrap().unwrap();
            assert_eq!(out.stdout, br#"{"slow":true}"#);
        }
        let elapsed = t.elapsed();
        assert_eq!(p.peak_in_flight(), 2);
        // Six 300 ms jobs on two slots need at least three rounds.
        assert!(elapsed >= Duration::from_millis(850), "took {elapsed:?}");
    }

    #[test]
    fn jail_wraps_command() {
        let dir = TempDir::new("jail");
        // A fake jail that checks its own arguments, then runs the command after `--`.
        let jail = write_script(
            &dir,
            "lyse-jail",
            "#!/bin/sh\n[ \"$1\" = --profile ] && [ \"$2\" = strict-rust ] && [ \"$3\" = --ro ] || exit 9\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n",
        );
        let (_d, kuna) = mock();
        let mut cfg = PoolConfig::new(&kuna);
        cfg.jail_bin = Some(jail);
        cfg.jail_args = os_args(["--ro", "/x"]);
        let p = KunaPool::new(cfg);
        let out = p.decompile(Path::new("/x"), 0x1000).unwrap();
        assert!(out.exit.success());
        assert_eq!(out.stdout, br#"{"ok":true}"#);
    }

    #[test]
    fn stderr_classification() {
        assert_eq!(StderrClass::classify(b" \n"), StderrClass::Empty);
        assert_eq!(
            StderrClass::classify(b"error: per-function memory limit exceeded"),
            StderrClass::MemoryLimit
        );
        assert_eq!(StderrClass::classify(b"panic"), StderrClass::Other);
    }
}
