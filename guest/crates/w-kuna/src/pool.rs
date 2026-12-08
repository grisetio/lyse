#![forbid(unsafe_code)]

//! Bounded pool of pinned `kuna` CLI subprocesses (§8.2 T2, INV-2A-5, INV-RED-5).
//!
//! The pinned `kuna` carries a `serve` mode (`nix/patches/kuna-serve-mode.patch`):
//! `kuna serve <sample> [decompile --json flags]` loads the sample once, then answers
//! each stdin line of `0x<va>` tokens with one compact `kuna decompile --json`
//! document on one stdout line. [`KunaPool::serve_request`] keeps such a server per
//! sample, started on the first T2 request and reused after it, so the load
//! (parse, analysis, function discovery) is paid once instead of per function.
//!
//! A server that sits idle for [`PoolConfig::idle_timeout`] (default 30 s) is shut
//! down by a reaper thread: its stdin is closed and it is reaped, so an idle VM
//! does not keep a loaded program in memory. The next request starts a fresh one.
//! Every server runs with `--max-fn-memory` [`SERVE_MAX_FN_MEMORY_MIB`], so one
//! huge function cannot grow a server without bound.
//!
//! A server is killed and dropped after a timeout, an over-long line, a line that
//! is not JSON, or an unexpected exit; the next request starts a fresh one. A
//! reused server that closes its stdout before answering (for example `SIGXCPU`
//! from the jail's `RLIMIT_CPU` while idle) is replaced and the request retried
//! once. A `kuna` without `serve` exits before it answers its first request: the
//! pool then marks the sample and falls back to one `kuna decompile ... --json`
//! process per function ([`KunaPool::decompile`]).
//!
//! The pool bounds how many requests run at once, enforces a wall-clock timeout
//! per function and a stdout byte cap, and kills runaway processes. Servers stay
//! in `w-kuna`'s process group, so the supervisor's group kill of `w-kuna` also
//! reaches them.
//!
//! When a jail binary is configured, every process starts as
//! `lyse-jail --profile strict-rust [jail args] -- kuna ...`. `lyse-jail` arms
//! `PR_SET_PDEATHSIG` for its child, so killing the launcher also kills `kuna`.
//!
//! Subprocess stderr is read inside this process only. It is reduced to a closed
//! [`StderrClass`] for exit diagnostics and its bytes are dropped; they never
//! reach the host (INV-RED-5).

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use lyse_proto::wire::{ErrorCode, TypedError};

use crate::json::{self, Json};

/// Default `kuna` path inside the Zone 2A analysis image.
pub const DEFAULT_KUNA_BIN: &str = "/usr/bin/kuna";
/// Default per-function wall-clock timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default cap on one process's stdout.
pub const DEFAULT_MAX_OUTPUT: usize = 4 * 1024 * 1024;
/// How long a server may take to exit after its stdin closes before it is killed.
const SERVER_SHUTDOWN_GRACE: Duration = Duration::from_millis(500);
/// Default time a `kuna serve` process may wait for a request before it is shut down.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// `kuna serve --max-fn-memory`: per-function memory cap in MiB.
pub const SERVE_MAX_FN_MEMORY_MIB: u32 = 128;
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
    /// How long an idle `kuna serve` process is kept. `None` keeps it until the
    /// pool is dropped.
    pub idle_timeout: Option<Duration>,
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
            idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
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

/// Arguments for a `kuna serve` process: the `kuna decompile --json` flags of
/// [`kuna_decompile_args`] without the function selection, which comes from stdin,
/// plus the per-function memory cap [`SERVE_MAX_FN_MEMORY_MIB`].
pub fn kuna_serve_args(sample: &Path, timeout: Duration) -> Vec<OsString> {
    let secs = timeout.as_secs() + u64::from(timeout.subsec_nanos() > 0);
    vec![
        "serve".into(),
        sample.as_os_str().to_owned(),
        "--json".into(),
        "--omit".into(),
        "aliases,ranges,line_mappings,types".into(),
        "--max-fn-seconds".into(),
        secs.max(1).to_string().into(),
        "--max-fn-memory".into(),
        SERVE_MAX_FN_MEMORY_MIB.to_string().into(),
    ]
}

/// One `kuna serve` request line: the entry VAs as `0x` hex tokens.
pub fn serve_request_line(entry_vas: &[u64]) -> Vec<u8> {
    let mut line = entry_vas
        .iter()
        .map(|va| format!("0x{va:x}"))
        .collect::<Vec<_>>()
        .join(" ")
        .into_bytes();
    line.push(b'\n');
    line
}

/// What [`KunaPool::serve_request`] produced.
#[derive(Debug)]
pub enum ServeAnswer {
    /// The `kuna decompile --json` document for the requested functions.
    Doc(Json),
    /// This `kuna` has no `serve` mode: use [`KunaPool::decompile`] per function.
    Unsupported,
}

#[derive(Default)]
struct Slots {
    in_flight: usize,
    peak: usize,
}

/// Servers of one sample.
#[derive(Default)]
struct SampleServers {
    /// Live servers waiting for a request.
    idle: Vec<Server>,
    /// A server for this sample exited before answering its first request.
    unsupported: bool,
}

type ServerMap = HashMap<PathBuf, SampleServers>;

/// Server table shared with the idle reaper thread.
#[derive(Default)]
struct Shared {
    servers: Mutex<ServerMap>,
    /// Set when the pool is dropped; the reaper exits.
    closing: Mutex<bool>,
    /// Wakes the reaper on close.
    wake: Condvar,
}

impl Shared {
    fn lock_servers(&self) -> MutexGuard<'_, ServerMap> {
        self.servers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Remove every server idle for at least `idle` and return them with the
    /// time the next remaining server expires.
    fn take_expired(&self, idle: Duration, now: Instant) -> (Vec<Server>, Option<Instant>) {
        let mut expired = Vec::new();
        let mut next: Option<Instant> = None;
        for sample in self.lock_servers().values_mut() {
            let (old, keep): (Vec<Server>, Vec<Server>) = std::mem::take(&mut sample.idle)
                .into_iter()
                .partition(|s| now.saturating_duration_since(s.idle_since) >= idle);
            expired.extend(old);
            for s in &keep {
                let at = s.idle_since + idle;
                next = Some(next.map_or(at, |n| n.min(at)));
            }
            sample.idle = keep;
        }
        (expired, next)
    }
}

/// Shut down servers that stay idle for `idle`, until the pool closes.
fn reap_idle(shared: &Shared, idle: Duration) {
    let mut closing = shared.closing.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        if *closing {
            return;
        }
        drop(closing);
        let now = Instant::now();
        let (expired, next) = shared.take_expired(idle, now);
        // Closing stdin and reaping happens outside the table lock.
        drop(expired);
        // A server parked after this scan expires no earlier than `now + idle`.
        let wait = next.map_or(idle, |at| at.saturating_duration_since(Instant::now()));
        closing = shared.closing.lock().unwrap_or_else(|e| e.into_inner());
        if *closing {
            return;
        }
        closing = shared
            .wake
            .wait_timeout(closing, wait.max(Duration::from_millis(1)))
            .unwrap_or_else(|e| e.into_inner())
            .0;
    }
}

/// A bounded pool of `kuna` subprocesses. Safe to share across threads.
pub struct KunaPool {
    cfg: PoolConfig,
    slots: Mutex<Slots>,
    cv: Condvar,
    shared: Arc<Shared>,
    /// The idle reaper, started with the first server.
    reaper: Mutex<Option<JoinHandle<()>>>,
    /// `kuna serve` processes started so far.
    servers_started: Mutex<u64>,
}

impl Drop for KunaPool {
    fn drop(&mut self) {
        *self
            .shared
            .closing
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = true;
        self.shared.wake.notify_all();
        let reaper = self
            .reaper
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = reaper {
            let _ = h.join();
        }
    }
}

/// What the stdout reader of a server saw.
enum LineEvent {
    /// One line, without its newline.
    Line(Vec<u8>),
    /// A line longer than the output cap.
    Overflow,
    /// End of stream. `partial` is true when an unterminated line came before it.
    Eof { partial: bool },
    /// A read error.
    Failed,
}

/// Why one server exchange failed.
enum ServeFail {
    /// End of stream before a complete answer.
    Closed {
        partial: bool,
    },
    Timeout,
    Overflow,
    /// A line that is not a JSON document: the stream is no longer trusted.
    Malformed,
    Io,
}

/// One live `kuna serve` process.
struct Server {
    child: Child,
    /// Lines for the stdin writer thread. Dropping it closes stdin.
    requests: Option<mpsc::Sender<Vec<u8>>>,
    /// Lines from the stdout reader thread.
    lines: mpsc::Receiver<LineEvent>,
    /// Requests this server answered.
    answered: u64,
    /// When the server last became idle.
    idle_since: Instant,
}

impl Server {
    /// Send one request line and read one answer line before `deadline`.
    fn exchange(&mut self, line: Vec<u8>, deadline: Instant) -> Result<Json, ServeFail> {
        let sent = self
            .requests
            .as_ref()
            .is_some_and(|tx| tx.send(line).is_ok());
        if !sent {
            return Err(ServeFail::Closed { partial: false });
        }
        let event = match self
            .lines
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            Ok(e) => e,
            Err(RecvTimeoutError::Timeout) => return Err(ServeFail::Timeout),
            // The reader already reported the end of the stream.
            Err(RecvTimeoutError::Disconnected) => LineEvent::Eof { partial: false },
        };
        match event {
            LineEvent::Line(bytes) => {
                let doc = json::parse(&bytes).map_err(|_| ServeFail::Malformed)?;
                self.answered += 1;
                Ok(doc)
            }
            LineEvent::Overflow => Err(ServeFail::Overflow),
            LineEvent::Eof { partial } => Err(ServeFail::Closed { partial }),
            LineEvent::Failed => Err(ServeFail::Io),
        }
    }

    /// Kill the server if it is still running, and return how it exited.
    fn finish(mut self, deadline: Instant) -> ExitInfo {
        drop(self.requests.take());
        let status = match wait_until(&mut self.child, deadline) {
            Some(st) => st,
            None => {
                let _ = self.child.kill();
                match self.child.wait() {
                    Ok(st) => st,
                    Err(_) => return ExitInfo::Unknown,
                }
            }
        };
        ExitInfo::from_status(status)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // Closing stdin ends the serve loop at a line boundary; a server that
        // does not exit within the grace period is killed.
        drop(self.requests.take());
        if wait_until(&mut self.child, Instant::now() + SERVER_SHUTDOWN_GRACE).is_none() {
            kill(&mut self.child);
        }
    }
}

/// Read newline-terminated lines of at most `cap` bytes until end of stream.
fn read_lines(stdout: impl Read, cap: usize, tx: &mpsc::Sender<LineEvent>) {
    let mut r = BufReader::with_capacity(64 * 1024, stdout);
    let mut line = Vec::new();
    loop {
        let buf = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                let _ = tx.send(LineEvent::Failed);
                return;
            }
        };
        if buf.is_empty() {
            let _ = tx.send(LineEvent::Eof {
                partial: !line.is_empty(),
            });
            return;
        }
        let (take, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i, true),
            None => (buf.len(), false),
        };
        if line.len() + take > cap {
            let _ = tx.send(LineEvent::Overflow);
            return;
        }
        line.extend_from_slice(&buf[..take]);
        r.consume(take + usize::from(done));
        if done && tx.send(LineEvent::Line(std::mem::take(&mut line))).is_err() {
            return;
        }
    }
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
            shared: Arc::new(Shared::default()),
            reaper: Mutex::new(None),
            servers_started: Mutex::new(0),
        }
    }

    /// `kuna serve` processes started since the pool was created.
    pub fn servers_started(&self) -> u64 {
        *self
            .servers_started
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Live `kuna serve` processes waiting for a request.
    pub fn idle_servers(&self) -> usize {
        self.lock_servers().values().map(|s| s.idle.len()).sum()
    }

    fn lock_servers(&self) -> MutexGuard<'_, ServerMap> {
        self.shared.lock_servers()
    }

    /// Start the idle reaper once, when the pool has a timeout and its first server.
    fn ensure_reaper(&self) {
        let Some(idle) = self.cfg.idle_timeout else {
            return;
        };
        let mut reaper = self.reaper.lock().unwrap_or_else(|e| e.into_inner());
        if reaper.is_some() {
            return;
        }
        let shared = Arc::clone(&self.shared);
        *reaper = thread::Builder::new()
            .name("w-kuna-idle".into())
            .spawn(move || reap_idle(&shared, idle))
            .ok();
    }

    /// Decompile the functions at `entry_vas` of `sample` on its `kuna serve`
    /// process: one request line, one answer document.
    ///
    /// The wall-clock budget is the pool timeout per function. On any failure the
    /// server is killed; the next request starts a fresh one.
    pub fn serve_request(
        &self,
        sample: &Path,
        entry_vas: &[u64],
    ) -> Result<ServeAnswer, TypedError> {
        let _slot = self.acquire();
        if self
            .lock_servers()
            .get(sample)
            .is_some_and(|s| s.unsupported)
        {
            return Ok(ServeAnswer::Unsupported);
        }
        let n = u32::try_from(entry_vas.len().max(1)).unwrap_or(u32::MAX);
        let budget = self.cfg.timeout.saturating_mul(n);
        let deadline = Instant::now() + budget;
        let line = serve_request_line(entry_vas);
        let mut retried = false;
        loop {
            let idle = self
                .lock_servers()
                .get_mut(sample)
                .and_then(|s| s.idle.pop());
            let reused = idle.is_some();
            let mut server = match idle {
                Some(s) => s,
                None => self.spawn_server(sample)?,
            };
            let fail = match server.exchange(line.clone(), deadline) {
                Ok(doc) => {
                    server.idle_since = Instant::now();
                    self.lock_servers()
                        .entry(sample.to_path_buf())
                        .or_default()
                        .idle
                        .push(server);
                    return Ok(ServeAnswer::Doc(doc));
                }
                Err(f) => f,
            };
            let answered = server.answered;
            match fail {
                ServeFail::Timeout => {
                    server.finish(Instant::now());
                    return Err(TypedError::new(ErrorCode::Timeout, millis(budget)));
                }
                ServeFail::Overflow => {
                    server.finish(Instant::now());
                    return Err(TypedError::new(
                        ErrorCode::SizeLimitExceeded,
                        self.cfg.max_output as u64,
                    ));
                }
                ServeFail::Malformed | ServeFail::Io => {
                    server.finish(Instant::now());
                    return Err(TypedError::new(ErrorCode::WorkerFailed, 0));
                }
                ServeFail::Closed { partial } => {
                    let exit = server.finish(deadline);
                    // A reused server that died while idle: replace it once.
                    if reused && !partial && !retried {
                        retried = true;
                        continue;
                    }
                    // A fresh process that exits on its own before its first
                    // answer does not speak `serve`. A signal is a crash instead.
                    if !reused && answered == 0 && matches!(exit, ExitInfo::Code(_)) {
                        self.lock_servers()
                            .entry(sample.to_path_buf())
                            .or_default()
                            .unsupported = true;
                        return Ok(ServeAnswer::Unsupported);
                    }
                    return Err(TypedError::new(ErrorCode::WorkerFailed, exit.detail()));
                }
            }
        }
    }

    fn spawn_server(&self, sample: &Path) -> Result<Server, TypedError> {
        self.ensure_reaper();
        let args = kuna_serve_args(sample, self.cfg.timeout);
        let mut cmd = self.command(&args);
        cmd.stdin(Stdio::piped());
        let mut child = self.spawn_cmd(cmd)?;
        let (Some(mut stdin), Some(stdout), Some(mut stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            kill(&mut child);
            return Err(TypedError::new(ErrorCode::Internal, 0));
        };
        *self
            .servers_started
            .lock()
            .unwrap_or_else(|e| e.into_inner()) += 1;
        // INV-RED-5: stderr is drained into a sink for the life of the server.
        thread::spawn(move || {
            let _ = io::copy(&mut stderr, &mut io::sink());
        });
        // A dedicated writer keeps a server that stops reading from blocking a
        // request past its deadline. It ends, closing stdin, when the sender is
        // dropped or a write fails.
        let (req_tx, req_rx) = mpsc::channel::<Vec<u8>>();
        thread::spawn(move || {
            for line in req_rx {
                if stdin.write_all(&line).and_then(|()| stdin.flush()).is_err() {
                    break;
                }
            }
        });
        let cap = self.cfg.max_output;
        let (line_tx, line_rx) = mpsc::channel();
        thread::spawn(move || read_lines(stdout, cap, &line_tx));
        Ok(Server {
            child,
            requests: Some(req_tx),
            lines: line_rx,
            answered: 0,
            idle_since: Instant::now(),
        })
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
        // On modern macOS (xzone malloc), `malloc_zone_pressure_relief` is a no-op;
        // disabling the large-allocation cache at process start cuts persistent `kuna serve`
        // footprint ~2x with zero warm-latency penalty.
        #[cfg(target_os = "macos")]
        cmd.env("MallocLargeCache", "0");
        cmd
    }

    fn spawn(&self, args: &[OsString]) -> Result<Child, TypedError> {
        self.spawn_cmd(self.command(args))
    }

    fn spawn_cmd(&self, mut cmd: Command) -> Result<Child, TypedError> {
        let mut attempt = 0;
        loop {
            match cmd.spawn() {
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

    /// A mock `kuna serve`: records its PID, then answers one line per request
    /// keyed by the line. A line starting with `0x2` hangs, `0x3` floods one endless line, `0x4`
    /// answers non-JSON, `0x5` answers then exits while idle, `0x6` writes half a
    /// line and exits. With `linger` present it ignores the end of its input.
    const SERVE_MOCK: &str = r#"#!/bin/sh
[ "$1" = serve ] || exit 2
echo $$ >> '__DIR__/pids'
while IFS= read -r line; do
  echo 'LYSE_CANARY_serve_stderr' >&2
  case "$line" in
    0x1) printf '{"functions":[{"address":"0x1","code":"int f(void) { return 1; }"}]}\n' ;;
    0x2|"0x2 "*) exec sleep 30 ;;
    0x3) exec yes AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA | tr -d '\n' ;;
    0x4) printf 'not json\n' ;;
    0x5) printf '{"functions":[]}\n'; exit 0 ;;
    0x6) printf '{"partial":'; exit 0 ;;
    *) printf '{"functions":[],"line":"%s"}\n' "$line" ;;
  esac
done
[ -f '__DIR__/linger' ] && exec sleep 30
exit 0
"#;

    fn serve_mock(timeout_ms: u64, cap: usize) -> (TempDir, KunaPool) {
        let dir = TempDir::new("serve");
        let body = SERVE_MOCK.replace("__DIR__", dir.path().to_str().unwrap());
        let kuna = write_script(&dir, "kuna", &body);
        (dir, pool(&kuna, 2, timeout_ms, cap))
    }

    fn pids(dir: &TempDir) -> Vec<u32> {
        std::fs::read_to_string(dir.path().join("pids"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.parse().unwrap())
            .collect()
    }

    fn alive(pid: u32) -> bool {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    fn doc(a: Result<ServeAnswer, TypedError>) -> Json {
        match a {
            Ok(ServeAnswer::Doc(d)) => d,
            other => panic!("expected a document, got {other:?}"),
        }
    }

    #[test]
    fn serve_args_and_request_line_shape() {
        assert_eq!(
            kuna_serve_args(Path::new("/s/a.out"), Duration::from_millis(5200)),
            os_args([
                "serve",
                "/s/a.out",
                "--json",
                "--omit",
                "aliases,ranges,line_mappings,types",
                "--max-fn-seconds",
                "6",
                "--max-fn-memory",
                "128",
            ])
        );
        assert_eq!(serve_request_line(&[0x401000]), b"0x401000\n");
        assert_eq!(serve_request_line(&[1, 0x20, 0xabc]), b"0x1 0x20 0xabc\n");
    }

    #[test]
    fn one_serve_process_answers_many_requests() {
        let (dir, p) = serve_mock(5000, 1 << 20);
        for _ in 0..5 {
            let d = doc(p.serve_request(Path::new("/x"), &[1]));
            assert!(d.get("functions").is_some());
            assert_eq!(p.in_flight(), 0);
        }
        let d = doc(p.serve_request(Path::new("/x"), &[7, 8, 9]));
        assert_eq!(d.get("line").and_then(Json::as_str), Some("0x7 0x8 0x9"));
        assert_eq!(p.servers_started(), 1);
        assert_eq!(p.idle_servers(), 1);
        // Another sample gets its own server.
        doc(p.serve_request(Path::new("/y"), &[1]));
        assert_eq!(p.servers_started(), 2);
        assert_eq!(pids(&dir).len(), 2);
    }

    #[test]
    fn serve_failures_kill_the_server_and_the_next_request_starts_fresh() {
        let (dir, p) = serve_mock(400, 4096);
        let x = Path::new("/x");
        doc(p.serve_request(x, &[1]));

        let t = Instant::now();
        let e = p.serve_request(x, &[2]).unwrap_err();
        assert_eq!((e.code, e.detail), (ErrorCode::Timeout, 400));
        assert!(t.elapsed() < Duration::from_secs(5));
        assert_eq!(p.idle_servers(), 0);
        // A batch gets the timeout once per function.
        let e = p.serve_request(x, &[2, 0x20]).unwrap_err();
        assert_eq!((e.code, e.detail), (ErrorCode::Timeout, 800));

        let e = p.serve_request(x, &[3]).unwrap_err();
        assert_eq!((e.code, e.detail), (ErrorCode::SizeLimitExceeded, 4096));
        assert_eq!(p.idle_servers(), 0);

        let e = p.serve_request(x, &[4]).unwrap_err();
        assert_eq!((e.code, e.detail), (ErrorCode::WorkerFailed, 0));
        assert_eq!(p.idle_servers(), 0);

        doc(p.serve_request(x, &[1]));
        assert_eq!(p.servers_started(), 5);
        // Every server but the live one is gone.
        let pids = pids(&dir);
        let t = Instant::now();
        while pids[..4].iter().any(|&pid| alive(pid)) {
            assert!(
                t.elapsed() < Duration::from_secs(5),
                "a failed server survived"
            );
            thread::sleep(Duration::from_millis(20));
        }
        assert!(alive(pids[4]));
        assert_eq!(p.in_flight(), 0);
    }

    #[test]
    fn a_server_that_dies_while_idle_is_replaced_without_an_error() {
        let (_dir, p) = serve_mock(5000, 1 << 20);
        let x = Path::new("/x");
        // Answers, then exits (as on `SIGXCPU` between requests).
        doc(p.serve_request(x, &[5]));
        thread::sleep(Duration::from_millis(100));
        doc(p.serve_request(x, &[1]));
        assert_eq!(p.servers_started(), 2);
        assert_eq!(p.idle_servers(), 1);
        // A server that dies mid-line is a failure, not a retry.
        doc(p.serve_request(x, &[1]));
        let e = p.serve_request(x, &[6]).unwrap_err();
        assert_eq!(e.code, ErrorCode::WorkerFailed);
        assert_eq!(p.servers_started(), 2);
    }

    #[test]
    fn a_kuna_without_serve_falls_back_once_and_for_good() {
        let (_d, kuna) = mock();
        let p = pool(&kuna, 2, 5000, 1 << 20);
        for _ in 0..3 {
            assert!(matches!(
                p.serve_request(Path::new("/x"), &[0x1000]),
                Ok(ServeAnswer::Unsupported)
            ));
        }
        assert_eq!(p.servers_started(), 1, "probed once per sample");
        // The one-shot path still works.
        assert_eq!(
            p.decompile(Path::new("/x"), 0x1000).unwrap().stdout,
            br#"{"ok":true}"#
        );
        // A crash of a fresh server is not mistaken for a missing `serve`.
        let (_dir, p) = serve_mock(5000, 1 << 20);
        let dir = TempDir::new("crash");
        let crash = write_script(&dir, "kuna", "#!/bin/sh\nkill -9 $$\n");
        let p2 = pool(&crash, 1, 5000, 1024);
        let e = p2.serve_request(Path::new("/x"), &[1]).unwrap_err();
        assert_eq!((e.code, e.detail), (ErrorCode::WorkerFailed, 137));
        assert!(p2.serve_request(Path::new("/x"), &[1]).is_err());
        assert_eq!(p2.servers_started(), 2);
        doc(p.serve_request(Path::new("/x"), &[1]));
        // A missing binary is reported as such.
        let p3 = pool(Path::new("/nonexistent/lyse/kuna"), 1, 1000, 1024);
        assert_eq!(
            p3.serve_request(Path::new("/x"), &[1]).unwrap_err().code,
            ErrorCode::TierUnavailable
        );
    }

    #[test]
    fn dropping_the_pool_stops_idle_servers() {
        let (dir, p) = serve_mock(5000, 1 << 20);
        doc(p.serve_request(Path::new("/x"), &[1]));
        std::fs::write(dir.path().join("linger"), b"").unwrap();
        doc(p.serve_request(Path::new("/y"), &[1]));
        let pids = pids(&dir);
        assert_eq!(pids.len(), 2);
        let t = Instant::now();
        drop(p);
        assert!(
            t.elapsed() < Duration::from_secs(3),
            "took {:?}",
            t.elapsed()
        );
        let t = Instant::now();
        while pids.iter().any(|&pid| alive(pid)) {
            assert!(
                t.elapsed() < Duration::from_secs(5),
                "a server survived the pool"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn idle_servers_are_shut_down_and_replaced_on_demand() {
        let dir = TempDir::new("idle");
        let body = SERVE_MOCK.replace("__DIR__", dir.path().to_str().unwrap());
        let kuna = write_script(&dir, "kuna", &body);
        let mut cfg = PoolConfig::new(&kuna);
        cfg.size = 2;
        cfg.timeout = Duration::from_millis(5000);
        cfg.max_output = 1 << 20;
        cfg.idle_timeout = Some(Duration::from_millis(300));
        let p = KunaPool::new(cfg);
        let x = Path::new("/x");

        // Requests closer together than the idle timeout keep one server.
        for _ in 0..4 {
            doc(p.serve_request(x, &[1]));
            thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(p.servers_started(), 1);
        let first = pids(&dir)[0];

        // Idle past the timeout: the server is shut down and reaped.
        let t = Instant::now();
        while p.idle_servers() > 0 || alive(first) {
            assert!(t.elapsed() < Duration::from_secs(5), "idle server survived");
            thread::sleep(Duration::from_millis(20));
        }
        assert!(t.elapsed() >= Duration::from_millis(100));

        // The next request starts a fresh one.
        doc(p.serve_request(x, &[1]));
        assert_eq!(p.servers_started(), 2);
        assert_eq!(p.idle_servers(), 1);

        // Dropping the pool stops the reaper and the live server promptly.
        let second = pids(&dir)[1];
        let t = Instant::now();
        drop(p);
        assert!(
            t.elapsed() < Duration::from_secs(3),
            "took {:?}",
            t.elapsed()
        );
        let t = Instant::now();
        while alive(second) {
            assert!(
                t.elapsed() < Duration::from_secs(5),
                "a server survived the pool"
            );
            thread::sleep(Duration::from_millis(20));
        }

        // Without a timeout a server stays until the pool goes.
        let mut cfg = PoolConfig::new(&kuna);
        cfg.idle_timeout = None;
        let p = KunaPool::new(cfg);
        doc(p.serve_request(x, &[1]));
        thread::sleep(Duration::from_millis(400));
        assert_eq!(p.idle_servers(), 1);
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
