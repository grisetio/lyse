//! Persistent line-delimited JSON-RPC 2.0 session with one headless Ghidra
//! child process.
//!
//! Framing: the adapter writes one request object per line to the child's
//! stdin. The post-script writes each response or notification on its own
//! stdout line as `lyse-rpc <nonce> <json>`. Ghidra itself logs to the same
//! stdout, so every line without the per-session nonce prefix is discarded
//! unread. The child's stderr is discarded (INV-RED-5).
//!
//! Errors are closed enums. No child bytes ever reach an error value.

use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use crate::json::{self, Value};
use crate::launch::ScratchDir;

/// Literal tag that starts every RPC line from the post-script.
pub const LINE_TAG: &str = "lyse-rpc";

/// JSON-RPC error codes produced by `LyseDecompileRpc.java`.
pub mod code {
    pub const PARSE_ERROR: i64 = -32700;
    pub const INVALID_REQUEST: i64 = -32600;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
    pub const DECOMPILE_FAILED: i64 = -32000;
    pub const DECOMPILE_TIMEOUT: i64 = -32001;
    pub const FUNCTION_NOT_FOUND: i64 = -32002;
    pub const RESULT_TOO_LARGE: i64 = -32003;
}

/// Error the engine reported for one call. The JSON-RPC `message` member is
/// never read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteError {
    Timeout,
    NotFound,
    Failed,
    TooLarge,
    BadRequest,
}

impl RemoteError {
    fn from_code(c: i64) -> Self {
        match c {
            code::DECOMPILE_TIMEOUT => Self::Timeout,
            code::FUNCTION_NOT_FOUND => Self::NotFound,
            code::RESULT_TOO_LARGE => Self::TooLarge,
            code::PARSE_ERROR
            | code::INVALID_REQUEST
            | code::METHOD_NOT_FOUND
            | code::INVALID_PARAMS => Self::BadRequest,
            _ => Self::Failed,
        }
    }
}

/// Session failure. Numbers and enums only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcError {
    /// The child could not be started.
    Spawn,
    /// No `ready` notification arrived in time; the child was killed.
    StartupTimeout,
    /// The child closed stdout or exited.
    ChildExited,
    /// No response arrived in time; the caller must kill the session.
    CallTimeout,
    /// Writing to the child's stdin failed.
    Io,
    /// A tagged line was oversized, not JSON, or not a valid response.
    Protocol,
    /// The engine answered with a JSON-RPC error.
    Remote(RemoteError),
}

impl RpcError {
    /// Whether the session is unusable after this error.
    pub fn is_fatal(self) -> bool {
        matches!(
            self,
            Self::Spawn | Self::StartupTimeout | Self::ChildExited | Self::CallTimeout | Self::Io
        )
    }
}

/// Everything needed to start the child. Built by [`crate::launch`] in
/// production and by the mock harness in tests.
#[derive(Debug, Clone, Default)]
pub struct ChildSpec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    /// The environment is cleared and replaced by exactly these variables.
    pub env: Vec<(OsString, OsString)>,
    pub cwd: Option<PathBuf>,
    /// Start the child in its own process group (`setpgid`) and kill that
    /// group. Needed when the child is a launcher script with the JVM behind
    /// it. `jvm-decompiler` denies `setpgid`, so a child that is the JVM
    /// itself (`java @headless.args`) runs without it.
    pub own_group: bool,
}

/// Timeouts and caps for one session.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Time allowed for import, analysis, and the `ready` notification.
    pub startup_timeout: Duration,
    /// Extra wall time beyond the engine's own per-function timeout before
    /// the adapter kills the child.
    pub call_grace: Duration,
    /// Time allowed for a clean `shutdown`.
    pub shutdown_grace: Duration,
    /// Largest accepted tagged line in bytes.
    pub max_line_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            startup_timeout: Duration::from_secs(1800),
            call_grace: Duration::from_secs(15),
            shutdown_grace: Duration::from_secs(30),
            max_line_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Facts from the `ready` notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ready {
    /// Ghidra's image base for the imported program.
    pub image_base: u64,
}

enum Line {
    Payload(Vec<u8>),
    TooLong,
    Eof,
}

/// A live session. Dropping it kills the child and removes its scratch dir.
pub struct RpcSession {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<Line>,
    next_id: u64,
    ready: Ready,
    limits: Limits,
    own_group: bool,
    _scratch: Option<ScratchDir>,
}

impl RpcSession {
    /// Start the child and wait for its `ready` notification.
    pub fn spawn(
        spec: &ChildSpec,
        nonce: &str,
        limits: Limits,
        scratch: Option<ScratchDir>,
    ) -> Result<Self, RpcError> {
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .env_clear()
            .envs(spec.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // INV-RED-5: engine diagnostics never leave the guest.
            .stderr(Stdio::null());
        if let Some(dir) = &spec.cwd {
            cmd.current_dir(dir);
        }
        #[cfg(unix)]
        if spec.own_group {
            use std::os::unix::process::CommandExt;
            // Own process group so a kill can reach the JVM behind the
            // launcher shell script.
            cmd.process_group(0);
        }
        let mut child = cmd.spawn().map_err(|_| RpcError::Spawn)?;
        let stdin = child.stdin.take();
        let Some(stdout) = child.stdout.take() else {
            kill_child(&mut child, spec.own_group);
            return Err(RpcError::Spawn);
        };
        let prefix = format!("{LINE_TAG} {nonce} ").into_bytes();
        let (tx, rx) = mpsc::channel();
        let max = limits.max_line_bytes;
        let reader = thread::Builder::new()
            .name("w-ghidra-rpc-reader".into())
            .spawn(move || read_lines(stdout, &prefix, max, &tx));
        if reader.is_err() {
            kill_child(&mut child, spec.own_group);
            return Err(RpcError::Spawn);
        }
        let mut session = Self {
            child,
            stdin,
            lines: rx,
            next_id: 1,
            ready: Ready { image_base: 0 },
            limits,
            own_group: spec.own_group,
            _scratch: scratch,
        };
        session.ready = session.await_ready()?;
        Ok(session)
    }

    pub fn ready(&self) -> Ready {
        self.ready
    }

    fn await_ready(&mut self) -> Result<Ready, RpcError> {
        let deadline = Instant::now() + self.limits.startup_timeout;
        loop {
            match self.next_line(deadline) {
                Ok(Line::Payload(bytes)) => {
                    let Ok(v) = json::parse(&bytes) else { continue };
                    if v.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
                        || v.get("method").and_then(Value::as_str) != Some("ready")
                        || v.get("id").is_some()
                    {
                        continue;
                    }
                    let image_base = v
                        .get("params")
                        .and_then(|p| p.get("image_base"))
                        .and_then(Value::as_addr)
                        .ok_or(RpcError::Protocol)?;
                    return Ok(Ready { image_base });
                }
                Ok(Line::TooLong) => continue,
                Ok(Line::Eof) => return Err(RpcError::ChildExited),
                Err(RpcError::CallTimeout) => return Err(RpcError::StartupTimeout),
                Err(e) => return Err(e),
            }
        }
    }

    fn next_line(&mut self, deadline: Instant) -> Result<Line, RpcError> {
        let wait = deadline.saturating_duration_since(Instant::now());
        match self.lines.recv_timeout(wait) {
            Ok(line) => Ok(line),
            Err(RecvTimeoutError::Timeout) => Err(RpcError::CallTimeout),
            Err(RecvTimeoutError::Disconnected) => Ok(Line::Eof),
        }
    }

    /// Send one request and wait for the response with the same `id`.
    /// `params_json` must be a JSON object built by the caller.
    pub fn call(
        &mut self,
        method: &str,
        params_json: &str,
        timeout: Duration,
    ) -> Result<Value, RpcError> {
        let id = self.next_id;
        self.next_id += 1;
        let mut line = String::with_capacity(64 + params_json.len());
        line.push_str("{\"jsonrpc\":\"2.0\",\"id\":");
        line.push_str(&id.to_string());
        line.push_str(",\"method\":");
        json::write_str(&mut line, method);
        line.push_str(",\"params\":");
        line.push_str(params_json);
        line.push_str("}\n");
        let stdin = self.stdin.as_mut().ok_or(RpcError::Io)?;
        stdin
            .write_all(line.as_bytes())
            .and_then(|()| stdin.flush())
            .map_err(|_| RpcError::Io)?;

        let deadline = Instant::now() + timeout;
        loop {
            let bytes = match self.next_line(deadline)? {
                Line::Payload(b) => b,
                Line::TooLong => return Err(RpcError::Protocol),
                Line::Eof => return Err(RpcError::ChildExited),
            };
            let v = json::parse(&bytes).map_err(|_| RpcError::Protocol)?;
            if v.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
                return Err(RpcError::Protocol);
            }
            match v.get("id") {
                // Notifications are informational only.
                None => continue,
                Some(got) if got.as_u64() == Some(id) => {}
                // A stale reply to an earlier call: skip it.
                Some(got) if got.as_u64().is_some_and(|g| g < id) => continue,
                Some(_) => return Err(RpcError::Protocol),
            }
            return match (v.get("result"), v.get("error")) {
                (Some(r), None) => Ok(r.clone()),
                (None, Some(e)) => {
                    let c = e
                        .get("code")
                        .and_then(Value::as_i64)
                        .ok_or(RpcError::Protocol)?;
                    Err(RpcError::Remote(RemoteError::from_code(c)))
                }
                _ => Err(RpcError::Protocol),
            };
        }
    }

    /// Decompile the function at `ghidra_va` (Ghidra's address space).
    pub fn decompile(&mut self, ghidra_va: u64, timeout_s: u32) -> Result<Value, RpcError> {
        let params = format!("{{\"entry_va\":\"0x{ghidra_va:x}\",\"timeout_s\":{timeout_s}}}");
        let wall = Duration::from_secs(u64::from(timeout_s)) + self.limits.call_grace;
        self.call("decompile", &params, wall)
    }

    /// Ask the child to exit, then wait for it, killing it after the grace
    /// period.
    pub fn shutdown(mut self) {
        let grace = self.limits.shutdown_grace;
        let _ = self.call("shutdown", "{}", grace);
        // Closing stdin also ends the script's read loop.
        self.stdin = None;
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => thread::sleep(Duration::from_millis(20)),
            }
        }
        // Drop kills what is left.
    }

    /// Whether the child is still running.
    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for RpcSession {
    fn drop(&mut self) {
        self.stdin = None;
        if matches!(self.child.try_wait(), Ok(None)) {
            kill_child(&mut self.child, self.own_group);
        }
    }
}

/// Kill the child's process group (if it has one), then the child, and reap
/// it.
fn kill_child(child: &mut Child, own_group: bool) {
    #[cfg(unix)]
    if own_group {
        // The child leads its own process group. `kill` reaches a JVM that a
        // launcher script started in the foreground. Best effort: the jail
        // may forbid exec, in which case the direct kill below still runs.
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{}", child.id())])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Reader thread: forward only tagged lines, capped in size.
fn read_lines(stdout: ChildStdout, prefix: &[u8], max: usize, tx: &Sender<Line>) {
    let mut r = BufReader::with_capacity(64 * 1024, stdout);
    let mut line: Vec<u8> = Vec::new();
    // `None` while the prefix is undecided, then whether this line is ours.
    let mut ours: Option<bool> = None;
    let mut overflow = false;
    loop {
        let buf = match r.fill_buf() {
            Ok([]) => break,
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let nl = buf.iter().position(|&b| b == b'\n');
        let chunk = &buf[..nl.unwrap_or(buf.len())];
        if ours != Some(false) && !overflow {
            line.extend_from_slice(chunk);
            if ours.is_none() {
                let n = line.len().min(prefix.len());
                if line[..n] != prefix[..n] {
                    ours = Some(false);
                    line.clear();
                } else if line.len() >= prefix.len() {
                    ours = Some(true);
                }
            }
            if ours == Some(true) && line.len() - prefix.len() > max {
                overflow = true;
                line = Vec::new();
            }
        }
        let consumed = chunk.len() + usize::from(nl.is_some());
        r.consume(consumed);
        if nl.is_some() {
            let event = if overflow {
                Some(Line::TooLong)
            } else if ours == Some(true) {
                let mut payload = line.split_off(prefix.len());
                if payload.last() == Some(&b'\r') {
                    payload.pop();
                }
                Some(Line::Payload(payload))
            } else {
                None
            };
            if let Some(ev) = event
                && tx.send(ev).is_err()
            {
                return;
            }
            line.clear();
            ours = None;
            overflow = false;
        }
    }
    let _ = tx.send(Line::Eof);
}
