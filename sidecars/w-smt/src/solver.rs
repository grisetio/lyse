#![forbid(unsafe_code)]

//! Out-of-process `z3` SMT-LIB2 runner strictly over stdin/stdout (INV-LIC-6).
//!
//! Never links `z3` via FFI and never forwards raw `z3` stderr or unstructured
//! stdout text to callers (INV-RED-5). Enforces wall-clock timeout, `-memory:<mb>`,
//! input script byte cap, and stdout byte cap.

use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use lyse_proto::claim::SubmittableClaimTier;
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::proto::{SmtRequest, SmtResponse, SmtVerdict};
use crate::smtlib::{
    SmtStatus, UnknownReason, emit_check_sat_script, emit_get_value_cmd, parse_get_value_response,
    parse_status_line,
};

/// Default maximum SMT-LIB2 script size written to solver stdin (256 KiB).
pub const DEFAULT_MAX_INPUT_BYTES: usize = 256 * 1024;
/// Default maximum bytes read from solver stdout (64 KiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;
/// Maximum bytes drained from solver stderr before closing the pipe (never exposed).
const STDERR_DRAIN_CAP: usize = 16 * 1024;

/// Configuration for the out-of-process `z3` solver.
#[derive(Debug, Clone)]
pub struct SolverConfig {
    /// Executable name or path (default: `"z3"`).
    pub z3_bin: PathBuf,
    /// Extra arguments inserted before `-in -smt2` (used for mock tests or wrapper flags).
    pub extra_args: Vec<OsString>,
    /// Whether to pass `-in -smt2 -memory:<mb>` flags to the solver binary.
    pub pass_z3_flags: bool,
    /// Maximum SMT-LIB2 bytes sent to solver stdin.
    pub max_input_bytes: usize,
    /// Maximum bytes accepted from solver stdout before aborting with `E_SIZE_LIMIT_EXCEEDED`.
    pub max_output_bytes: usize,
}

impl Default for SolverConfig {
    fn default() -> Self {
        Self {
            z3_bin: PathBuf::from("z3"),
            extra_args: Vec::new(),
            pass_z3_flags: true,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

enum LineEvent {
    Line(String),
    Eof,
    CapExceeded,
    IoErr,
}

/// Execute one closed [`SmtRequest`] against an external `z3` process over stdin/stdout.
pub fn solve(cfg: &SolverConfig, req: &SmtRequest) -> SmtResponse {
    let start = Instant::now();
    let timeout_ms = req.effective_timeout_ms();
    let memory_mb = req.effective_memory_mb();

    let script = match emit_check_sat_script(&req.query, req.want_model, timeout_ms) {
        Ok(s) => s,
        Err(_) => return SmtResponse::Error(TypedError::new(ErrorCode::InvalidRequest, 1)),
    };

    if script.len() > cfg.max_input_bytes {
        return SmtResponse::Error(TypedError::new(
            ErrorCode::SizeLimitExceeded,
            script.len() as u64,
        ));
    }

    let mut cmd = Command::new(&cfg.z3_bin);
    cmd.args(&cfg.extra_args);
    if cfg.pass_z3_flags {
        cmd.arg("-in")
            .arg("-smt2")
            .arg(format!("-memory:{memory_mb}"));
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return SmtResponse::Error(TypedError::new(ErrorCode::Unsupported, 1));
        }
        Err(_) => {
            return SmtResponse::Error(TypedError::new(ErrorCode::WorkerFailed, 1));
        }
    };

    let mut child_stdin = match child.stdin.take() {
        Some(s) => s,
        None => {
            kill_and_reap(&mut child);
            return SmtResponse::Error(TypedError::new(ErrorCode::Internal, 1));
        }
    };
    let child_stdout = match child.stdout.take() {
        Some(s) => s,
        None => {
            kill_and_reap(&mut child);
            return SmtResponse::Error(TypedError::new(ErrorCode::Internal, 2));
        }
    };
    let child_stderr = child.stderr.take();

    // Drain and discard stderr so the child cannot block on a full pipe and raw
    // diagnostics never escape the sidecar (INV-RED-5).
    let stderr_handle = thread::spawn(move || {
        if let Some(err_stream) = child_stderr {
            let mut limited = err_stream.take(STDERR_DRAIN_CAP as u64);
            let mut sink = [0u8; 1024];
            while let Ok(n) = limited.read(&mut sink) {
                if n == 0 {
                    break;
                }
            }
        }
    });

    let max_out = cfg.max_output_bytes;
    let (tx, rx) = mpsc::channel::<LineEvent>();
    let stdout_handle = thread::spawn(move || {
        let mut reader = BufReader::new(child_stdout);
        let mut total_bytes = 0usize;
        loop {
            let mut buf = Vec::new();
            match read_bounded_line(&mut reader, &mut buf, max_out.saturating_sub(total_bytes)) {
                Ok(BoundedLine::Eof) => {
                    let _ = tx.send(LineEvent::Eof);
                    break;
                }
                Ok(BoundedLine::CapExceeded) => {
                    let _ = tx.send(LineEvent::CapExceeded);
                    break;
                }
                Ok(BoundedLine::Line) => {
                    total_bytes = total_bytes.saturating_add(buf.len());
                    match String::from_utf8(buf) {
                        Ok(line) => {
                            if tx.send(LineEvent::Line(line)).is_err() {
                                break;
                            }
                        }
                        Err(_) => {
                            let _ = tx.send(LineEvent::IoErr);
                            break;
                        }
                    }
                }
                Err(_) => {
                    let _ = tx.send(LineEvent::IoErr);
                    break;
                }
            }
        }
    });

    let deadline = start + Duration::from_millis(u64::from(timeout_ms));

    if child_stdin.write_all(script.as_bytes()).is_err() || child_stdin.flush().is_err() {
        drop(child_stdin);
        kill_and_reap(&mut child);
        return SmtResponse::Error(TypedError::new(ErrorCode::WorkerFailed, 2));
    }

    // Step 1: read `(check-sat)` verdict line.
    let status = match recv_nonempty_line(&rx, deadline) {
        Ok(line) => match parse_status_line(&line) {
            Ok(s) => s,
            Err(_) => {
                drop(child_stdin);
                kill_and_reap(&mut child);
                return SmtResponse::Error(TypedError::new(ErrorCode::WorkerFailed, 3));
            }
        },
        Err(err) => {
            drop(child_stdin);
            kill_and_reap(&mut child);
            return SmtResponse::Error(err);
        }
    };

    // Step 2: collect bounded model or closed unknown-reason, then terminate cleanly.
    let mut model = Vec::new();
    let mut unknown_reason = None;

    match status {
        SmtStatus::Sat if req.want_model && !req.query.vars().is_empty() => {
            let get_val = emit_get_value_cmd(req.query.vars());
            if child_stdin.write_all(get_val.as_bytes()).is_err()
                || child_stdin.write_all(b"(exit)\n").is_err()
                || child_stdin.flush().is_err()
            {
                drop(child_stdin);
                kill_and_reap(&mut child);
                return SmtResponse::Error(TypedError::new(ErrorCode::WorkerFailed, 4));
            }
            drop(child_stdin);

            match recv_until_eof(&rx, deadline) {
                Ok(raw_model) => match parse_get_value_response(&raw_model, req.query.vars()) {
                    Ok(assignments) => model = assignments,
                    Err(_) => {
                        kill_and_reap(&mut child);
                        return SmtResponse::Error(TypedError::new(ErrorCode::WorkerFailed, 5));
                    }
                },
                Err(err) => {
                    kill_and_reap(&mut child);
                    return SmtResponse::Error(err);
                }
            }
        }
        SmtStatus::Unknown => {
            let _ = child_stdin.write_all(b"(get-info :reason-unknown)\n(exit)\n");
            let _ = child_stdin.flush();
            drop(child_stdin);
            match recv_until_eof(&rx, deadline) {
                Ok(raw_reason) => {
                    unknown_reason = Some(UnknownReason::classify_raw(&raw_reason));
                }
                Err(err) if err.code == ErrorCode::SizeLimitExceeded => {
                    kill_and_reap(&mut child);
                    return SmtResponse::Error(err);
                }
                Err(_) => {
                    unknown_reason = Some(UnknownReason::Other);
                }
            }
        }
        _ => {
            let _ = child_stdin.write_all(b"(exit)\n");
            let _ = child_stdin.flush();
            drop(child_stdin);
            // Drain any remaining lines up to deadline to catch cap overflow cleanly.
            if let Err(err) = recv_until_eof(&rx, deadline)
                && err.code == ErrorCode::SizeLimitExceeded
            {
                kill_and_reap(&mut child);
                return SmtResponse::Error(err);
            }
        }
    }

    wait_or_kill(&mut child, deadline);
    let _ = stdout_handle.join();
    let _ = stderr_handle.join();

    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    SmtResponse::Solved(SmtVerdict {
        status,
        unknown_reason,
        model,
        elapsed_ms,
        max_claim_tier: SubmittableClaimTier::Evidenced,
    })
}

enum BoundedLine {
    Line,
    Eof,
    CapExceeded,
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    remaining: usize,
) -> io::Result<BoundedLine> {
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return if out.is_empty() {
                Ok(BoundedLine::Eof)
            } else {
                Ok(BoundedLine::Line)
            };
        }
        if let Some(nl_pos) = avail.iter().position(|&b| b == b'\n') {
            let take_len = nl_pos + 1;
            if out.len() + take_len > remaining {
                return Ok(BoundedLine::CapExceeded);
            }
            out.extend_from_slice(&avail[..take_len]);
            reader.consume(take_len);
            return Ok(BoundedLine::Line);
        } else {
            let take_len = avail.len();
            if out.len() + take_len > remaining {
                return Ok(BoundedLine::CapExceeded);
            }
            out.extend_from_slice(avail);
            reader.consume(take_len);
        }
    }
}

fn recv_nonempty_line(rx: &mpsc::Receiver<LineEvent>, deadline: Instant) -> Result<String, TypedError> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(TypedError::new(ErrorCode::Timeout, 1));
        }
        let rem = deadline.saturating_duration_since(now);
        match rx.recv_timeout(rem) {
            Ok(LineEvent::Line(line)) => {
                if !line.trim().is_empty() {
                    return Ok(line);
                }
            }
            Ok(LineEvent::CapExceeded) => {
                return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 2));
            }
            Ok(LineEvent::Eof) => {
                return Err(TypedError::new(ErrorCode::WorkerFailed, 6));
            }
            Ok(LineEvent::IoErr) => {
                return Err(TypedError::new(ErrorCode::WorkerFailed, 7));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(TypedError::new(ErrorCode::Timeout, 2));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(TypedError::new(ErrorCode::WorkerFailed, 8));
            }
        }
    }
}

fn recv_until_eof(rx: &mpsc::Receiver<LineEvent>, deadline: Instant) -> Result<String, TypedError> {
    let mut acc = String::new();
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(TypedError::new(ErrorCode::Timeout, 3));
        }
        let rem = deadline.saturating_duration_since(now);
        match rx.recv_timeout(rem) {
            Ok(LineEvent::Line(line)) => acc.push_str(&line),
            Ok(LineEvent::Eof) => return Ok(acc),
            Ok(LineEvent::CapExceeded) => {
                return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 3));
            }
            Ok(LineEvent::IoErr) => {
                return Err(TypedError::new(ErrorCode::WorkerFailed, 9));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(TypedError::new(ErrorCode::Timeout, 4));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(acc),
        }
    }
}

fn wait_or_kill(child: &mut Child, deadline: Instant) {
    let grace_end = deadline.min(Instant::now() + Duration::from_millis(200));
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {
                if Instant::now() >= grace_end {
                    kill_and_reap(child);
                    return;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                kill_and_reap(child);
                return;
            }
        }
    }
}

fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}
