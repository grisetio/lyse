//! A resident worker: one long-lived process per VM that answers many
//! requests over its framed stdin/stdout loop.
//!
//! `w-native`, `w-kuna`, and `w-sleigh` read and hash their sample once at
//! start, then serve `WorkerRequest` frames until their stdin closes. Zone 2A
//! serves one immutable sample per VM (INV-2A-1), so that start-up work is the
//! same for every request. The supervisor starts the worker on the first request,
//! reuses it for the following ones, and replaces it when it fails:
//!
//! - A request writes one frame to the worker's stdin and reads exactly one
//!   frame from its stdout, within the per-request timeout.
//! - Any failure (exit, signal, timeout, malformed or oversized frame, a
//!   response that does not answer the request) kills the whole process group.
//!   The next request starts a fresh worker, so a broken stream is never
//!   reused.
//! - When a reused worker has already exited, or closes its stdout before it
//!   sends a single byte for this request, the request is retried once on a
//!   fresh worker. That covers a worker that died while idle.
//! - Dropping the [`Resident`] closes the worker's stdin, gives it a short
//!   grace period to exit on its own, then kills and reaps its process group.
//!
//! Stderr is drained into a sink for the whole life of the worker and never
//! stored or forwarded (INV-RED-5).

use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::panic::AssertUnwindSafe;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use lyse_proto::wire::{ErrorCode, TypedError, WireCodec, WorkerResponse};

use crate::frame::wire_error_detail;
use crate::reap::{self, Exit};
use crate::worker::{detail, failed, is_executable_file};

/// How long a worker may take to exit after its stdin closes at shutdown.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// What the stdout reader thread saw.
enum Read1 {
    /// One complete frame, length prefix included.
    Frame(Vec<u8>),
    /// End of stream. `bytes` holds what was read of an unfinished frame.
    Eof { bytes: Vec<u8> },
    /// A length prefix above the response cap.
    TooLarge,
    /// A read error.
    Failed(io::Error),
}

/// Why one exchange failed.
pub enum ExchangeError {
    /// The worker closed its stdout before it sent any byte of the response.
    /// It may have exited between requests, so the request is safe to retry.
    ClosedBeforeResponse(TypedError),
    /// Any other failure. The worker is dead or must be killed.
    Failed(TypedError),
}

/// One long-lived worker process.
pub struct Resident {
    pid: i32,
    /// Kept so its handles stay owned; never waited on through `std`.
    _child: Child,
    /// Frames for the stdin writer thread. Dropping it closes stdin.
    requests: Option<mpsc::Sender<Vec<u8>>>,
    /// Frames from the stdout reader thread.
    responses: mpsc::Receiver<Read1>,
    /// Requests answered so far.
    served: u64,
    /// The exit status was collected; nothing is left to wait for.
    reaped: bool,
}

impl std::fmt::Debug for Resident {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resident")
            .field("pid", &self.pid)
            .field("served", &self.served)
            .finish_non_exhaustive()
    }
}

impl Resident {
    /// Start a worker in its own process group. `max_response` caps each
    /// response frame's payload.
    #[allow(
        clippy::zombie_processes,
        reason = "the worker is reaped through reap::wait_until or reap::kill_and_reap"
    )]
    pub fn spawn(mut cmd: Command, max_response: usize) -> Result<Resident, TypedError> {
        // Same up-front check as a one-shot worker: `std` may assert on its
        // own `waitpid` after a failed `execve`, racing the PID 1 reaper.
        let program = std::path::PathBuf::from(cmd.get_program());
        if let Err(e) = is_executable_file(&program) {
            return Err(failed(detail::SPAWN, e.raw_os_error().unwrap_or(0) as u64));
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        let mut child = match std::panic::catch_unwind(AssertUnwindSafe(|| reap::spawn(&mut cmd))) {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                return Err(failed(detail::SPAWN, e.raw_os_error().unwrap_or(0) as u64));
            }
            Err(_) => return Err(failed(detail::SPAWN, 0)),
        };
        let pid = child.id() as i32;
        let (Some(mut stdin), Some(mut stdout), Some(mut stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            reap::kill_and_reap(pid, Duration::from_secs(5));
            return Err(failed(detail::SPAWN, 0));
        };

        // INV-RED-5: stderr goes to a sink for the life of the worker.
        let _ = std::thread::Builder::new()
            .name("lyse-res-stderr".into())
            .spawn(move || {
                let _ = io::copy(&mut stderr, &mut io::sink());
            });
        // A dedicated writer keeps a worker that stops reading from blocking
        // the supervisor. The thread ends, closing stdin, when the sender is
        // dropped or a write fails.
        let (req_tx, req_rx) = mpsc::channel::<Vec<u8>>();
        let _ = std::thread::Builder::new()
            .name("lyse-res-stdin".into())
            .spawn(move || {
                for frame in req_rx {
                    if stdin
                        .write_all(&frame)
                        .and_then(|()| stdin.flush())
                        .is_err()
                    {
                        break;
                    }
                }
            });
        let (resp_tx, resp_rx) = mpsc::channel();
        let _ = std::thread::Builder::new()
            .name("lyse-res-stdout".into())
            .spawn(move || read_frames(&mut stdout, max_response, &resp_tx));

        Ok(Resident {
            pid,
            _child: child,
            requests: Some(req_tx),
            responses: resp_rx,
            served: 0,
            reaped: false,
        })
    }

    /// The worker's process ID.
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Requests this worker has answered.
    pub fn served(&self) -> u64 {
        self.served
    }

    /// `false` once the worker has exited. The exit status is collected.
    pub fn is_alive(&mut self) -> bool {
        if self.reaped {
            return false;
        }
        if reap::wait_until(self.pid, Instant::now()).is_some() {
            self.reaped = true;
        }
        !self.reaped
    }

    /// Send one request frame and read one response frame before `deadline`.
    ///
    /// On error the worker must be dropped: its stream is no longer trusted.
    pub fn exchange(
        &mut self,
        frame: Vec<u8>,
        deadline: Instant,
        timeout: Duration,
        max_response: usize,
    ) -> Result<WorkerResponse, ExchangeError> {
        let timed_out = || TypedError::new(ErrorCode::Timeout, timeout.as_millis() as u64);
        let sent = self
            .requests
            .as_ref()
            .is_some_and(|tx| tx.send(frame).is_ok());
        if !sent {
            // The writer is gone: stdin hit EPIPE on an earlier request.
            return Err(ExchangeError::ClosedBeforeResponse(self.collect_exit(
                deadline,
                &[],
                &timed_out,
            )));
        }
        let read = match self
            .responses
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            Ok(r) => r,
            Err(mpsc::RecvTimeoutError::Timeout) => return Err(ExchangeError::Failed(timed_out())),
            // The reader ended after an earlier EOF.
            Err(mpsc::RecvTimeoutError::Disconnected) => Read1::Eof { bytes: Vec::new() },
        };
        match read {
            Read1::Frame(bytes) => match WorkerResponse::decode_frame(&bytes, max_response) {
                Ok(resp) => {
                    self.served += 1;
                    Ok(resp)
                }
                Err(e) => Err(ExchangeError::Failed(failed(
                    detail::MALFORMED,
                    wire_error_detail(e),
                ))),
            },
            Read1::TooLarge => Err(ExchangeError::Failed(failed(
                detail::OUTPUT_TOO_LARGE,
                max_response as u64,
            ))),
            Read1::Failed(e) => Err(ExchangeError::Failed(failed(
                detail::SPAWN,
                e.raw_os_error().unwrap_or(0) as u64,
            ))),
            Read1::Eof { bytes } => {
                let e = self.collect_exit(deadline, &bytes, &timed_out);
                if bytes.is_empty() {
                    Err(ExchangeError::ClosedBeforeResponse(e))
                } else {
                    Err(ExchangeError::Failed(e))
                }
            }
        }
    }

    /// After end of stream: wait for the exit status and type it the way a
    /// one-shot worker's would be.
    fn collect_exit(
        &mut self,
        deadline: Instant,
        partial: &[u8],
        timed_out: &dyn Fn() -> TypedError,
    ) -> TypedError {
        let exit = if self.reaped {
            None
        } else {
            reap::wait_until(self.pid, deadline)
        };
        match exit {
            Some(e) => {
                self.reaped = true;
                match e {
                    Exit::Code(0) => match WorkerResponse::decode_frame(partial, usize::MAX) {
                        Err(e) => failed(detail::MALFORMED, wire_error_detail(e)),
                        Ok(_) => failed(detail::MALFORMED, 0),
                    },
                    Exit::Code(c) => failed(detail::EXIT, c as u64),
                    Exit::Signal(s) => failed(detail::SIGNAL, s as u64),
                }
            }
            // Reaped earlier by `is_alive`, which does not keep the status.
            None if self.reaped => failed(detail::EXIT, 0),
            None => timed_out(),
        }
    }
}

impl Drop for Resident {
    fn drop(&mut self) {
        // Closing stdin asks the serve loop to finish at a frame boundary.
        drop(self.requests.take());
        if !self.reaped {
            let exited = reap::wait_until(self.pid, Instant::now() + SHUTDOWN_GRACE).is_some();
            if !exited {
                reap::kill_and_reap(self.pid, Duration::from_secs(5));
            }
            self.reaped = true;
        }
        // The worker is gone; anything it left behind in its group goes too.
        reap::kill_tree(self.pid);
    }
}

/// Read frames until end of stream or the first error.
fn read_frames<R: Read>(r: &mut R, max_response: usize, tx: &mpsc::Sender<Read1>) {
    loop {
        let mut len = [0u8; 4];
        let got = match read_full(r, &mut len) {
            Ok(n) => n,
            Err(e) => {
                let _ = tx.send(Read1::Failed(e));
                return;
            }
        };
        if got < 4 {
            let _ = tx.send(Read1::Eof {
                bytes: len[..got].to_vec(),
            });
            return;
        }
        let n = u32::from_le_bytes(len) as usize;
        if n > max_response {
            let _ = tx.send(Read1::TooLarge);
            return;
        }
        let mut frame = vec![0u8; 4 + n];
        frame[..4].copy_from_slice(&len);
        match read_full(r, &mut frame[4..]) {
            Ok(m) if m == n => {
                if tx.send(Read1::Frame(frame)).is_err() {
                    return;
                }
            }
            Ok(m) => {
                frame.truncate(4 + m);
                let _ = tx.send(Read1::Eof { bytes: frame });
                return;
            }
            Err(e) => {
                let _ = tx.send(Read1::Failed(e));
                return;
            }
        }
    }
}

/// Fill `buf` or stop at end of stream. Returns the bytes read.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match r.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}
