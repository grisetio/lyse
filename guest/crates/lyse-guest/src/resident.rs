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

pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

enum Read1 {
    Frame(Vec<u8>),
    Eof { bytes: Vec<u8> },
    TooLarge,
    Failed(io::Error),
}

pub enum ExchangeError {
    ClosedBeforeResponse(TypedError),
    Failed(TypedError),
}

pub struct Resident {
    pid: i32,
    _child: Child,
    requests: Option<mpsc::Sender<Vec<u8>>>,
    responses: mpsc::Receiver<Read1>,
    served: u64,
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
    #[allow(
        clippy::zombie_processes,
        reason = "the worker is reaped through reap::wait_until or reap::kill_and_reap"
    )]
    pub fn spawn(mut cmd: Command, max_response: usize) -> Result<Resident, TypedError> {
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

        let _ = std::thread::Builder::new()
            .name("lyse-res-stderr".into())
            .spawn(move || {
                let _ = io::copy(&mut stderr, &mut io::sink());
            });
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

    pub fn pid(&self) -> i32 {
        self.pid
    }

    pub fn served(&self) -> u64 {
        self.served
    }

    pub fn is_alive(&mut self) -> bool {
        if self.reaped {
            return false;
        }
        if reap::wait_until(self.pid, Instant::now()).is_some() {
            self.reaped = true;
        }
        !self.reaped
    }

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
            None if self.reaped => failed(detail::EXIT, 0),
            None => timed_out(),
        }
    }
}

impl Drop for Resident {
    fn drop(&mut self) {
        drop(self.requests.take());
        if !self.reaped {
            let exited = reap::wait_until(self.pid, Instant::now() + SHUTDOWN_GRACE).is_some();
            if !exited {
                reap::kill_and_reap(self.pid, Duration::from_secs(5));
            }
            self.reaped = true;
        }
        reap::kill_tree(self.pid);
    }
}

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
