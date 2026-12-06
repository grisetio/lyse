#![forbid(unsafe_code)]

//! Unix socket client for `lysed.sock` (§3.4, §3.6, `SCM_RIGHTS` FD passing).

use std::io::Write;
use std::os::fd::BorrowedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use lyse_proto::id::{JobId, JobState};
use lyse_proto::scm::send_with_fd;
use lyse_proto::wire::{
    DaemonRequest, DaemonResponse, MAX_FRAME_LEN, TypedError, WireCodec, read_frame, write_frame,
};

use crate::error::CliError;

/// Default wait timeout when `--wait` is passed without `--timeout`.
pub const DEFAULT_WAIT_TIMEOUT_SECS: u32 = 300;

/// Terminal status returned by [`wait_for_job`].
#[derive(Debug, Clone)]
pub struct TerminalJob {
    pub state: JobState,
    pub result_id: Option<u64>,
    pub error: Option<TypedError>,
}

fn connect_daemon(sock_path: &Path) -> Result<UnixStream, CliError> {
    let stream = UnixStream::connect(sock_path).map_err(|_| {
        CliError::daemon_unavailable(format!(
            "E_DAEMON_UNAVAILABLE: cannot connect to {}",
            sock_path.display()
        ))
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    Ok(stream)
}

/// Send one typed request to `lysed.sock` and read one typed response.
pub fn send_request(sock_path: &Path, req: &DaemonRequest) -> Result<DaemonResponse, CliError> {
    let mut stream = connect_daemon(sock_path)?;
    write_frame(&mut stream, req).map_err(|_| {
        CliError::daemon_unavailable("E_DAEMON_UNAVAILABLE: failed to write request to lysed")
    })?;
    read_frame(&mut stream, MAX_FRAME_LEN).map_err(|_| {
        CliError::daemon_unavailable("E_DAEMON_UNAVAILABLE: failed to read response from lysed")
    })
}

/// Send `DaemonRequest::Open` together with a read-only sample file descriptor via `SCM_RIGHTS` (§3.6).
pub fn send_open_with_fd(
    sock_path: &Path,
    expected_size: u64,
    fd: BorrowedFd<'_>,
) -> Result<DaemonResponse, CliError> {
    let mut stream = connect_daemon(sock_path)?;
    let req = DaemonRequest::Open { expected_size };
    let frame = req
        .encode_frame()
        .map_err(|e| CliError::internal(format!("E_INTERNAL: wire encode failed: {e}")))?;

    let sent = send_with_fd(&stream, &frame, fd).map_err(|_| {
        CliError::daemon_unavailable("E_DAEMON_UNAVAILABLE: SCM_RIGHTS send failed on lysed.sock")
    })?;
    if sent < frame.len() {
        stream.write_all(&frame[sent..]).map_err(|_| {
            CliError::daemon_unavailable("E_DAEMON_UNAVAILABLE: short write on lysed.sock")
        })?;
    }
    stream.flush().map_err(|_| {
        CliError::daemon_unavailable("E_DAEMON_UNAVAILABLE: flush failed on lysed.sock")
    })?;

    read_frame(&mut stream, MAX_FRAME_LEN).map_err(|_| {
        CliError::daemon_unavailable("E_DAEMON_UNAVAILABLE: failed to read open response")
    })
}

/// Poll `lysed.sock` until `job_id` reaches a terminal state or `timeout_secs` elapses (§3.4).
pub fn wait_for_job(
    sock_path: &Path,
    job_id: JobId,
    timeout_secs: u32,
) -> Result<TerminalJob, CliError> {
    let deadline = Instant::now() + Duration::from_secs(u64::from(timeout_secs));
    let mut backoff = Duration::from_millis(5);
    let max_backoff = Duration::from_millis(50);

    loop {
        match send_request(sock_path, &DaemonRequest::JobStatus { job_id })? {
            DaemonResponse::JobStatus {
                state,
                result_id,
                error,
                ..
            } => {
                if state.is_terminal() {
                    return Ok(TerminalJob {
                        state,
                        result_id,
                        error,
                    });
                }
            }
            DaemonResponse::Unsupported { reasons } => {
                let rs: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
                return Err(CliError::unsupported(format!(
                    "E_UNSUPPORTED({})",
                    rs.join(",")
                )));
            }
            DaemonResponse::Error(err) => return Err(CliError::from_typed_error(err)),
            DaemonResponse::JobAccepted { .. } => {
                return Err(CliError::internal(
                    "E_INTERNAL: unexpected JobAccepted response to JobStatus",
                ));
            }
        }

        let now = Instant::now();
        if now >= deadline {
            return Err(CliError::timeout(format!(
                "E_TIMEOUT: job {job_id} did not finish within {timeout_secs}s"
            )));
        }
        let sleep_for = backoff.min(deadline - now);
        thread::sleep(sleep_for);
        backoff = (backoff * 2).min(max_backoff);
    }
}
