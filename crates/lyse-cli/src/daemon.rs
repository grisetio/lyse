#![forbid(unsafe_code)]

use std::io::Write;
use std::os::fd::BorrowedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use lyse_proto::id::{JobId, JobState, SliceSha256};
use lyse_proto::scm::send_with_fd;
use lyse_proto::wire::{
    DaemonRequest, DaemonResponse, ErrorCode, MAX_FRAME_LEN, RunTraceResponse,
    TransferClaimsDaemonResponse, TypedError, WireCodec, Zone3TraceRequest, read_frame,
    write_frame,
};

use crate::error::CliError;

pub const DEFAULT_WAIT_TIMEOUT_SECS: u32 = 300;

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

pub fn send_request(sock_path: &Path, req: &DaemonRequest) -> Result<DaemonResponse, CliError> {
    let mut stream = connect_daemon(sock_path)?;
    write_frame(&mut stream, req).map_err(|_| {
        CliError::daemon_unavailable("E_DAEMON_UNAVAILABLE: failed to write request to lysed")
    })?;
    read_frame(&mut stream, MAX_FRAME_LEN).map_err(|_| {
        CliError::daemon_unavailable("E_DAEMON_UNAVAILABLE: failed to read response from lysed")
    })
}

pub const RUN_TRACE_OVERHEAD_SECS: u64 = 120;

pub fn send_run_trace(
    sock_path: &Path,
    req: Zone3TraceRequest,
) -> Result<RunTraceResponse, CliError> {
    let budget = Duration::from_millis(u64::from(req.script.max_wall_ms))
        + Duration::from_secs(RUN_TRACE_OVERHEAD_SECS);
    let mut stream = connect_daemon(sock_path)?;
    let _ = stream.set_read_timeout(Some(budget));
    write_frame(&mut stream, &DaemonRequest::RunTrace(req)).map_err(|_| {
        CliError::daemon_unavailable("E_DAEMON_UNAVAILABLE: failed to write request to lysed")
    })?;
    read_frame(&mut stream, MAX_FRAME_LEN).map_err(|e| {
        if matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ) {
            CliError::timeout("E_TIMEOUT: lysed did not finish the trace in time")
        } else {
            CliError::daemon_unavailable("E_DAEMON_UNAVAILABLE: failed to read trace from lysed")
        }
    })
}

pub fn send_transfer_claims(
    sock_path: &Path,
    src_slice_sha256: SliceSha256,
    dst_slice_sha256: SliceSha256,
    dry_run: bool,
) -> Result<TransferClaimsDaemonResponse, CliError> {
    let mut stream = connect_daemon(sock_path)?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let req = DaemonRequest::TransferClaims {
        src_slice_sha256,
        dst_slice_sha256,
        dry_run,
    };
    write_frame(&mut stream, &req).map_err(|_| {
        CliError::daemon_unavailable("E_DAEMON_UNAVAILABLE: failed to write request to lysed")
    })?;
    read_frame(&mut stream, MAX_FRAME_LEN).map_err(|e| {
        if matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ) {
            CliError::timeout("E_TIMEOUT: lysed did not finish claim transfer in time")
        } else {
            CliError::daemon_unavailable(
                "E_DAEMON_UNAVAILABLE: failed to read claim transfer response from lysed",
            )
        }
    })
}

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

const WAIT_JOB_SLACK_SECS: u64 = 10;

pub fn wait_for_job(
    sock_path: &Path,
    job_id: JobId,
    timeout_secs: u32,
) -> Result<TerminalJob, CliError> {
    let mut stream = connect_daemon(sock_path)?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(
        u64::from(timeout_secs) + WAIT_JOB_SLACK_SECS,
    )));
    let req = DaemonRequest::WaitJob {
        job_id,
        timeout_secs,
    };
    write_frame(&mut stream, &req).map_err(|_| {
        CliError::daemon_unavailable("E_DAEMON_UNAVAILABLE: failed to write request to lysed")
    })?;
    let resp: DaemonResponse = read_frame(&mut stream, MAX_FRAME_LEN).map_err(|e| {
        if matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ) {
            CliError::timeout(format!(
                "E_TIMEOUT: job {job_id} did not finish within {timeout_secs}s"
            ))
        } else {
            CliError::daemon_unavailable("E_DAEMON_UNAVAILABLE: failed to read response from lysed")
        }
    })?;
    match resp {
        DaemonResponse::Error(err) if err.code == ErrorCode::InvalidRequest => {
            poll_for_job(sock_path, job_id, timeout_secs)
        }
        other => terminal_from_status(other, job_id, timeout_secs).and_then(|t| {
            t.ok_or_else(|| {
                CliError::timeout(format!(
                    "E_TIMEOUT: job {job_id} did not finish within {timeout_secs}s"
                ))
            })
        }),
    }
}

fn terminal_from_status(
    resp: DaemonResponse,
    job_id: JobId,
    timeout_secs: u32,
) -> Result<Option<TerminalJob>, CliError> {
    match resp {
        DaemonResponse::JobStatus {
            state,
            result_id,
            error,
            ..
        } => Ok(state.is_terminal().then_some(TerminalJob {
            state,
            result_id,
            error,
        })),
        DaemonResponse::Unsupported { reasons } => {
            let rs: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
            Err(CliError::unsupported(format!(
                "E_UNSUPPORTED({})",
                rs.join(",")
            )))
        }
        DaemonResponse::Error(err) if err.code == ErrorCode::Timeout => Err(CliError::timeout(
            format!("E_TIMEOUT: job {job_id} did not finish within {timeout_secs}s"),
        )),
        DaemonResponse::Error(err) => Err(CliError::from_typed_error(err)),
        DaemonResponse::JobAccepted { .. } => Err(CliError::internal(
            "E_INTERNAL: unexpected JobAccepted response to a job wait",
        )),
        DaemonResponse::SolveTransform(_) | DaemonResponse::EvalFn(_) => Err(CliError::internal(
            "E_INTERNAL: unexpected solver response to a job wait",
        )),
    }
}

fn poll_for_job(
    sock_path: &Path,
    job_id: JobId,
    timeout_secs: u32,
) -> Result<TerminalJob, CliError> {
    let deadline = Instant::now() + Duration::from_secs(u64::from(timeout_secs));
    let mut backoff = Duration::from_millis(5);
    let max_backoff = Duration::from_millis(50);

    loop {
        let resp = send_request(sock_path, &DaemonRequest::JobStatus { job_id })?;
        if let Some(t) = terminal_from_status(resp, job_id, timeout_secs)? {
            return Ok(t);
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

pub fn job_status_once(sock_path: &Path, job_id: JobId) -> Result<Option<TerminalJob>, CliError> {
    let resp = send_request(sock_path, &DaemonRequest::JobStatus { job_id })?;
    terminal_from_status(resp, job_id, 0)
}
