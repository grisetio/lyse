#![forbid(unsafe_code)]

//! `lyse open <path> [--wait] [--timeout <s>]` (§3.6, INV-OUT-2).

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::path::PathBuf;

use lexopt::prelude::*;
use lyse_proto::exit_code::ExitCode;
use lyse_proto::id::JobState;
use lyse_proto::wire::DaemonResponse;

use crate::cmds::parse_timeout_secs;
use crate::daemon::{DEFAULT_WAIT_TIMEOUT_SECS, send_open_with_fd, wait_for_job};
use crate::db::WorkspaceSnapshot;
use crate::env::LyseEnv;
use crate::error::CliError;

pub fn execute(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<ExitCode, CliError> {
    let mut path: Option<PathBuf> = None;
    let mut wait = false;
    let mut timeout_secs: Option<u32> = None;

    while let Some(arg) = parser
        .next()
        .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
    {
        match arg {
            Long("ws") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                *ws_flag = Some(v);
            }
            Long("wait") => wait = true,
            Long("timeout") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                timeout_secs = Some(parse_timeout_secs(&v)?);
            }
            Value(val) if path.is_none() => {
                path = Some(PathBuf::from(val));
            }
            _ => {
                return Err(CliError::usage(format!(
                    "E_INVALID_REQUEST: unexpected argument to `open`: {}",
                    arg.unexpected()
                )));
            }
        }
    }

    let target_path = path.ok_or_else(|| {
        CliError::usage("E_INVALID_REQUEST: usage: lyse open <path> [--wait] [--timeout <s>]")
    })?;

    // §3.6 step 1: CLI opens target with O_RDONLY and passes FD via SCM_RIGHTS.
    let file = File::open(&target_path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            CliError::not_found(format!(
                "E_NOT_FOUND: target file {} not found",
                target_path.display()
            ))
        } else {
            CliError::usage(format!(
                "E_INVALID_REQUEST: cannot open target file {}: {}",
                target_path.display(),
                e.kind()
            ))
        }
    })?;

    let meta = file
        .metadata()
        .map_err(|e| CliError::internal(format!("E_INTERNAL: stat failed: {}", e.kind())))?;
    if !meta.is_file() {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: target path must be a regular file",
        ));
    }
    let expected_size = meta.len();

    let env = LyseEnv::from_process(ws_flag.clone());
    let sock = env.daemon_sock();
    let resp = send_open_with_fd(&sock, expected_size, file.as_fd())?;

    let mut out = io::stdout().lock();
    match resp {
        DaemonResponse::JobAccepted { job_id, .. } => {
            writeln!(out, "{job_id}").map_err(io_err)?;
            if wait {
                let t = timeout_secs.unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS);
                let terminal = wait_for_job(&sock, job_id, t)?;
                match terminal.state {
                    JobState::Done => {
                        if let Ok(snap) = WorkspaceSnapshot::open(&env) {
                            writeln!(out, "{}", snap.manifest.format_footer()).map_err(io_err)?;
                        } else {
                            writeln!(
                                out,
                                "# lyse gen=0 tier=microvm-strict coverage: pseudocode 0/0 app functions; 0 library filtered; asm 0/0"
                            )
                            .map_err(io_err)?;
                        }
                        Ok(ExitCode::Success)
                    }
                    JobState::Failed | JobState::Canceled => {
                        if let Some(err) = terminal.error {
                            Err(CliError::job_failed(format!("job {job_id} failed: {err}")))
                        } else {
                            Err(CliError::job_failed(format!(
                                "job {job_id} ended with state {}",
                                terminal.state
                            )))
                        }
                    }
                    _ => Err(CliError::internal(
                        "E_INTERNAL: non-terminal state after wait",
                    )),
                }
            } else {
                writeln!(
                    out,
                    "# lyse gen=0 tier=pending coverage: pseudocode 0/0 app functions; 0 library filtered; asm 0/0"
                )
                .map_err(io_err)?;
                Ok(ExitCode::Success)
            }
        }
        DaemonResponse::Unsupported { reasons } => {
            let rs: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
            Err(CliError::unsupported(format!(
                "E_UNSUPPORTED({})",
                rs.join(",")
            )))
        }
        DaemonResponse::Error(err) => Err(CliError::from_typed_error(err)),
        DaemonResponse::JobStatus { .. } => Err(CliError::internal(
            "E_INTERNAL: unexpected JobStatus response to open",
        )),
    }
}

fn io_err(e: io::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: stdout write failed: {}", e.kind()))
}
