#![forbid(unsafe_code)]

//! `lyse open <path> [--wait] [--timeout <s>] [--preanalyze]` (§3.6, INV-OUT-2).
//!
//! `--preanalyze` waits for the open, then asks `lysed` for eager whole-binary T2
//! decompilation of the opened slice (`DaemonRequest::Preanalyze`) and prints its job.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use lexopt::prelude::*;
use lyse_frame::Sha256Hasher;
use lyse_proto::exit_code::ExitCode;
use lyse_proto::id::{JobId, JobState, SliceSha256};
use lyse_proto::wire::{DaemonRequest, DaemonResponse};

use crate::cmds::parse_timeout_secs;
use crate::daemon::{DEFAULT_WAIT_TIMEOUT_SECS, send_open_with_fd, send_request, wait_for_job};
use crate::db::{WorkspaceSnapshot, load_job_outcome};
use crate::env::LyseEnv;
use crate::error::CliError;

/// Flag summary printed after a parse error (one line).
const FLAGS_HINT: &str = "<path> [--wait] [--timeout <s>] [--preanalyze]";

pub fn execute(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<ExitCode, CliError> {
    let mut path: Option<PathBuf> = None;
    let mut wait = false;
    let mut preanalyze = false;
    let mut timeout_secs: Option<u32> = None;

    while let Some(arg) = parser
        .next()
        .map_err(|e| crate::cmds::parse_err("open", e, FLAGS_HINT))?
    {
        match arg {
            Short('h') | Long("help") => {
                return crate::cmds::print_verb_help(
                    "usage: lyse open <path> [--wait] [--timeout <s>] [--preanalyze]\n  --preanalyze: wait for the open, then queue eager whole-binary T2 decompilation",
                );
            }
            Long("ws") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                *ws_flag = Some(v);
            }
            Long("wait") => wait = true,
            Long("preanalyze") => preanalyze = true,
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
            _ => return Err(crate::cmds::unexpected_arg("open", arg, FLAGS_HINT)),
        }
    }

    let target_path = path.ok_or_else(|| {
        CliError::usage(
            "E_INVALID_REQUEST: usage: lyse open <path> [--wait] [--timeout <s>] [--preanalyze]",
        )
    })?;
    // The slice to preanalyze is known only once the open job is done.
    let wait = wait || preanalyze;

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
                        match resolve_opened_snapshot(&env, job_id, &file) {
                            Some(snap) => {
                                writeln!(out, "workspace={}", snap.slice_sha256).map_err(io_err)?;
                                if let Some(line) = prev_ws_line(&env, &snap) {
                                    writeln!(out, "{line}").map_err(io_err)?;
                                }
                                if preanalyze {
                                    writeln!(out, "{}", request_preanalyze(&env, &snap))
                                        .map_err(io_err)?;
                                }
                                writeln!(out, "{}", snap.manifest.format_footer())
                                    .map_err(io_err)?;
                            }
                            None => {
                                if preanalyze {
                                    writeln!(out, "preanalyze=skipped (workspace unknown)")
                                        .map_err(io_err)?;
                                }
                                writeln!(
                                    out,
                                    "# lyse gen=0 tier=microvm-strict coverage: pseudocode 0/0 app functions; 0 library filtered; asm 0/0"
                                )
                                .map_err(io_err)?;
                            }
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
        DaemonResponse::SolveTransform(_) | DaemonResponse::EvalFn(_) => Err(CliError::internal(
            "E_INTERNAL: unexpected solver response to open",
        )),
    }
}

/// Queue `Preanalyze` for the opened slice without waiting on it. The open itself
/// succeeded, so a refusal is reported on the result line, never as a failed open.
fn request_preanalyze(env: &LyseEnv, snap: &WorkspaceSnapshot) -> String {
    let req = DaemonRequest::Preanalyze {
        slice_sha256: snap.slice_sha256,
        wait: false,
        timeout_secs: 0,
    };
    match send_request(&env.daemon_sock(), &req) {
        Ok(DaemonResponse::JobAccepted { job_id, .. }) => format!("preanalyze={job_id}"),
        Ok(DaemonResponse::Unsupported { reasons }) => {
            let rs: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
            format!("preanalyze=unsupported({})", rs.join(","))
        }
        Ok(DaemonResponse::Error(err)) => format!("preanalyze=error({err})"),
        Ok(DaemonResponse::JobStatus { job_id, state, .. }) => {
            format!("preanalyze={job_id} state={state}")
        }
        Ok(DaemonResponse::SolveTransform(_) | DaemonResponse::EvalFn(_)) => {
            "preanalyze=error(E_INTERNAL)".to_string()
        }
        Err(e) => format!(
            "preanalyze=error({})",
            e.message.split([':', ' ']).next().unwrap_or("E_INTERNAL")
        ),
    }
}

/// Workspace of a finished `open` job: the slice the job recorded in `pub/jobs.db`,
/// else the SHA-256 of a thin (single-slice) sample, else `pub/jobs.db` again after a
/// bounded grace poll. `--ws`/`LYSE_WS` never applies: it names the workspace other
/// commands read, not the file this command just opened.
fn resolve_opened_snapshot(env: &LyseEnv, job_id: JobId, file: &File) -> Option<WorkspaceSnapshot> {
    let from_jobs = || {
        load_job_outcome(&env.jobs_db(), &job_id)
            .and_then(|(_, _, slice)| slice)
            .and_then(|s| s.parse::<SliceSha256>().ok())
    };
    let open_slice = |slice: SliceSha256| {
        let dir = env.ws_root().join(slice.to_string());
        dir.is_dir()
            .then(|| WorkspaceSnapshot::open_dir(slice, dir).ok())
            .flatten()
    };
    if let Some(snap) = from_jobs().and_then(open_slice) {
        return Some(snap);
    }
    if let Some(snap) = sha256_file(file).and_then(open_slice) {
        return Some(snap);
    }
    // `pub/jobs.db` is published on a short rate limit; give it a moment to catch up.
    let deadline = Instant::now() + Duration::from_millis(JOBS_SNAPSHOT_GRACE_MS);
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
        if let Some(snap) = from_jobs().and_then(open_slice) {
            return Some(snap);
        }
    }
    None
}

/// Hex digits of a workspace named in the `prev_ws=` line (as `lyse status` lists them).
const WS_PREFIX_LEN: usize = 16;

/// One line pointing from the previously selected workspace to the one just opened:
/// when `--ws`, `LYSE_WS`, or cwd pins a different workspace, how to diff against it
/// and how to select the new one (later commands still read the pinned one); otherwise
/// the newest sibling workspace and how to diff against it. Only 16-hex slice prefixes
/// and static text are printed, never the target path (INV-RED-6/7).
fn prev_ws_line(env: &LyseEnv, snap: &WorkspaceSnapshot) -> Option<String> {
    let new_full = snap.slice_sha256.to_string();
    let new16 = &new_full[..WS_PREFIX_LEN];
    if let Ok((pinned, _)) = env.resolve_workspace()
        && pinned != snap.slice_sha256
    {
        let prev_full = pinned.to_string();
        let prev16 = &prev_full[..WS_PREFIX_LEN];
        return Some(format!(
            "prev_ws={prev16}; diff: lyse diff {prev16} {new16} | inspect new: --ws {new16}"
        ));
    }
    let (siblings, _) = crate::cmds::status::sibling_workspaces(&env.ws_root(), &new_full);
    let sib16 = siblings.first()?;
    Some(format!("prev_ws={sib16}; diff: lyse diff {sib16} {new16}"))
}

/// Upper bound on waiting for `pub/jobs.db` to record an opened job's slice.
const JOBS_SNAPSHOT_GRACE_MS: u64 = 1000;

/// SHA-256 of the whole sample read through the already-open descriptor.
fn sha256_file(file: &File) -> Option<SliceSha256> {
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut off = 0u64;
    loop {
        match file.read_at(&mut buf, off) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                off += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(SliceSha256(lyse_proto::id::Sha256(hasher.finalize())))
}

fn io_err(e: io::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: stdout write failed: {}", e.kind()))
}
