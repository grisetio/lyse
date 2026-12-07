//! One worker run.
//!
//! A one-shot worker is a fresh process per request. The supervisor writes one
//! `WorkerRequest` frame to its stdin and closes it, then reads exactly one
//! `WorkerResponse` frame from its stdout until end of stream. (Resident
//! workers, which serve many requests from one process, are in
//! [`crate::resident`].) The worker's
//! stderr is drained into a sink and never stored, logged, or forwarded
//! (INV-RED-5). Every failure becomes a typed error with a numeric detail.
//!
//! The worker runs in its own process group, so a timeout kills `lyse-jail`,
//! the worker, and anything they started.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::panic::AssertUnwindSafe;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use lyse_proto::wire::{ErrorCode, TypedError, WireCodec, WorkerResponse};

use crate::config::{JailConfig, JailProfile, WorkerCmd};
use crate::frame::wire_error_detail;
use crate::reap::{self, Exit};

/// Detail values for `ErrorCode::WorkerFailed`: `kind << 32 | value`.
pub mod detail {
    /// The worker could not be started; value is the errno.
    pub const SPAWN: u64 = 1;
    /// The worker exited with a non-zero status; value is the status.
    pub const EXIT: u64 = 2;
    /// The worker was killed by a signal; value is the signal.
    pub const SIGNAL: u64 = 3;
    /// The worker's stdout was not one valid frame; value is the wire error
    /// detail.
    pub const MALFORMED: u64 = 4;
    /// The response does not answer the request; value is a reason code
    /// from the supervisor.
    pub const MISMATCH: u64 = 5;
    /// The worker wrote more than the response cap.
    pub const OUTPUT_TOO_LARGE: u64 = 6;

    /// Pack a kind and a value.
    pub const fn pack(kind: u64, value: u64) -> u64 {
        (kind << 32) | (value & 0xffff_ffff)
    }
}

pub(crate) fn failed(kind: u64, value: u64) -> TypedError {
    TypedError::new(ErrorCode::WorkerFailed, detail::pack(kind, value))
}

/// The `lyse-jail` options for `profile`: everything between
/// `--profile <name>` and `--`.
pub fn jail_options(
    jail: &JailConfig,
    profile: JailProfile,
    scratch: &std::path::Path,
    timeout: Duration,
) -> Vec<OsString> {
    let mut a: Vec<OsString> = Vec::new();
    if jail.namespaces {
        a.push("--namespaces".into());
    }
    for p in &jail.ro {
        a.push("--ro".into());
        a.push(p.into());
    }
    a.push("--rw".into());
    a.push(scratch.into());
    for p in &jail.rw {
        a.push("--rw".into());
        a.push(p.into());
    }
    if profile == JailProfile::JvmDecompiler {
        for p in &jail.exec {
            a.push("--exec".into());
            a.push(p.into());
        }
    }
    let mem = match profile {
        JailProfile::StrictRust => jail.strict_mem_mb,
        JailProfile::JvmDecompiler => jail.jvm_mem_mb,
    };
    a.push("--mem-mb".into());
    a.push(mem.max(1).to_string().into());
    // CPU time can never exceed wall time, so the timeout bounds RLIMIT_CPU.
    let cpu = timeout.as_secs() + u64::from(timeout.subsec_nanos() > 0);
    a.push("--cpu-s".into());
    a.push(cpu.max(1).to_string().into());
    a
}

/// The argv for `lyse-jail`, without the launcher program itself.
pub fn jail_argv(
    jail: &JailConfig,
    profile: JailProfile,
    scratch: &std::path::Path,
    timeout: Duration,
    worker: &WorkerCmd,
) -> Vec<OsString> {
    let mut a: Vec<OsString> = jail.launcher.args.clone();
    a.push("--profile".into());
    a.push(profile.as_str().into());
    a.extend(jail_options(jail, profile, scratch, timeout));
    a.push("--".into());
    a.push(worker.program.clone().into());
    a.extend(worker.args.iter().cloned());
    a
}

/// The arguments that hand a jail launcher (`w-kuna`) the jail for its
/// children: `--jail-bin <lyse-jail>`, then each launcher argument and each
/// option of [`jail_options`] as `--jail-arg <option>`. The launcher adds
/// `--profile <name>` itself.
pub fn child_jail_args(
    jail: &JailConfig,
    profile: JailProfile,
    scratch: &std::path::Path,
    timeout: Duration,
) -> Vec<OsString> {
    let mut a: Vec<OsString> = vec!["--jail-bin".into(), jail.launcher.program.clone().into()];
    for opt in jail
        .launcher
        .args
        .iter()
        .cloned()
        .chain(jail_options(jail, profile, scratch, timeout))
    {
        a.push("--jail-arg".into());
        a.push(opt);
    }
    a
}

/// Build the command for a worker. `jail` is `None` for a direct start.
pub fn build_command(
    worker: &WorkerCmd,
    jail: Option<(&JailConfig, JailProfile)>,
    scratch: &std::path::Path,
    timeout: Duration,
) -> Command {
    let mut cmd = match jail {
        Some((j, profile)) => {
            let mut c = Command::new(&j.launcher.program);
            c.args(jail_argv(j, profile, scratch, timeout, worker));
            c
        }
        None => {
            let mut c = Command::new(&worker.program);
            c.args(&worker.args);
            c
        }
    };
    // Workers start with an empty environment plus what is configured.
    cmd.env_clear();
    if let Some((j, _)) = jail {
        cmd.envs(j.launcher.env.iter().map(|(k, v)| (k, v)));
    }
    cmd.envs(worker.env.iter().map(|(k, v)| (k, v)));
    cmd
}

pub(crate) fn is_executable_file(p: &std::path::Path) -> Result<(), io::Error> {
    use std::os::unix::fs::PermissionsExt;
    let m = std::fs::metadata(p)?;
    if !m.is_file() {
        return Err(io::Error::from_raw_os_error(libc::EACCES));
    }
    if m.permissions().mode() & 0o111 == 0 {
        return Err(io::Error::from_raw_os_error(libc::EACCES));
    }
    Ok(())
}

/// Run one worker to completion.
#[allow(
    clippy::zombie_processes,
    reason = "the worker is reaped through reap::wait_until or reap::kill_and_reap"
)]
///
/// `request_frame` is a complete `<len><payload>` frame. The response frame
/// is decoded with the closed schema and a payload cap of `max_response`.
pub fn run(
    mut cmd: Command,
    request_frame: Vec<u8>,
    timeout: Duration,
    max_response: usize,
) -> Result<WorkerResponse, TypedError> {
    let deadline = Instant::now() + timeout;

    // Check the program up front: `std` asserts on its own `waitpid` after a
    // failed `execve` in some spawn paths, which would race with the PID 1
    // reaper.
    let program = std::path::PathBuf::from(cmd.get_program());
    if let Err(e) = is_executable_file(&program) {
        return Err(failed(detail::SPAWN, e.raw_os_error().unwrap_or(0) as u64));
    }

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let spawned = std::panic::catch_unwind(AssertUnwindSafe(|| reap::spawn(&mut cmd)));
    let mut child = match spawned {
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

    // INV-RED-5: worker stderr goes to a sink and nowhere else. Draining it
    // also keeps a chatty worker from blocking on a full pipe.
    let _ = std::thread::Builder::new()
        .name("lyse-stderr-sink".into())
        .spawn(move || {
            let _ = io::copy(&mut stderr, &mut io::sink());
        });
    // Write the request from its own thread so a worker that does not read
    // stdin cannot deadlock the supervisor. EPIPE is expected then.
    let _ = std::thread::Builder::new()
        .name("lyse-stdin".into())
        .spawn(move || {
            let _ = stdin.write_all(&request_frame);
        });
    // Read at most one byte past the cap, so an endless writer is bounded.
    let cap = max_response.saturating_add(4);
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("lyse-stdout".into())
        .spawn(move || {
            let mut buf = Vec::new();
            let r = (&mut stdout)
                .take(cap as u64 + 1)
                .read_to_end(&mut buf)
                .map(|_| buf);
            let _ = tx.send(r);
        });

    let timed_out = || TypedError::new(ErrorCode::Timeout, timeout.as_millis() as u64);

    let out = match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(buf)) => buf,
        Ok(Err(e)) => {
            reap::kill_and_reap(pid, Duration::from_secs(5));
            return Err(failed(detail::SPAWN, e.raw_os_error().unwrap_or(0) as u64));
        }
        Err(_) => {
            reap::kill_and_reap(pid, Duration::from_secs(5));
            return Err(timed_out());
        }
    };
    if out.len() > cap {
        reap::kill_and_reap(pid, Duration::from_secs(5));
        return Err(failed(detail::OUTPUT_TOO_LARGE, max_response as u64));
    }
    let exit = match reap::wait_until(pid, deadline) {
        Some(e) => e,
        None => {
            reap::kill_and_reap(pid, Duration::from_secs(5));
            return Err(timed_out());
        }
    };
    // The worker is gone; anything it left behind in its group goes too.
    reap::kill_tree(pid);
    drop(child);

    let decoded = WorkerResponse::decode_frame(&out, max_response);
    match (exit, decoded) {
        // A typed error from the worker passes through whatever its status.
        (_, Ok(resp @ WorkerResponse::Error(_))) => Ok(resp),
        (Exit::Code(0), Ok(resp)) => Ok(resp),
        (Exit::Code(0), Err(e)) => Err(failed(detail::MALFORMED, wire_error_detail(e))),
        (Exit::Code(c), _) => Err(failed(detail::EXIT, c as u64)),
        (Exit::Signal(s), _) => Err(failed(detail::SIGNAL, s as u64)),
    }
}
