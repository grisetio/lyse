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

pub mod detail {
    pub const SPAWN: u64 = 1;
    pub const EXIT: u64 = 2;
    pub const SIGNAL: u64 = 3;
    pub const MALFORMED: u64 = 4;
    pub const MISMATCH: u64 = 5;
    pub const OUTPUT_TOO_LARGE: u64 = 6;

    pub const fn pack(kind: u64, value: u64) -> u64 {
        (kind << 32) | (value & 0xffff_ffff)
    }
}

pub(crate) fn failed(kind: u64, value: u64) -> TypedError {
    TypedError::new(ErrorCode::WorkerFailed, detail::pack(kind, value))
}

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
    let cpu = timeout.as_secs() + u64::from(timeout.subsec_nanos() > 0);
    a.push("--cpu-s".into());
    a.push(cpu.max(1).to_string().into());
    a
}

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

#[allow(
    clippy::zombie_processes,
    reason = "the worker is reaped through reap::wait_until or reap::kill_and_reap"
)]
pub fn run(
    mut cmd: Command,
    request_frame: Vec<u8>,
    timeout: Duration,
    max_response: usize,
) -> Result<WorkerResponse, TypedError> {
    let deadline = Instant::now() + timeout;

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

    let _ = std::thread::Builder::new()
        .name("lyse-stderr-sink".into())
        .spawn(move || {
            let _ = io::copy(&mut stderr, &mut io::sink());
        });
    let _ = std::thread::Builder::new()
        .name("lyse-stdin".into())
        .spawn(move || {
            let _ = stdin.write_all(&request_frame);
        });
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
    reap::kill_tree(pid);
    drop(child);

    let decoded = WorkerResponse::decode_frame(&out, max_response);
    match (exit, decoded) {
        (_, Ok(resp @ WorkerResponse::Error(_))) => Ok(resp),
        (Exit::Code(0), Ok(resp)) => Ok(resp),
        (Exit::Code(0), Err(e)) => Err(failed(detail::MALFORMED, wire_error_detail(e))),
        (Exit::Code(c), _) => Err(failed(detail::EXIT, c as u64)),
        (Exit::Signal(s), _) => Err(failed(detail::SIGNAL, s as u64)),
    }
}
