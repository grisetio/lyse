//! Guest PID 1 (Linux only).
//!
//! Sequence, following the verified `spikes/macos-krun/guest-init.c` boot on
//! the guest kernel:
//!
//! 1. Mount `proc`, `sysfs`, `devtmpfs`, and a size-capped `tmpfs` on `/tmp`
//!    and `/scratch` (`nosuid,nodev,noexec`, INV-2A-4).
//! 2. Point stdin, stdout, and stderr at `/dev/null`, so nothing the guest or
//!    a worker prints reaches the VM console (INV-RED-5).
//! 3. Self-check INV-2A-2 (`AF_INET` and `AF_INET6` sockets fail) and
//!    INV-OPEN-2 (sample device `BLKROGET == 1`).
//! 4. Start the zombie reaper and connect the host channel.
//! 5. Serve. If a self-check failed, send one
//!    `Error(IntegrityFailure, code)` instead and serve nothing.
//! 6. Power off when the host closes the channel or Zone 2B is done.

use std::ffi::CString;
use std::io;
use std::path::Path;

use lyse_proto::wire::{ErrorCode, TypedError, WorkerResponse};

use crate::config::{Config, InitOpts};
use crate::frame;
use crate::reap;
use crate::selfcheck::{self, code};
use crate::supervisor::Supervisor;
use crate::transport::{self, TransportSpec};

fn cstr(s: &str) -> CString {
    CString::new(s).expect("no NUL in mount argument")
}

fn mount(
    source: &str,
    target: &Path,
    fstype: &str,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    // Best effort: the mount point may already exist on a read-only root.
    let _ = std::fs::create_dir_all(target);
    let src = cstr(source);
    let tgt = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let fs = cstr(fstype);
    let data = data.map(cstr);
    let data_ptr = data
        .as_ref()
        .map_or(std::ptr::null(), |d| d.as_ptr().cast::<libc::c_void>());
    // SAFETY: every pointer is a valid NUL-terminated string (or null for
    // `data`) that outlives the call.
    let r = unsafe { libc::mount(src.as_ptr(), tgt.as_ptr(), fs.as_ptr(), flags, data_ptr) };
    if r == 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    // Already mounted (for example devtmpfs with CONFIG_DEVTMPFS_MOUNT).
    if e.raw_os_error() == Some(libc::EBUSY) {
        return Ok(());
    }
    Err(e)
}

/// Mount the pseudo filesystems and the scratch tmpfs.
pub fn mount_all(opts: &InitOpts, scratch: &Path) -> Result<(), u64> {
    let hard = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    mount("proc", Path::new("/proc"), "proc", hard, None).map_err(|_| code::MOUNT_PROC)?;
    mount("sysfs", Path::new("/sys"), "sysfs", hard, None).map_err(|_| code::MOUNT_SYS)?;
    mount(
        "devtmpfs",
        Path::new("/dev"),
        "devtmpfs",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        Some("mode=0755"),
    )
    .map_err(|_| code::MOUNT_DEV)?;
    let tmpfs = format!("size={}m,mode=1777", opts.scratch_mb);
    mount("tmpfs", Path::new("/tmp"), "tmpfs", hard, Some(&tmpfs)).map_err(|_| code::MOUNT_TMP)?;
    mount("tmpfs", scratch, "tmpfs", hard, Some(&tmpfs)).map_err(|_| code::MOUNT_SCRATCH)?;
    Ok(())
}

/// Point fds 0, 1, and 2 at `/dev/null`.
pub fn silence_stdio() {
    let path = cstr("/dev/null");
    // SAFETY: valid NUL-terminated path; dup2 and close on integer fds.
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if fd >= 0 {
            for t in 0..3 {
                libc::dup2(fd, t);
            }
            if fd > 2 {
                libc::close(fd);
            }
        } else {
            for t in 0..3 {
                libc::close(t);
            }
        }
    }
}

/// Make this process the reaper of orphaned descendants (degraded tier, where
/// `lyse-guest` is not PID 1).
pub fn set_child_subreaper() -> io::Result<()> {
    // SAFETY: prctl with integer arguments.
    let r = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Restore the default `SIGCHLD` disposition, so exited children stay
/// waitable for the reaper.
pub fn default_sigchld() {
    // SAFETY: setting a standard disposition for a standard signal.
    unsafe {
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
    }
}

/// Run every boot step and self-check. Returns the first failure code.
pub fn bootstrap(opts: &InitOpts, scratch: &Path) -> Result<(), u64> {
    let mounted = mount_all(opts, scratch);
    // Silence the console even when a mount failed: with no /dev/null, the
    // standard fds are closed instead.
    silence_stdio();
    mounted?;
    selfcheck::check_no_ip()?;
    if let Some(dev) = &opts.sample_dev {
        selfcheck::check_sample_read_only(dev)?;
    }
    Ok(())
}

/// Sync and power off. Never returns.
pub fn power_off() -> ! {
    // SAFETY: plain syscalls with constant arguments.
    unsafe {
        libc::sync();
        libc::reboot(libc::RB_POWER_OFF);
    }
    // Not PID 1 (an `--init` test run without privileges): just exit.
    if std::process::id() != 1 {
        std::process::exit(1);
    }
    // PID 1 whose reboot was refused: stop here, because exiting panics the
    // kernel.
    loop {
        // SAFETY: pause takes no arguments.
        unsafe { libc::pause() };
    }
}

/// The PID 1 entry point: boot, serve, and power off. Never returns, because
/// PID 1 exiting panics the kernel.
pub fn run(cfg: Config, transport: &TransportSpec, opts: &InitOpts) -> ! {
    // A panic message must not reach the console either (INV-RED-5).
    std::panic::set_hook(Box::new(|_| {}));
    let _ = std::panic::catch_unwind(move || {
        default_sigchld();
        let boot = bootstrap(opts, &cfg.scratch);
        reap::start_global_reaper();
        let Ok(mut chan) = transport::open(transport) else {
            return;
        };
        match boot {
            Ok(()) => {
                // The supervisor is dropped at the end of this statement,
                // which shuts down the resident worker before power-off.
                let _ = Supervisor::new(cfg).serve(&mut chan);
            }
            Err(c) => {
                let e = TypedError::new(ErrorCode::IntegrityFailure, c);
                let _ = frame::write_response(&mut chan, &WorkerResponse::Error(e));
            }
        }
    });
    power_off()
}
