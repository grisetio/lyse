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
    let _ = std::fs::create_dir_all(target);
    let src = cstr(source);
    let tgt = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let fs = cstr(fstype);
    let data = data.map(cstr);
    let data_ptr = data
        .as_ref()
        .map_or(std::ptr::null(), |d| d.as_ptr().cast::<libc::c_void>());
    let r = unsafe { libc::mount(src.as_ptr(), tgt.as_ptr(), fs.as_ptr(), flags, data_ptr) };
    if r == 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EBUSY) {
        return Ok(());
    }
    Err(e)
}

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

pub fn silence_stdio() {
    let path = cstr("/dev/null");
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

pub fn set_child_subreaper() -> io::Result<()> {
    let r = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn default_sigchld() {
    unsafe {
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
    }
}

pub fn bootstrap(opts: &InitOpts, scratch: &Path) -> Result<(), u64> {
    let mounted = mount_all(opts, scratch);
    silence_stdio();
    mounted?;
    selfcheck::check_no_ip()?;
    if let Some(dev) = &opts.sample_dev {
        selfcheck::check_sample_read_only(dev)?;
    }
    Ok(())
}

pub fn power_off() -> ! {
    unsafe {
        libc::sync();
        libc::reboot(libc::RB_POWER_OFF);
    }
    if std::process::id() != 1 {
        std::process::exit(1);
    }
    loop {
        unsafe { libc::pause() };
    }
}

pub fn run(cfg: Config, transport: &TransportSpec, opts: &InitOpts) -> ! {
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
