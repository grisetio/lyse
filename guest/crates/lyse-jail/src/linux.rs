//! Linux enforcement: `no_new_privs`, seccomp, Landlock, resource limits,
//! namespaces, the launcher, and the exec-gate supervisor.
//!
//! Kernel references: `prctl(2)`, `seccomp(2)`, `seccomp_unotify(2)`,
//! `landlock(7)`, `namespaces(7)`, `user_namespaces(7)`, `pid_namespaces(7)`,
//! `setrlimit(2)`, `unix(7)` (`SCM_RIGHTS`). See `PROVENANCE.md`.

use crate::arch::Arch;
use crate::bpf::{EPERM, SockFilter};
use crate::config::{FsRules, LandlockMode, Limits, RlimitKind, RunConfig};
use crate::profile::{Mode, Profile, exec_gate_spec, filter_spec};
use crate::syscalls::Sys;
use crate::{InProcessOptions, JailError, LandlockReport, LockdownReport};
use std::ffi::{CString, OsStr, OsString};
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};

// --- linux/seccomp.h ---------------------------------------------------------

const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
const SECCOMP_GET_ACTION_AVAIL: libc::c_ulong = 2;
const SECCOMP_GET_NOTIF_SIZES: libc::c_ulong = 3;
/// Apply the filter to every thread of the process.
pub const SECCOMP_FILTER_FLAG_TSYNC: libc::c_ulong = 1;
/// Return a notification listener fd for `SECCOMP_RET_USER_NOTIF`.
pub const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_ulong = 8;
const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

/// `_IOC(dir, type, nr, size)` with the generic encoding used by both
/// aarch64 and x86_64 (`asm-generic/ioctl.h`).
const fn ioc(dir: u32, ty: u8, nr: u32, size: usize) -> u32 {
    (dir << 30) | ((size as u32) << 16) | ((ty as u32) << 8) | nr
}

#[repr(C)]
struct SockFprog {
    len: libc::c_ushort,
    filter: *const SockFilter,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawSeccompData {
    nr: i32,
    arch: u32,
    instruction_pointer: u64,
    args: [u64; 6],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SeccompNotif {
    id: u64,
    pid: u32,
    flags: u32,
    data: RawSeccompData,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SeccompNotifResp {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SeccompNotifSizes {
    seccomp_notif: u16,
    seccomp_notif_resp: u16,
    seccomp_data: u16,
}

const SECCOMP_IOCTL_NOTIF_RECV: u32 = ioc(IOC_READ | IOC_WRITE, b'!', 0, size_of::<SeccompNotif>());
const SECCOMP_IOCTL_NOTIF_SEND: u32 =
    ioc(IOC_READ | IOC_WRITE, b'!', 1, size_of::<SeccompNotifResp>());

/// Launcher exit status for a jail setup failure.
pub const EXIT_SETUP: i32 = 125;
/// Launcher exit status when the program cannot be executed.
pub const EXIT_CANNOT_EXEC: i32 = 126;
/// Launcher exit status when the program does not exist.
pub const EXIT_NOT_FOUND: i32 = 127;

fn last_err(what: impl Into<String>) -> JailError {
    JailError::Io {
        what: what.into(),
        source: io::Error::last_os_error(),
    }
}

fn io_err(what: impl Into<String>, source: io::Error) -> JailError {
    JailError::Io {
        what: what.into(),
        source,
    }
}

/// The architecture of this build. Only aarch64 and x86_64 are supported.
pub fn native_arch() -> Result<Arch, JailError> {
    Arch::native().ok_or(JailError::Unsupported(
        "lyse-jail supports only aarch64 and x86_64",
    ))
}

// --- prctl, seccomp ------------------------------------------------------------

/// `prctl(PR_SET_NO_NEW_PRIVS, 1)`. Required before an unprivileged process
/// may install a seccomp filter, and it makes set-user-ID binaries inert.
pub fn set_no_new_privs() -> Result<(), JailError> {
    // SAFETY: plain prctl with integer arguments.
    let r = unsafe {
        libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if r != 0 {
        return Err(last_err("prctl(PR_SET_NO_NEW_PRIVS)"));
    }
    Ok(())
}

/// Whether the running kernel supports a seccomp return action.
pub fn action_available(ret_value: u32) -> bool {
    let action = ret_value;
    // SAFETY: SECCOMP_GET_ACTION_AVAIL reads one u32 from the pointer.
    let r = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_GET_ACTION_AVAIL,
            0 as libc::c_ulong,
            &action as *const u32,
        )
    };
    r == 0
}

/// Install a compiled filter on the calling thread (or every thread with
/// `SECCOMP_FILTER_FLAG_TSYNC`). Returns the listener fd when `flags`
/// contains `SECCOMP_FILTER_FLAG_NEW_LISTENER`.
pub fn install_filter(
    prog: &[SockFilter],
    flags: libc::c_ulong,
) -> Result<Option<OwnedFd>, JailError> {
    crate::bpf::verify(prog).map_err(JailError::Filter)?;
    let fprog = SockFprog {
        len: prog.len() as libc::c_ushort,
        filter: prog.as_ptr(),
    };
    // SAFETY: `fprog` points to `prog`, which outlives the call; the kernel copies the program.
    let r = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            flags,
            &fprog as *const SockFprog,
        )
    };
    if r < 0 {
        return Err(last_err("seccomp(SECCOMP_SET_MODE_FILTER)"));
    }
    if flags & SECCOMP_FILTER_FLAG_NEW_LISTENER != 0 {
        // SAFETY: the kernel returned a new, owned file descriptor.
        return Ok(Some(unsafe { OwnedFd::from_raw_fd(r as RawFd) }));
    }
    if flags & SECCOMP_FILTER_FLAG_TSYNC != 0 && r > 0 {
        return Err(JailError::Io {
            what: format!("seccomp TSYNC: thread {r} could not be synchronized"),
            source: io::Error::from_raw_os_error(libc::EAGAIN),
        });
    }
    Ok(None)
}

// --- Landlock --------------------------------------------------------------------

/// Which filesystem accesses a Landlock layer restricts.
pub enum FsPolicy<'a> {
    /// Restrict only `execute`, with no rule: nothing may be executed.
    /// Other filesystem access is left to outer layers.
    NoExec,
    /// Restrict every filesystem access right; grant only these rules.
    /// Also denies TCP/UDP bind and connect and scopes abstract UNIX sockets
    /// and signals to the sandbox, where the kernel supports it.
    Full(&'a FsRules),
}

fn landlock_err(what: &str, e: impl std::fmt::Display) -> JailError {
    JailError::Landlock(format!("{what}: {e}"))
}

/// Apply a Landlock layer to the calling thread (or every thread when
/// `all_threads` is set and the kernel has ABI v8).
pub fn apply_landlock(
    policy: &FsPolicy<'_>,
    mode: LandlockMode,
    all_threads: bool,
) -> Result<LandlockReport, JailError> {
    use landlock::{
        ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, LandlockStatus,
        PathBeneath, PathFd, RestrictSelfAttr, Ruleset, RulesetAttr, RulesetCreatedAttr,
        RulesetStatus, Scope,
    };
    let abi = ABI::V10;
    let handled: BitFlags<AccessFs> = match policy {
        FsPolicy::NoExec => AccessFs::Execute.into(),
        FsPolicy::Full(_) => AccessFs::from_all(abi),
    };
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(handled)
        .map_err(|e| landlock_err("handle filesystem access", e))?;
    if let FsPolicy::Full(_) = policy {
        ruleset = ruleset
            .handle_access(AccessNet::from_all(abi))
            .map_err(|e| landlock_err("handle network access", e))?
            .scope(Scope::from_all(abi))
            .map_err(|e| landlock_err("scope", e))?;
    }
    let mut created = ruleset
        .create()
        .map_err(|e| landlock_err("create ruleset", e))?;
    if let FsPolicy::Full(fs) = policy {
        let read: BitFlags<AccessFs> = AccessFs::ReadFile | AccessFs::ReadDir;
        let mut write = AccessFs::from_all(abi);
        write.remove(AccessFs::Execute);
        let exec = read | AccessFs::Execute;
        let groups: [(&[PathBuf], BitFlags<AccessFs>, &str); 3] = [
            (&fs.ro, read, "--ro"),
            (&fs.rw, write, "--rw"),
            (&fs.exec, exec, "--exec"),
        ];
        for (paths, access, flag) in groups {
            for path in paths {
                let meta = std::fs::metadata(path)
                    .map_err(|e| io_err(format!("{flag} {}", path.display()), e))?;
                let fd = PathFd::new(path)
                    .map_err(|e| landlock_err(&format!("{flag} {}", path.display()), e))?;
                let access = if meta.is_dir() {
                    access
                } else {
                    access & AccessFs::from_file(abi)
                };
                created = created
                    .add_rule(PathBeneath::new(fd, access))
                    .map_err(|e| landlock_err(&format!("{flag} {}", path.display()), e))?;
            }
        }
    }
    if all_threads {
        created = created
            .all_threads(true)
            .map_err(|e| landlock_err("all_threads", e))?;
    }
    let status = created
        .restrict_self()
        .map_err(|e| landlock_err("restrict_self", e))?;
    let abi = match status.landlock {
        LandlockStatus::Available { effective_abi, .. } => format!("{effective_abi:?}"),
        LandlockStatus::NotEnabled => "not enabled".to_string(),
        LandlockStatus::NotImplemented => "not implemented".to_string(),
    };
    let report = match status.ruleset {
        RulesetStatus::FullyEnforced => LandlockReport::Enforced { full: true, abi },
        RulesetStatus::PartiallyEnforced => LandlockReport::Enforced { full: false, abi },
        RulesetStatus::NotEnforced => LandlockReport::NotEnforced {
            reason: format!("kernel Landlock status: {abi}"),
        },
    };
    if mode == LandlockMode::Required && !report.is_enforced() {
        return Err(JailError::Landlock(format!("--require-landlock: {report}")));
    }
    Ok(report)
}

// --- resource limits ---------------------------------------------------------------

/// Apply `limits`. A limit is never raised above the inherited hard limit.
pub fn apply_rlimits(limits: &Limits) -> Result<(), JailError> {
    for (kind, soft, hard) in limits.plan() {
        // The resource type differs between glibc and musl; let it be inferred.
        let res = match kind {
            RlimitKind::As => libc::RLIMIT_AS,
            RlimitKind::Cpu => libc::RLIMIT_CPU,
            RlimitKind::Nofile => libc::RLIMIT_NOFILE,
            RlimitKind::Fsize => libc::RLIMIT_FSIZE,
            RlimitKind::Core => libc::RLIMIT_CORE,
        };
        let mut cur: libc::rlimit = unsafe { zeroed() };
        // SAFETY: `cur` is a valid out-pointer.
        if unsafe { libc::getrlimit(res, &mut cur) } != 0 {
            return Err(last_err(format!("getrlimit({kind:?})")));
        }
        let new = libc::rlimit {
            rlim_cur: (soft as libc::rlim_t).min(cur.rlim_max),
            rlim_max: (hard as libc::rlim_t).min(cur.rlim_max),
        };
        // SAFETY: `new` is a valid in-pointer.
        if unsafe { libc::setrlimit(res, &new) } != 0 {
            return Err(last_err(format!("setrlimit({kind:?})")));
        }
    }
    Ok(())
}

// --- namespaces ----------------------------------------------------------------------

/// Outcome for one namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NsState {
    /// A new namespace was created.
    Created,
    /// Not created, with the reason.
    Skipped(&'static str),
}

/// What [`unshare_namespaces`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamespaceReport {
    /// User namespace.
    pub user: NsState,
    /// PID namespace (applies to children).
    pub pid: NsState,
    /// Mount namespace.
    pub mount: NsState,
    /// IPC namespace.
    pub ipc: NsState,
    /// Network namespace.
    pub net: NsState,
}

fn ns_available(name: &str) -> bool {
    Path::new("/proc/self/ns").join(name).exists()
}

/// True when `socket(AF_INET)` reports that the kernel has no IPv4 stack,
/// as in the lyse guest kernels built without `CONFIG_INET` (INV-2A-2).
pub fn inet_absent() -> bool {
    // SAFETY: plain socket call; the fd is closed right away.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd >= 0 {
        unsafe { libc::close(fd) };
        return false;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EAFNOSUPPORT)
}

fn write_proc(path: &str, content: &str) -> Result<(), JailError> {
    std::fs::write(path, content).map_err(|e| io_err(format!("write {path}"), e))
}

/// Create the namespaces of the `process-jailed-degraded` tier (§5.8) for
/// the calling process. The PID namespace takes effect for children, so the
/// caller must fork afterwards.
///
/// - User: created unless running as root (root already holds the
///   capabilities the other namespaces need). Maps the caller's UID and GID
///   to themselves, so the target is not root inside the namespace and loses
///   all capabilities at `execve`.
/// - PID, mount, IPC: required.
/// - Network: required, except on a kernel without `AF_INET` (the Zone 2A
///   and 2B guest kernels), where it is created if available and skipped
///   otherwise.
pub fn unshare_namespaces() -> Result<NamespaceReport, JailError> {
    // SAFETY: trivial getters.
    let (uid, gid, euid) = unsafe { (libc::getuid(), libc::getgid(), libc::geteuid()) };
    let mut flags: libc::c_int = 0;
    let mut report = NamespaceReport {
        user: NsState::Skipped("running as root"),
        pid: NsState::Created,
        mount: NsState::Created,
        ipc: NsState::Created,
        net: NsState::Created,
    };
    if euid != 0 {
        if !ns_available("user") {
            return Err(JailError::Namespace(
                "user namespaces are not available in this kernel".into(),
            ));
        }
        flags |= libc::CLONE_NEWUSER;
        report.user = NsState::Created;
    }
    for (name, flag) in [
        ("pid", libc::CLONE_NEWPID),
        ("mnt", libc::CLONE_NEWNS),
        ("ipc", libc::CLONE_NEWIPC),
    ] {
        if !ns_available(name) {
            return Err(JailError::Namespace(format!(
                "{name} namespaces are not available in this kernel"
            )));
        }
        flags |= flag;
    }
    if ns_available("net") {
        flags |= libc::CLONE_NEWNET;
    } else if inet_absent() {
        report.net = NsState::Skipped("kernel has neither AF_INET nor network namespaces");
    } else {
        return Err(JailError::Namespace(
            "network namespaces are not available but AF_INET is".into(),
        ));
    }
    // SAFETY: unshare takes only flags.
    if unsafe { libc::unshare(flags) } != 0 {
        let e = io::Error::last_os_error();
        let hint = if e.raw_os_error() == Some(libc::EPERM)
            || e.raw_os_error() == Some(libc::ENOSPC)
        {
            " (unprivileged user namespaces may be disabled: check user.max_user_namespaces and kernel.unprivileged_userns_clone or the AppArmor userns restriction)"
        } else {
            ""
        };
        return Err(JailError::Namespace(format!(
            "unshare({flags:#x}): {e}{hint}"
        )));
    }
    if report.user == NsState::Created {
        write_proc("/proc/self/setgroups", "deny")?;
        write_proc("/proc/self/uid_map", &format!("{uid} {uid} 1\n"))?;
        write_proc("/proc/self/gid_map", &format!("{gid} {gid} 1\n"))?;
    }
    // Keep mounts made in the jail (the new /proc) from propagating out.
    let root = CString::new("/").expect("no NUL");
    // SAFETY: valid C strings or NULL as documented in mount(2).
    let r = unsafe {
        libc::mount(
            std::ptr::null(),
            root.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    };
    if r != 0 {
        return Err(last_err("mount(/, MS_REC|MS_PRIVATE)"));
    }
    Ok(report)
}

/// Mount a fresh procfs for the new PID namespace, so the jail sees only its
/// own processes. Called in the first child. Fails when the outer `/proc`
/// has locked overmounts (some container runtimes); the caller treats that
/// as a warning.
pub fn mount_private_proc() -> Result<(), JailError> {
    let src = CString::new("proc").expect("no NUL");
    let dst = CString::new("/proc").expect("no NUL");
    // SAFETY: valid C strings.
    let r = unsafe {
        libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            src.as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        )
    };
    if r != 0 {
        return Err(last_err("mount proc on /proc"));
    }
    Ok(())
}

// --- in-process lockdown -------------------------------------------------------------

/// The in-process API behind [`crate::apply_profile`].
pub fn apply_in_process(
    profile: Profile,
    opts: &InProcessOptions,
) -> Result<LockdownReport, JailError> {
    let arch = native_arch()?;
    if profile == Profile::StrictRust {
        if let Some(fs) = &opts.fs {
            if !fs.exec.is_empty() {
                return Err(JailError::Config(
                    "strict-rust in-process: executable paths must be empty".into(),
                ));
            }
        }
    }
    let prog = filter_spec(profile, arch, Mode::InProcess, opts.violation)
        .compile()
        .map_err(JailError::Filter)?;
    set_no_new_privs()?;
    let landlock = match (&opts.fs, profile) {
        (Some(fs), _) => apply_landlock(&FsPolicy::Full(fs), opts.landlock, true)?,
        (None, Profile::StrictRust) => apply_landlock(&FsPolicy::NoExec, opts.landlock, true)?,
        (None, Profile::JvmDecompiler) => LandlockReport::NotRequested,
    };
    install_filter(&prog, SECCOMP_FILTER_FLAG_TSYNC)?;
    Ok(LockdownReport {
        profile,
        arch,
        seccomp_instructions: prog.len(),
        landlock,
    })
}

// --- fd passing --------------------------------------------------------------------------

/// Send one fd over a UNIX socket with `SCM_RIGHTS`.
pub fn send_fd(sock: RawFd, fd: RawFd) -> io::Result<()> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: CMSG_* are pure size computations.
    let space = unsafe { libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) } as usize;
    let mut cbuf = vec![0u64; space.div_ceil(8)];
    // SAFETY: msghdr is plain data; the pointers below stay valid during sendmsg.
    unsafe {
        let mut msg: libc::msghdr = zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>(), fd);
        if libc::sendmsg(sock, &msg, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Receive one fd sent with [`send_fd`]. `Ok(None)` means the peer closed the
/// socket without sending one.
pub fn recv_fd(sock: RawFd) -> io::Result<Option<OwnedFd>> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let space = unsafe { libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) } as usize;
    let mut cbuf = vec![0u64; space.div_ceil(8)];
    loop {
        // SAFETY: as in send_fd; the kernel writes at most `space` control bytes.
        unsafe {
            let mut msg: libc::msghdr = zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            let n = libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC);
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if n == 0 {
                return Ok(None);
            }
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null()
                || (*cmsg).cmsg_level != libc::SOL_SOCKET
                || (*cmsg).cmsg_type != libc::SCM_RIGHTS
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "no SCM_RIGHTS in message",
                ));
            }
            let fd = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>());
            return Ok(Some(OwnedFd::from_raw_fd(fd)));
        }
    }
}

// --- exec-gate supervisor ---------------------------------------------------------------

/// Counters from one supervision run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GateStats {
    /// Exec notifications let through (at most one).
    pub allowed: u32,
    /// Exec notifications refused with `EPERM`.
    pub denied: u32,
}

fn notif_buffer_words(kernel_size: u16, ours: usize) -> usize {
    (kernel_size as usize).max(ours).div_ceil(8)
}

/// Serve the exec gate until `child` exits, then return its wait status.
///
/// The first `execve`/`execveat` from `child` itself (the launcher's own exec
/// of the target) is continued; every other exec notification, from any
/// thread or at any later time, is refused with `EPERM`. The decision does
/// not read syscall arguments, so the `SECCOMP_USER_NOTIF_FLAG_CONTINUE`
/// caveat about argument races does not apply; the target path of that one
/// exec is confined by Landlock. If this supervisor dies, the kernel fails
/// gated syscalls with `ENOSYS`, so the gate fails closed.
pub fn supervise_exec_gate(
    listener: Option<OwnedFd>,
    child: libc::pid_t,
) -> Result<(libc::c_int, GateStats), JailError> {
    let arch = native_arch()?;
    let execve = Sys::execve.nr(arch).expect("execve exists") as i32;
    let execveat = Sys::execveat.nr(arch).expect("execveat exists") as i32;
    let mut sizes = SeccompNotifSizes::default();
    // SAFETY: the kernel fills the three u16 fields.
    unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_GET_NOTIF_SIZES,
            0 as libc::c_ulong,
            &mut sizes as *mut SeccompNotifSizes,
        )
    };
    let req_words = notif_buffer_words(sizes.seccomp_notif, size_of::<SeccompNotif>());
    let resp_words = notif_buffer_words(sizes.seccomp_notif_resp, size_of::<SeccompNotifResp>());
    let mut stats = GateStats::default();
    let mut exec_used = false;
    let mut listener = listener;
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: waitpid on our own child.
        let r = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
        if r == child {
            return Ok((status, stats));
        }
        if r < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return Err(last_err("waitpid"));
        }
        let Some(fd) = listener.as_ref().map(|l| l.as_raw_fd()) else {
            // No gate: just wait.
            let r = unsafe { libc::waitpid(child, &mut status, 0) };
            if r == child {
                return Ok((status, stats));
            }
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(last_err("waitpid"));
        };
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        let n = unsafe { libc::poll(&mut pfd, 1, 250) };
        if n <= 0 {
            continue;
        }
        if pfd.revents & libc::POLLIN != 0 {
            let mut req = vec![0u64; req_words];
            // SAFETY: the buffer is zeroed and at least as large as the kernel's struct.
            let r = unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV as _, req.as_mut_ptr()) };
            if r < 0 {
                let e = io::Error::last_os_error().raw_os_error();
                if matches!(e, Some(libc::EINTR) | Some(libc::ENOENT)) {
                    continue;
                }
                return Err(last_err("ioctl(SECCOMP_IOCTL_NOTIF_RECV)"));
            }
            // SAFETY: the buffer holds at least one SeccompNotif, 8-byte aligned.
            let notif: SeccompNotif = unsafe { std::ptr::read(req.as_ptr().cast()) };
            let is_exec = notif.data.nr == execve || notif.data.nr == execveat;
            let allow = !exec_used
                && is_exec
                && notif.pid == child as u32
                && notif.data.arch == arch.audit_arch();
            let mut resp = vec![0u64; resp_words];
            let r#struct = SeccompNotifResp {
                id: notif.id,
                val: 0,
                error: if allow { 0 } else { -(EPERM as i32) },
                flags: if allow {
                    SECCOMP_USER_NOTIF_FLAG_CONTINUE
                } else {
                    0
                },
            };
            // SAFETY: the buffer is large enough and aligned for the struct.
            unsafe { std::ptr::write(resp.as_mut_ptr().cast(), r#struct) };
            let r = unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND as _, resp.as_ptr()) };
            if r < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) {
                return Err(last_err("ioctl(SECCOMP_IOCTL_NOTIF_SEND)"));
            }
            if allow {
                exec_used = true;
                stats.allowed += 1;
            } else {
                stats.denied += 1;
            }
        } else if pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            // No task uses the filter any more (Linux 5.8+): stop polling.
            listener = None;
        }
    }
}

// --- launcher ------------------------------------------------------------------------------

static CHILD_PID: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward_signal(sig: libc::c_int) {
    let pid = CHILD_PID.load(Ordering::Relaxed);
    if pid > 0 {
        // SAFETY: kill is async-signal-safe.
        unsafe { libc::kill(pid, sig) };
    }
}

fn install_forwarders() {
    for sig in [
        libc::SIGTERM,
        libc::SIGINT,
        libc::SIGHUP,
        libc::SIGQUIT,
        libc::SIGUSR1,
        libc::SIGUSR2,
    ] {
        // SAFETY: installing a handler that only calls kill().
        unsafe {
            let mut sa: libc::sigaction = zeroed();
            sa.sa_sigaction = forward_signal as *const () as usize;
            sa.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

/// Map a wait status to a shell-style exit code.
pub fn exit_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        EXIT_SETUP
    }
}

/// Find `program` the way `execvp(3)` would and return its canonical path.
pub fn resolve_program(program: &OsStr) -> Result<PathBuf, (i32, String)> {
    let shown = Path::new(program).display().to_string();
    let candidate = if program.as_bytes().contains(&b'/') {
        Some(PathBuf::from(program))
    } else {
        let path = std::env::var_os("PATH").unwrap_or_else(|| OsString::from("/usr/bin:/bin"));
        std::env::split_paths(&path)
            .map(|dir| dir.join(program))
            .find(|p| {
                use std::os::unix::fs::PermissionsExt;
                std::fs::metadata(p)
                    .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                    .unwrap_or(false)
            })
    };
    let Some(candidate) = candidate else {
        return Err((EXIT_NOT_FOUND, format!("{shown}: not found in PATH")));
    };
    std::fs::canonicalize(&candidate).map_err(|e| {
        let code = if e.kind() == io::ErrorKind::NotFound {
            EXIT_NOT_FOUND
        } else {
            EXIT_CANNOT_EXEC
        };
        (code, format!("{shown}: {e}"))
    })
}

/// Refuse `strict-rust` targets that cannot start under the profile.
pub fn check_strict_target(path: &Path, arch: Arch) -> Result<(), String> {
    let mut head = Vec::with_capacity(crate::elf::READ_LIMIT);
    std::fs::File::open(path)
        .and_then(|f| f.take(crate::elf::READ_LIMIT as u64).read_to_end(&mut head))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let info = crate::elf::inspect(&head).map_err(|e| {
        format!(
            "{}: {e}; strict-rust runs only static ELF binaries",
            path.display()
        )
    })?;
    if info.arch() != Some(arch) {
        return Err(format!(
            "{}: ELF machine {} does not match this {arch} build",
            path.display(),
            info.machine
        ));
    }
    if info.has_interp {
        return Err(format!(
            "{}: dynamically linked (PT_INTERP); strict-rust forbids PROT_EXEC mappings, so the target must be statically linked",
            path.display()
        ));
    }
    Ok(())
}

fn cstring(s: &OsStr) -> Result<CString, String> {
    CString::new(s.as_bytes()).map_err(|_| format!("{s:?} contains a NUL byte"))
}

/// Everything the forked child needs, prepared before `fork()` so the child
/// allocates as little as possible.
struct Prepared {
    path: CString,
    argv: Vec<CString>,
    envp: Vec<CString>,
    fs: FsRules,
    profile_prog: Vec<SockFilter>,
    gate_prog: Option<Vec<SockFilter>>,
}

fn pipe_cloexec() -> Result<(OwnedFd, OwnedFd), JailError> {
    let mut fds = [0; 2];
    // SAFETY: valid out-array of two ints.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(last_err("pipe2"));
    }
    // SAFETY: fresh fds from the kernel.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn socketpair_cloexec() -> Result<(OwnedFd, OwnedFd), JailError> {
    let mut fds = [0; 2];
    // SAFETY: valid out-array of two ints.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    } != 0
    {
        return Err(last_err("socketpair"));
    }
    // SAFETY: fresh fds from the kernel.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Run `cfg` and return the exit status for `lyse-jail`.
pub fn launch(cfg: &RunConfig) -> i32 {
    match launch_inner(cfg) {
        Ok(code) => code,
        Err((code, msg)) => {
            eprintln!("lyse-jail: {msg}");
            code
        }
    }
}

fn launch_inner(cfg: &RunConfig) -> Result<i32, (i32, String)> {
    let setup = |e: JailError| (EXIT_SETUP, e.to_string());
    let arch = native_arch().map_err(setup)?;
    let resolved = resolve_program(&cfg.program)?;
    if cfg.profile == Profile::StrictRust {
        check_strict_target(&resolved, arch).map_err(|m| (EXIT_CANNOT_EXEC, m))?;
    }
    if cfg.uid.is_some() && unsafe { libc::geteuid() } != 0 {
        return Err((EXIT_SETUP, "--uid/--gid need root".into()));
    }
    let mut fs = cfg.fs.clone();
    fs.exec.push(resolved.clone());

    let (gate_prog, mode) = match cfg.profile {
        Profile::StrictRust => {
            if !action_available(crate::bpf::SECCOMP_RET_USER_NOTIF) {
                return Err((EXIT_SETUP, "kernel lacks SECCOMP_RET_USER_NOTIF (Linux 5.5+ needed for the strict-rust exec gate)".into()));
            }
            (
                Some(
                    exec_gate_spec(arch)
                        .compile()
                        .map_err(|e| setup(JailError::Filter(e)))?,
                ),
                Mode::Launcher,
            )
        }
        Profile::JvmDecompiler => (None, Mode::Launcher),
    };
    let profile_prog = filter_spec(cfg.profile, arch, mode, cfg.violation)
        .compile()
        .map_err(|e| setup(JailError::Filter(e)))?;
    let mut argv = vec![cstring(&cfg.program).map_err(|m| (EXIT_SETUP, m))?];
    for a in &cfg.args {
        argv.push(cstring(a).map_err(|m| (EXIT_SETUP, m))?);
    }
    let envp = std::env::vars_os()
        .map(|(k, v)| {
            use std::os::unix::ffi::OsStringExt;
            let mut kv = k.into_vec();
            kv.push(b'=');
            kv.extend_from_slice(v.as_bytes());
            CString::new(kv)
                .map_err(|_| (EXIT_SETUP, "environment contains a NUL byte".to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let prep = Prepared {
        path: cstring(resolved.as_os_str()).map_err(|m| (EXIT_SETUP, m))?,
        argv,
        envp,
        fs,
        profile_prog,
        gate_prog,
    };

    let ns_report = if cfg.namespaces {
        Some(unshare_namespaces().map_err(setup)?)
    } else {
        None
    };
    if cfg.verbose {
        if let Some(r) = &ns_report {
            eprintln!("lyse-jail: namespaces: {r:?}");
        }
    }
    let (err_r, err_w) = pipe_cloexec().map_err(setup)?;
    let (sock_parent, sock_child) = socketpair_cloexec().map_err(setup)?;
    // SAFETY: trivial getter.
    let launcher = unsafe { libc::getpid() };
    // SAFETY: the launcher is single-threaded at this point; the child only
    // runs `child_main`, which ends in execve or _exit.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(setup(last_err("fork")));
    }
    if pid == 0 {
        drop(err_r);
        drop(sock_parent);
        child_main(cfg, &prep, launcher, ns_report.is_some(), err_w, sock_child);
    }
    drop(err_w);
    drop(sock_child);
    CHILD_PID.store(pid, Ordering::Relaxed);
    install_forwarders();

    let listener = if prep.gate_prog.is_some() {
        recv_fd(sock_parent.as_raw_fd())
            .map_err(|e| setup(io_err("receive exec-gate listener", e)))?
    } else {
        None
    };
    drop(sock_parent);
    let (status, stats) = supervise_exec_gate(listener, pid).map_err(setup)?;
    CHILD_PID.store(0, Ordering::Relaxed);

    let mut msg = String::new();
    let _ = std::fs::File::from(err_r).read_to_string(&mut msg);
    if let Some((code, text)) = msg.split_once(':') {
        if let Ok(code) = code.parse::<i32>() {
            return Err((code, text.to_string()));
        }
    }
    if cfg.verbose {
        eprintln!(
            "lyse-jail: exec gate: {} allowed, {} denied",
            stats.allowed, stats.denied
        );
    }
    Ok(exit_code(status))
}

fn die(err_w: &OwnedFd, e: JailError) -> ! {
    child_fail(err_w, EXIT_SETUP, &e.to_string())
}

/// Report a failure to the parent and exit. Never returns.
fn child_fail(err_w: &OwnedFd, code: i32, msg: &str) -> ! {
    let text = format!("{code}:{msg}");
    // SAFETY: write to our own pipe, then _exit without running destructors.
    unsafe {
        libc::write(err_w.as_raw_fd(), text.as_ptr().cast(), text.len());
        libc::_exit(code)
    }
}

fn child_main(
    cfg: &RunConfig,
    prep: &Prepared,
    launcher: libc::pid_t,
    namespaces: bool,
    err_w: OwnedFd,
    sock: OwnedFd,
) -> ! {
    let argv: Vec<*const libc::c_char> = prep
        .argv
        .iter()
        .map(|c| c.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    let envp: Vec<*const libc::c_char> = prep
        .envp
        .iter()
        .map(|c| c.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    if namespaces {
        if let Err(e) = mount_private_proc() {
            if cfg.verbose {
                eprintln!("lyse-jail: warning: {e}; /proc still shows the outer PID namespace");
            }
        }
    }
    if let Err(e) = apply_rlimits(&cfg.limits) {
        die(&err_w, e);
    }
    if let Some(uid) = cfg.uid {
        let gid = cfg.gid.unwrap_or(uid);
        // SAFETY: credential syscalls with integer arguments.
        unsafe {
            if libc::setgroups(0, std::ptr::null()) != 0 {
                die(&err_w, last_err("setgroups"));
            }
            if libc::setresgid(gid, gid, gid) != 0 {
                die(&err_w, last_err("setresgid"));
            }
            if libc::setresuid(uid, uid, uid) != 0 {
                die(&err_w, last_err("setresuid"));
            }
            if libc::geteuid() != uid || libc::getegid() != gid {
                die(
                    &err_w,
                    JailError::Config("credential switch did not take effect".into()),
                );
            }
        }
    }
    // After the credential change, which clears it.
    // SAFETY: prctl with integer arguments.
    if unsafe {
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } != 0
    {
        die(&err_w, last_err("prctl(PR_SET_PDEATHSIG)"));
    }
    // In a new PID namespace the parent is outside it and getppid() is 0.
    if !namespaces && unsafe { libc::getppid() } != launcher {
        // The launcher died before PDEATHSIG was armed.
        unsafe { libc::_exit(EXIT_SETUP) };
    }
    if let Err(e) = set_no_new_privs() {
        die(&err_w, e);
    }
    match apply_landlock(&FsPolicy::Full(&prep.fs), cfg.landlock, false) {
        Ok(report) => {
            if cfg.verbose {
                eprintln!("lyse-jail: landlock: {report}");
            }
        }
        Err(e) => die(&err_w, e),
    }
    if let Some(gate) = &prep.gate_prog {
        let listener = match install_filter(gate, SECCOMP_FILTER_FLAG_NEW_LISTENER) {
            Ok(Some(l)) => l,
            Ok(None) => die(
                &err_w,
                JailError::Config("seccomp returned no listener".into()),
            ),
            Err(e) => die(&err_w, e),
        };
        if let Err(e) = send_fd(sock.as_raw_fd(), listener.as_raw_fd()) {
            die(&err_w, io_err("send exec-gate listener", e));
        }
        drop(listener);
    }
    drop(sock);
    if let Err(e) = install_filter(&prep.profile_prog, 0) {
        die(&err_w, e);
    }
    if cfg.verbose {
        eprintln!(
            "lyse-jail: seccomp: profile {} ({} instructions){}",
            cfg.profile,
            prep.profile_prog.len(),
            if prep.gate_prog.is_some() {
                " + exec gate"
            } else {
                ""
            }
        );
    }
    // SAFETY: NULL-terminated arrays of valid C strings.
    unsafe { libc::execve(prep.path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    let e = io::Error::last_os_error();
    let code = if e.raw_os_error() == Some(libc::ENOENT) {
        EXIT_NOT_FOUND
    } else {
        EXIT_CANNOT_EXEC
    };
    child_fail(
        &err_w,
        code,
        &format!("execve {}: {e}", prep.path.to_string_lossy()),
    )
}

/// Write a line to a raw fd without std's stdout lock.
pub(crate) fn write_line(fd: RawFd, line: &str) {
    let mut f = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
    let _ = f.write_all(line.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_numbers_match_uapi() {
        assert_eq!(size_of::<SeccompNotif>(), 80);
        assert_eq!(size_of::<SeccompNotifResp>(), 24);
        assert_eq!(SECCOMP_IOCTL_NOTIF_RECV, 0xc050_2100);
        assert_eq!(SECCOMP_IOCTL_NOTIF_SEND, 0xc018_2101);
    }

    #[test]
    fn resolve_finds_sh_and_reports_missing() {
        let sh = resolve_program(OsStr::new("sh")).expect("sh in PATH");
        assert!(sh.is_absolute());
        let (code, _) = resolve_program(OsStr::new("/nonexistent/lyse-jail-test")).unwrap_err();
        assert_eq!(code, EXIT_NOT_FOUND);
        let (code, _) = resolve_program(OsStr::new("lyse-jail-no-such-program")).unwrap_err();
        assert_eq!(code, EXIT_NOT_FOUND);
    }

    #[test]
    fn exit_codes() {
        assert_eq!(exit_code(0), 0);
        assert_eq!(exit_code(3 << 8), 3);
        assert_eq!(exit_code(libc::SIGKILL), 128 + 9);
    }

    #[test]
    fn strict_target_check_refuses_dynamic_self() {
        let me = std::env::current_exe().unwrap();
        let arch = native_arch().unwrap();
        let mut head = Vec::new();
        std::fs::File::open(&me)
            .unwrap()
            .take(crate::elf::READ_LIMIT as u64)
            .read_to_end(&mut head)
            .unwrap();
        let info = crate::elf::inspect(&head).unwrap();
        assert_eq!(info.arch(), Some(arch));
        assert_eq!(check_strict_target(&me, arch).is_err(), info.has_interp);
        let script = std::env::temp_dir().join(format!("lyse-jail-script-{}", std::process::id()));
        std::fs::write(&script, "#!/bin/sh\n").unwrap();
        assert!(
            check_strict_target(&script, arch)
                .unwrap_err()
                .contains("static ELF")
        );
        let _ = std::fs::remove_file(&script);
    }

    /// Run the in-process lockdown in a forked child and check from the
    /// parent that the denied syscalls fail with EPERM.
    #[test]
    fn in_process_lockdown_in_child() {
        let (r, w) = pipe_cloexec().unwrap();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            drop(r);
            let code = match crate::lock_down_no_exec() {
                Ok(_) => {
                    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
                    let sock_errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    // Raw syscall: musl's mmap() wrapper turns EPERM into ENOMEM
                    // for anonymous mappings.
                    let p = unsafe {
                        libc::syscall(
                            libc::SYS_mmap,
                            0 as libc::c_long,
                            4096 as libc::c_long,
                            (libc::PROT_READ | libc::PROT_EXEC) as libc::c_long,
                            (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as libc::c_long,
                            -1 as libc::c_long,
                            0 as libc::c_long,
                        )
                    };
                    let mmap_errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    let sh = CString::new("/bin/sh").unwrap();
                    let argv = [sh.as_ptr(), std::ptr::null()];
                    unsafe { libc::execve(sh.as_ptr(), argv.as_ptr(), std::ptr::null()) };
                    let exec_errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    write_line(
                        w.as_raw_fd(),
                        &format!(
                            "{sock} {sock_errno} {} {mmap_errno} {exec_errno}\n",
                            p == -1
                        ),
                    );
                    0
                }
                Err(e) => {
                    write_line(w.as_raw_fd(), &format!("ERR {e}\n"));
                    1
                }
            };
            unsafe { libc::_exit(code) };
        }
        drop(w);
        let mut out = String::new();
        std::fs::File::from(r).read_to_string(&mut out).unwrap();
        let mut status = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(exit_code(status), 0, "{out}");
        assert_eq!(
            out.trim(),
            format!("-1 {} true {} {}", libc::EPERM, libc::EPERM, libc::EPERM)
        );
    }
}
