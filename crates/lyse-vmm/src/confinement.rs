//! Host confinement for `lyse-vmm` (`INV-VMM-2`):
//! - macOS: `/usr/bin/sandbox-exec -f <seatbelt-vmm.sb>` with exact `-D` parameters
//!   matching `nix/seatbelt-vmm.sb`.
//! - Linux: `PR_SET_NO_NEW_PRIVS`, Landlock filesystem rules granting only the
//!   explicit kernel/rootfs/sample, `/dev/kvm`, and single vsock socket, plus
//!   network namespace (when permitted) and a clean-room seccomp-bpf filter
//!   denying `socket(AF_INET, ...)` and `socket(AF_INET6, ...)` with `EPERM`.
//! - Both platforms: in-process confinement self-test (`verify_confinement_active`).

use core::fmt;
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::sandbox::{FileSource, VmSpec};

/// Outcome of a single negative host-confinement probe (`INV-VMM-2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub label: &'static str,
    pub denied: bool,
    pub errno: i32,
}

impl ProbeOutcome {
    fn passed(&self) -> bool {
        self.denied
    }
}

/// Complete report from [`verify_confinement_active`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfinementReport {
    pub open_etc_passwd: ProbeOutcome,
    pub open_canary: Option<ProbeOutcome>,
    pub af_inet: ProbeOutcome,
    pub af_inet6: ProbeOutcome,
    pub unrelated_unix: ProbeOutcome,
}

impl ConfinementReport {
    pub fn failure_count(&self) -> usize {
        let mut n = 0;
        if !self.open_etc_passwd.passed() {
            n += 1;
        }
        if let Some(ref c) = self.open_canary
            && !c.passed()
        {
            n += 1;
        }
        if !self.af_inet.passed() {
            n += 1;
        }
        if !self.af_inet6.passed() {
            n += 1;
        }
        if !self.unrelated_unix.passed() {
            n += 1;
        }
        n
    }

    pub fn all_passed(&self) -> bool {
        self.failure_count() == 0
    }
}

impl fmt::Display for ConfinementReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn write_probe(f: &mut fmt::Formatter<'_>, p: &ProbeOutcome) -> fmt::Result {
            let status = if p.denied {
                "DENIED"
            } else {
                "UNEXPECTED_SUCCESS"
            };
            writeln!(
                f,
                "LYSE_HOST_CHECK {}={} errno={}",
                p.label, status, p.errno
            )
        }

        write_probe(f, &self.open_etc_passwd)?;
        if let Some(ref c) = self.open_canary {
            write_probe(f, c)?;
        }
        write_probe(f, &self.af_inet)?;
        write_probe(f, &self.af_inet6)?;
        write_probe(f, &self.unrelated_unix)?;
        writeln!(
            f,
            "LYSE_HOST_CONFINEMENT_DONE failures={}",
            self.failure_count()
        )
    }
}

/// Run the in-process negative confinement self-test (`INV-VMM-2`).
///
/// Proves that:
/// - Opening `/etc/passwd` fails with `EPERM` (macOS) / `EPERM|EACCES` (Linux).
/// - Opening an optional host canary file fails with `EPERM` / `EACCES`.
/// - `AF_INET` and `AF_INET6` sockets/connections fail with `EPERM` (or `EAFNOSUPPORT`/`ENETUNREACH` in an empty netns).
/// - Connecting to an unrelated Unix socket (`/private/var/run/syslog` on macOS) fails.
pub fn verify_confinement_active(canary: Option<&Path>) -> ConfinementReport {
    let open_etc_passwd = check_open_denied("OPEN_ETC_PASSWD", Path::new("/etc/passwd"));
    let open_canary = canary.map(|p| check_open_denied("OPEN_CANARY", p));
    let af_inet = check_ip_denied("AF_INET", libc::AF_INET);
    let af_inet6 = check_ip_denied("AF_INET6", libc::AF_INET6);

    #[cfg(target_os = "macos")]
    let unrelated_sock = Path::new("/private/var/run/syslog");
    #[cfg(not(target_os = "macos"))]
    let unrelated_sock = Path::new("/run/systemd/private");
    let unrelated_unix = check_unix_denied("AF_UNIX_UNRELATED", unrelated_sock);

    ConfinementReport {
        open_etc_passwd,
        open_canary,
        af_inet,
        af_inet6,
        unrelated_unix,
    }
}

fn is_file_denied_errno(err: i32) -> bool {
    #[cfg(target_os = "macos")]
    {
        err == libc::EPERM
    }
    #[cfg(not(target_os = "macos"))]
    {
        err == libc::EPERM || err == libc::EACCES
    }
}

fn is_net_denied_errno(err: i32) -> bool {
    #[cfg(target_os = "macos")]
    {
        err == libc::EPERM
    }
    #[cfg(not(target_os = "macos"))]
    {
        err == libc::EPERM
            || err == libc::EACCES
            || err == libc::EAFNOSUPPORT
            || err == libc::ENETUNREACH
    }
}

fn check_open_denied(label: &'static str, path: &Path) -> ProbeOutcome {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return ProbeOutcome {
            label,
            denied: false,
            errno: libc::EINVAL,
        };
    };
    // SAFETY: `c_path` is NUL-terminated; `open(path, O_RDONLY)` is safe and we close on success.
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY) };
    if fd >= 0 {
        // SAFETY: `fd` was just returned by `open`.
        unsafe {
            libc::close(fd);
        }
        return ProbeOutcome {
            label,
            denied: false,
            errno: 0,
        };
    }
    let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
    ProbeOutcome {
        label,
        denied: is_file_denied_errno(errno),
        errno,
    }
}

fn check_ip_denied(label: &'static str, domain: libc::c_int) -> ProbeOutcome {
    // SAFETY: standard POSIX `socket(domain, SOCK_STREAM, 0)`.
    let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return ProbeOutcome {
            label,
            denied: is_net_denied_errno(errno),
            errno,
        };
    }

    // On macOS Seatbelt, `socket()` may succeed while `connect()` enforces `EPERM`.
    let rc = if domain == libc::AF_INET {
        let mut addr: libc::sockaddr_in = unsafe { core::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = 80u16.to_be();
        addr.sin_addr = libc::in_addr {
            s_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
        };
        // SAFETY: `addr` is initialized to valid `sockaddr_in`.
        unsafe {
            libc::connect(
                fd,
                (&addr as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
    } else {
        let mut addr6: libc::sockaddr_in6 = unsafe { core::mem::zeroed() };
        addr6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        addr6.sin6_port = 80u16.to_be();
        addr6.sin6_addr = libc::in6_addr {
            s6_addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        };
        // SAFETY: `addr6` is initialized to valid `sockaddr_in6`.
        unsafe {
            libc::connect(
                fd,
                (&addr6 as *const libc::sockaddr_in6).cast::<libc::sockaddr>(),
                core::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    };
    let errno = if rc == 0 {
        0
    } else {
        io::Error::last_os_error().raw_os_error().unwrap_or(0)
    };
    // SAFETY: `fd` is open and owned locally.
    unsafe {
        libc::close(fd);
    }

    ProbeOutcome {
        label,
        denied: rc != 0 && is_net_denied_errno(errno),
        errno,
    }
}

fn check_unix_denied(label: &'static str, sock_path: &Path) -> ProbeOutcome {
    // SAFETY: standard POSIX `socket(AF_UNIX, SOCK_STREAM, 0)`.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return ProbeOutcome {
            label,
            denied: is_file_denied_errno(errno),
            errno,
        };
    }

    let mut addr: libc::sockaddr_un = unsafe { core::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = sock_path.as_os_str().as_bytes();
    let max_len = addr.sun_path.len() - 1;
    let copy_len = bytes.len().min(max_len);
    for (i, &b) in bytes[..copy_len].iter().enumerate() {
        addr.sun_path[i] = b as libc::c_char;
    }

    // SAFETY: `addr` is a NUL-terminated `sockaddr_un`.
    let rc = unsafe {
        libc::connect(
            fd,
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            core::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    let errno = if rc == 0 {
        0
    } else {
        io::Error::last_os_error().raw_os_error().unwrap_or(0)
    };
    // SAFETY: `fd` is open and owned locally.
    unsafe {
        libc::close(fd);
    }

    #[cfg(target_os = "macos")]
    let denied = rc != 0 && errno == libc::EPERM;
    #[cfg(not(target_os = "macos"))]
    let denied =
        rc != 0 && (errno == libc::EPERM || errno == libc::EACCES || errno == libc::ENOENT);

    ProbeOutcome {
        label,
        denied,
        errno,
    }
}

// ===========================================================================
// macOS Seatbelt (`sandbox-exec -f nix/seatbelt-vmm.sb`) support
// ===========================================================================

/// Exact `-D` parameter bundle matching `nix/seatbelt-vmm.sb`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatbeltParams {
    pub profile_path: PathBuf,
    pub vmm_bin: PathBuf,
    pub libkrun_dir: PathBuf,
    pub libiconv_dir: PathBuf,
    pub kernel_path: PathBuf,
    pub vsock_sock: PathBuf,
    pub initramfs_path: Option<PathBuf>,
    pub root_disk_path: Option<PathBuf>,
    pub sample_path: Option<PathBuf>,
}

impl SeatbeltParams {
    /// Construct canonicalized Seatbelt parameters from a [`VmSpec`].
    ///
    /// Seatbelt matches resolved physical paths (for example `/private/tmp/...`
    /// rather than `/tmp/...`), so every path is canonicalized up front.
    pub fn from_spec(
        profile_path: PathBuf,
        vmm_bin: PathBuf,
        libkrun_dir: PathBuf,
        libiconv_dir: PathBuf,
        spec: &VmSpec,
    ) -> io::Result<Self> {
        let kernel_path = match &spec.kernel {
            FileSource::Path(p) => canonicalize_for_seatbelt(p)?,
            // Inherited FDs are already covered by `(subpath "/dev/fd")` in seatbelt-vmm.sb;
            // supply `/dev/null` to satisfy the required `(param "KERNEL_PATH")` literal.
            FileSource::InheritedFd(_) => PathBuf::from("/dev/null"),
        };
        let initramfs_path = match &spec.initramfs {
            Some(FileSource::Path(p)) => Some(canonicalize_for_seatbelt(p)?),
            _ => None,
        };
        let root_disk_path = match &spec.rootfs {
            Some(d) => match &d.source {
                FileSource::Path(p) => Some(canonicalize_for_seatbelt(p)?),
                FileSource::InheritedFd(_) => None,
            },
            None => None,
        };
        let sample_path = match &spec.sample {
            Some(d) => match &d.source {
                FileSource::Path(p) => Some(canonicalize_for_seatbelt(p)?),
                FileSource::InheritedFd(_) => None,
            },
            None => None,
        };

        Ok(Self {
            profile_path: canonicalize_for_seatbelt(&profile_path)?,
            vmm_bin: canonicalize_for_seatbelt(&vmm_bin)?,
            libkrun_dir: canonicalize_for_seatbelt(&libkrun_dir)?,
            libiconv_dir: canonicalize_for_seatbelt(&libiconv_dir)?,
            kernel_path,
            vsock_sock: canonicalize_for_seatbelt(&spec.vsock.unix_socket)?,
            initramfs_path,
            root_disk_path,
            sample_path,
        })
    }

    /// Minimal parameters for spawning `lyse-vmm --self-test-confinement` under Seatbelt.
    pub fn for_self_test(
        profile_path: PathBuf,
        vmm_bin: PathBuf,
        libkrun_dir: PathBuf,
        libiconv_dir: PathBuf,
    ) -> io::Result<Self> {
        Ok(Self {
            profile_path: canonicalize_for_seatbelt(&profile_path)?,
            vmm_bin: canonicalize_for_seatbelt(&vmm_bin)?,
            libkrun_dir: canonicalize_for_seatbelt(&libkrun_dir)?,
            libiconv_dir: canonicalize_for_seatbelt(&libiconv_dir)?,
            kernel_path: PathBuf::from("/dev/null"),
            vsock_sock: PathBuf::from("/dev/null"),
            initramfs_path: None,
            root_disk_path: None,
            sample_path: None,
        })
    }
}

/// Canonicalize a path for macOS Seatbelt literal matching.
///
/// If the leaf does not exist yet (such as an unbound socket path), canonicalizes
/// the parent directory and joins the file name.
pub fn canonicalize_for_seatbelt(path: &Path) -> io::Result<PathBuf> {
    if path.exists() {
        return std::fs::canonicalize(path);
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && !parent.as_os_str().is_empty()
        && parent.exists()
    {
        return Ok(std::fs::canonicalize(parent)?.join(name));
    }
    Ok(path.to_path_buf())
}

/// Build `/usr/bin/sandbox-exec -f <profile> -D ... <vmm_bin> <args...>` matching
/// `nix/seatbelt-vmm.sb`.
pub fn build_sandbox_exec_command(params: &SeatbeltParams, vmm_args: &[String]) -> Command {
    let mut cmd = Command::new("/usr/bin/sandbox-exec");
    cmd.arg("-f").arg(&params.profile_path);
    cmd.arg("-D")
        .arg(format!("VMM_BIN={}", params.vmm_bin.display()));
    cmd.arg("-D")
        .arg(format!("LIBKRUN_DIR={}", params.libkrun_dir.display()));
    cmd.arg("-D")
        .arg(format!("LIBICONV_DIR={}", params.libiconv_dir.display()));
    cmd.arg("-D")
        .arg(format!("KERNEL_PATH={}", params.kernel_path.display()));
    cmd.arg("-D")
        .arg(format!("VSOCK_SOCK={}", params.vsock_sock.display()));

    if let Some(ref p) = params.initramfs_path {
        cmd.arg("-D").arg(format!("INITRAMFS_PATH={}", p.display()));
    }
    if let Some(ref p) = params.root_disk_path {
        cmd.arg("-D").arg(format!("ROOT_DISK_PATH={}", p.display()));
    }
    if let Some(ref p) = params.sample_path {
        cmd.arg("-D").arg(format!("SAMPLE_PATH={}", p.display()));
    }

    cmd.arg(&params.vmm_bin);
    cmd.args(vmm_args);
    cmd
}

/// Discover `(LIBKRUN_DIR, LIBICONV_DIR)` on macOS from explicit config, environment
/// variables, or `otool -L` on the VMM binary and `libkrun` dylib.
#[cfg(target_os = "macos")]
pub fn discover_macos_lib_dirs(
    vmm_bin: &Path,
    explicit_libkrun: Option<&Path>,
    explicit_libiconv: Option<&Path>,
) -> Result<(PathBuf, PathBuf), String> {
    let libkrun_dir = if let Some(p) = explicit_libkrun {
        normalize_store_root(p)
    } else if let Ok(v) = std::env::var("LYSE_LIBKRUN_DIR")
        && !v.trim().is_empty()
    {
        normalize_store_root(Path::new(v.trim()))
    } else if let Ok(v) = std::env::var("LIBKRUN_LIB_DIR")
        && !v.trim().is_empty()
    {
        normalize_store_root(Path::new(v.trim()))
    } else if let Some(found) = otool_find_dep_dir(vmm_bin, "libkrun") {
        found
    } else {
        // Fallback when running a `dlopen`-mode binary without an explicit libkrun dir.
        PathBuf::from("/usr/lib")
    };

    let libiconv_dir = if let Some(p) = explicit_libiconv {
        normalize_store_root(p)
    } else if let Ok(v) = std::env::var("LYSE_LIBICONV_DIR")
        && !v.trim().is_empty()
    {
        normalize_store_root(Path::new(v.trim()))
    } else if let Some(found) = find_libiconv_from_libkrun(&libkrun_dir) {
        found
    } else if let Some(found) = otool_find_dep_dir(vmm_bin, "libiconv") {
        found
    } else {
        PathBuf::from("/usr/lib")
    };

    Ok((libkrun_dir, libiconv_dir))
}

#[cfg(target_os = "macos")]
fn normalize_store_root(p: &Path) -> PathBuf {
    if p.file_name().is_some_and(|n| n == "lib")
        && let Some(parent) = p.parent()
    {
        return parent.to_path_buf();
    }
    p.to_path_buf()
}

#[cfg(target_os = "macos")]
fn find_libiconv_from_libkrun(libkrun_dir: &Path) -> Option<PathBuf> {
    for rel in [
        "lib/libkrun.1.dylib",
        "lib/libkrun.dylib",
        "libkrun.1.dylib",
    ] {
        let candidate = libkrun_dir.join(rel);
        if candidate.exists()
            && let Some(dir) = otool_find_dep_dir(&candidate, "libiconv")
        {
            return Some(dir);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn otool_find_dep_dir(binary: &Path, needle: &str) -> Option<PathBuf> {
    let out = Command::new("/usr/bin/otool")
        .arg("-L")
        .arg(binary)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines().skip(1) {
        let path_str = line.split_whitespace().next()?;
        if path_str.contains(needle) {
            let p = Path::new(path_str);
            if let Some(lib_dir) = p.parent() {
                return Some(normalize_store_root(lib_dir));
            }
        }
    }
    None
}

// ===========================================================================
// Linux host confinement: PR_SET_NO_NEW_PRIVS + Landlock + seccomp/netns
// ===========================================================================

/// Paths permitted under Linux Landlock host confinement (`INV-VMM-2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxConfinementParams {
    pub read_only_paths: Vec<PathBuf>,
    pub vsock_socket: Option<PathBuf>,
    pub vsock_listen: bool,
    pub allow_kvm: bool,
}

impl LinuxConfinementParams {
    pub fn from_spec(spec: &VmSpec) -> Self {
        let mut ro = Vec::new();
        if let FileSource::Path(ref p) = spec.kernel {
            ro.push(p.clone());
        }
        if let Some(FileSource::Path(ref p)) = spec.initramfs {
            ro.push(p.clone());
        }
        if let Some(ref d) = spec.rootfs
            && let FileSource::Path(ref p) = d.source
        {
            ro.push(p.clone());
        }
        if let Some(ref d) = spec.sample
            && let FileSource::Path(ref p) = d.source
        {
            ro.push(p.clone());
        }
        Self {
            read_only_paths: ro,
            vsock_socket: Some(spec.vsock.unix_socket.clone()),
            vsock_listen: spec.vsock.listen,
            allow_kvm: true,
        }
    }

    pub fn for_self_test() -> Self {
        Self {
            read_only_paths: Vec::new(),
            vsock_socket: None,
            vsock_listen: false,
            allow_kvm: false,
        }
    }
}

/// Apply Linux host confinement in-process (`INV-VMM-2`):
/// 1. `PR_SET_NO_NEW_PRIVS`
/// 2. Best-effort `unshare(CLONE_NEWNET)`
/// 3. Clean-room seccomp-bpf filter denying `socket(AF_INET, ...)` and `socket(AF_INET6, ...)` with `EPERM`
/// 4. Landlock rules granting read-only access only to kernel/rootfs/sample/runtime libs,
///    and read-write only to `/dev/kvm`, `/dev/null`, and the single vsock Unix socket.
#[cfg(target_os = "linux")]
pub fn apply_linux_confinement(params: &LinuxConfinementParams) -> Result<(), String> {
    use landlock::{
        ABI, Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
        RulesetStatus,
    };

    // 1. PR_SET_NO_NEW_PRIVS (mandatory before unprivileged seccomp and Landlock).
    // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` is a process-wide restriction with no pointers.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(format!(
            "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
            io::Error::last_os_error()
        ));
    }

    // 2. Best-effort isolated network namespace (fails gracefully with EPERM when unprivileged
    // without userns; the seccomp filter below unconditionally enforces AF_INET/AF_INET6 denial).
    // SAFETY: `unshare(CLONE_NEWNET)` takes an integer flag only.
    let _ = unsafe { libc::unshare(libc::CLONE_NEWNET) };

    // 3. Landlock filesystem confinement.
    let abi = ABI::V5;
    let handled = AccessFs::from_all(abi);
    let mut ruleset = Ruleset::default()
        .handle_access(handled)
        .map_err(|e| format!("landlock handle_access failed: {e}"))?
        .create()
        .map_err(|e| format!("landlock create failed: {e}"))?;

    let ro_file_rights = landlock::BitFlags::from(AccessFs::ReadFile);
    let ro_dir_rights = AccessFs::from_read(abi);
    let rw_file_rights = AccessFs::ReadFile | AccessFs::WriteFile;

    // Runtime dynamic linker / shared objects and `/proc/self/fd` for inherited FDs.
    for sys_ro in ["/proc/self/fd", "/lib", "/lib64", "/usr/lib", "/nix/store"] {
        let p = Path::new(sys_ro);
        if p.exists()
            && let Ok(fd) = PathFd::new(p)
        {
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, ro_dir_rights))
                .map_err(|e| format!("landlock rule for {sys_ro} failed: {e}"))?;
        }
    }

    // Explicit read-only guest payload files (kernel, initramfs, rootfs, sample).
    for p in &params.read_only_paths {
        let fd =
            PathFd::new(p).map_err(|e| format!("landlock PathFd({}) failed: {e}", p.display()))?;
        let rights = if p.is_dir() {
            ro_dir_rights
        } else {
            ro_file_rights
        };
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, rights))
            .map_err(|e| format!("landlock rule for {} failed: {e}", p.display()))?;
    }

    // `/dev/null` and optionally `/dev/kvm`.
    if let Ok(fd) = PathFd::new("/dev/null") {
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, rw_file_rights))
            .map_err(|e| format!("landlock rule for /dev/null failed: {e}"))?;
    }
    if params.allow_kvm && Path::new("/dev/kvm").exists() {
        let fd = PathFd::new("/dev/kvm")
            .map_err(|e| format!("landlock PathFd(/dev/kvm) failed: {e}"))?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, rw_file_rights))
            .map_err(|e| format!("landlock rule for /dev/kvm failed: {e}"))?;
    }

    // Single host Unix domain socket for vsock IPC.
    if let Some(ref sock) = params.vsock_socket {
        if sock.exists() {
            let fd = PathFd::new(sock)
                .map_err(|e| format!("landlock PathFd({}) failed: {e}", sock.display()))?;
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, rw_file_rights))
                .map_err(|e| format!("landlock rule for vsock socket failed: {e}"))?;
        } else if params.vsock_listen
            && let Some(parent) = sock.parent()
            && parent.exists()
        {
            let fd = PathFd::new(parent)
                .map_err(|e| format!("landlock PathFd({}) failed: {e}", parent.display()))?;
            ruleset = ruleset
                .add_rule(PathBeneath::new(
                    fd,
                    AccessFs::MakeSock | AccessFs::RemoveFile | AccessFs::ReadDir,
                ))
                .map_err(|e| format!("landlock rule for vsock parent dir failed: {e}"))?;
        }
    }

    let status = ruleset
        .restrict_self()
        .map_err(|e| format!("landlock restrict_self failed: {e}"))?;
    if matches!(status.ruleset, RulesetStatus::NotEnforced) {
        return Err("landlock ruleset was not enforced by the kernel".to_string());
    }

    // 4. Seccomp-bpf filter denying `socket(AF_INET, ...)` and `socket(AF_INET6, ...)` with EPERM.
    install_deny_inet_seccomp()?;

    Ok(())
}

/// Clean-room classic BPF seccomp filter rejecting `socket(AF_INET, ...)` and
/// `socket(AF_INET6, ...)` with `EPERM` on Linux (`x86_64` and `aarch64`).
#[cfg(target_os = "linux")]
fn install_deny_inet_seccomp() -> Result<(), String> {
    #[repr(C)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;

    // Offsets into `struct seccomp_data` (Linux UAPI `linux/seccomp.h`):
    //   nr: u32       @ offset 0
    //   arch: u32     @ offset 4
    //   ip: u64       @ offset 8
    //   args[6]: u64  @ offset 16 (little-endian low 32 bits of args[0] at offset 16)
    const OFFSET_NR: u32 = 0;
    const OFFSET_ARCH: u32 = 4;
    const OFFSET_ARG0_LO: u32 = 16;

    #[cfg(target_arch = "x86_64")]
    const EXPECTED_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
    #[cfg(target_arch = "aarch64")]
    const EXPECTED_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

    let sys_socket = libc::SYS_socket as u32;
    let deny_eperm = SECCOMP_RET_ERRNO | ((libc::EPERM as u32) & 0x0000_ffff);

    let filter: [SockFilter; 10] = [
        // 0: load seccomp_data.arch
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFFSET_ARCH,
        },
        // 1: if arch == EXPECTED_ARCH -> 2, else -> 9 (kill)
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 7,
            k: EXPECTED_ARCH,
        },
        // 2: load seccomp_data.nr
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFFSET_NR,
        },
        // 3: if nr == SYS_socket -> 4, else -> 8 (allow)
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 4,
            k: sys_socket,
        },
        // 4: load args[0] (socket domain)
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFFSET_ARG0_LO,
        },
        // 5: if domain == AF_INET -> 7 (deny), else -> 6
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: libc::AF_INET as u32,
        },
        // 6: if domain == AF_INET6 -> 7 (deny), else -> 8 (allow)
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 1,
            k: libc::AF_INET6 as u32,
        },
        // 7: return EPERM
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: deny_eperm,
        },
        // 8: return ALLOW
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
        // 9: return KILL_PROCESS (wrong architecture)
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        },
    ];

    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };

    // SAFETY: `prog` points to a valid static-layout BPF filter array and `PR_SET_NO_NEW_PRIVS`
    // was set immediately before this call.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &prog as *const SockFprog,
        )
    };
    if rc != 0 {
        return Err(format!(
            "prctl(PR_SET_SECCOMP) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn apply_linux_confinement(_params: &LinuxConfinementParams) -> Result<(), String> {
    Err("Linux Landlock/seccomp confinement is only available on Linux hosts".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seatbelt_command_contains_required_and_optional_params() {
        let params = SeatbeltParams {
            profile_path: PathBuf::from("/repo/nix/seatbelt-vmm.sb"),
            vmm_bin: PathBuf::from("/nix/store/vmm/bin/lyse-vmm"),
            libkrun_dir: PathBuf::from("/nix/store/libkrun"),
            libiconv_dir: PathBuf::from("/nix/store/libiconv"),
            kernel_path: PathBuf::from("/nix/store/kernel/Image"),
            vsock_sock: PathBuf::from("/private/tmp/vm1.sock"),
            initramfs_path: Some(PathBuf::from("/nix/store/initramfs.cpio.gz")),
            root_disk_path: Some(PathBuf::from("/private/tmp/rootfs.raw")),
            sample_path: Some(PathBuf::from("/private/tmp/sample.bin")),
        };

        let cmd = build_sandbox_exec_command(&params, &["--run-vm".to_string()]);
        assert_eq!(cmd.get_program(), "/usr/bin/sandbox-exec");
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        assert!(args.contains(&"VMM_BIN=/nix/store/vmm/bin/lyse-vmm".to_string()));
        assert!(args.contains(&"LIBKRUN_DIR=/nix/store/libkrun".to_string()));
        assert!(args.contains(&"LIBICONV_DIR=/nix/store/libiconv".to_string()));
        assert!(args.contains(&"KERNEL_PATH=/nix/store/kernel/Image".to_string()));
        assert!(args.contains(&"VSOCK_SOCK=/private/tmp/vm1.sock".to_string()));
        assert!(args.contains(&"INITRAMFS_PATH=/nix/store/initramfs.cpio.gz".to_string()));
        assert!(args.contains(&"ROOT_DISK_PATH=/private/tmp/rootfs.raw".to_string()));
        assert!(args.contains(&"SAMPLE_PATH=/private/tmp/sample.bin".to_string()));
        assert_eq!(args.last().map(String::as_str), Some("--run-vm"));
    }

    #[test]
    fn canonicalize_handles_nonexistent_leaf_in_existing_dir() {
        let dir = std::env::temp_dir();
        let sock = dir.join("lyse-nonexistent-test-vsock.sock");
        let resolved = canonicalize_for_seatbelt(&sock).unwrap();
        let expected_parent = std::fs::canonicalize(&dir).unwrap();
        assert_eq!(resolved.parent(), Some(expected_parent.as_path()));
        assert_eq!(
            resolved.file_name().unwrap(),
            "lyse-nonexistent-test-vsock.sock"
        );
    }

    #[test]
    fn unconfined_process_fails_self_test() {
        // Outside a build sandbox, `/etc/passwd` is readable, proving the self-test
        // does not falsely pass when unconfined. Inside a sandboxed Nix build
        // (`NIX_BUILD_TOP` set with macOS Seatbelt), Nix already blocks `/etc/passwd`
        // and network sockets, so pass a readable temp canary in the build dir to
        // verify `verify_confinement_active` still reports failure when a canary is
        // readable.
        if std::env::var_os("NIX_BUILD_TOP").is_some()
            && std::fs::File::open("/etc/passwd").is_err()
        {
            let canary =
                std::env::temp_dir().join(format!("lyse-vmm-canary-{}", std::process::id()));
            std::fs::write(&canary, b"readable").unwrap();
            let report = verify_confinement_active(Some(&canary));
            let _ = std::fs::remove_file(&canary);
            assert!(!report.open_canary.as_ref().unwrap().denied);
            assert!(!report.all_passed());
            return;
        }
        let report = verify_confinement_active(None);
        assert!(!report.open_etc_passwd.denied);
        assert!(!report.all_passed());
    }
}
