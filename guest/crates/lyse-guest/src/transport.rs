//! The single host channel (INV-2A-3, INV-2B-4, §5.8).
//!
//! - **`microvm-strict`:** the host (`lyse-vmm`, via libkrun's vsock port
//!   mapping) listens on a Unix socket mapped to one vsock port. The guest
//!   connects with `AF_VSOCK` to `CID 2` (`VMADDR_CID_HOST`) on that port,
//!   default 5000. This is the sequence proven in `spikes/macos-krun`.
//! - **`process-jailed-degraded`:** the "vsock port" is a Unix socket. The
//!   guest either inherits a connected socket (`--socket-fd`) or connects to
//!   a path (`--unix-sock`).
//!
//! All three yield a byte stream that carries the same `lyse_proto::wire`
//! frames. The channel fd is always close-on-exec, so no worker inherits it.

use std::fs::File;
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

/// `VMADDR_CID_HOST` from `<linux/vm_sockets.h>`.
pub const VMADDR_CID_HOST: u32 = 2;

/// Where the host channel comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportSpec {
    /// Connect with `AF_VSOCK` (Linux only).
    Vsock {
        /// Peer CID, normally [`VMADDR_CID_HOST`].
        cid: u32,
        /// Port.
        port: u32,
    },
    /// An inherited, connected Unix socket.
    SocketFd(i32),
    /// Connect to a Unix socket path.
    UnixPath(PathBuf),
}

/// Open the host channel. The returned file reads and writes the socket.
pub fn open(spec: &TransportSpec) -> io::Result<File> {
    match spec {
        TransportSpec::Vsock { cid, port } => vsock::connect(*cid, *port).map(File::from),
        TransportSpec::SocketFd(fd) => adopt_socket_fd(*fd).map(File::from),
        TransportSpec::UnixPath(p) => {
            let s = UnixStream::connect(p)?;
            Ok(File::from(OwnedFd::from(s)))
        }
    }
}

/// Take ownership of an inherited socket fd after checking that it is an
/// open socket, and mark it close-on-exec.
pub fn adopt_socket_fd(fd: i32) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    // SAFETY: `st` is a valid out-pointer; fstat on any integer is safe.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if st.st_mode & libc::S_IFMT != libc::S_IFSOCK {
        return Err(io::Error::from_raw_os_error(libc::ENOTSOCK));
    }
    // SAFETY: fcntl on an fd that fstat just proved open.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the fd is open, and the caller hands it over on the command
    // line; nothing else in this process owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
mod vsock {
    use std::io;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::time::Duration;

    /// Connection attempts before giving up (~4.8 s total budget: 2+4+8+16+32 ms,
    /// then 50 ms cap). The host listens before the VM starts, so retries only cover
    /// a brief virtio-vsock probe race.
    const ATTEMPTS: u32 = 100;
    const INITIAL_PAUSE: Duration = Duration::from_millis(2);
    const MAX_PAUSE: Duration = Duration::from_millis(50);

    pub fn connect(cid: u32, port: u32) -> io::Result<OwnedFd> {
        let mut last = io::Error::from_raw_os_error(libc::ECONNREFUSED);
        let mut pause = INITIAL_PAUSE;
        for attempt in 0..ATTEMPTS {
            match connect_once(cid, port) {
                Ok(fd) => return Ok(fd),
                Err(e) => {
                    let retry = matches!(
                        e.raw_os_error(),
                        Some(libc::ECONNREFUSED)
                            | Some(libc::ECONNRESET)
                            | Some(libc::ETIMEDOUT)
                            | Some(libc::ENODEV)
                            | Some(libc::EINTR)
                    );
                    last = e;
                    if !retry || attempt + 1 == ATTEMPTS {
                        break;
                    }
                    std::thread::sleep(pause);
                    pause = pause.saturating_mul(2).min(MAX_PAUSE);
                }
            }
        }
        Err(last)
    }

    fn connect_once(cid: u32, port: u32) -> io::Result<OwnedFd> {
        // SAFETY: integer arguments only.
        let raw =
            unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` was just returned by `socket` and is owned here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: an all-zero `sockaddr_vm` is valid; the fields set below
        // follow <linux/vm_sockets.h>.
        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_cid = cid;
        addr.svm_port = port;
        let len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
        // SAFETY: `addr` is a valid `sockaddr_vm` of `len` bytes.
        let r = unsafe {
            libc::connect(
                std::os::fd::AsRawFd::as_raw_fd(&fd),
                (&addr as *const libc::sockaddr_vm).cast(),
                len,
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }
}

#[cfg(not(target_os = "linux"))]
mod vsock {
    use std::io;
    use std::os::fd::OwnedFd;

    pub fn connect(_cid: u32, _port: u32) -> io::Result<OwnedFd> {
        Err(io::Error::from_raw_os_error(libc::EAFNOSUPPORT))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::IntoRawFd;

    #[test]
    fn adopts_socket_fd_and_sets_cloexec() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let raw = OwnedFd::from(a).into_raw_fd();
        // SAFETY: test-local fd.
        unsafe { libc::fcntl(raw, libc::F_SETFD, 0) };
        let mut f = File::from(adopt_socket_fd(raw).unwrap());
        // SAFETY: test-local fd, still open (owned by `f`).
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
        f.write_all(b"ping").unwrap();
        let mut got = [0u8; 4];
        b.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");
    }

    #[test]
    fn refuses_non_sockets_and_closed_fds() {
        let dir = crate::testutil::TempDir::new("fd");
        let p = dir.path().join("f");
        std::fs::write(&p, b"x").unwrap();
        let file = File::open(&p).unwrap();
        let raw = std::os::fd::AsRawFd::as_raw_fd(&file);
        assert_eq!(
            adopt_socket_fd(raw).unwrap_err().raw_os_error(),
            Some(libc::ENOTSOCK)
        );
        assert!(adopt_socket_fd(-1).is_err());
        assert!(adopt_socket_fd(1_000_000).is_err());
    }

    #[test]
    fn connects_to_unix_path() {
        let dir = crate::testutil::TempDir::new("us");
        let p = dir.path().join("s");
        let l = std::os::unix::net::UnixListener::bind(&p).unwrap();
        let mut f = open(&TransportSpec::UnixPath(p)).unwrap();
        let (mut s, _) = l.accept().unwrap();
        f.write_all(b"hi").unwrap();
        let mut got = [0u8; 2];
        s.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hi");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn vsock_is_linux_only() {
        let e = open(&TransportSpec::Vsock { cid: 2, port: 5000 }).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EAFNOSUPPORT));
    }
}
