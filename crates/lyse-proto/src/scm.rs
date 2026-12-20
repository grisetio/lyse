#![allow(unsafe_code)]

use core::mem::{size_of, zeroed};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
}

pub fn send_with_fd(stream: &UnixStream, payload: &[u8], fd: BorrowedFd<'_>) -> io::Result<usize> {
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SCM_RIGHTS requires non-empty payload",
        ));
    }

    let raw_fd: RawFd = fd.as_raw_fd();
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };

    let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) as usize };
    let mut ctrl_buf = vec![0usize; cmsg_space.div_ceil(size_of::<usize>())];

    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_space as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::other("CMSG_FIRSTHDR returned null"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
        core::ptr::copy_nonoverlapping(
            &raw_fd as *const RawFd as *const u8,
            libc::CMSG_DATA(cmsg),
            size_of::<RawFd>(),
        );
    }

    loop {
        let rc = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, 0) };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

pub fn recv_with_fd(stream: &UnixStream, buf: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
    if buf.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "recv buffer must not be empty",
        ));
    }

    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };

    let cmsg_space = unsafe { libc::CMSG_SPACE((4 * size_of::<RawFd>()) as u32) as usize };
    let mut ctrl_buf = vec![0usize; cmsg_space.div_ceil(size_of::<usize>())];

    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_space as _;

    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;

    let n = loop {
        let rc = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, flags) };
        if rc >= 0 {
            break rc as usize;
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    };

    let mut received: Vec<OwnedFd> = Vec::new();
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data_ptr = libc::CMSG_DATA(cmsg);
                let header_len = libc::CMSG_LEN(0) as usize;
                let cmsg_len = (*cmsg).cmsg_len as usize;
                if cmsg_len >= header_len {
                    let fd_count = (cmsg_len - header_len) / size_of::<RawFd>();
                    for i in 0..fd_count {
                        let mut raw_fd: RawFd = 0;
                        core::ptr::copy_nonoverlapping(
                            data_ptr.add(i * size_of::<RawFd>()),
                            &mut raw_fd as *mut RawFd as *mut u8,
                            size_of::<RawFd>(),
                        );
                        received.push(OwnedFd::from_raw_fd(raw_fd));
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control message truncated (MSG_CTRUNC)",
        ));
    }

    if received.len() > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected at most one SCM_RIGHTS file descriptor",
        ));
    }

    let fd = received.pop();
    if let Some(ref owned) = fd {
        set_cloexec(owned.as_raw_fd())?;
    }

    Ok((n, fd))
}

fn set_cloexec(fd: RawFd) -> io::Result<()> {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if (flags & libc::FD_CLOEXEC) == 0
            && libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut pid: libc::pid_t = 0;
    let mut pid_len: libc::socklen_t = size_of::<libc::pid_t>() as libc::socklen_t;
    let pid_opt = unsafe {
        let prc = libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            &mut pid as *mut libc::pid_t as *mut libc::c_void,
            &mut pid_len,
        );
        if prc == 0 && pid > 0 { Some(pid) } else { None }
    };

    Ok(PeerCredentials {
        uid: euid,
        gid: egid,
        pid: pid_opt,
    })
}

#[cfg(target_os = "linux")]
pub fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    let mut cred: libc::ucred = unsafe { zeroed() };
    let mut len: libc::socklen_t = size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(PeerCredentials {
        uid: cred.uid,
        gid: cred.gid,
        pid: Some(cred.pid),
    })
}

pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    Ok(peer_credentials(stream)?.uid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsFd;

    #[test]
    fn scm_rights_passes_fd_over_unix_stream_pair() {
        let (tx_sock, rx_sock) = UnixStream::pair().unwrap();
        let (pipe_rx, mut pipe_tx) = std::io::pipe().unwrap();

        pipe_tx.write_all(b"immutable-sample-bytes").unwrap();
        drop(pipe_tx);

        let sent = send_with_fd(&tx_sock, b"open", pipe_rx.as_fd()).unwrap();
        assert_eq!(sent, 4);
        drop(pipe_rx);

        let mut buf = [0u8; 32];
        let (n, maybe_fd) = recv_with_fd(&rx_sock, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"open");
        let received_fd = maybe_fd.expect("expected an SCM_RIGHTS fd");

        let fd_flags = unsafe { libc::fcntl(received_fd.as_raw_fd(), libc::F_GETFD) };
        assert!(fd_flags >= 0);
        assert_ne!(fd_flags & libc::FD_CLOEXEC, 0, "FD_CLOEXEC must be set");

        let mut received_pipe = std::io::PipeReader::from(received_fd);
        let mut content = Vec::new();
        received_pipe.read_to_end(&mut content).unwrap();
        assert_eq!(content, b"immutable-sample-bytes");
    }

    #[test]
    fn scm_rights_in_flight_fd_survives_concurrent_socket_churn() {
        const THREADS: usize = 4;
        const ROUNDS: usize = 1000;
        let lost: usize = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..THREADS)
                .map(|_| {
                    scope.spawn(|| {
                        let mut lost = 0;
                        for _ in 0..ROUNDS {
                            let (tx_sock, rx_sock) = UnixStream::pair().unwrap();
                            let (pipe_rx, mut pipe_tx) = std::io::pipe().unwrap();
                            pipe_tx.write_all(b"immutable-sample-bytes").unwrap();
                            drop(pipe_tx);
                            send_with_fd(&tx_sock, b"open", pipe_rx.as_fd()).unwrap();
                            drop(pipe_rx);
                            let mut buf = [0u8; 8];
                            let (_, fd) = recv_with_fd(&rx_sock, &mut buf).unwrap();
                            let mut content = Vec::new();
                            std::io::PipeReader::from(fd.expect("an SCM_RIGHTS fd"))
                                .read_to_end(&mut content)
                                .unwrap();
                            lost += usize::from(content != b"immutable-sample-bytes");
                        }
                        lost
                    })
                })
                .collect();
            workers.into_iter().map(|w| w.join().unwrap()).sum()
        });
        assert_eq!(
            lost,
            0,
            "{lost}/{} in-flight descriptors lost data",
            THREADS * ROUNDS
        );
    }

    #[test]
    fn recv_without_fd_and_reject_empty_send() {
        let (mut tx, rx) = UnixStream::pair().unwrap();
        let (_, dummy_fd) = UnixStream::pair().unwrap();
        let err = send_with_fd(&tx, b"", dummy_fd.as_fd()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        tx.write_all(b"plain").unwrap();
        let mut buf = [0u8; 16];
        let (n, maybe_fd) = recv_with_fd(&rx, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"plain");
        assert!(maybe_fd.is_none());
    }

    #[test]
    fn peer_uid_matches_current_euid() {
        let (a, _b) = UnixStream::pair().unwrap();
        let creds = peer_credentials(&a).unwrap();
        let expected_uid = unsafe { libc::geteuid() };
        let expected_gid = unsafe { libc::getegid() };
        assert_eq!(creds.uid, expected_uid);
        assert_eq!(creds.gid, expected_gid);
        assert_eq!(peer_uid(&a).unwrap(), expected_uid);
    }
}
