use std::io;

pub mod code {
    pub const MOUNT_PROC: u64 = 1;
    pub const MOUNT_SYS: u64 = 2;
    pub const MOUNT_DEV: u64 = 3;
    pub const MOUNT_TMP: u64 = 4;
    pub const MOUNT_SCRATCH: u64 = 5;
    pub const INET_ALLOWED: u64 = 10;
    pub const INET6_ALLOWED: u64 = 11;
    pub const INET_ODD_ERRNO: u64 = 12 << 16;
    pub const INET6_ODD_ERRNO: u64 = 13 << 16;
    pub const SAMPLE_OPEN: u64 = 20 << 16;
    pub const SAMPLE_BLKROGET: u64 = 21 << 16;
    pub const SAMPLE_WRITABLE: u64 = 22;
}

fn errno_bits(e: &io::Error) -> u64 {
    e.raw_os_error().unwrap_or(0).clamp(0, 0xffff) as u64
}

pub fn classify_socket_result(
    result: Result<(), io::Error>,
    allowed_code: u64,
    odd_code: u64,
) -> Result<(), u64> {
    match result {
        Ok(()) => Err(allowed_code),
        Err(e) => match e.raw_os_error() {
            Some(libc::EAFNOSUPPORT) | Some(libc::EPERM) => Ok(()),
            _ => Err(odd_code | errno_bits(&e)),
        },
    }
}

fn try_socket(family: libc::c_int) -> Result<(), io::Error> {
    let fd = unsafe { libc::socket(family, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    unsafe { libc::close(fd) };
    Ok(())
}

pub fn check_no_ip() -> Result<(), u64> {
    classify_socket_result(
        try_socket(libc::AF_INET),
        code::INET_ALLOWED,
        code::INET_ODD_ERRNO,
    )?;
    classify_socket_result(
        try_socket(libc::AF_INET6),
        code::INET6_ALLOWED,
        code::INET6_ODD_ERRNO,
    )
}

#[cfg(target_os = "linux")]
pub fn check_sample_read_only(path: &std::path::Path) -> Result<(), u64> {
    use std::os::fd::AsRawFd;
    const BLKROGET: libc::c_ulong = 0x125e;
    let f = std::fs::File::open(path).map_err(|e| code::SAMPLE_OPEN | errno_bits(&e))?;
    let mut ro: libc::c_int = -1;
    let r = unsafe { libc::ioctl(f.as_raw_fd(), BLKROGET as _, &mut ro) };
    if r != 0 {
        return Err(code::SAMPLE_BLKROGET | errno_bits(&io::Error::last_os_error()));
    }
    if ro != 1 {
        return Err(code::SAMPLE_WRITABLE);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        let e = |n| Err(io::Error::from_raw_os_error(n));
        assert_eq!(
            classify_socket_result(e(libc::EAFNOSUPPORT), 10, 12),
            Ok(())
        );
        assert_eq!(classify_socket_result(e(libc::EPERM), 10, 12), Ok(()));
        assert_eq!(classify_socket_result(Ok(()), 10, 12 << 16), Err(10));
        assert_eq!(
            classify_socket_result(e(libc::EMFILE), 10, 12 << 16),
            Err((12 << 16) | libc::EMFILE as u64)
        );
    }

    #[test]
    fn host_with_ip_stack_is_refused() {
        assert!(check_no_ip().is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn regular_file_is_not_a_read_only_block_device() {
        let dir = crate::testutil::TempDir::new("ro");
        let f = dir.path().join("sample");
        std::fs::write(&f, b"x").unwrap();
        let e = check_sample_read_only(&f).unwrap_err();
        assert_eq!(e >> 16, code::SAMPLE_BLKROGET >> 16);
        let e = check_sample_read_only(&dir.path().join("missing")).unwrap_err();
        assert_eq!(e, code::SAMPLE_OPEN | libc::ENOENT as u64);
    }
}
