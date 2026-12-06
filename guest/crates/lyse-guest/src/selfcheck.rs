//! Guest self-checks run before serving (INV-2A-2, INV-OPEN-2).
//!
//! The checks are plain syscalls, so the IP check also compiles and runs on a
//! development host, where it must fail: that proves it can tell the
//! difference.

use std::io;

/// Numeric details sent with `ErrorCode::IntegrityFailure` when the guest
/// refuses to serve. Stable: the host logs them.
pub mod code {
    /// Mounting `/proc` failed.
    pub const MOUNT_PROC: u64 = 1;
    /// Mounting `/sys` failed.
    pub const MOUNT_SYS: u64 = 2;
    /// Mounting `/dev` failed.
    pub const MOUNT_DEV: u64 = 3;
    /// Mounting the `/tmp` tmpfs failed.
    pub const MOUNT_TMP: u64 = 4;
    /// Mounting the `/scratch` tmpfs failed.
    pub const MOUNT_SCRATCH: u64 = 5;
    /// `socket(AF_INET)` succeeded (INV-2A-2).
    pub const INET_ALLOWED: u64 = 10;
    /// `socket(AF_INET6)` succeeded (INV-2A-2).
    pub const INET6_ALLOWED: u64 = 11;
    /// `socket(AF_INET)` failed with an errno other than `EAFNOSUPPORT` or
    /// `EPERM`. The errno is added in the low 16 bits.
    pub const INET_ODD_ERRNO: u64 = 12 << 16;
    /// `socket(AF_INET6)` failed with an unexpected errno, plus the errno.
    pub const INET6_ODD_ERRNO: u64 = 13 << 16;
    /// The sample device could not be opened, plus the errno.
    pub const SAMPLE_OPEN: u64 = 20 << 16;
    /// `BLKROGET` failed on the sample device, plus the errno.
    pub const SAMPLE_BLKROGET: u64 = 21 << 16;
    /// The sample device is writable (INV-OPEN-2).
    pub const SAMPLE_WRITABLE: u64 = 22;
}

fn errno_bits(e: &io::Error) -> u64 {
    e.raw_os_error().unwrap_or(0).clamp(0, 0xffff) as u64
}

/// Classify the result of `socket(family, SOCK_STREAM, 0)`: only
/// `EAFNOSUPPORT` (no `CONFIG_INET`) and `EPERM` (seccomp in the degraded
/// tier) pass.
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
    // SAFETY: `socket` takes integer arguments only.
    let fd = unsafe { libc::socket(family, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by `socket` and is owned here.
    unsafe { libc::close(fd) };
    Ok(())
}

/// INV-2A-2: both `socket(AF_INET)` and `socket(AF_INET6)` must fail with
/// `EAFNOSUPPORT` or `EPERM`. Returns the failure code otherwise.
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

/// INV-OPEN-2: the sample block device reports `BLKROGET == 1`.
#[cfg(target_os = "linux")]
pub fn check_sample_read_only(path: &std::path::Path) -> Result<(), u64> {
    use std::os::fd::AsRawFd;
    // _IO(0x12, 94) from <linux/fs.h>.
    const BLKROGET: libc::c_ulong = 0x125e;
    let f = std::fs::File::open(path).map_err(|e| code::SAMPLE_OPEN | errno_bits(&e))?;
    let mut ro: libc::c_int = -1;
    // SAFETY: `f` is an open fd and `ro` is a valid `int` out-pointer, which is
    // what BLKROGET writes.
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

    /// A development host or build sandbox has an IP stack, so the INV-2A-2
    /// check must refuse it.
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
