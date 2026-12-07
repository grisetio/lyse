//! Host-side SHA-256 verification for read-only guest images and samples
//! (`INV-VMM-3`, `INV-OPEN-2`, `INV-2B-3`).
//!
//! Uses hardware-accelerated CommonCrypto (`CC_SHA256_*` in `libSystem`) on
//! macOS and `lyse_proto::hash::Sha256Hasher` elsewhere with zero extra
//! dependencies, hashing inherited file descriptors via `pread(2)` so the
//! underlying open file description offset stays at 0 when handed to `libkrun`
//! via `/dev/fd/<N>` or `/proc/self/fd/<N>`.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::RawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;

use lyse_proto::id::Sha256;

use crate::sandbox::{FileSource, LaunchError};

const HASH_BUF_LEN: usize = 256 * 1024;

/// Platform-accelerated SHA-256 hasher with zero extra Cargo dependencies:
/// uses CommonCrypto (`CC_SHA256_*` in `libSystem`) on macOS for ARMv8 SHA-2
/// hardware acceleration, and `lyse_proto::hash::Sha256Hasher` elsewhere.
#[cfg(target_os = "macos")]
struct FastSha256 {
    ctx: CcSha256Ctx,
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct CcSha256Ctx {
    count: [u32; 2],
    hash: [u32; 8],
    wbuf: [u32; 16],
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn CC_SHA256_Init(c: *mut CcSha256Ctx) -> libc::c_int;
    fn CC_SHA256_Update(c: *mut CcSha256Ctx, data: *const libc::c_void, len: u32) -> libc::c_int;
    fn CC_SHA256_Final(md: *mut u8, c: *mut CcSha256Ctx) -> libc::c_int;
}

#[cfg(target_os = "macos")]
impl FastSha256 {
    fn new() -> Self {
        let mut ctx = CcSha256Ctx {
            count: [0; 2],
            hash: [0; 8],
            wbuf: [0; 16],
        };
        // SAFETY: `ctx` is a valid, properly aligned `CC_SHA256_CTX`.
        unsafe {
            CC_SHA256_Init(&mut ctx);
        }
        Self { ctx }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let chunk_len = data.len().min(u32::MAX as usize);
            // SAFETY: `self.ctx` is initialized and `data[..chunk_len]` is valid readable memory.
            unsafe {
                CC_SHA256_Update(
                    &mut self.ctx,
                    data.as_ptr().cast::<libc::c_void>(),
                    chunk_len as u32,
                );
            }
            data = &data[chunk_len..];
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        // SAFETY: `out` is 32 bytes (`CC_SHA256_DIGEST_LENGTH`) and `self.ctx` is initialized.
        unsafe {
            CC_SHA256_Final(out.as_mut_ptr(), &mut self.ctx);
        }
        out
    }
}

#[cfg(not(target_os = "macos"))]
struct FastSha256(lyse_proto::hash::Sha256Hasher);

#[cfg(not(target_os = "macos"))]
impl FastSha256 {
    fn new() -> Self {
        Self(lyse_proto::hash::Sha256Hasher::new())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> [u8; 32] {
        self.0.finalize()
    }
}

/// Verify that an inherited file descriptor is open and strictly `O_RDONLY` (`INV-OPEN-2`).
pub fn assert_fd_readonly(fd: RawFd, label: &'static str) -> Result<(), LaunchError> {
    // SAFETY: `fcntl(F_GETFL)` does not take ownership of `fd` and returns -1 on invalid FD.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(LaunchError::Io(io::Error::last_os_error()));
    }
    let accmode = flags & libc::O_ACCMODE;
    if accmode != libc::O_RDONLY {
        return Err(LaunchError::WritableFdRejected { label });
    }
    Ok(())
}

/// Compute SHA-256 of a host file by opening it `O_RDONLY`.
pub fn sha256_path(path: &Path) -> io::Result<Sha256> {
    let mut file = File::open(path)?;
    let mut hasher = FastSha256::new();
    let mut buf = vec![0u8; HASH_BUF_LEN];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(Sha256::from_bytes(hasher.finalize()))
}

/// Compute SHA-256 of a borrowed raw FD using `pread(2)` so the FD's file offset
/// is not mutated.
pub fn sha256_borrowed_fd(fd: RawFd) -> io::Result<Sha256> {
    let mut hasher = FastSha256::new();
    let mut buf = vec![0u8; HASH_BUF_LEN];
    let mut offset: libc::off_t = 0;

    loop {
        // SAFETY: `buf` is valid for writes of `buf.len()` bytes; `pread` does not close `fd`
        // or modify its seek offset.
        let rc =
            unsafe { libc::pread(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), offset) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            break;
        }
        let n = rc as usize;
        hasher.update(&buf[..n]);
        offset = offset.checked_add(rc as libc::off_t).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "file size overflow during pread",
            )
        })?;
    }

    Ok(Sha256::from_bytes(hasher.finalize()))
}

/// Compute SHA-256 of a [`FileSource`], verifying `O_RDONLY` on inherited FDs.
pub fn sha256_source(source: &FileSource, label: &'static str) -> Result<Sha256, LaunchError> {
    match source {
        FileSource::Path(path) => Ok(sha256_path(path)?),
        FileSource::InheritedFd(fd) => {
            assert_fd_readonly(*fd, label)?;
            Ok(sha256_borrowed_fd(*fd)?)
        }
    }
}

/// Verify that a [`FileSource`] is readable (and `O_RDONLY` if inherited) and,
/// when `expected` is provided, matches the expected SHA-256 digest.
pub fn verify_source_hash(
    source: &FileSource,
    label: &'static str,
    expected: Option<Sha256>,
) -> Result<Sha256, LaunchError> {
    let actual = sha256_source(source, label)?;
    if let Some(exp) = expected
        && actual != exp
    {
        return Err(LaunchError::HashMismatch {
            label,
            expected: exp,
            actual,
        });
    }
    Ok(actual)
}

/// Helper to read a small slice from a `File` at offset 0 without mutating cursor.
#[allow(dead_code)]
pub(crate) fn pread_exact_prefix(file: &File, buf: &mut [u8]) -> io::Result<usize> {
    file.read_at(buf, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::fd::AsRawFd;

    #[test]
    fn sha256_path_and_borrowed_fd_preserve_offset() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("lyse-vmm-hash-test-{}.bin", std::process::id()));
        let payload = b"immutable-guest-rootfs-image-bytes";
        std::fs::write(&path, payload).unwrap();

        let expected = Sha256::digest(payload);
        assert_eq!(sha256_path(&path).unwrap(), expected);

        let mut ro_file = File::open(&path).unwrap();
        let fd = ro_file.as_raw_fd();
        assert_fd_readonly(fd, "rootfs").unwrap();
        let actual =
            verify_source_hash(&FileSource::InheritedFd(fd), "rootfs", Some(expected)).unwrap();
        assert_eq!(actual, expected);

        // Offset must remain at 0 after pread hashing.
        assert_eq!(ro_file.stream_position().unwrap(), 0);
        let mut read_back = Vec::new();
        ro_file.read_to_end(&mut read_back).unwrap();
        assert_eq!(read_back, payload);

        // Writable FD must be rejected (INV-OPEN-2).
        let mut rw_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        rw_file.seek(SeekFrom::Start(0)).unwrap();
        let err = assert_fd_readonly(rw_file.as_raw_fd(), "sample").unwrap_err();
        assert!(matches!(
            err,
            LaunchError::WritableFdRejected { label: "sample" }
        ));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn verify_source_hash_detects_mismatch() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("lyse-vmm-hash-mismatch-{}.bin", std::process::id()));
        let mut f = File::create(&path).unwrap();
        f.write_all(b"actual-bytes").unwrap();
        drop(f);

        let wrong = Sha256::digest(b"wrong-bytes");
        let err =
            verify_source_hash(&FileSource::Path(path.clone()), "rootfs", Some(wrong)).unwrap_err();
        assert!(matches!(
            err,
            LaunchError::HashMismatch {
                label: "rootfs",
                ..
            }
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn fast_sha256_matches_proto_sha256_across_chunk_boundaries() {
        for len in [0usize, 1, 63, 64, 65, 4096, HASH_BUF_LEN + 137] {
            let data: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(31) ^ 0x5a) as u8)
                .collect();
            let mut fast = FastSha256::new();
            fast.update(&data);
            let got = Sha256::from_bytes(fast.finalize());
            let expected = Sha256::digest(&data);
            assert_eq!(got, expected, "mismatch at len={len}");
        }

        // Verify multi-call streaming matches across varied chunk sizes (1, 63, 65, HASH_BUF_LEN).
        let big: Vec<u8> = (0..(HASH_BUF_LEN * 2 + 19))
            .map(|i| (i.wrapping_mul(17) ^ 0xa3) as u8)
            .collect();
        let expected = Sha256::digest(&big);
        for chunk in [1usize, 63, 65, HASH_BUF_LEN] {
            let mut fast = FastSha256::new();
            for piece in big.chunks(chunk) {
                fast.update(piece);
            }
            assert_eq!(
                Sha256::from_bytes(fast.finalize()),
                expected,
                "streaming mismatch for chunk={chunk}"
            );
        }
    }
}
