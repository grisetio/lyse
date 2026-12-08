#![forbid(unsafe_code)]

//! Content-addressed immutable sample store (`INV-OPEN-1`, `INV-OPEN-2`, `INV-OPEN-3`).
//!
//! `lysed` NEVER opens a file path supplied by the agent (`INV-OPEN-1`): it copies bytes
//! strictly from the `SCM_RIGHTS` file descriptor into `<state>/samples/`, hashes the
//! stored copy as bytes stream, enforces the size cap, `fsync`s, sets mode `0444`, and
//! atomically renames to `<state>/samples/<binary_sha256>`.
//!
//! Slice extraction operates strictly on `(offset, length)` ranges with checked arithmetic
//! and zero binary-format parsing (`INV-OPEN-3`).

use std::fmt;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use lyse_proto::hash::Sha256Hasher;
use lyse_proto::id::{BinarySha256, Sha256, SliceSha256};
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::util::{ensure_dir_mode, is_regular_file_fd, sync_dir_data, sync_file_data};

/// Default sample size cap (§3.6: 2 GiB).
pub const DEFAULT_MAX_SAMPLE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors returned by [`SampleStore`].
#[derive(Debug)]
pub enum SampleError {
    Io(io::Error),
    SizeLimitExceeded {
        limit: u64,
    },
    EmptySample,
    NotRegularFile,
    InvalidSliceRange {
        offset: u64,
        length: u64,
        file_size: u64,
    },
    MissingSample(BinarySha256),
    HashMismatch {
        expected: Sha256,
        actual: Sha256,
    },
}

impl fmt::Display for SampleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "sample store I/O error: {e}"),
            Self::SizeLimitExceeded { limit } => {
                write!(f, "sample exceeds size limit of {limit} bytes")
            }
            Self::EmptySample => f.write_str("sample file is empty"),
            Self::NotRegularFile => f.write_str("sample FD must refer to a regular file"),
            Self::InvalidSliceRange {
                offset,
                length,
                file_size,
            } => write!(
                f,
                "invalid slice range offset={offset} length={length} for file_size={file_size}"
            ),
            Self::MissingSample(h) => write!(f, "sample {h} not found in store"),
            Self::HashMismatch { expected, actual } => {
                write!(
                    f,
                    "extracted slice hash mismatch: expected {expected}, got {actual}"
                )
            }
        }
    }
}

impl std::error::Error for SampleError {}

impl From<io::Error> for SampleError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl SampleError {
    pub fn to_typed_error(&self) -> TypedError {
        match self {
            Self::SizeLimitExceeded { limit } => {
                TypedError::new(ErrorCode::SizeLimitExceeded, *limit)
            }
            Self::NotRegularFile => TypedError::new(ErrorCode::InvalidRequest, 2),
            Self::EmptySample | Self::InvalidSliceRange { .. } => {
                TypedError::new(ErrorCode::InvalidRequest, 0)
            }
            Self::MissingSample(_) => TypedError::new(ErrorCode::NotFound, 0),
            Self::HashMismatch { .. } => TypedError::new(ErrorCode::SampleHashMismatch, 0),
            Self::Io(_) => TypedError::new(ErrorCode::Internal, 0),
        }
    }
}

/// Metadata of a stored immutable whole-file sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSample {
    pub binary_sha256: BinarySha256,
    pub size: u64,
    pub path: PathBuf,
}

/// Metadata of a stored immutable slice sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSlice {
    pub slice_sha256: SliceSha256,
    pub size: u64,
    pub path: PathBuf,
    pub reused_whole_file: bool,
}

/// Manages `<state>/samples/` (`0755`, files `0444`).
#[derive(Debug, Clone)]
pub struct SampleStore {
    samples_dir: PathBuf,
    max_sample_bytes: u64,
}

impl SampleStore {
    pub fn open(state_dir: &Path, max_sample_bytes: u64) -> io::Result<Self> {
        let samples_dir = state_dir.join("samples");
        ensure_dir_mode(&samples_dir, 0o755)?;
        Ok(Self {
            samples_dir,
            max_sample_bytes,
        })
    }

    pub fn samples_dir(&self) -> &Path {
        &self.samples_dir
    }

    pub fn max_sample_bytes(&self) -> u64 {
        self.max_sample_bytes
    }

    pub fn binary_path(&self, binary_sha256: &BinarySha256) -> PathBuf {
        self.samples_dir.join(binary_sha256.to_string())
    }

    pub fn slice_path(&self, slice_sha256: &SliceSha256) -> PathBuf {
        self.samples_dir.join(slice_sha256.to_string())
    }

    /// Copy bytes strictly from an `SCM_RIGHTS` file descriptor into an immutable `0444`
    /// content-addressed sample file, hashing the exact stored bytes as they stream (`INV-OPEN-1`).
    ///
    /// Rejects non-regular file descriptors (pipes, FIFOs, sockets, char/block devices)
    /// immediately via `fstat(2)` so a hostile agent cannot stall worker threads.
    pub fn ingest_from_fd(&self, fd: OwnedFd) -> Result<StoredSample, SampleError> {
        if !is_regular_file_fd(fd.as_fd())? {
            return Err(SampleError::NotRegularFile);
        }

        let mut src = File::from(fd);
        // Rewind to 0 so reading starts at byte 0 regardless of the caller's FD offset.
        src.seek(SeekFrom::Start(0))?;

        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .samples_dir
            .join(format!(".ingest.tmp.{}.{n}", std::process::id()));

        let res = (|| -> Result<StoredSample, SampleError> {
            let mut dst = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;

            let mut hasher = Sha256Hasher::new();
            let mut buf = vec![0u8; 64 * 1024];
            let mut total: u64 = 0;

            loop {
                let read = match src.read(&mut buf) {
                    Ok(0) => break,
                    Ok(r) => r,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(SampleError::Io(e)),
                };
                total = total
                    .checked_add(read as u64)
                    .ok_or(SampleError::SizeLimitExceeded {
                        limit: self.max_sample_bytes,
                    })?;
                if total > self.max_sample_bytes {
                    return Err(SampleError::SizeLimitExceeded {
                        limit: self.max_sample_bytes,
                    });
                }
                let chunk = &buf[..read];
                // INV-OPEN-1: write and hash the EXACT same buffer in memory, never re-read caller FD.
                dst.write_all(chunk)?;
                hasher.update(chunk);
            }

            if total == 0 {
                return Err(SampleError::EmptySample);
            }

            // Content-addressed and SHA-256 verified: a plain data sync is enough.
            sync_file_data(&dst)?;
            dst.set_permissions(Permissions::from_mode(0o444))?;
            drop(dst);

            let binary_sha256 = BinarySha256::from_bytes(hasher.finalize());
            let final_path = self.binary_path(&binary_sha256);

            if final_path.is_file() {
                // Identical content already stored immutably; discard temp file cleanly.
                let _ = fs::remove_file(&tmp_path);
            } else {
                fs::rename(&tmp_path, &final_path)?;
                sync_dir_data(&self.samples_dir)?;
            }

            Ok(StoredSample {
                binary_sha256,
                size: total,
                path: final_path,
            })
        })();

        if res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        res
    }

    /// Extract opaque byte range `[offset .. offset + length)` from a stored binary sample into
    /// `<state>/samples/<slice_sha256>` (`0444`), using checked arithmetic only (`INV-OPEN-3`).
    ///
    /// When the slice equals the whole file (`offset == 0 && length == binary_size`), the
    /// existing immutable sample file is reused directly with zero extra copy.
    pub fn extract_slice(
        &self,
        binary_sha256: BinarySha256,
        binary_size: u64,
        offset: u64,
        length: u64,
    ) -> Result<StoredSlice, SampleError> {
        let end = offset
            .checked_add(length)
            .ok_or(SampleError::InvalidSliceRange {
                offset,
                length,
                file_size: binary_size,
            })?;
        if length == 0 || end > binary_size {
            return Err(SampleError::InvalidSliceRange {
                offset,
                length,
                file_size: binary_size,
            });
        }

        let bin_path = self.binary_path(&binary_sha256);
        let meta =
            fs::metadata(&bin_path).map_err(|_| SampleError::MissingSample(binary_sha256))?;
        if meta.len() != binary_size {
            return Err(SampleError::InvalidSliceRange {
                offset,
                length,
                file_size: meta.len(),
            });
        }

        // Thin binary fast path: slice_sha256 == binary_sha256.
        if offset == 0 && length == binary_size {
            let slice_sha256 = SliceSha256(*binary_sha256.as_sha256());
            return Ok(StoredSlice {
                slice_sha256,
                size: length,
                path: bin_path,
                reused_whole_file: true,
            });
        }

        let mut src = File::open(&bin_path)?;
        src.seek(SeekFrom::Start(offset))?;

        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .samples_dir
            .join(format!(".slice.tmp.{}.{n}", std::process::id()));

        let res = (|| -> Result<StoredSlice, SampleError> {
            let mut dst = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;

            let mut hasher = Sha256Hasher::new();
            let mut buf = vec![0u8; 64 * 1024];
            let mut remaining = length;

            while remaining > 0 {
                let want = (remaining as usize).min(buf.len());
                let read = match src.read(&mut buf[..want]) {
                    Ok(0) => {
                        return Err(SampleError::InvalidSliceRange {
                            offset,
                            length,
                            file_size: binary_size,
                        });
                    }
                    Ok(r) => r,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(SampleError::Io(e)),
                };
                let chunk = &buf[..read];
                dst.write_all(chunk)?;
                hasher.update(chunk);
                remaining -= read as u64;
            }

            // Content-addressed and SHA-256 verified: a plain data sync is enough.
            sync_file_data(&dst)?;
            dst.set_permissions(Permissions::from_mode(0o444))?;
            drop(dst);

            let slice_sha256 = SliceSha256::from_bytes(hasher.finalize());
            let final_path = self.slice_path(&slice_sha256);

            if final_path.is_file() {
                let _ = fs::remove_file(&tmp_path);
            } else {
                fs::rename(&tmp_path, &final_path)?;
                sync_dir_data(&self.samples_dir)?;
            }

            Ok(StoredSlice {
                slice_sha256,
                size: length,
                path: final_path,
                reused_whole_file: false,
            })
        })();

        if res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        res
    }

    /// Store uncompressed bytes extracted from a container entry (e.g. `.so` from an `.apk` or
    /// Mach-O from an `.ipa`) into `<state>/samples/<slice_sha256>` (`0444`), failing closed if
    /// the bytes are empty, exceed `max_sample_bytes`, or do not match `expected_sha256`.
    pub fn store_extracted_slice(
        &self,
        bytes: &[u8],
        expected_sha256: Sha256,
    ) -> Result<StoredSlice, SampleError> {
        if bytes.is_empty() {
            return Err(SampleError::EmptySample);
        }
        let size = bytes.len() as u64;
        if size > self.max_sample_bytes {
            return Err(SampleError::SizeLimitExceeded {
                limit: self.max_sample_bytes,
            });
        }

        let actual = Sha256::digest(bytes);
        if actual != expected_sha256 {
            return Err(SampleError::HashMismatch {
                expected: expected_sha256,
                actual,
            });
        }

        let slice_sha256 = SliceSha256(actual);
        let final_path = self.slice_path(&slice_sha256);

        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .samples_dir
            .join(format!(".extracted.tmp.{}.{n}", std::process::id()));

        let res = (|| -> Result<StoredSlice, SampleError> {
            let mut dst = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;

            dst.write_all(bytes)?;
            // Content-addressed and SHA-256 verified: a plain data sync is enough.
            sync_file_data(&dst)?;
            dst.set_permissions(Permissions::from_mode(0o444))?;
            drop(dst);

            if final_path.is_file() {
                // Identical content already stored immutably; discard temp file cleanly.
                let _ = fs::remove_file(&tmp_path);
            } else {
                fs::rename(&tmp_path, &final_path)?;
                sync_dir_data(&self.samples_dir)?;
            }

            Ok(StoredSlice {
                slice_sha256,
                size,
                path: final_path,
                reused_whole_file: false,
            })
        })();

        if res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingest_from_fd_rejects_pipe_immediately() {
        let dir =
            std::env::temp_dir().join(format!("lyse-samples-pipe-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let store = SampleStore::open(&dir, DEFAULT_MAX_SAMPLE_BYTES).unwrap();
        // Keep the write end open so any attempt to read the pipe would block indefinitely.
        let (read_fd, _write_fd) = crate::util::test_pipe().unwrap();

        let err = store.ingest_from_fd(read_fd).unwrap_err();
        assert!(matches!(err, SampleError::NotRegularFile), "got {err:?}");
        assert_eq!(err.to_typed_error().code, ErrorCode::InvalidRequest);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_extracted_slice_validates_size_hash_and_immutability() {
        let dir = std::env::temp_dir().join(format!(
            "lyse-samples-extracted-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let store = SampleStore::open(&dir, 64).unwrap();

        // Empty slice fails closed.
        let err = store.store_extracted_slice(&[], Sha256::ZERO).unwrap_err();
        assert!(matches!(err, SampleError::EmptySample));
        assert_eq!(err.to_typed_error().code, ErrorCode::InvalidRequest);

        // Oversized slice fails closed.
        let big = vec![0x41u8; 65];
        let err = store
            .store_extracted_slice(&big, Sha256::digest(&big))
            .unwrap_err();
        assert!(matches!(err, SampleError::SizeLimitExceeded { limit: 64 }));
        assert_eq!(err.to_typed_error().code, ErrorCode::SizeLimitExceeded);

        // Hash mismatch fails closed without leaving any file behind.
        let payload = b"\x7fELFextracted-native-slice";
        let wrong_hash = Sha256::digest(b"different-bytes");
        let err = store
            .store_extracted_slice(payload, wrong_hash)
            .unwrap_err();
        assert!(matches!(err, SampleError::HashMismatch { .. }));
        assert_eq!(err.to_typed_error().code, ErrorCode::SampleHashMismatch);
        assert!(
            !store
                .slice_path(&SliceSha256(Sha256::digest(payload)))
                .exists()
        );

        // Valid slice stores atomically with mode 0444 and reuses cleanly on repeat.
        let expected = Sha256::digest(payload);
        let stored = store.store_extracted_slice(payload, expected).unwrap();
        assert_eq!(stored.slice_sha256, SliceSha256(expected));
        assert_eq!(stored.size, payload.len() as u64);
        assert_eq!(fs::read(&stored.path).unwrap(), payload);
        assert_eq!(
            fs::metadata(&stored.path).unwrap().permissions().mode() & 0o777,
            0o444
        );

        let stored2 = store.store_extracted_slice(payload, expected).unwrap();
        assert_eq!(stored2, stored);

        let _ = fs::set_permissions(&stored.path, Permissions::from_mode(0o600));
        let _ = fs::remove_dir_all(&dir);
    }
}
