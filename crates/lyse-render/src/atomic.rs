//! Atomic publication of rendered files (INV-GEN-1, INV-DB-1).
//!
//! Three durability levels share one write-temp-then-`rename()` path, so readers
//! always see either the old file or the complete new one:
//!
//! - [`write_atomic`]: `sync_all()` on the file and the directory. On macOS this is
//!   `F_FULLFSYNC` (about 4.7 ms each). Use it for durable Zone 1A state.
//! - [`write_atomic_synced_data`]: plain data sync (`O_DSYNC` on Apple, `fdatasync(2)`
//!   elsewhere) plus [`sync_dir_data`]. Use it for single files of a rebuildable
//!   workspace generation, such as `MANIFEST`.
//! - [`write_atomic_batch_file`]: no per-file sync. Call [`sync_dir_data`] once after
//!   the batch. Use it for many files of a rebuildable workspace cache (`fn/`, `idx/`).
//!
//! Rust's `File::sync_data()` is `F_FULLFSYNC` on Apple targets, the same as
//! `sync_all()`, so it cannot express a plain `fsync(2)` there. This crate forbids
//! `unsafe`, so on Apple the data sync is requested with the `O_DSYNC` open flag,
//! which makes each `write(2)` behave like `write(2)` + `fsync(2)`.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Final permission bits of a published file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PublishMode {
    /// `0444`: rendered `fn/` and `idx/` files and published snapshots.
    ReadOnly,
    /// `0644`: for files whose owning service must later reopen them for writing.
    OwnerWritable,
}

impl PublishMode {
    pub const fn bits(self) -> u32 {
        match self {
            Self::ReadOnly => 0o444,
            Self::OwnerWritable => 0o644,
        }
    }
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

/// Accept a single path component only, so a caller cannot escape `dir`.
fn validate_file_name(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.starts_with('.')
        || name.len() > 128
        || name.bytes().any(|b| b == b'/' || b == 0)
    {
        return Err(invalid("invalid publish file name"));
    }
    Ok(())
}

fn temp_name(name: &str) -> String {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!(".{name}.tmp.{}.{nanos:x}.{n}", std::process::id())
}

/// Write `contents` to `dir/name` atomically.
///
/// Steps: create a unique temporary file in `dir` with `O_EXCL` and mode
/// `0600`, write, set the final mode, `sync_all()`, `rename()` over the
/// destination, then sync `dir` so the rename is durable. Readers see either
/// the old file or the complete new one, never a partial write. On failure the
/// temporary file is removed and the destination is untouched.
pub fn write_atomic(
    dir: &Path,
    name: &str,
    contents: &[u8],
    mode: PublishMode,
) -> io::Result<PathBuf> {
    let dest = write_temp_and_rename(dir, name, contents, mode, TempSync::Full)?;
    sync_dir(dir)?;
    Ok(dest)
}

/// `O_DSYNC` for Apple targets (`<sys/fcntl.h>`). `lyse-daemon` tests check it against `libc`.
#[cfg(target_vendor = "apple")]
#[doc(hidden)]
pub const APPLE_O_DSYNC: i32 = 0x0040_0000;

/// How a temporary file is synced before `rename()`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TempSync {
    /// `sync_all()` (`F_FULLFSYNC` on Apple, `fsync(2)` elsewhere).
    Full,
    /// Plain data sync: `O_DSYNC` writes on Apple, `fdatasync(2)` elsewhere.
    Data,
    /// No sync; the caller syncs the directory once per batch.
    None,
}

/// Write `contents` to a fresh temporary file in `dir`, sync it per `sync`, set
/// the final mode, and `rename()` it over `dir/name`. Does not sync `dir`.
fn write_temp_and_rename(
    dir: &Path,
    name: &str,
    contents: &[u8],
    mode: PublishMode,
    sync: TempSync,
) -> io::Result<PathBuf> {
    validate_file_name(name)?;
    let dest = dir.join(name);
    let tmp = dir.join(temp_name(name));

    let result = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true).mode(0o600);
        #[cfg(target_vendor = "apple")]
        if sync == TempSync::Data {
            opts.custom_flags(APPLE_O_DSYNC);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(contents)?;
        let perms = Permissions::from_mode(mode.bits());
        match sync {
            TempSync::Full => {
                f.set_permissions(perms)?;
                f.sync_all()?;
            }
            TempSync::Data => {
                // Apple: every write above already went through `O_DSYNC`.
                #[cfg(not(target_vendor = "apple"))]
                f.sync_data()?;
                f.set_permissions(perms)?;
            }
            TempSync::None => f.set_permissions(perms)?,
        }
        drop(f);
        fs::rename(&tmp, &dest)
    })();

    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(dest)
}

/// Like [`write_atomic`], but with a plain data sync instead of `sync_all()`, for
/// files of a rebuildable workspace generation (INV-GEN-1, INV-DB-1).
///
/// Steps: temporary file in `dir`, write with a data sync (`O_DSYNC` on Apple,
/// `fdatasync(2)` elsewhere), final mode, `rename()`, then [`sync_dir_data`].
pub fn write_atomic_synced_data(
    dir: &Path,
    name: &str,
    contents: &[u8],
    mode: PublishMode,
) -> io::Result<PathBuf> {
    let dest = write_temp_and_rename(dir, name, contents, mode, TempSync::Data)?;
    sync_dir_data(dir)?;
    Ok(dest)
}

/// Atomically replace `dir/name` without any sync. One file of a batch of
/// rebuildable cache files: call [`sync_dir_data`] once after the last file.
///
/// Readers still see the old file or the complete new one (`rename()`), and the
/// file is visible to `cat` as soon as this returns.
pub fn write_atomic_batch_file(
    dir: &Path,
    name: &str,
    contents: &[u8],
    mode: PublishMode,
) -> io::Result<PathBuf> {
    write_temp_and_rename(dir, name, contents, mode, TempSync::None)
}

/// Sync the directory entries of `dir` after renames into it, at plain-fsync cost.
///
/// Elsewhere: `fdatasync(2)` on the directory, falling back to `fsync(2)`; filesystems
/// that reject either on a directory (`EINVAL`, `EBADF`, `ENOTSUP`) are accepted.
///
/// Apple: the only safe std call is `F_FULLFSYNC` (about 4 ms on APFS). A plain
/// `fsync(2)` on an APFS directory fd measured 0.001 ms right after a `rename()`,
/// so it performs no device I/O. This function therefore only checks that `dir`
/// opens, which matches plain `fsync(2)` semantics without `unsafe`.
pub fn sync_dir_data(dir: &Path) -> io::Result<()> {
    let d = File::open(dir)?;
    #[cfg(target_vendor = "apple")]
    {
        drop(d);
        Ok(())
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        match d.sync_data() {
            Ok(()) => Ok(()),
            Err(e) if dir_sync_unsupported(&e) => match d.sync_all() {
                Ok(()) => Ok(()),
                Err(e) if dir_sync_unsupported(&e) => Ok(()),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        }
    }
}

#[cfg(not(target_vendor = "apple"))]
fn dir_sync_unsupported(e: &io::Error) -> bool {
    // EINVAL = 22, EBADF = 9, ENOTSUP/EOPNOTSUPP = 95 on Linux.
    e.kind() == io::ErrorKind::InvalidInput
        || e.kind() == io::ErrorKind::Unsupported
        || matches!(e.raw_os_error(), Some(9 | 22 | 95))
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    match File::open(dir)?.sync_all() {
        Ok(()) => Ok(()),
        // Some filesystems do not support fsync on a directory (EINVAL).
        Err(e) if e.kind() == io::ErrorKind::InvalidInput || e.raw_os_error() == Some(22) => Ok(()),
        Err(e) => Err(e),
    }
}
