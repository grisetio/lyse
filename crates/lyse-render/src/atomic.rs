//! Atomic publication of rendered files (INV-GEN-1, INV-DB-1).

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
    validate_file_name(name)?;
    let dest = dir.join(name);
    let tmp = dir.join(temp_name(name));

    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(contents)?;
        f.set_permissions(Permissions::from_mode(mode.bits()))?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &dest)
    })();

    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    sync_dir(dir)?;
    Ok(dest)
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    match File::open(dir)?.sync_all() {
        Ok(()) => Ok(()),
        // Some filesystems do not support fsync on a directory (EINVAL).
        Err(e) if e.kind() == io::ErrorKind::InvalidInput || e.raw_os_error() == Some(22) => Ok(()),
        Err(e) => Err(e),
    }
}
