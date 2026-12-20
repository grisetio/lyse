use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PublishMode {
    ReadOnly,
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

#[cfg(target_vendor = "apple")]
#[doc(hidden)]
pub const APPLE_O_DSYNC: i32 = 0x0040_0000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum TempSync {
    Full,
    Data,
    None,
}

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

pub fn write_atomic_batch_file(
    dir: &Path,
    name: &str,
    contents: &[u8],
    mode: PublishMode,
) -> io::Result<PathBuf> {
    write_temp_and_rename(dir, name, contents, mode, TempSync::None)
}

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
    e.kind() == io::ErrorKind::InvalidInput
        || e.kind() == io::ErrorKind::Unsupported
        || matches!(e.raw_os_error(), Some(9 | 22 | 95))
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    match File::open(dir)?.sync_all() {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::InvalidInput || e.raw_os_error() == Some(22) => Ok(()),
        Err(e) => Err(e),
    }
}
