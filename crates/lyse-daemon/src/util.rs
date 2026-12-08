#![allow(unsafe_code)]

//! Shared OS, CSPRNG, ULID, socket-activation, and atomic SQLite snapshot helpers.
//!
//! `unsafe` in `lyse-daemon` is strictly isolated to OS CSPRNG (`getentropy` / `getrandom`),
//! `LISTEN_FDS` socket-activation FD adoption (`fstat`, `fcntl(FD_CLOEXEC)`,
//! `UnixListener::from_raw_fd`), plain `fsync(2)` on Apple targets ([`sync_file_data`],
//! [`sync_dir_data`]), returning freed heap pages to the OS ([`release_allocator_pages`]),
//! `poll(2)` on the listener ([`poll_listener_readable`]), `fstat(2)` on an `SCM_RIGHTS`
//! sample FD ([`is_regular_file_fd`]), and signal installation in `main.rs`. `std` has no
//! safe equivalent for any of these, so this module keeps `allow(unsafe_code)` while every
//! other library module is `forbid(unsafe_code)`.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use lyse_proto::id::JobId;
use rusqlite::{Connection, OpenFlags, params};

static SNAPSHOT_COUNTER: AtomicU64 = AtomicU64::new(0);
static JOB_SEQ: AtomicU64 = AtomicU64::new(0);

/// Current Unix timestamp in milliseconds.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Fill `dst` from the OS CSPRNG (`getentropy` on macOS, `getrandom` on Linux).
pub fn fill_random(dst: &mut [u8]) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        for chunk in dst.chunks_mut(256) {
            // SAFETY: `getentropy` accepts buffers up to 256 bytes and writes into `chunk`.
            let rc = unsafe { libc::getentropy(chunk.as_mut_ptr().cast(), chunk.len()) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let mut offset = 0usize;
        while offset < dst.len() {
            let rem = &mut dst[offset..];
            // SAFETY: `getrandom` writes up to `rem.len()` random bytes into `rem`.
            let rc = unsafe { libc::getrandom(rem.as_mut_ptr().cast(), rem.len(), 0) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            offset += rc as usize;
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let mut f = File::open("/dev/urandom")?;
        f.read_exact(dst)
    }
}

/// Generate a fresh canonical `j-<ULID>` job identifier (§3.4).
pub fn generate_job_id() -> io::Result<JobId> {
    let ts_ms = now_unix_ms() & ((1u64 << 48) - 1);
    let mut rand_80 = [0u8; 10];
    fill_random(&mut rand_80)?;
    // Mix in an atomic sequence counter in the low 2 bytes so concurrent calls
    // within the same millisecond never collide even under synthetic clocks.
    let seq = JOB_SEQ.fetch_add(1, Ordering::Relaxed) as u16;
    rand_80[8] ^= (seq >> 8) as u8;
    rand_80[9] ^= (seq & 0xff) as u8;
    JobId::from_parts(ts_ms, rand_80)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

/// Create `dir` (and parents) if missing and apply Unix mode bits `mode`.
pub fn ensure_dir_mode(dir: &Path, mode: u32) -> io::Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)?;
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(mode))
}

/// Plain data sync of `f` for rebuildable or content-addressed files (`INV-DB-1`).
///
/// Apple: `fsync(2)` (about 0.04 ms on APFS). Rust's `File::sync_data()` is
/// `F_FULLFSYNC` there (about 4.7 ms), the same as `sync_all()`.
/// Elsewhere: `File::sync_data()` (`fdatasync(2)`).
pub fn sync_file_data(f: &File) -> io::Result<()> {
    #[cfg(target_vendor = "apple")]
    {
        loop {
            // SAFETY: `fsync` on a valid open descriptor owned by `f` for this call.
            let rc = unsafe { libc::fsync(f.as_raw_fd()) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        f.sync_data()
    }
}

/// Return free pages held by the system allocator to the OS.
///
/// T0/T1 ingestion decodes a large `T0T1Facts` frame (token streams, xrefs, strings)
/// that is dropped once `facts.db` is published. The freed memory otherwise stays with
/// the allocator and counts against `lysed` until the allocator or kernel returns it.
///
/// macOS: `malloc_zone_pressure_relief(NULL, 0)` relieves every zone. On macOS 27.2 it
/// releases nothing (returns 0) after a dnsmasq ingest: the empty "Malloc Small" regions
/// stay dirty until the kernel's deferred reclaim takes them, about 5 to 15 s later.
/// Only `MallocSpaceEfficient=1` in the environment at process start returns them at once.
/// Linux glibc: `malloc_trim(0)` trims the main arena top and `madvise`s free chunks.
/// Elsewhere: no-op.
pub fn release_allocator_pages() {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut core::ffi::c_void, goal: usize) -> usize;
        }
        // SAFETY: a NULL zone means "all zones" and `goal = 0` means "as much as
        // possible". The call takes no Rust-owned memory and only releases free pages.
        unsafe {
            malloc_zone_pressure_relief(core::ptr::null_mut(), 0);
        }
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        unsafe extern "C" {
            fn malloc_trim(pad: usize) -> core::ffi::c_int;
        }
        // SAFETY: `malloc_trim` only releases free heap memory and takes no pointers.
        unsafe {
            malloc_trim(0);
        }
    }
}

/// Plain directory sync after renames into `dir`, for rebuildable or content-addressed
/// files. Filesystems that reject a directory sync (`EINVAL`, `EBADF`, `ENOTSUP`) are
/// accepted.
pub fn sync_dir_data(dir: &Path) -> io::Result<()> {
    let d = File::open(dir)?;
    match sync_file_data(&d) {
        Ok(()) => Ok(()),
        Err(e) if dir_sync_unsupported(&e) => Ok(()),
        Err(e) => Err(e),
    }
}

fn dir_sync_unsupported(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::InvalidInput
        || e.kind() == io::ErrorKind::Unsupported
        || e.raw_os_error() == Some(libc::EINVAL)
        || e.raw_os_error() == Some(libc::EBADF)
        || e.raw_os_error() == Some(libc::ENOTSUP)
}

/// Best-effort directory fsync so atomic renames are durable.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    match File::open(dir)?.sync_all() {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::InvalidInput || e.raw_os_error() == Some(22) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Build a SQLite `file:<path>?immutable=1&mode=ro` URI safely percent-encoding `%`, `?`, `#`.
pub fn sqlite_immutable_ro_uri(path: &Path) -> io::Result<String> {
    let raw = path
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 SQLite path"))?;
    let mut uri = String::with_capacity(raw.len() + 32);
    uri.push_str("file:");
    for b in raw.bytes() {
        match b {
            b'%' => uri.push_str("%25"),
            b'?' => uri.push_str("%3f"),
            b'#' => uri.push_str("%23"),
            _ => uri.push(b as char),
        }
    }
    uri.push_str("?immutable=1&mode=ro");
    Ok(uri)
}

/// Open an existing published SQLite snapshot with `immutable=1&mode=ro` (INV-DB-2).
pub fn open_immutable_ro(path: &Path) -> Result<Connection, rusqlite::Error> {
    let uri = sqlite_immutable_ro_uri(path)
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
    Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
}

/// A staged rollback-journal SQLite snapshot created by `VACUUM INTO` that can be
/// verified, `fsync`'d, `chmod 0444`'d, and atomically renamed outside any database mutex.
pub struct StagedSnapshot {
    tmp_path: PathBuf,
    final_path: PathBuf,
    dest_dir: PathBuf,
}

impl StagedSnapshot {
    /// Verify rollback-journal header (`INV-DB-1`), plain data sync ([`sync_file_data`]),
    /// `chmod 0444`, atomic `rename`, and [`sync_dir_data`]. Cleans up the temporary file
    /// on any error. Every published snapshot (`pub/jobs.db`, `ws/<slice>/facts.db`) is
    /// rebuildable from the daemon's private database, so `F_FULLFSYNC` is not needed.
    pub fn finalize(self) -> Result<PathBuf, SnapshotError> {
        let res = (|| -> Result<(), SnapshotError> {
            let mut f = File::open(&self.tmp_path)?;
            let mut hdr = [0u8; 20];
            f.read_exact(&mut hdr)?;
            if hdr[18] != 1 || hdr[19] != 1 {
                return Err(SnapshotError::Io(io::Error::other(
                    "published snapshot is not in rollback-journal format (INV-DB-1)",
                )));
            }
            sync_file_data(&f)?;
            f.set_permissions(fs::Permissions::from_mode(0o444))?;
            drop(f);

            fs::rename(&self.tmp_path, &self.final_path)?;
            sync_dir_data(&self.dest_dir)?;
            Ok(())
        })();

        if let Err(e) = res {
            let _ = fs::remove_file(&self.tmp_path);
            return Err(e);
        }
        Ok(self.final_path)
    }
}

/// Stage an immutable rollback-journal SQLite snapshot via `VACUUM INTO` (`INV-DB-1`).
pub fn stage_sqlite_snapshot(
    conn: &Connection,
    dest_dir: &Path,
    final_name: &str,
) -> Result<StagedSnapshot, SnapshotError> {
    ensure_dir_mode(dest_dir, 0o755)?;
    let n = SNAPSHOT_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dest_dir.join(format!(".{final_name}.tmp.{}.{n}", std::process::id()));
    let final_path = dest_dir.join(final_name);

    let tmp_str = tmp_path.to_str().ok_or_else(|| {
        SnapshotError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "non-UTF-8 snapshot path",
        ))
    })?;
    if let Err(e) = conn.execute("VACUUM INTO ?1", params![tmp_str]) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SnapshotError::Sqlite(e));
    }

    Ok(StagedSnapshot {
        tmp_path,
        final_path,
        dest_dir: dest_dir.to_path_buf(),
    })
}

/// Atomically publish an immutable rollback-journal SQLite snapshot (`INV-DB-1`, `INV-DB-2`).
///
/// Steps:
/// 1. `VACUUM INTO <dest_dir>/.<name>.tmp.<pid>.<n>` — creates a clean, self-contained
///    rollback-journal SQLite database with zero `-wal` or `-shm` files.
/// 2. Verify header bytes 18..20 are `(1, 1)` (legacy rollback-journal format, NOT WAL).
/// 3. Plain data sync ([`sync_file_data`]) + `chmod 0444`.
/// 4. Atomic `rename()` into `<dest_dir>/<final_name>`, followed by [`sync_dir_data`].
pub fn publish_sqlite_snapshot(
    conn: &Connection,
    dest_dir: &Path,
    final_name: &str,
) -> Result<PathBuf, SnapshotError> {
    stage_sqlite_snapshot(conn, dest_dir, final_name)?.finalize()
}

/// Wait up to `timeout_ms` for `listener` to become readable via `poll(2)`, giving zero
/// polling latency on incoming connections while still waking cleanly for shutdown.
pub fn poll_listener_readable(listener: &UnixListener, timeout_ms: i32) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: `pfd` is a valid stack `pollfd` array of length 1.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc > 0 {
            return Ok(true);
        }
        if rc == 0 {
            return Ok(false);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Return `true` iff `fd` refers to a regular file (`S_IFREG`) via `fstat(2)`.
///
/// Rejects pipes, FIFOs, sockets, and character/block devices before reading so a
/// hostile agent passing a kept-open pipe via `SCM_RIGHTS` cannot stall worker threads.
pub fn is_regular_file_fd(fd: BorrowedFd<'_>) -> io::Result<bool> {
    // SAFETY: `libc::stat` is a plain-old-data C struct zero-initialized before `fstat`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a live borrowed file descriptor and `&mut st` is valid for writes.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((st.st_mode & libc::S_IFMT) == libc::S_IFREG)
}

#[cfg(test)]
pub(crate) fn test_pipe() -> io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a valid 2-element array for `pipe(2)`.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe(2)` returned two newly allocated open file descriptors.
    unsafe {
        Ok((
            std::os::fd::OwnedFd::from_raw_fd(fds[0]),
            std::os::fd::OwnedFd::from_raw_fd(fds[1]),
        ))
    }
}

#[derive(Debug)]
pub enum SnapshotError {
    Io(io::Error),
    Sqlite(rusqlite::Error),
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "snapshot I/O error: {e}"),
            Self::Sqlite(e) => write!(f, "snapshot SQLite error: {e}"),
        }
    }
}

impl std::error::Error for SnapshotError {}

impl From<io::Error> for SnapshotError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rusqlite::Error> for SnapshotError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

/// Adopt a socket-activation `UnixListener` from systemd (`LISTEN_FDS` / `LISTEN_PID`)
/// if present for this process. Returns `Ok(None)` when not socket-activated.
pub fn take_socket_activation_listener() -> io::Result<Option<UnixListener>> {
    let Ok(fds_str) = std::env::var("LISTEN_FDS") else {
        return Ok(None);
    };
    let count: i32 = fds_str
        .trim()
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid LISTEN_FDS"))?;
    if count <= 0 {
        return Ok(None);
    }
    if let Ok(pid_str) = std::env::var("LISTEN_PID") {
        let expected_pid: u32 = pid_str
            .trim()
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid LISTEN_PID"))?;
        if expected_pid != std::process::id() {
            return Ok(None);
        }
    }

    const SD_LISTEN_FDS_START: libc::c_int = 3;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fstat` on FD 3 with a valid stack stat struct.
    if unsafe { libc::fstat(SD_LISTEN_FDS_START, &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "LISTEN_FDS fd 3 is not a socket",
        ));
    }
    // Enforce FD_CLOEXEC so worker processes never inherit the listening socket.
    // SAFETY: `fcntl` on live FD 3.
    unsafe {
        let flags = libc::fcntl(SD_LISTEN_FDS_START, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(SD_LISTEN_FDS_START, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
    // SAFETY: FD 3 was passed exclusively to this process via LISTEN_FDS.
    let listener = unsafe { UnixListener::from_raw_fd(SD_LISTEN_FDS_START) };
    Ok(Some(listener))
}
