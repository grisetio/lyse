//! Shared helpers: temporary directories, randomness, child processes with
//! timeouts, binary discovery, and check reporting.

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Error type for the bench binary. Messages are written by lyse-bench itself,
/// never copied from target-derived text.
#[derive(Debug)]
pub struct BenchError(pub String);

impl std::fmt::Display for BenchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BenchError {}

impl From<io::Error> for BenchError {
    fn from(e: io::Error) -> Self {
        Self(format!("io: {e}"))
    }
}

impl From<rusqlite::Error> for BenchError {
    fn from(e: rusqlite::Error) -> Self {
        Self(format!("sqlite: {e}"))
    }
}

pub type Result<T> = std::result::Result<T, BenchError>;

/// Build a [`BenchError`] from a format string.
#[macro_export]
macro_rules! bail {
    ($($arg:tt)*) => {
        return Err($crate::util::BenchError(format!($($arg)*)))
    };
}

pub fn err(msg: impl Into<String>) -> BenchError {
    BenchError(msg.into())
}

/// Read `n` bytes from the OS CSPRNG.
pub fn random_bytes(n: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf)
}

/// Random string over `[a-z0-9]` with `len` characters (about 5.2 bits each).
pub fn random_token(len: usize) -> Result<String> {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    // Rejection sampling keeps the distribution uniform: 252 = 7 * 36.
    let mut out = String::with_capacity(len);
    while out.len() < len {
        for b in random_bytes(len * 2)? {
            if b < 252 && out.len() < len {
                out.push(ALPHABET[(b % 36) as usize] as char);
            }
        }
    }
    Ok(out)
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// A temporary directory removed on drop unless `keep` is set.
pub struct TempDir {
    path: PathBuf,
    keep: bool,
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

impl TempDir {
    /// Create `/tmp/lb-<label>-<pid>-<n>`. Paths stay short so Unix socket
    /// paths inside stay below the 104-byte `sun_path` limit on macOS.
    pub fn new(label: &str) -> Result<Self> {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!("/tmp/lb-{label}-{}-{n}", std::process::id()));
        if path.exists() {
            make_tree_writable(&path);
            let _ = fs::remove_dir_all(&path);
        }
        fs::create_dir_all(&path)?;
        Ok(Self { path, keep: false })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn keep(&mut self) {
        self.keep = true;
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if !self.keep {
            make_tree_writable(&self.path);
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Give the owner write permission on every directory in a tree so that
/// read-only (`0444`/`0555`) fixtures can be removed.
pub fn make_tree_writable(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = fs::symlink_metadata(root) else {
        return;
    };
    if meta.is_dir() {
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o755));
        if let Ok(rd) = fs::read_dir(root) {
            for e in rd.flatten() {
                make_tree_writable(&e.path());
            }
        }
    }
}

/// The effective UID of this process, read from the owner of a file it creates.
/// (Avoids `unsafe` libc calls; a freshly created file is owned by the EUID.)
pub fn current_uid() -> Result<u32> {
    let dir = TempDir::new("uid")?;
    let p = dir.path().join("probe");
    fs::write(&p, b"")?;
    Ok(fs::metadata(&p)?.uid())
}

/// Captured result of one child process.
#[derive(Debug, Clone)]
pub struct Captured {
    pub status: Option<ExitStatus>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub elapsed: Duration,
}

impl Captured {
    /// Exit code, or -1 when killed by a signal or timed out.
    pub fn code(&self) -> i32 {
        self.status.and_then(|s| s.code()).unwrap_or(-1)
    }

    pub fn ok(&self) -> bool {
        self.code() == 0
    }

    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

/// Run a command with optional stdin bytes and a wall-clock timeout.
pub fn run_capture(cmd: &mut Command, stdin: Option<&[u8]>, timeout: Duration) -> Result<Captured> {
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let start = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| err(format!("cannot spawn {:?}: {e}", cmd.get_program())))?;

    let writer = match (stdin, child.stdin.take()) {
        (Some(bytes), Some(mut pipe)) => {
            let data = bytes.to_vec();
            Some(thread::spawn(move || {
                let _ = pipe.write_all(&data);
                drop(pipe);
            }))
        }
        _ => None,
    };
    let mut out_pipe = child.stdout.take().ok_or_else(|| err("no stdout pipe"))?;
    let mut err_pipe = child.stderr.take().ok_or_else(|| err("no stderr pipe"))?;
    let out_t = thread::spawn(move || {
        let mut v = Vec::new();
        let _ = out_pipe.read_to_end(&mut v);
        v
    });
    let err_t = thread::spawn(move || {
        let mut v = Vec::new();
        let _ = err_pipe.read_to_end(&mut v);
        v
    });

    let mut timed_out = false;
    let status = loop {
        match child.try_wait()? {
            Some(s) => break Some(s),
            None if start.elapsed() >= timeout => {
                timed_out = true;
                let _ = child.kill();
                break child.wait().ok();
            }
            None => thread::sleep(Duration::from_millis(2)),
        }
    };
    if let Some(w) = writer {
        let _ = w.join();
    }
    let stdout = out_t.join().unwrap_or_default();
    let stderr = err_t.join().unwrap_or_default();
    Ok(Captured {
        status: if timed_out { None } else { status },
        stdout,
        stderr,
        timed_out,
        elapsed: start.elapsed(),
    })
}

/// True when `p` is an executable regular file.
pub fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(p)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// Repository root: `LYSE_REPO`, else two levels above this crate's manifest
/// when that directory still exists, else the current directory.
pub fn repo_root() -> PathBuf {
    if let Some(p) = env::var_os("LYSE_REPO").filter(|v| !v.is_empty()) {
        return PathBuf::from(p);
    }
    let compiled = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if compiled.join("crates").is_dir() {
        return compiled.canonicalize().unwrap_or(compiled);
    }
    env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Locate a binary: explicit flag, then the environment variable, then
/// `target/{release,debug}` next to this executable and in the repository,
/// then `guest/target/{release,debug}` for guest workers, then `PATH`.
pub fn discover_bin(explicit: Option<&Path>, env_var: &str, name: &str) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return is_executable(p).then(|| p.to_path_buf());
    }
    if let Some(p) = env::var_os(env_var).filter(|v| !v.is_empty()) {
        let p = PathBuf::from(p);
        return is_executable(&p).then_some(p);
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        dirs.push(dir.to_path_buf());
    }
    let root = repo_root();
    for t in ["release", "debug"] {
        dirs.push(root.join("target").join(t));
        dirs.push(root.join("guest").join("target").join(t));
    }
    if let Some(path) = env::var_os("PATH") {
        dirs.extend(env::split_paths(&path));
    }
    dirs.into_iter()
        .map(|d| d.join(name))
        .find(|p| is_executable(p))
}

/// Find a program by name on `PATH`.
pub fn which(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| is_executable(p))
}

/// Outcome of one named check, printed in the suite summary.
#[derive(Debug, Clone)]
pub struct CheckOutcome {
    pub id: String,
    pub title: String,
    pub passed: bool,
    pub skipped: bool,
    pub details: Vec<String>,
}

impl CheckOutcome {
    pub fn new(id: &str, title: &str) -> Self {
        Self {
            id: id.to_string(),
            title: title.to_string(),
            passed: true,
            skipped: false,
            details: Vec::new(),
        }
    }

    /// Record an expectation. A false `ok` fails the check.
    pub fn expect(&mut self, ok: bool, what: impl Into<String>) {
        let what = what.into();
        if ok {
            self.details.push(format!("ok    {what}"));
        } else {
            self.passed = false;
            self.details.push(format!("FAIL  {what}"));
        }
    }

    pub fn note(&mut self, what: impl Into<String>) {
        self.details.push(format!("note  {}", what.into()));
    }

    pub fn fail(&mut self, what: impl Into<String>) {
        self.expect(false, what);
    }

    pub fn status_word(&self) -> &'static str {
        if self.skipped {
            "SKIP"
        } else if self.passed {
            "ok  "
        } else {
            "FAIL"
        }
    }
}

/// Print one line per check, plus details for failed checks (or all when `verbose`).
pub fn print_outcomes(outcomes: &[CheckOutcome], verbose: bool) {
    for o in outcomes {
        println!("  {} {:<10} {}", o.status_word(), o.id, o.title);
        if verbose || !o.passed {
            for d in &o.details {
                println!("         {d}");
            }
        }
    }
}

/// Shell-quote one argument for display.
pub fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./=:@,+%".contains(&b))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// Hex encode with lowercase digits.
pub fn hex(bytes: &[u8]) -> String {
    lyse_proto::hash::hex_encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_token_alphabet_and_length() {
        let t = random_token(24).unwrap();
        assert_eq!(t.len(), 24);
        assert!(
            t.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        );
        assert_ne!(t, random_token(24).unwrap());
    }

    #[test]
    fn run_capture_times_out_and_captures() {
        let c = run_capture(
            Command::new("/bin/sh").args(["-c", "printf out; printf err >&2; exit 3"]),
            None,
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(c.code(), 3);
        assert_eq!(c.stdout, b"out");
        assert_eq!(c.stderr, b"err");
        let t = run_capture(
            Command::new("/bin/sh").args(["-c", "sleep 5"]),
            None,
            Duration::from_millis(100),
        )
        .unwrap();
        assert!(t.timed_out);
        assert_eq!(t.code(), -1);
    }

    #[test]
    fn current_uid_matches_tempdir_owner() {
        let d = TempDir::new("uidt").unwrap();
        assert_eq!(
            fs::metadata(d.path()).unwrap().uid(),
            current_uid().unwrap()
        );
    }
}
