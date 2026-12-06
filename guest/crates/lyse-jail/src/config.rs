//! Platform-independent jail configuration shared by the CLI, the launcher,
//! and the in-process API.

use crate::profile::{Profile, Violation};
use std::ffi::OsString;
use std::path::PathBuf;

/// Resource limits applied with `setrlimit(2)`. `None` leaves a limit as
/// inherited. `RLIMIT_CORE` is always set to 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// `RLIMIT_AS` in MiB.
    pub mem_mb: Option<u64>,
    /// `RLIMIT_CPU` in seconds. The soft limit sends `SIGXCPU`; the hard
    /// limit, one second later, sends `SIGKILL`.
    pub cpu_s: Option<u64>,
    /// `RLIMIT_NOFILE`.
    pub nofile: Option<u64>,
    /// `RLIMIT_FSIZE` in MiB. The default matches the 1 GiB scratch quota of
    /// INV-2A-4.
    pub fsize_mb: Option<u64>,
}

impl Limits {
    /// Default scratch file-size limit in MiB.
    pub const DEFAULT_FSIZE_MB: u64 = 1024;

    /// The defaults for `profile`.
    pub fn for_profile(profile: Profile) -> Self {
        Limits {
            mem_mb: Some(profile.default_mem_mb()),
            cpu_s: None,
            nofile: Some(profile.default_nofile()),
            fsize_mb: Some(Self::DEFAULT_FSIZE_MB),
        }
    }

    /// No limits other than `RLIMIT_CORE = 0`.
    pub fn none() -> Self {
        Limits {
            mem_mb: None,
            cpu_s: None,
            nofile: None,
            fsize_mb: None,
        }
    }

    /// `(soft, hard)` pairs in kernel units, for each limit that is set.
    pub fn plan(&self) -> Vec<(RlimitKind, u64, u64)> {
        let mib = |v: u64| v.saturating_mul(1024 * 1024);
        let mut v = vec![(RlimitKind::Core, 0, 0)];
        if let Some(m) = self.mem_mb {
            v.push((RlimitKind::As, mib(m), mib(m)));
        }
        if let Some(c) = self.cpu_s {
            v.push((RlimitKind::Cpu, c, c.saturating_add(1)));
        }
        if let Some(n) = self.nofile {
            v.push((RlimitKind::Nofile, n, n));
        }
        if let Some(f) = self.fsize_mb {
            v.push((RlimitKind::Fsize, mib(f), mib(f)));
        }
        v
    }
}

/// The resource limits that `lyse-jail` manages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RlimitKind {
    /// `RLIMIT_AS`.
    As,
    /// `RLIMIT_CPU`.
    Cpu,
    /// `RLIMIT_NOFILE`.
    Nofile,
    /// `RLIMIT_FSIZE`.
    Fsize,
    /// `RLIMIT_CORE`.
    Core,
}

/// Whether Landlock may be missing on the running kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum LandlockMode {
    /// Use what the kernel supports and report the result. This is the
    /// default because the microVM tiers already isolate the guest.
    #[default]
    BestEffort,
    /// Fail when the ruleset is not enforced at all.
    Required,
}

/// Filesystem rules for Landlock.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct FsRules {
    /// Read-only paths (files or directory trees).
    pub ro: Vec<PathBuf>,
    /// Read-write paths, intended for the tmpfs scratch directory. Never
    /// executable.
    pub rw: Vec<PathBuf>,
    /// Paths that may be executed (and read).
    pub exec: Vec<PathBuf>,
}

/// Everything the launcher needs to start one jailed program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunConfig {
    /// Seccomp profile.
    pub profile: Profile,
    /// Create user, PID, mount, IPC, and network namespaces
    /// (`process-jailed-degraded` tier, §5.8).
    pub namespaces: bool,
    /// Landlock filesystem rules. For `strict-rust`, `exec` must be empty;
    /// the launcher adds the target program itself.
    pub fs: FsRules,
    /// Resource limits.
    pub limits: Limits,
    /// Switch to this UID before the jail is sealed (requires root).
    pub uid: Option<u32>,
    /// Switch to this GID before the jail is sealed (requires root).
    pub gid: Option<u32>,
    /// Action for critical violations.
    pub violation: Violation,
    /// Landlock requirement.
    pub landlock: LandlockMode,
    /// Print a report of what was enforced to stderr.
    pub verbose: bool,
    /// Program to run.
    pub program: OsString,
    /// Arguments after the program name.
    pub args: Vec<OsString>,
}
