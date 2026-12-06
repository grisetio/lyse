//! `lyse-jail`: the guest process jail of lyse (ARCHITECTURE.md §5.5
//! INV-2A-5, §5.6 INV-2B-5, §5.8; clean-room component #5 of §8.3).
//!
//! Two ways to use it:
//!
//! - **Library.** A worker calls [`lock_down_no_exec`] (or
//!   [`apply_profile`]) at the top of `main`. From then on the process and
//!   all its threads cannot create sockets, cannot `execve`, and cannot
//!   create executable mappings.
//! - **Launcher.** `lyse-jail --profile <p> [...] -- <cmd>` sets up
//!   namespaces, resource limits, Landlock, `no_new_privs`, and seccomp,
//!   then executes `<cmd>`. For `strict-rust`, an exec gate supervised by
//!   the launcher lets exactly that one `execve` through.
//!
//! The BPF compiler, the syscall tables for both ABIs, the profiles, the
//! BPF interpreter, and the CLI parser are platform-independent and tested
//! on any host. Enforcement lives in the Linux-only `linux` module.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod arch;
pub mod bpf;
pub mod cli;
pub mod config;
pub mod elf;
pub mod emu;
pub mod probes;
pub mod profile;
pub mod syscalls;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "linux")]
pub mod selftest;

pub use arch::Arch;
pub use bpf::{Action, FilterError, FilterSpec, SockFilter};
pub use config::{FsRules, LandlockMode, Limits, RunConfig};
pub use profile::{Mode, Profile, Violation};
pub use syscalls::Sys;

use std::fmt;

/// Errors from setting up a jail.
#[derive(Debug)]
pub enum JailError {
    /// Not available on this platform or kernel.
    Unsupported(&'static str),
    /// The filter failed to compile or verify.
    Filter(FilterError),
    /// A system call failed.
    Io {
        /// What was being done.
        what: String,
        /// The OS error.
        source: std::io::Error,
    },
    /// Landlock could not be set up, or was required and is unavailable.
    Landlock(String),
    /// Namespaces could not be created.
    Namespace(String),
    /// Invalid configuration.
    Config(String),
}

impl fmt::Display for JailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JailError::Unsupported(why) => write!(f, "unsupported: {why}"),
            JailError::Filter(e) => write!(f, "seccomp filter: {e}"),
            JailError::Io { what, source } => write!(f, "{what}: {source}"),
            JailError::Landlock(m) => write!(f, "landlock: {m}"),
            JailError::Namespace(m) => write!(f, "namespaces: {m}"),
            JailError::Config(m) => write!(f, "configuration: {m}"),
        }
    }
}

impl std::error::Error for JailError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            JailError::Filter(e) => Some(e),
            JailError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// What Landlock enforced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LandlockReport {
    /// No Landlock layer was requested.
    NotRequested,
    /// A ruleset is in force. `full` is false when the kernel supports only
    /// part of the requested rights (best effort).
    Enforced {
        /// Every requested right is enforced.
        full: bool,
        /// The Landlock ABI in use.
        abi: String,
    },
    /// The kernel enforced nothing.
    NotEnforced {
        /// Why.
        reason: String,
    },
}

impl LandlockReport {
    /// True when some Landlock ruleset is in force.
    pub fn is_enforced(&self) -> bool {
        matches!(self, LandlockReport::Enforced { .. })
    }
}

impl fmt::Display for LandlockReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LandlockReport::NotRequested => f.write_str("not requested"),
            LandlockReport::Enforced { full: true, abi } => write!(f, "fully enforced (ABI {abi})"),
            LandlockReport::Enforced { full: false, abi } => {
                write!(f, "partially enforced (ABI {abi})")
            }
            LandlockReport::NotEnforced { reason } => write!(f, "not enforced ({reason})"),
        }
    }
}

/// What an in-process lockdown enforced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockdownReport {
    /// Profile in force.
    pub profile: Profile,
    /// Syscall ABI of the filter.
    pub arch: Arch,
    /// Length of the installed BPF program.
    pub seccomp_instructions: usize,
    /// Landlock outcome.
    pub landlock: LandlockReport,
}

/// Options for [`apply_profile`].
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct InProcessOptions {
    /// Landlock filesystem rules. `None` adds, for `strict-rust`, a layer
    /// that only denies execution everywhere and leaves other filesystem
    /// access to the launcher's outer layer; for `jvm-decompiler`, no layer.
    pub fs: Option<FsRules>,
    /// Action for critical violations.
    pub violation: Violation,
    /// Whether Landlock must be enforced.
    pub landlock: LandlockMode,
}

/// Seal the calling process with `profile`: `no_new_privs`, an optional
/// Landlock layer (all threads where the kernel supports it), and the
/// profile's seccomp filter in [`Mode::InProcess`], synchronized to every
/// thread with `SECCOMP_FILTER_FLAG_TSYNC`. Irreversible.
pub fn apply_profile(
    profile: Profile,
    opts: &InProcessOptions,
) -> Result<LockdownReport, JailError> {
    #[cfg(target_os = "linux")]
    {
        linux::apply_in_process(profile, opts)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (profile, opts);
        Err(JailError::Unsupported(
            "seccomp and Landlock exist only on Linux",
        ))
    }
}

/// The INV-2A-5 hook for `strict-rust` workers (`w-native`, `w-kuna`,
/// `w-verify`): call at the top of `main`. Afterwards no thread of the
/// process can `execve`, map executable memory, or create sockets.
pub fn lock_down_no_exec() -> Result<LockdownReport, JailError> {
    apply_profile(Profile::StrictRust, &InProcessOptions::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_reports_unsupported() {
        assert!(matches!(
            lock_down_no_exec(),
            Err(JailError::Unsupported(_))
        ));
    }

    #[test]
    fn report_display() {
        let r = LandlockReport::Enforced {
            full: true,
            abi: "V6".into(),
        };
        assert!(r.is_enforced());
        assert_eq!(r.to_string(), "fully enforced (ABI V6)");
        assert!(!LandlockReport::NotRequested.is_enforced());
        let e = JailError::Config("x".into());
        assert_eq!(e.to_string(), "configuration: x");
    }
}
