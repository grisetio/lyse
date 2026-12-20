#![deny(unsafe_op_in_unsafe_fn)]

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

#[derive(Debug)]
pub enum JailError {
    Unsupported(&'static str),
    Filter(FilterError),
    Io {
        what: String,
        source: std::io::Error,
    },
    Landlock(String),
    Namespace(String),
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LandlockReport {
    NotRequested,
    Enforced { full: bool, abi: String },
    NotEnforced { reason: String },
}

impl LandlockReport {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockdownReport {
    pub profile: Profile,
    pub arch: Arch,
    pub seccomp_instructions: usize,
    pub landlock: LandlockReport,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct InProcessOptions {
    pub fs: Option<FsRules>,
    pub violation: Violation,
    pub landlock: LandlockMode,
}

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
