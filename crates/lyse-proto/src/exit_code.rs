#![forbid(unsafe_code)]

//! CLI exit codes defined in ARCHITECTURE.md §3.8.

use core::fmt;

/// Canonical exit codes for the `lyse` CLI (§3.8).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExitCode {
    /// Success. For `check --wait`, the verdict is `pass`.
    Success = 0,
    /// Internal error. A typed error code is printed on stderr.
    InternalError = 1,
    /// Usage error.
    UsageError = 2,
    /// Miss. Data is absent or stale, a job was dispatched, and the job ID is on stdout.
    Miss = 3,
    /// Unsupported by the capability matrix or current wave. For `check --wait`, verdict is `unsupported`.
    Unsupported = 4,
    /// Not found: unknown workspace, address, handle, claim, or job.
    NotFound = 5,
    /// Daemon unavailable. Reads of published data still work.
    DaemonUnavailable = 6,
    /// The awaited job failed.
    JobFailed = 7,
    /// Wait timeout. The job continues.
    Timeout = 8,
    /// Integrity failure: manifest, generation, ownership, or signature mismatch.
    IntegrityFailure = 9,
    /// `check --wait` verdict is `fail`.
    CheckFail = 10,
    /// `check --wait` verdict is `inconclusive`.
    CheckInconclusive = 11,
}

impl ExitCode {
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_i32(code: i32) -> Option<Self> {
        match code {
            0 => Some(Self::Success),
            1 => Some(Self::InternalError),
            2 => Some(Self::UsageError),
            3 => Some(Self::Miss),
            4 => Some(Self::Unsupported),
            5 => Some(Self::NotFound),
            6 => Some(Self::DaemonUnavailable),
            7 => Some(Self::JobFailed),
            8 => Some(Self::Timeout),
            9 => Some(Self::IntegrityFailure),
            10 => Some(Self::CheckFail),
            11 => Some(Self::CheckInconclusive),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::InternalError => "internal_error",
            Self::UsageError => "usage_error",
            Self::Miss => "miss",
            Self::Unsupported => "unsupported",
            Self::NotFound => "not_found",
            Self::DaemonUnavailable => "daemon_unavailable",
            Self::JobFailed => "job_failed",
            Self::Timeout => "timeout",
            Self::IntegrityFailure => "integrity_failure",
            Self::CheckFail => "check_fail",
            Self::CheckInconclusive => "check_inconclusive",
        }
    }
}

impl From<ExitCode> for std::process::ExitCode {
    fn from(code: ExitCode) -> Self {
        std::process::ExitCode::from(code.as_u8())
    }
}

impl fmt::Display for ExitCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.as_i32(), self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_spec_table() {
        let expected = [
            (0, ExitCode::Success),
            (1, ExitCode::InternalError),
            (2, ExitCode::UsageError),
            (3, ExitCode::Miss),
            (4, ExitCode::Unsupported),
            (5, ExitCode::NotFound),
            (6, ExitCode::DaemonUnavailable),
            (7, ExitCode::JobFailed),
            (8, ExitCode::Timeout),
            (9, ExitCode::IntegrityFailure),
            (10, ExitCode::CheckFail),
            (11, ExitCode::CheckInconclusive),
        ];
        for (num, code) in expected {
            assert_eq!(code.as_i32(), num);
            assert_eq!(ExitCode::from_i32(num), Some(code));
        }
        assert_eq!(ExitCode::from_i32(-1), None);
        assert_eq!(ExitCode::from_i32(12), None);
    }
}
