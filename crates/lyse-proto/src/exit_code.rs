#![forbid(unsafe_code)]

use core::fmt;

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExitCode {
    Success = 0,
    InternalError = 1,
    UsageError = 2,
    Miss = 3,
    Unsupported = 4,
    NotFound = 5,
    DaemonUnavailable = 6,
    JobFailed = 7,
    Timeout = 8,
    IntegrityFailure = 9,
    CheckFail = 10,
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
