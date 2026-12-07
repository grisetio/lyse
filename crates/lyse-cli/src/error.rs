#![forbid(unsafe_code)]

//! Typed CLI error and exit-code mapping (§3.8, INV-RED-5).

use lyse_proto::exit_code::ExitCode;
use lyse_proto::wire::{ErrorCode, TypedError};

#[derive(Debug, Clone)]
pub struct CliError {
    pub code: ExitCode,
    pub message: String,
}

impl CliError {
    pub fn new(code: ExitCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn usage(msg: impl Into<String>) -> Self {
        Self::new(ExitCode::UsageError, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(ExitCode::NotFound, msg)
    }

    pub fn unsupported(msg: impl Into<String>) -> Self {
        Self::new(ExitCode::Unsupported, msg)
    }

    pub fn daemon_unavailable(msg: impl Into<String>) -> Self {
        Self::new(ExitCode::DaemonUnavailable, msg)
    }

    pub fn job_failed(msg: impl Into<String>) -> Self {
        Self::new(ExitCode::JobFailed, msg)
    }

    pub fn timeout(msg: impl Into<String>) -> Self {
        Self::new(ExitCode::Timeout, msg)
    }

    pub fn integrity(msg: impl Into<String>) -> Self {
        Self::new(ExitCode::IntegrityFailure, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(ExitCode::InternalError, msg)
    }

    pub fn from_typed_error(err: TypedError) -> Self {
        let code = match err.code {
            ErrorCode::NotFound => ExitCode::NotFound,
            ErrorCode::Unsupported | ErrorCode::TierUnavailable | ErrorCode::FairplayEncrypted => {
                ExitCode::Unsupported
            }
            ErrorCode::InvalidRequest
            | ErrorCode::ValidationFailed
            | ErrorCode::SizeLimitExceeded => ExitCode::UsageError,
            ErrorCode::DaemonUnavailable => ExitCode::DaemonUnavailable,
            ErrorCode::Timeout => ExitCode::Timeout,
            ErrorCode::WorkerFailed => ExitCode::JobFailed,
            ErrorCode::IntegrityFailure
            | ErrorCode::RollbackDetected
            | ErrorCode::SliceMappingConflict
            | ErrorCode::NonceInvalid
            | ErrorCode::NonceReused
            | ErrorCode::SampleHashMismatch => ExitCode::IntegrityFailure,
            ErrorCode::Internal
            | ErrorCode::Unauthorized
            | ErrorCode::Conflict
            | ErrorCode::RateLimited => ExitCode::InternalError,
        };
        Self::new(code, format!("{err}"))
    }
}
