#![forbid(unsafe_code)]

pub mod client;
pub mod dap;
pub mod redacted;
pub mod script;

#[cfg(any(test, feature = "mock-adapter"))]
pub mod mock;

pub use client::{
    Capabilities, DapClient, DapIo, LaunchConfig, StopOrEnd, TraceOutcome, map_stop_reason,
    run_trace, run_trace_with_hook,
};
pub use dap::{DapCommand, DapError, Json, JsonErrorCode};
pub use redacted::{CapturedBlob, DEFAULT_CAPTURE_CAP, OutputCapture};
pub use script::{ScriptError, parse_script};
