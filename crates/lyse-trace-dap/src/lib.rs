#![forbid(unsafe_code)]

//! `lyse-trace-dap`: clean-room component #6, a bounded Rust `lldb-dap` client
//! (`docs/ARCHITECTURE.md` §5.7, §8.2 T4, §8.3, INV-3-1, INV-RED-1).
//!
//! - [`dap`]: DAP base-protocol framing (`Content-Length: N\r\n\r\n<json>`) and a
//!   strict, bounded JSON reader and writer. No `serde`.
//! - [`client`]: [`DapClient`] (`initialize`, `launch`, breakpoints,
//!   `configurationDone`, the event loop, `continue`, `stepIn`, `next`,
//!   `readMemory`, `terminate`, `disconnect`) and [`run_trace`], which runs one
//!   closed [`TraceScript`](lyse_proto::wire::TraceScript) to completion (NG-5).
//!   [`run_trace_with_hook`] also runs a caller hook once after the attach stop.
//! - [`redacted`]: target output captured only into SHA-256 content-addressed
//!   [`CapturedBlob`]s, never returned as text.
//! - [`script`]: the bounded text form of a trace script.
//!
//! Dependencies are `std` and `lyse-proto` only (INV-LIC-2, INV-LIC-3).
//! See `PROVENANCE.md` for the public references this crate was written from.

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
