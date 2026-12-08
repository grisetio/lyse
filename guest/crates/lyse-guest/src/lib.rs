//! `lyse-guest`: the guest init and worker supervisor of lyse
//! (ARCHITECTURE.md §5.5, §5.6, §5.8, §6.4).
//!
//! One `lyse-guest` process serves one VM (or, in the `process-jailed-degraded`
//! tier, one jailed process tree). It reads closed [`WorkerRequest`] frames from
//! its single host channel, starts one worker process per request through
//! `lyse-jail` (or reuses the resident `w-native` or `w-kuna` of the VM), and returns
//! exactly one closed [`WorkerResponse`] frame per request.
//!
//! - [`transport`]: the single host channel. `AF_VSOCK` to `CID 2` in a
//!   microVM, or an inherited or connected Unix socket in the degraded tier.
//!   Both speak the same `lyse_proto::wire` framing.
//! - [`frame`]: request decoding with typed rejections (INV-RED-1).
//! - [`supervisor`]: zone routing (Zone 2A analysis, Zone 2B single-shot
//!   verifier, INV-2B-1) and response checks.
//! - [`worker`]: one worker run: stdin frame in, stdout frame out, timeout,
//!   process-group kill, and stderr discarded (INV-RED-5).
//! - [`resident`]: a long-lived worker (`w-native`, `w-kuna`) that serves many frames,
//!   restarted after any failure and shut down with the supervisor.
//! - [`reap`]: child exit collection, including the PID 1 zombie reaper.
//! - `init` (Linux only): PID 1 mounts and self-checks (INV-2A-2, INV-2A-4,
//!   INV-OPEN-2) and power-off.
//!
//! Everything except `init` and `AF_VSOCK` is platform-independent Unix code
//! and is tested on macOS and Linux.
//!
//! [`WorkerRequest`]: lyse_proto::wire::WorkerRequest
//! [`WorkerResponse`]: lyse_proto::wire::WorkerResponse

#![deny(unsafe_op_in_unsafe_fn)]

pub mod config;
pub mod frame;
#[cfg(target_os = "linux")]
pub mod init;
pub mod reap;
pub mod resident;
pub mod selfcheck;
pub mod supervisor;
pub mod transport;
pub mod worker;

#[cfg(test)]
mod testutil;

pub use config::{Cli, Config, JailConfig, JailProfile, Launch, WorkerCmd, WorkerKind, Zone};
pub use supervisor::{ServeEnd, Supervisor};
pub use transport::TransportSpec;
