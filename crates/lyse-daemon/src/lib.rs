#![deny(unsafe_code)]

//! Zone 1B daemon (`lysed`) for `lyse` (`docs/ARCHITECTURE.md` §3.4–§3.9, §4.1–§4.4, §5.4–§5.5, §8.1–§8.2).
//!
//! Security and architectural boundaries enforced across this crate:
//! - **INV-OPEN-1 / INV-OPEN-2 / INV-OPEN-3:** `lysed` never opens a path supplied by the
//!   agent (receives sample FDs exclusively via `SCM_RIGHTS`), hashes the stored immutable
//!   `0444` copy, and handles `(offset, length)` ranges only with zero binary-format parsers.
//! - **INV-FS-2:** `lysed` creates `ws/<slice>/out/` (`1770`) during workspace initialization
//!   and never opens any path under `out/`.
//! - **INV-JOB-1 / INV-JOB-2:** job rows commit to `<state>/daemon/jobs.db` before any
//!   acknowledgement is sent on `lysed.sock`; active identical requests coalesce atomically
//!   by canonical `job_key`; `running` jobs reset to `queued` on startup.
//! - **INV-DB-1 / INV-DB-2 / INV-DB-5:** snapshots (`pub/jobs.db` and `ws/<slice>/facts.db`)
//!   are published atomically as immutable `0444` rollback-journal SQLite files (`VACUUM INTO`,
//!   zero `-wal`/`-shm`); every `TEXT` cell in `facts.db` is validated against the closed
//!   allowlist before insert.
//! - **INV-GEN-1 / INV-GEN-2 / INV-GEN-3:** strict publication order `fn/` & `idx/` ->
//!   `facts.db` -> `MANIFEST`, synchronized with `trust-pub/claims.db` `claims_seq`.
//! - **INV-2A-1..4:** one isolated Zone 2A VM/session per `binary_sha256`, unique per-VM
//!   Unix socket, LRU `max_live_vms` cap and idle timeout eviction.
//! - **INV-3-1 (Wave 2):** `lyse run` traces execute in a provisioned Zone 3 VM
//!   ([`zone3`]); target output is stored only as `ws/<slice>/blob/<sha256>` and every
//!   summary is capped at `Evidenced` with `evidence_zone = 3`.

pub mod claims_reader;
pub mod daemon;
pub mod facts;
pub mod jobs;
pub mod samples;
pub mod util;
pub mod zone2a;
pub mod zone3;

use std::path::PathBuf;

pub use daemon::{DaemonConfig, LyseDaemon};
pub use facts::{FactsError, WorkspaceStore, validate_facts_text_cell};
pub use jobs::{JobPayload, JobRecord, JobStore, JobStoreError, QueuedJob};
pub use samples::{DEFAULT_MAX_SAMPLE_BYTES, SampleError, SampleStore, StoredSample, StoredSlice};
#[cfg(any(test, debug_assertions, feature = "local-guest-test"))]
pub use zone2a::{LocalGuestConfig, LocalGuestZone2A};
pub use zone2a::{VmmZone2A, VmmZone2AConfig, Zone2ATransport, publish_caps_tsv};
pub use zone3::{TraceContext, TraceRefused, Zone3Service};

/// Default state directory (`$LYSE_STATE`, or `/var/db/lyse` on macOS, `/var/lib/lyse` on Linux).
pub fn default_state_dir() -> PathBuf {
    if let Some(v) = std::env::var_os("LYSE_STATE")
        && !v.is_empty()
    {
        return PathBuf::from(v);
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/var/db/lyse")
    }
    #[cfg(not(target_os = "macos"))]
    {
        PathBuf::from("/var/lib/lyse")
    }
}
