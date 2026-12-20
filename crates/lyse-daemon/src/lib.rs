#![deny(unsafe_code)]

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
