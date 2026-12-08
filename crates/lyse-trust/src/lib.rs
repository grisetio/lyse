//! Zone 1A trust daemon (`lyse-trustd`), minimal Zone 2B spawner (`lyse-trust-spawner`),
//! and human operator CLI (`lyse-trust`) for `lyse`.
//!
//! Security boundaries enforced by this crate:
//! - `INV-1A-1`: Never parses target binary formats; copies and hashes samples as opaque streams.
//! - `INV-1A-2`: Links no VMM code or `libkrun` bindings; spawns `lyse-vmm` via `lyse-trust-spawner`.
//! - `INV-1A-3`: Signing key and host secret live under `trust/` (`0700`, files `0400`).
//! - `INV-DB-1..4`: Hash-chained `claims.db` + signed `CHECKPOINT` rollback protection + immutable
//!   rollback-journal snapshot publication (`trust-pub/claims.db`, `0444`).
//! - `INV-AUTH-1..3`, `INV-TIER-2..3`, `INV-CLM-1..2`, `INV-ID-1`, `INV-ID-4`, `INV-2B-1..4`,
//!   `INV-ATT-1..5`.

pub mod closure;
pub mod crypto;
pub mod engine;
pub mod event;
pub mod server;
pub mod spawner;
pub mod store;
pub mod transfer;

use std::path::PathBuf;

/// Default `$LYSE_STATE` directory (§4.1): `/var/db/lyse` on macOS, `/var/lib/lyse` on Linux.
pub fn default_state_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("LYSE_STATE")
        && !env_dir.is_empty()
    {
        return PathBuf::from(env_dir);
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

/// Default pinned host public key path (§3.2, §4.1).
pub fn default_trust_pub_path() -> PathBuf {
    if let Ok(env_pub) = std::env::var("LYSE_TRUST_PUB")
        && !env_pub.is_empty()
    {
        return PathBuf::from(env_pub);
    }
    PathBuf::from("/etc/lyse/trust.pub")
}

/// Format a proposed claim in canonical text inside `lyse_frame::frame(FrameKind::HumanProposal, ...)`
/// before human operator confirmation (INV-AUTH-3, INV-RED-6).
pub fn format_human_proposal(proposal: &store::StoredProposal) -> String {
    let raw = format!(
        "proposal_id={}\nclaim_id={}\nrev={}\nbinary_sha256={}\nslice_id={}\nslice_sha256={}\nentry_va=0x{:x}\nkind={}\ntier={}\nclaim_hash={}\nvalue={}",
        proposal.proposal_id,
        proposal.claim.id,
        proposal.claim.rev,
        proposal.claim.fn_id.binary_sha256,
        proposal.claim.fn_id.slice_id,
        proposal.claim.slice_sha256,
        proposal.claim.fn_id.entry_va,
        proposal.claim.kind,
        proposal.claim.tier,
        proposal.claim.claim_hash,
        event::claim_value_display(&proposal.claim.value),
    );
    let framed = lyse_frame::frame(
        lyse_frame::FrameKind::HumanProposal,
        raw.as_bytes(),
        lyse_frame::HARD_MAX_BYTES,
    )
    .expect("HARD_MAX_BYTES is valid");
    framed.rendered
}
