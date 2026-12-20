pub mod closure;
pub mod crypto;
pub mod engine;
pub mod event;
pub mod server;
pub mod spawner;
pub mod store;
pub mod transfer;

use std::path::PathBuf;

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

pub fn default_trust_pub_path() -> PathBuf {
    if let Ok(env_pub) = std::env::var("LYSE_TRUST_PUB")
        && !env_pub.is_empty()
    {
        return PathBuf::from(env_pub);
    }
    PathBuf::from("/etc/lyse/trust.pub")
}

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
