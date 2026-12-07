#![forbid(unsafe_code)]

//! Wave 2 `fn_content_hash` claim transfer (`ARCHITECTURE.md` §4.3, §9.4).
//!
//! Enforces all three fixed transfer constraints unconditionally inside Zone 1A (`lyse-trustd`):
//! 1. **Uniqueness on both sides:** applies ONLY when a valid, non-zero `LyseFnHashV1` hash
//!    appears in exactly 1 function in the source slice AND exactly 1 function in the
//!    destination slice. Duplicate, missing, or invalid hashes are refused/skipped and never
//!    transferred.
//! 2. **Zero attestation copying:** `attestation` and `"check"` rows are never duplicated;
//!    transferred claims carry no attestation (`attested_fn_hash = None`).
//! 3. **Tier cap at `Evidenced` (§4.3 + §4.4):** a transferred claim never exceeds
//!    `ClaimTier::Evidenced` (`ClaimKind::Note` is capped at `Guess` per §4.4;
//!    `ClaimKind::Const` is skipped because `fn_content_hash` v1 normalizes relocated
//!    bytes per INV-ID-2(c)). `Verified` and `Human` claims are downgraded; `Guess`
//!    stays `Guess`; `Evidenced` stays `Evidenced`; contradicted (`Refuted`) and
//!    retracted claims are skipped.

use std::collections::{BTreeMap, HashMap, HashSet};

use lyse_proto::claim::{
    ClaimCandidate, ClaimKind, ClaimTier, select_winning_claim,
};
use lyse_proto::id::{FnContentHash, FnHashAlg, FnId, Sha256};
use lyse_proto::wire::{
    ErrorCode, TransferClaimsRequest, TransferClaimsResponse, TransferFnEntry, TypedError,
};

use crate::event::encode_claim_value;
use crate::store::{PlannedTransferClaim, StoredClaim, TrustStore};

/// Typed reason why a source function entry was not eligible for transfer (§4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransferSkipReason {
    /// Hash algorithm is not `LyseFnHashV1` or digest is all-zero.
    InvalidHash,
    /// `fn_content_hash` appears more than once in the source slice.
    AmbiguousInSource,
    /// `fn_content_hash` appears more than once in the destination slice.
    AmbiguousInDestination,
    /// `fn_content_hash` does not appear in the destination slice.
    UnmatchedInDestination,
}

/// One uniquely matched `(src_fn_id -> dst_fn_id)` pair carrying its validated `LyseFnHashV1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UniqueFnMatch {
    pub src_fn_id: FnId,
    pub dst_fn_id: FnId,
    pub fn_content_hash: FnContentHash,
}

/// Result of computing the uniqueness-enforced function map between source and destination slices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferMatchPlan {
    pub matches: Vec<UniqueFnMatch>,
    pub skipped_ambiguous: u32,
    pub skipped_unmatched: u32,
    pub skipped_invalid_hash: u32,
    pub skipped_reasons: Vec<(u64, TransferSkipReason)>,
}

/// Return `true` iff `h` is a valid non-zero `LyseFnHashV1` transfer key (§4.3).
pub const fn is_valid_transfer_hash(h: &FnContentHash) -> bool {
    matches!(h.alg, FnHashAlg::LyseFnHashV1) && !is_zero_sha256(&h.hash)
}

const fn is_zero_sha256(h: &Sha256) -> bool {
    let mut i = 0;
    while i < 32 {
        if h.0[i] != 0 {
            return false;
        }
        i += 1;
    }
    true
}

/// §4.3 constraint 3 + §4.4 tier-by-kind table: cap any transferred claim's tier.
///
/// - `ClaimKind::Note` is only allowed at `Guess` or `Human` (§4.4), so a
///   transferred note is always capped at `Guess`.
/// - Other transferable kinds (`Name`, `Sig`, `Type`, `Impl`) are capped at `Evidenced`:
///   - `Verified` -> `Evidenced`
///   - `Human` -> `Evidenced`
///   - `Evidenced` -> `Evidenced`
///   - `Guess` -> `Guess`
pub const fn cap_transferred_tier(kind: ClaimKind, tier: ClaimTier) -> ClaimTier {
    if matches!(kind, ClaimKind::Note) {
        return ClaimTier::Guess;
    }
    match tier {
        ClaimTier::Guess => ClaimTier::Guess,
        ClaimTier::Evidenced | ClaimTier::Verified | ClaimTier::Human => ClaimTier::Evidenced,
    }
}

/// Compute the deterministic set of uniquely matched `(src, dst)` function pairs (§4.3 constraint 1).
pub fn match_unique_functions(
    src_fns: &[TransferFnEntry],
    dst_fns: &[TransferFnEntry],
) -> Result<TransferMatchPlan, TypedError> {
    // Reject duplicate `entry_va` within either slice table.
    let mut src_vas = HashSet::with_capacity(src_fns.len());
    for entry in src_fns {
        if !src_vas.insert(entry.fn_id.entry_va) {
            return Err(TypedError::new(ErrorCode::InvalidRequest, 31));
        }
    }
    let mut dst_vas = HashSet::with_capacity(dst_fns.len());
    for entry in dst_fns {
        if !dst_vas.insert(entry.fn_id.entry_va) {
            return Err(TypedError::new(ErrorCode::InvalidRequest, 32));
        }
    }

    // Count occurrences of valid non-zero `LyseFnHashV1` digests in source and destination.
    let mut src_counts: HashMap<Sha256, usize> = HashMap::with_capacity(src_fns.len());
    for entry in src_fns {
        if is_valid_transfer_hash(&entry.fn_content_hash) {
            *src_counts.entry(entry.fn_content_hash.hash).or_insert(0) += 1;
        }
    }

    let mut dst_counts: HashMap<Sha256, usize> = HashMap::with_capacity(dst_fns.len());
    let mut dst_by_hash: HashMap<Sha256, FnId> = HashMap::with_capacity(dst_fns.len());
    for entry in dst_fns {
        if is_valid_transfer_hash(&entry.fn_content_hash) {
            let count = dst_counts.entry(entry.fn_content_hash.hash).or_insert(0);
            *count += 1;
            if *count == 1 {
                dst_by_hash.insert(entry.fn_content_hash.hash, entry.fn_id);
            } else {
                // Ambiguous in destination: remove so it can never be matched.
                dst_by_hash.remove(&entry.fn_content_hash.hash);
            }
        }
    }

    let mut matches = Vec::new();
    let mut skipped_ambiguous = 0u32;
    let mut skipped_unmatched = 0u32;
    let mut skipped_invalid_hash = 0u32;
    let mut skipped_reasons = Vec::new();

    for entry in src_fns {
        if !is_valid_transfer_hash(&entry.fn_content_hash) {
            skipped_invalid_hash = skipped_invalid_hash.saturating_add(1);
            skipped_reasons.push((entry.fn_id.entry_va, TransferSkipReason::InvalidHash));
            continue;
        }
        let digest = entry.fn_content_hash.hash;
        let sc = src_counts.get(&digest).copied().unwrap_or(0);
        if sc != 1 {
            skipped_ambiguous = skipped_ambiguous.saturating_add(1);
            skipped_reasons.push((entry.fn_id.entry_va, TransferSkipReason::AmbiguousInSource));
            continue;
        }
        match dst_counts.get(&digest).copied().unwrap_or(0) {
            0 => {
                skipped_unmatched = skipped_unmatched.saturating_add(1);
                skipped_reasons.push((
                    entry.fn_id.entry_va,
                    TransferSkipReason::UnmatchedInDestination,
                ));
            }
            1 => {
                if let Some(&dst_fn_id) = dst_by_hash.get(&digest) {
                    matches.push(UniqueFnMatch {
                        src_fn_id: entry.fn_id,
                        dst_fn_id,
                        fn_content_hash: entry.fn_content_hash,
                    });
                }
            }
            _ => {
                skipped_ambiguous = skipped_ambiguous.saturating_add(1);
                skipped_reasons.push((
                    entry.fn_id.entry_va,
                    TransferSkipReason::AmbiguousInDestination,
                ));
            }
        }
    }

    // Deterministic ordering by source entry_va.
    matches.sort_by_key(|m| m.src_fn_id.entry_va);

    Ok(TransferMatchPlan {
        matches,
        skipped_ambiguous,
        skipped_unmatched,
        skipped_invalid_hash,
        skipped_reasons,
    })
}

/// Execute (or dry-run) a `fn_content_hash` claim transfer against `store` (§4.3).
///
/// Returns `(response, mutated)` where `mutated` is `true` iff at least one claim was
/// committed to `claims.db` (so the caller should publish a fresh snapshot).
pub fn execute_transfer(
    store: &mut TrustStore,
    req: &TransferClaimsRequest,
) -> Result<(TransferClaimsResponse, bool), TypedError> {
    if store.is_rollback_locked() {
        return Err(TypedError::new(ErrorCode::RollbackDetected, 0));
    }
    if req.validate().is_err() {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 0));
    }
    if req.src_slice_sha256 == req.dst_slice_sha256 {
        return Err(TypedError::new(ErrorCode::InvalidRequest, 30));
    }

    let plan = match_unique_functions(&req.src_fns, &req.dst_fns)?;

    let src_claims = store
        .list_claims_for_slice(&req.src_slice_sha256)
        .map_err(|e| e.to_typed_error())?;
    let dst_claims = store
        .list_claims_for_slice(&req.dst_slice_sha256)
        .map_err(|e| e.to_typed_error())?;

    // Index source claims by `(entry_va, kind)`.
    let mut src_by_subject: BTreeMap<(u64, ClaimKind), Vec<&StoredClaim>> = BTreeMap::new();
    for c in &src_claims {
        src_by_subject
            .entry((c.fn_id.entry_va, c.kind))
            .or_default()
            .push(c);
    }

    // Index active destination canonical claim values by `(entry_va, kind)` to avoid duplicates.
    let mut dst_existing: HashMap<(u64, ClaimKind), HashSet<Vec<u8>>> = HashMap::new();
    for c in &dst_claims {
        if !c.retracted {
            dst_existing
                .entry((c.fn_id.entry_va, c.kind))
                .or_default()
                .insert(encode_claim_value(&c.value));
        }
    }

    let mut planned: Vec<PlannedTransferClaim> = Vec::new();
    let mut downgraded_from_verified = 0u32;
    let mut downgraded_from_human = 0u32;
    let mut skipped_existing = 0u32;
    let mut skipped_refuted = 0u32;

    for m in &plan.matches {
        // `ClaimKind::Const` is intentionally excluded: `const` asserts exact bytes,
        // whereas `fn_content_hash` v1 normalizes PC-relative displacements, branch/call
        // targets, and relocated fields (INV-ID-2(c)), so raw destination bytes can differ
        // even for a unique hash match. Re-run `check --mode bytes` on the destination.
        for kind in [
            ClaimKind::Name,
            ClaimKind::Sig,
            ClaimKind::Type,
            ClaimKind::Impl,
            ClaimKind::Note,
        ] {
            let Some(group) = src_by_subject.get(&(m.src_fn_id.entry_va, kind)) else {
                continue;
            };

            let mut positive: Vec<&StoredClaim> = Vec::new();
            for &c in group {
                if c.retracted {
                    continue;
                }
                if c.contradicted {
                    // Refuted / contradicted claims are NEVER transferred as positive evidence.
                    skipped_refuted = skipped_refuted.saturating_add(1);
                    continue;
                }
                positive.push(c);
            }

            if positive.is_empty() {
                continue;
            }

            // Pick the winning active positive revision for this `(src_va, kind)` subject
            // (e.g., `Human` beats its unconfirmed `Guess` proposal row, `Verified` beats
            // superseded `Guess`, latest `rev` beats older revisions).
            let candidates: Vec<ClaimCandidate> = positive
                .iter()
                .map(|c| ClaimCandidate {
                    rev: c.rev,
                    tier: c.tier,
                    isolation_tier: None,
                    contradicted: false,
                    retracted: false,
                    stale_verified: false,
                })
                .collect();
            let Some(winner_idx) = select_winning_claim(&candidates).winner else {
                continue;
            };
            let winner = positive[winner_idx];

            let dst_value = winner.value.clone();

            if dst_value.validate().is_err() {
                continue;
            }

            let dst_val_blob = encode_claim_value(&dst_value);
            if let Some(existing_vals) = dst_existing.get(&(m.dst_fn_id.entry_va, kind))
                && existing_vals.contains(&dst_val_blob)
            {
                skipped_existing = skipped_existing.saturating_add(1);
                continue;
            }

            let effective_tier = cap_transferred_tier(kind, winner.tier);
            match winner.tier {
                ClaimTier::Verified => {
                    downgraded_from_verified = downgraded_from_verified.saturating_add(1);
                }
                ClaimTier::Human => {
                    downgraded_from_human = downgraded_from_human.saturating_add(1);
                }
                ClaimTier::Guess | ClaimTier::Evidenced => {}
            }

            dst_existing
                .entry((m.dst_fn_id.entry_va, kind))
                .or_default()
                .insert(dst_val_blob);

            planned.push(PlannedTransferClaim {
                src_claim_id: winner.id,
                src_slice_sha256: req.src_slice_sha256,
                src_entry_va: m.src_fn_id.entry_va,
                dst_fn_id: m.dst_fn_id,
                dst_slice_sha256: req.dst_slice_sha256,
                fn_content_hash: m.fn_content_hash,
                value: dst_value,
                src_tier: winner.tier,
                effective_tier,
            });
        }
    }

    let transferred_claims = planned.len() as u32;
    let mutated = if !req.dry_run && !planned.is_empty() {
        store
            .apply_claim_transfers(&planned)
            .map_err(|e| e.to_typed_error())?;
        true
    } else {
        false
    };

    let resp = TransferClaimsResponse {
        src_slice_sha256: req.src_slice_sha256,
        dst_slice_sha256: req.dst_slice_sha256,
        claims_seq: store.head_seq(),
        dry_run: req.dry_run,
        matched_fns: plan.matches.len() as u32,
        transferred_claims,
        downgraded_from_verified,
        downgraded_from_human,
        skipped_ambiguous: plan.skipped_ambiguous,
        skipped_unmatched: plan.skipped_unmatched,
        skipped_existing,
        skipped_refuted,
        skipped_invalid_hash: plan.skipped_invalid_hash,
    };

    Ok((resp, mutated))
}
