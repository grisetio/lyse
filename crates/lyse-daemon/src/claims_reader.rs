#![forbid(unsafe_code)]

//! Read-only immutable snapshot reader for `<state>/trust-pub/claims.db` (`INV-DB-2`, `INV-GEN-3`).
//!
//! Builds a [`lyse_render::ClaimsOverlay`] from the published claims snapshot without ever
//! taking a lock on or writing to `claims.db`.

use std::collections::BTreeMap;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use lyse_proto::attest::IsolationTier;
use lyse_proto::claim::{
    ClaimCandidate, ClaimKind, ClaimTier, ClaimValue, NoteClaimValue, NoteTag,
    parse_and_validate_const,
};
use lyse_proto::id::SliceSha256;
use lyse_render::{ClaimSubject, ClaimsOverlay, DataModel};
use rusqlite::{Connection, OptionalExtension, params};

use crate::util::open_immutable_ro;

/// Read `meta.claims_seq` from `<state>/trust-pub/claims.db` (returns `0` if absent).
pub fn read_claims_seq(claims_db_path: &Path) -> Result<u64, rusqlite::Error> {
    if !claims_db_path.is_file() {
        return Ok(0);
    }
    let conn = open_immutable_ro(claims_db_path)?;
    read_claims_seq_on_conn(&conn)
}

fn read_claims_seq_on_conn(conn: &Connection) -> Result<u64, rusqlite::Error> {
    let val: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = 'claims_seq'", [], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(val.and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0))
}

/// Wait until `<state>/trust-pub/claims.db` publishes a snapshot with `claims_seq >= target_seq`
/// (`INV-GEN-3`). Returns the observed `claims_seq`, or the latest observed value on timeout.
pub fn wait_for_claims_seq(
    claims_db_path: &Path,
    target_seq: u64,
    timeout: Duration,
) -> Result<u64, rusqlite::Error> {
    let deadline = Instant::now() + timeout;
    let mut last_seq = 0u64;
    loop {
        if let Ok(seq) = read_claims_seq(claims_db_path) {
            last_seq = seq;
            if seq >= target_seq {
                return Ok(seq);
            }
        }
        if Instant::now() >= deadline {
            return Ok(last_seq);
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// Look up the `(slice_sha256, entry_va, kind)` of one claim ID in `claims.db` (for retractions/checks).
pub fn lookup_claim_target(
    claims_db_path: &Path,
    claim_id: u64,
) -> Result<Option<(SliceSha256, u64, ClaimKind)>, rusqlite::Error> {
    if !claims_db_path.is_file() {
        return Ok(None);
    }
    let conn = open_immutable_ro(claims_db_path)?;
    let row: Option<(String, i64, String)> = conn
        .query_row(
            "SELECT slice_sha256, entry_va, kind FROM claim WHERE id = ?1",
            params![claim_id as i64],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    match row {
        None => Ok(None),
        Some((slice_s, va, kind_s)) => {
            let Ok(slice) = slice_s.parse::<SliceSha256>() else {
                return Ok(None);
            };
            let Ok(kind) = kind_s.parse::<ClaimKind>() else {
                return Ok(None);
            };
            Ok(Some((slice, va as u64, kind)))
        }
    }
}

/// Load the current `claims_seq` and winning [`ClaimsOverlay`] for `slice_sha256` from the
/// immutable published snapshot `<state>/trust-pub/claims.db`.
pub fn load_claims_overlay(
    claims_db_path: &Path,
    slice_sha256: &SliceSha256,
    data_model: DataModel,
) -> Result<(u64, ClaimsOverlay), rusqlite::Error> {
    let mut overlay = ClaimsOverlay::new(data_model);
    if !claims_db_path.is_file() {
        return Ok((0, overlay));
    }

    let conn = open_immutable_ro(claims_db_path)?;
    let claims_seq = read_claims_seq_on_conn(&conn)?;
    let slice_hex = slice_sha256.to_string();

    let mut stmt = conn.prepare(
        "SELECT entry_va, kind, value, tier, rev, retracted, contradicted, isolation_tier
         FROM claim
         WHERE slice_sha256 = ?1
         ORDER BY entry_va ASC, kind ASC, rev ASC",
    )?;

    let mut groups: BTreeMap<(u64, ClaimKind), Vec<(ClaimCandidate, ClaimValue)>> = BTreeMap::new();

    let mut rows = stmt.query(params![&slice_hex])?;
    while let Some(row) = rows.next()? {
        let entry_va = row.get::<_, i64>(0)? as u64;
        let kind_s: String = row.get(1)?;
        let value_s: String = row.get(2)?;
        let tier_s: String = row.get(3)?;
        let rev = row.get::<_, i64>(4)? as u64;
        let retracted = row.get::<_, i64>(5)? != 0;
        let contradicted = row.get::<_, i64>(6)? != 0;
        let iso_opt: Option<String> = row.get(7)?;

        let Ok(kind) = kind_s.parse::<ClaimKind>() else {
            continue;
        };
        let Some(tier) = parse_claim_tier(&tier_s) else {
            continue;
        };
        let Some(value) = parse_claim_value(kind, &value_s) else {
            continue;
        };
        let isolation_tier = iso_opt.and_then(|s| s.parse::<IsolationTier>().ok());

        let cand = ClaimCandidate {
            rev,
            tier,
            isolation_tier,
            contradicted,
            retracted,
            stale_verified: false,
        };
        groups
            .entry((entry_va, kind))
            .or_default()
            .push((cand, value));
    }

    for ((va, kind), candidates) in groups {
        let subject = match kind {
            ClaimKind::Type => ClaimSubject::Type(va as u32),
            _ => ClaimSubject::Function(va),
        };
        let _ = overlay.apply_candidates(subject, &candidates);
    }

    Ok((claims_seq, overlay))
}

fn parse_claim_tier(s: &str) -> Option<ClaimTier> {
    match s.to_ascii_lowercase().as_str() {
        "guess" => Some(ClaimTier::Guess),
        "evidenced" => Some(ClaimTier::Evidenced),
        "verified" => Some(ClaimTier::Verified),
        "human" => Some(ClaimTier::Human),
        _ => None,
    }
}

fn parse_note_tag(s: &str) -> Option<NoteTag> {
    match s.to_ascii_lowercase().as_str() {
        "behavior" => Some(NoteTag::Behavior),
        "algorithm" => Some(NoteTag::Algorithm),
        "crypto" => Some(NoteTag::Crypto),
        "protocol" => Some(NoteTag::Protocol),
        "error_path" => Some(NoteTag::ErrorPath),
        "side_effect" => Some(NoteTag::SideEffect),
        "anti_analysis" => Some(NoteTag::AntiAnalysis),
        "todo" => Some(NoteTag::Todo),
        "hypothesis" => Some(NoteTag::Hypothesis),
        "calling_conv" => Some(NoteTag::CallingConv),
        "data_layout" => Some(NoteTag::DataLayout),
        "cross_ref" => Some(NoteTag::CrossRef),
        _ => None,
    }
}

fn parse_claim_value(kind: ClaimKind, raw: &str) -> Option<ClaimValue> {
    let val = match kind {
        ClaimKind::Name => ClaimValue::Name(raw.to_string()),
        ClaimKind::Sig => ClaimValue::Sig(raw.to_string()),
        ClaimKind::Type => ClaimValue::Type(raw.to_string()),
        ClaimKind::Const => ClaimValue::Const(parse_and_validate_const(raw).ok()?),
        ClaimKind::Note => {
            if let Some((tag_s, text)) = raw.split_once(':')
                && let Some(tag) = parse_note_tag(tag_s)
            {
                ClaimValue::Note(NoteClaimValue {
                    tag,
                    text: text.to_string(),
                })
            } else {
                ClaimValue::Note(NoteClaimValue {
                    tag: NoteTag::Behavior,
                    text: raw.to_string(),
                })
            }
        }
        ClaimKind::Impl => {
            // `impl` claims are never rendered into `fn/` or `idx/` (`INV-CLM-1`),
            // so `ClaimsOverlay` does not display them.
            return None;
        }
    };
    val.validate().ok()?;
    Some(val)
}
