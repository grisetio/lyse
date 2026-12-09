#![forbid(unsafe_code)]

//! Hash-chained `claims.db` store, `CHECKPOINT` rollback protection (INV-DB-4),
//! derived claim/check/attestation tables matching `tests/perf/queries.sql`,
//! and immutable rollback-journal snapshot publication (INV-DB-1, INV-DB-2).

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ed25519_dalek::VerifyingKey;
use lyse_proto::attest::{AttestationPayload, CheckMode, FailFeedback, IsolationTier, Verdict};
use lyse_proto::claim::{ClaimKind, ClaimTier, ClaimValue};
use lyse_proto::hash::{Sha256Hasher, hex_decode_lower_fixed, hex_encode};
use lyse_proto::id::{BinarySha256, FnContentHash, FnHashAlg, FnId, Sha256, SliceId, SliceSha256};
use lyse_proto::wire::{ErrorCode, MechCheckResult, TypedError};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::crypto::{
    CheckpointRecord, CryptoError, HostSecrets, ensure_dir_group_mode, ensure_dir_mode,
    sync_dir_data, sync_file_data,
};
use crate::event::{
    TrustEvent, claim_value_table_display, compute_event_hash, decode_claim_value,
    encode_claim_value,
};

static SNAPSHOT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Default rate-limit interval for `claims.db` snapshot publication (§4.2: 50 ms).
pub const DEFAULT_PUBLISH_INTERVAL: Duration = Duration::from_millis(50);

/// SQLite DDL for `claims.db`.
///
/// Columns and indexes on `claim` and `"check"` match `tests/perf/queries.sql`
/// and `docs/ARCHITECTURE.md` §4.2–§4.4.
const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS event (
    seq INTEGER PRIMARY KEY,
    prev_hash BLOB NOT NULL,
    event_hash BLOB NOT NULL,
    payload BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS claim (
    id INTEGER PRIMARY KEY,
    slice_sha256 TEXT NOT NULL,
    binary_sha256 TEXT NOT NULL,
    slice_id TEXT NOT NULL,
    entry_va INTEGER NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    tier TEXT NOT NULL,
    rev INTEGER NOT NULL,
    retracted INTEGER NOT NULL DEFAULT 0,
    contradicted INTEGER NOT NULL DEFAULT 0,
    value_blob BLOB NOT NULL,
    claim_hash TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    base_rev INTEGER NOT NULL,
    origin TEXT NOT NULL,
    isolation_tier TEXT,
    claimed_fn_hash_alg INTEGER,
    claimed_fn_hash TEXT,
    attested_fn_hash_alg INTEGER,
    attested_fn_hash TEXT,
    assumptions_count INTEGER NOT NULL DEFAULT 0,
    created_seq INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_claim_slice_va_kind
    ON claim(slice_sha256, entry_va, kind);

CREATE INDEX IF NOT EXISTS idx_claim_slice_kind_va
    ON claim(slice_sha256, kind, entry_va);

CREATE TABLE IF NOT EXISTS claim_impl (
    claim_id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    value_blob BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS "check" (
    id INTEGER PRIMARY KEY,
    claim_id INTEGER NOT NULL,
    mode TEXT NOT NULL,
    verdict TEXT NOT NULL,
    att_id INTEGER UNIQUE,
    reason TEXT,
    nonce BLOB UNIQUE,
    checked_items INTEGER,
    payload BLOB,
    signature BLOB,
    key_id BLOB,
    isolation_tier TEXT,
    fn_hash_alg TEXT,
    fn_content_hash TEXT,
    coverage_hit INTEGER,
    coverage_total INTEGER,
    assumptions_count INTEGER,
    fail_input_hex TEXT,
    fail_observable TEXT,
    fail_pc INTEGER,
    created_seq INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_check_claim_id
    ON "check"(claim_id);

CREATE INDEX IF NOT EXISTS idx_check_att_id
    ON "check"(att_id);

CREATE TABLE IF NOT EXISTS attestation (
    att_id INTEGER PRIMARY KEY,
    nonce BLOB NOT NULL UNIQUE,
    claim_id INTEGER NOT NULL,
    mode TEXT NOT NULL,
    verdict TEXT NOT NULL,
    inconclusive_reason TEXT,
    isolation_tier TEXT NOT NULL,
    fn_hash_alg INTEGER NOT NULL,
    fn_content_hash TEXT NOT NULL,
    coverage_hit INTEGER NOT NULL,
    coverage_total INTEGER NOT NULL,
    assumptions_count INTEGER NOT NULL,
    payload BLOB NOT NULL,
    signature BLOB NOT NULL,
    key_id BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS slice_map (
    binary_sha256 TEXT NOT NULL,
    slice_id TEXT NOT NULL,
    slice_sha256 TEXT NOT NULL,
    authoritative INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (binary_sha256, slice_id)
);

CREATE TABLE IF NOT EXISTS human_keys (
    key_id BLOB PRIMARY KEY,
    pubkey BLOB NOT NULL UNIQUE,
    label TEXT NOT NULL,
    enrolled_seq INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS proposals (
    proposal_id INTEGER PRIMARY KEY,
    claim_id INTEGER NOT NULL UNIQUE,
    created_seq INTEGER NOT NULL,
    confirmed INTEGER NOT NULL DEFAULT 0,
    confirmed_claim_id INTEGER,
    confirmed_seq INTEGER
);

CREATE TABLE IF NOT EXISTS check_nonces (
    nonce BLOB PRIMARY KEY,
    claim_id INTEGER NOT NULL,
    slice_sha256 TEXT NOT NULL,
    mode TEXT NOT NULL,
    requested_seq INTEGER NOT NULL,
    requested_at_ms INTEGER NOT NULL,
    completed INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_check_nonces_rate
    ON check_nonces(slice_sha256, requested_at_ms);
"#;

/// Errors returned by [`TrustStore`].
#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    Sqlite(rusqlite::Error),
    Crypto(CryptoError),
    RollbackDetected,
    ChainCorrupted(u64),
    SliceMappingConflict,
    NotFound,
    Conflict,
    NonceInvalid,
    NonceReused,
    ValidationFailed,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Sqlite(e) => write!(f, "SQLite error: {e}"),
            Self::Crypto(e) => write!(f, "crypto error: {e}"),
            Self::RollbackDetected => {
                f.write_str("E_ROLLBACK: claims.db is behind or diverged from CHECKPOINT")
            }
            Self::ChainCorrupted(seq) => {
                write!(f, "E_INTEGRITY_FAILURE: hash chain broken at seq {seq}")
            }
            Self::SliceMappingConflict => {
                f.write_str("E_SLICE_MAPPING_CONFLICT: conflicting slice mapping")
            }
            Self::NotFound => f.write_str("E_NOT_FOUND"),
            Self::Conflict => f.write_str("E_CONFLICT"),
            Self::NonceInvalid => f.write_str("E_NONCE_INVALID"),
            Self::NonceReused => f.write_str("E_NONCE_REUSED"),
            Self::ValidationFailed => f.write_str("E_VALIDATION_FAILED"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

impl From<CryptoError> for StoreError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl StoreError {
    /// Map store error to a closed numeric [`TypedError`] (INV-RED-5).
    pub fn to_typed_error(&self) -> TypedError {
        match self {
            Self::RollbackDetected => TypedError::new(ErrorCode::RollbackDetected, 0),
            Self::ChainCorrupted(seq) => TypedError::new(ErrorCode::IntegrityFailure, *seq),
            Self::SliceMappingConflict => TypedError::new(ErrorCode::SliceMappingConflict, 0),
            Self::NotFound => TypedError::new(ErrorCode::NotFound, 0),
            Self::Conflict => TypedError::new(ErrorCode::Conflict, 0),
            Self::NonceInvalid => TypedError::new(ErrorCode::NonceInvalid, 0),
            Self::NonceReused => TypedError::new(ErrorCode::NonceReused, 0),
            Self::ValidationFailed => TypedError::new(ErrorCode::ValidationFailed, 0),
            Self::Io(_) | Self::Sqlite(_) | Self::Crypto(_) => {
                TypedError::new(ErrorCode::Internal, 0)
            }
        }
    }
}

/// Summary of a full hash-chain and `CHECKPOINT` verification (INV-DB-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainVerification {
    pub db_head_seq: u64,
    pub db_head_hash: Sha256,
    pub checkpoint_seq: u64,
    pub checkpoint_head_hash: Sha256,
    pub recovered_ahead: bool,
}

/// Stored claim row retrieved from `claims.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredClaim {
    pub id: u64,
    pub fn_id: FnId,
    pub slice_sha256: SliceSha256,
    pub kind: ClaimKind,
    pub value: ClaimValue,
    pub tier: ClaimTier,
    pub rev: u64,
    pub retracted: bool,
    pub contradicted: bool,
    pub claim_hash: Sha256,
    pub origin_human: bool,
    pub created_seq: u64,
    pub claimed_fn_hash: Option<FnContentHash>,
    pub attested_fn_hash: Option<FnContentHash>,
}

/// Stored proposal record joined with its source claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredProposal {
    pub proposal_id: u64,
    pub claim: StoredClaim,
    pub created_seq: u64,
    pub confirmed: bool,
}

/// Stored attestation row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAttestation {
    pub att_id: u64,
    pub nonce: [u8; 32],
    pub claim_id: u64,
    pub mode: CheckMode,
    pub verdict: Verdict,
    pub isolation_tier: IsolationTier,
    pub payload_bytes: Vec<u8>,
    pub signature: [u8; 64],
    pub key_id: [u8; 16],
}

/// Result of inserting or deduplicating a claim submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimCommitOutcome {
    pub claim_id: u64,
    pub rev: u64,
    pub claims_seq: u64,
    pub effective_tier: ClaimTier,
    pub deduplicated: bool,
}

/// Result of confirming a human proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProposalConfirmOutcome {
    pub claim_id: u64,
    pub rev: u64,
    pub claims_seq: u64,
}

/// Result of finalizing a Zone 2B check attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestationCommitOutcome {
    pub attestation_id: u64,
    pub claims_seq: u64,
}

/// Parameters for committing a new claim submission.
pub struct NewClaimParams<'a> {
    pub fn_id: FnId,
    pub slice_sha256: SliceSha256,
    pub base_rev: u64,
    pub idempotency_key: Sha256,
    pub value: &'a ClaimValue,
    pub effective_tier: ClaimTier,
    pub contradicted: bool,
    pub mech_check: Option<MechCheckResult>,
    pub propose_human: bool,
    pub origin_human: bool,
    pub claimed_fn_hash: Option<FnContentHash>,
}

/// One validated claim transfer item ready for atomic commit (§4.3).
///
/// Enforces all three fixed transfer constraints in `TrustStore::apply_claim_transfers`:
/// - `fn_content_hash` MUST be non-zero `LyseFnHashV1`.
/// - Zero attestations or check rows are ever created (`attested_fn_hash = None`).
/// - `effective_tier` MUST NOT exceed `ClaimTier::Evidenced`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedTransferClaim {
    pub src_claim_id: u64,
    pub src_slice_sha256: SliceSha256,
    pub src_entry_va: u64,
    pub dst_fn_id: FnId,
    pub dst_slice_sha256: SliceSha256,
    pub fn_content_hash: FnContentHash,
    pub value: ClaimValue,
    pub src_tier: ClaimTier,
    pub effective_tier: ClaimTier,
}

/// Durable Zone 1A store managing `<state>/trust/claims.db`, `<state>/trust/CHECKPOINT`,
/// and immutable snapshot publication to `<state>/trust-pub/claims.db`.
pub struct TrustStore {
    conn: Connection,
    trust_dir: PathBuf,
    pub_dir: PathBuf,
    v2b_sock_dir: PathBuf,
    checkpoint_path: PathBuf,
    secrets: HostSecrets,
    head_seq: u64,
    head_hash: Sha256,
    rollback_locked: bool,
    publish_min_interval: Duration,
    last_published_at: Option<Instant>,
    published_seq: u64,
}

impl TrustStore {
    /// Open or initialize the private write store under `<state_dir>/trust/` and verify
    /// the hash chain + `CHECKPOINT` (INV-DB-4). Fails with [`StoreError::RollbackDetected`]
    /// if the database is behind or diverged from `CHECKPOINT`.
    pub fn open(
        state_dir: &Path,
        secrets: HostSecrets,
        publish_min_interval: Duration,
    ) -> Result<Self, StoreError> {
        Self::open_with_verify_gid(state_dir, secrets, publish_min_interval, None)
    }

    /// Open or initialize the store, also setting `verify_gid` group ownership + mode `0750`
    /// on `<state_dir>/trust-v2b/` (S15).
    pub fn open_with_verify_gid(
        state_dir: &Path,
        secrets: HostSecrets,
        publish_min_interval: Duration,
        verify_gid: Option<u32>,
    ) -> Result<Self, StoreError> {
        Self::open_internal(state_dir, secrets, publish_min_interval, false, verify_gid)
    }

    /// Like [`Self::open`], except if rollback is detected it keeps the store open in
    /// `rollback_locked` mode so callers (e.g. a daemon returning `E_ROLLBACK` to clients)
    /// deterministically refuse every write while still allowing read inspection.
    pub fn open_allow_locked(
        state_dir: &Path,
        secrets: HostSecrets,
        publish_min_interval: Duration,
    ) -> Result<Self, StoreError> {
        Self::open_internal(state_dir, secrets, publish_min_interval, true, None)
    }

    /// Like [`Self::open_allow_locked`], also setting `verify_gid` group ownership + mode `0750`
    /// on `<state_dir>/trust-v2b/` (S15).
    pub fn open_allow_locked_with_verify_gid(
        state_dir: &Path,
        secrets: HostSecrets,
        publish_min_interval: Duration,
        verify_gid: Option<u32>,
    ) -> Result<Self, StoreError> {
        Self::open_internal(state_dir, secrets, publish_min_interval, true, verify_gid)
    }

    fn open_internal(
        state_dir: &Path,
        secrets: HostSecrets,
        publish_min_interval: Duration,
        allow_locked: bool,
        verify_gid: Option<u32>,
    ) -> Result<Self, StoreError> {
        let trust_dir = state_dir.join("trust");
        let pub_dir = state_dir.join("trust-pub");
        let v2b_sock_dir = state_dir.join("trust-v2b");
        ensure_dir_mode(&trust_dir, 0o700)?;
        ensure_dir_mode(&pub_dir, 0o755)?;
        // Dedicated Zone 2B socket directory outside `trust/` (0700) so `lyse-verify`
        // can traverse/connect via group ownership (`lyse-trust:lyse-verify`, mode 0750)
        // while `lyse-users` and `lyse-daemon` remain denied (S1, S15).
        ensure_dir_group_mode(&v2b_sock_dir, verify_gid, 0o750)?;
        ensure_dir_mode(&trust_dir.join("samples"), 0o700)?;

        let db_path = trust_dir.join("claims.db");
        let checkpoint_path = trust_dir.join("CHECKPOINT");

        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        conn.execute_batch(SCHEMA_SQL)?;
        ensure_claim_schema_columns(&conn)?;

        let vk = secrets.verifying_key();
        let (head_seq, head_hash, rollback_locked) =
            match verify_chain_on_conn(&conn, &checkpoint_path, &vk) {
                Ok(ver) => {
                    // If CHECKPOINT was absent on a brand-new empty DB, or DB is ahead of CHECKPOINT
                    // (crash recovery after commit), write/advance CHECKPOINT now.
                    if !checkpoint_path.exists() || ver.recovered_ahead {
                        let cp = secrets.sign_checkpoint(ver.db_head_seq, &ver.db_head_hash);
                        cp.write_atomic(&checkpoint_path)?;
                    }
                    (ver.db_head_seq, ver.db_head_hash, false)
                }
                Err(StoreError::RollbackDetected) if allow_locked => {
                    let (seq, hash) = read_chain_head_unchecked(&conn)?;
                    (seq, hash, true)
                }
                Err(e) => return Err(e),
            };

        let mut store = Self {
            conn,
            trust_dir,
            pub_dir,
            v2b_sock_dir,
            checkpoint_path,
            secrets,
            head_seq,
            head_hash,
            rollback_locked,
            publish_min_interval,
            last_published_at: None,
            published_seq: 0,
        };

        // Ensure meta table reflects key_id & current seq on fresh DB (without locking if rolled back)
        if !store.rollback_locked {
            store.conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('key_id', ?1)",
                params![hex_encode(&store.secrets.key_id())],
            )?;
            store.conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('claims_seq', ?1)",
                params![store.head_seq.to_string()],
            )?;
            store.conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('head_hash', ?1)",
                params![store.head_hash.to_hex()],
            )?;
        }

        // Ensure an initial published snapshot exists when healthy.
        if !store.rollback_locked && !store.published_db_path().exists() {
            store.publish_snapshot_now()?;
        }

        Ok(store)
    }

    pub fn is_rollback_locked(&self) -> bool {
        self.rollback_locked
    }

    pub fn head_seq(&self) -> u64 {
        self.head_seq
    }

    pub fn head_hash(&self) -> Sha256 {
        self.head_hash
    }

    pub fn secrets(&self) -> &HostSecrets {
        &self.secrets
    }

    pub fn trust_dir(&self) -> &Path {
        &self.trust_dir
    }

    pub fn pub_dir(&self) -> &Path {
        &self.pub_dir
    }

    pub fn v2b_sock_dir(&self) -> &Path {
        &self.v2b_sock_dir
    }

    /// Ensure `dir` exists with group ownership `verify_gid` (when set) and mode `0750` (S15).
    pub fn configure_v2b_sock_dir(
        &mut self,
        dir: PathBuf,
        verify_gid: Option<u32>,
    ) -> Result<(), StoreError> {
        ensure_dir_group_mode(&dir, verify_gid, 0o750)?;
        self.v2b_sock_dir = dir;
        Ok(())
    }

    pub fn private_db_path(&self) -> PathBuf {
        self.trust_dir.join("claims.db")
    }

    pub fn published_db_path(&self) -> PathBuf {
        self.pub_dir.join("claims.db")
    }

    pub fn checkpoint_path(&self) -> &Path {
        &self.checkpoint_path
    }

    pub fn current_checkpoint(&self) -> CheckpointRecord {
        self.secrets.sign_checkpoint(self.head_seq, &self.head_hash)
    }

    fn ensure_writable(&self) -> Result<(), StoreError> {
        if self.rollback_locked {
            return Err(StoreError::RollbackDetected);
        }
        Ok(())
    }

    /// Commit a new claim (or return deduplicated result for an existing idempotency key, INV-ID-4).
    pub fn submit_claim(
        &mut self,
        params: NewClaimParams<'_>,
    ) -> Result<ClaimCommitOutcome, StoreError> {
        self.ensure_writable()?;
        params
            .value
            .validate()
            .map_err(|_| StoreError::ValidationFailed)?;

        let idemp_hex = params.idempotency_key.to_hex();
        let slice_hex = params.slice_sha256.as_sha256().to_hex();
        let bin_hex = params.fn_id.binary_sha256.as_sha256().to_hex();
        let slice_id_str = params.fn_id.slice_id.to_string();
        let entry_va_i64 = params.fn_id.entry_va as i64;
        let kind_str = params.value.kind().as_str();

        let tx = self.conn.unchecked_transaction()?;

        // INV-ID-4: Idempotency deduplication before mutating state.
        if let Some((claim_id, rev, tier_str, created_seq)) = tx
            .query_row(
                "SELECT id, rev, tier, created_seq FROM claim WHERE idempotency_key = ?1",
                params![&idemp_hex],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)? as u64,
                        row.get::<_, i64>(1)? as u64,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)? as u64,
                    ))
                },
            )
            .optional()?
        {
            let effective_tier = parse_tier(&tier_str).ok_or(StoreError::ValidationFailed)?;
            tx.commit()?;
            return Ok(ClaimCommitOutcome {
                claim_id,
                rev,
                claims_seq: created_seq,
                effective_tier,
                deduplicated: true,
            });
        }

        // INV-ID-1: Enforce functional mapping (binary_sha256, slice_id) -> slice_sha256.
        if let Some(existing_slice) = tx
            .query_row(
                "SELECT slice_sha256 FROM slice_map WHERE binary_sha256 = ?1 AND slice_id = ?2",
                params![&bin_hex, &slice_id_str],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            if existing_slice != slice_hex {
                return Err(StoreError::SliceMappingConflict);
            }
        } else {
            tx.execute(
                "INSERT INTO slice_map(binary_sha256, slice_id, slice_sha256, authoritative)
                 VALUES (?1, ?2, ?3, 0)",
                params![&bin_hex, &slice_id_str, &slice_hex],
            )?;
        }

        // Next revision for subject (slice_sha256, entry_va, kind) and next claim_id.
        let max_rev: i64 = tx.query_row(
            "SELECT COALESCE(MAX(rev), 0) FROM claim
             WHERE slice_sha256 = ?1 AND entry_va = ?2 AND kind = ?3",
            params![&slice_hex, entry_va_i64, kind_str],
            |row| row.get(0),
        )?;
        let rev = (max_rev as u64) + 1;

        let max_claim_id: i64 =
            tx.query_row("SELECT COALESCE(MAX(id), 0) FROM claim", [], |row| {
                row.get(0)
            })?;
        let claim_id = (max_claim_id as u64) + 1;

        let claim_hash = lyse_proto::claim::compute_claim_hash(
            &params.fn_id,
            &params.slice_sha256,
            rev,
            params.value,
        );

        let next_seq = self.head_seq + 1;
        let event = TrustEvent::ClaimSubmitted {
            claim_id,
            fn_id: params.fn_id,
            slice_sha256: params.slice_sha256,
            base_rev: params.base_rev,
            rev,
            idempotency_key: params.idempotency_key,
            value: params.value.clone(),
            effective_tier: params.effective_tier,
            contradicted: params.contradicted,
            mech_check: params.mech_check,
            propose_human: params.propose_human,
            claim_hash,
            origin_human: params.origin_human,
        };
        let new_hash = append_event_in_tx(&tx, next_seq, &self.head_hash, &event)?;

        let value_text = claim_value_table_display(claim_id, params.value);
        let full_value_blob = encode_claim_value(params.value);
        let claim_value_blob: &[u8] = match params.value {
            ClaimValue::Impl(_) => &[],
            _ => &full_value_blob,
        };
        let origin = if params.origin_human {
            "human"
        } else {
            "agent"
        };
        let claimed_alg = params.claimed_fn_hash.map(|h| h.alg as i64);
        let claimed_hash_hex = params.claimed_fn_hash.map(|h| h.hash.to_hex());

        tx.execute(
            "INSERT INTO claim(
                id, slice_sha256, binary_sha256, slice_id, entry_va, kind, value,
                tier, rev, retracted, contradicted, value_blob, claim_hash,
                idempotency_key, base_rev, origin, claimed_fn_hash_alg, claimed_fn_hash,
                created_seq
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                claim_id as i64,
                &slice_hex,
                &bin_hex,
                &slice_id_str,
                entry_va_i64,
                kind_str,
                &value_text,
                params.effective_tier.as_str(),
                rev as i64,
                i64::from(params.contradicted),
                claim_value_blob,
                claim_hash.to_hex(),
                &idemp_hex,
                params.base_rev as i64,
                origin,
                claimed_alg,
                claimed_hash_hex.as_deref(),
                next_seq as i64,
            ],
        )?;

        if let ClaimValue::Impl(imp) = params.value {
            tx.execute(
                "INSERT INTO claim_impl(claim_id, source, value_blob) VALUES (?1, ?2, ?3)",
                params![claim_id as i64, &imp.source, &full_value_blob],
            )?;
        }

        if let Some(mc) = params.mech_check {
            let verdict_str = if mc.passed { "pass" } else { "fail" };
            let reason = if mc.passed {
                None
            } else {
                Some(format!("mech_reason_{}", mc.reason_code))
            };
            tx.execute(
                "INSERT INTO \"check\"(claim_id, mode, verdict, att_id, reason, checked_items, created_seq)
                 VALUES (?1, 'mech', ?2, NULL, ?3, ?4, ?5)",
                params![
                    claim_id as i64,
                    verdict_str,
                    reason,
                    mc.checked_items as i64,
                    next_seq as i64,
                ],
            )?;
        }

        if params.propose_human {
            tx.execute(
                "INSERT INTO proposals(proposal_id, claim_id, created_seq, confirmed)
                 VALUES (?1, ?2, ?3, 0)",
                params![claim_id as i64, claim_id as i64, next_seq as i64],
            )?;
        }

        update_meta_in_tx(&tx, next_seq, &new_hash)?;
        tx.commit()?;

        self.advance_head_and_checkpoint(next_seq, new_hash)?;

        Ok(ClaimCommitOutcome {
            claim_id,
            rev,
            claims_seq: next_seq,
            effective_tier: params.effective_tier,
            deduplicated: false,
        })
    }

    /// Retract a claim (never touches attestations or check rows, INV-CLM-2).
    pub fn retract_claim(&mut self, claim_id: u64, by_human: bool) -> Result<u64, StoreError> {
        self.ensure_writable()?;
        let tx = self.conn.unchecked_transaction()?;

        let exists: Option<i64> = tx
            .query_row(
                "SELECT id FROM claim WHERE id = ?1",
                params![claim_id as i64],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(StoreError::NotFound);
        }

        let next_seq = self.head_seq + 1;
        let event = TrustEvent::ClaimRetracted { claim_id, by_human };
        let new_hash = append_event_in_tx(&tx, next_seq, &self.head_hash, &event)?;

        tx.execute(
            "UPDATE claim SET retracted = 1 WHERE id = ?1",
            params![claim_id as i64],
        )?;
        update_meta_in_tx(&tx, next_seq, &new_hash)?;
        tx.commit()?;

        self.advance_head_and_checkpoint(next_seq, new_hash)?;
        Ok(next_seq)
    }

    /// Enroll a human-held Ed25519 public key (INV-AUTH-3).
    pub fn enroll_human_key(
        &mut self,
        key_id: [u8; 16],
        public_key: [u8; 32],
        label: &str,
    ) -> Result<u64, StoreError> {
        self.ensure_writable()?;
        let tx = self.conn.unchecked_transaction()?;

        // Reject duplicate key_id or pubkey with a different mapping.
        if let Some(existing_pk) = tx
            .query_row(
                "SELECT pubkey FROM human_keys WHERE key_id = ?1",
                params![key_id.as_slice()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?
        {
            if existing_pk.as_slice() == public_key.as_slice() {
                tx.commit()?;
                return Ok(self.head_seq);
            }
            return Err(StoreError::Conflict);
        }

        let next_seq = self.head_seq + 1;
        let event = TrustEvent::HumanKeyEnrolled {
            key_id,
            public_key,
            label: label.to_string(),
        };
        let new_hash = append_event_in_tx(&tx, next_seq, &self.head_hash, &event)?;

        tx.execute(
            "INSERT INTO human_keys(key_id, pubkey, label, enrolled_seq)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                key_id.as_slice(),
                public_key.as_slice(),
                label,
                next_seq as i64
            ],
        )?;
        update_meta_in_tx(&tx, next_seq, &new_hash)?;
        tx.commit()?;

        self.advance_head_and_checkpoint(next_seq, new_hash)?;
        Ok(next_seq)
    }

    /// Confirm a proposed claim into a new `Human`-tier revision (INV-AUTH-3, INV-CLM-2).
    pub fn confirm_proposal(
        &mut self,
        proposal_id: u64,
        confirmed_by_key_id: Option<[u8; 16]>,
    ) -> Result<ProposalConfirmOutcome, StoreError> {
        self.ensure_writable()?;
        let proposal = self
            .get_proposal(proposal_id)?
            .ok_or(StoreError::NotFound)?;
        if proposal.confirmed {
            return Err(StoreError::Conflict);
        }

        let src = proposal.claim;
        let slice_hex = src.slice_sha256.as_sha256().to_hex();
        let bin_hex = src.fn_id.binary_sha256.as_sha256().to_hex();
        let slice_id_str = src.fn_id.slice_id.to_string();
        let entry_va_i64 = src.fn_id.entry_va as i64;
        let kind_str = src.kind.as_str();

        let tx = self.conn.unchecked_transaction()?;

        let max_rev: i64 = tx.query_row(
            "SELECT COALESCE(MAX(rev), 0) FROM claim
             WHERE slice_sha256 = ?1 AND entry_va = ?2 AND kind = ?3",
            params![&slice_hex, entry_va_i64, kind_str],
            |row| row.get(0),
        )?;
        let new_rev = (max_rev as u64) + 1;

        let max_claim_id: i64 =
            tx.query_row("SELECT COALESCE(MAX(id), 0) FROM claim", [], |row| {
                row.get(0)
            })?;
        let new_claim_id = (max_claim_id as u64) + 1;

        let new_claim_hash = lyse_proto::claim::compute_claim_hash(
            &src.fn_id,
            &src.slice_sha256,
            new_rev,
            &src.value,
        );
        let mut idemp_h = Sha256Hasher::new();
        idemp_h.update(b"lyse-human-confirm-idemp-v1");
        idemp_h.update(&proposal_id.to_le_bytes());
        idemp_h.update(&new_rev.to_le_bytes());
        let idemp_hex = Sha256(idemp_h.finalize()).to_hex();

        let next_seq = self.head_seq + 1;
        let event = TrustEvent::ProposalConfirmed {
            proposal_id,
            source_claim_id: src.id,
            new_claim_id,
            new_rev,
            claim_hash: new_claim_hash,
            confirmed_by_key_id,
        };
        let new_hash = append_event_in_tx(&tx, next_seq, &self.head_hash, &event)?;

        let value_text = claim_value_table_display(new_claim_id, &src.value);
        let full_value_blob = encode_claim_value(&src.value);
        let claim_value_blob: &[u8] = match &src.value {
            ClaimValue::Impl(_) => &[],
            _ => &full_value_blob,
        };

        tx.execute(
            "INSERT INTO claim(
                id, slice_sha256, binary_sha256, slice_id, entry_va, kind, value,
                tier, rev, retracted, contradicted, value_blob, claim_hash,
                idempotency_key, base_rev, origin, created_seq
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'human', ?8, 0, 0, ?9, ?10, ?11, ?12, 'human', ?13)",
            params![
                new_claim_id as i64,
                &slice_hex,
                &bin_hex,
                &slice_id_str,
                entry_va_i64,
                kind_str,
                &value_text,
                new_rev as i64,
                claim_value_blob,
                new_claim_hash.to_hex(),
                &idemp_hex,
                src.rev as i64,
                next_seq as i64,
            ],
        )?;

        if let ClaimValue::Impl(imp) = &src.value {
            tx.execute(
                "INSERT INTO claim_impl(claim_id, source, value_blob) VALUES (?1, ?2, ?3)",
                params![new_claim_id as i64, &imp.source, &full_value_blob],
            )?;
        }

        tx.execute(
            "UPDATE proposals
             SET confirmed = 1, confirmed_claim_id = ?2, confirmed_seq = ?3
             WHERE proposal_id = ?1",
            params![proposal_id as i64, new_claim_id as i64, next_seq as i64],
        )?;

        update_meta_in_tx(&tx, next_seq, &new_hash)?;
        tx.commit()?;

        self.advance_head_and_checkpoint(next_seq, new_hash)?;

        Ok(ProposalConfirmOutcome {
            claim_id: new_claim_id,
            rev: new_rev,
            claims_seq: next_seq,
        })
    }

    /// Count how many Zone 2B checks were requested for `slice_sha256` since `since_ms`.
    pub fn count_recent_checks(
        &self,
        slice_sha256: &SliceSha256,
        since_ms: u64,
    ) -> Result<u32, StoreError> {
        let slice_hex = slice_sha256.as_sha256().to_hex();
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM check_nonces
             WHERE slice_sha256 = ?1 AND requested_at_ms >= ?2",
            params![&slice_hex, since_ms as i64],
            |row| row.get(0),
        )?;
        Ok(count.max(0) as u32)
    }

    /// Append a `CheckRequested` event and reserve a fresh 256-bit nonce (INV-ATT-2).
    pub fn record_check_requested(
        &mut self,
        nonce: [u8; 32],
        claim_id: u64,
        slice_sha256: SliceSha256,
        mode: CheckMode,
        requested_at_ms: u64,
    ) -> Result<u64, StoreError> {
        self.ensure_writable()?;
        let slice_hex = slice_sha256.as_sha256().to_hex();
        let tx = self.conn.unchecked_transaction()?;

        // Unique check on nonce (INV-ATT-2)
        let dup: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM check_nonces WHERE nonce = ?1",
                params![nonce.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if dup.is_some() {
            return Err(StoreError::NonceReused);
        }

        let next_seq = self.head_seq + 1;
        let event = TrustEvent::CheckRequested {
            nonce,
            claim_id,
            slice_sha256,
            mode,
            requested_at_ms,
        };
        let new_hash = append_event_in_tx(&tx, next_seq, &self.head_hash, &event)?;

        tx.execute(
            "INSERT INTO check_nonces(nonce, claim_id, slice_sha256, mode, requested_seq, requested_at_ms, completed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
            params![
                nonce.as_slice(),
                claim_id as i64,
                &slice_hex,
                mode.as_str(),
                next_seq as i64,
                requested_at_ms as i64,
            ],
        )?;

        update_meta_in_tx(&tx, next_seq, &new_hash)?;
        tx.commit()?;

        self.advance_head_and_checkpoint(next_seq, new_hash)?;
        Ok(next_seq)
    }

    /// Record a signed Zone 2B attestation for a pending nonce (INV-ATT-1, INV-ATT-2, INV-ID-1, INV-CLM-2).
    #[allow(clippy::too_many_arguments)]
    pub fn record_check_completed(
        &mut self,
        claim_id: u64,
        mode: CheckMode,
        zone2b_slice_sha256: SliceSha256,
        payload: &AttestationPayload,
        payload_bytes: &[u8],
        signature: [u8; 64],
        fail_feedback: Option<&FailFeedback>,
        checked_items: Option<u32>,
    ) -> Result<AttestationCommitOutcome, StoreError> {
        self.ensure_writable()?;
        let slice_hex = zone2b_slice_sha256.as_sha256().to_hex();
        let bin_hex = payload.binary_sha256.as_sha256().to_hex();
        let slice_id_str = payload.slice_id.to_string();

        let tx = self.conn.unchecked_transaction()?;

        // Verify pending nonce exists and has NOT been consumed (INV-ATT-2).
        let nonce_row: Option<(i64, i64)> = tx
            .query_row(
                "SELECT claim_id, completed FROM check_nonces WHERE nonce = ?1",
                params![payload.nonce.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match nonce_row {
            None => return Err(StoreError::NonceInvalid),
            Some((_, completed)) if completed != 0 => return Err(StoreError::NonceReused),
            Some((cid, _)) if cid as u64 != claim_id => return Err(StoreError::NonceInvalid),
            Some(_) => {}
        }

        // INV-ID-1 (S4): Zone 2B slice mapping is authoritative (`authoritative = 1`).
        // A non-authoritative entry (`authoritative = 0`) MUST NEVER block a Zone 2B report:
        // if it disagrees, Zone 2B replaces it and upgrades it to `authoritative = 1`.
        // Only two conflicting `authoritative = 1` mappings return `SliceMappingConflict`.
        if let Some((existing_slice, existing_auth)) = tx
            .query_row(
                "SELECT slice_sha256, authoritative FROM slice_map
                 WHERE binary_sha256 = ?1 AND slice_id = ?2",
                params![&bin_hex, &slice_id_str],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?
        {
            if existing_slice != slice_hex {
                if existing_auth != 0 {
                    return Err(StoreError::SliceMappingConflict);
                }
                tx.execute(
                    "UPDATE slice_map SET slice_sha256 = ?3, authoritative = 1
                     WHERE binary_sha256 = ?1 AND slice_id = ?2",
                    params![&bin_hex, &slice_id_str, &slice_hex],
                )?;
            } else if existing_auth == 0 {
                tx.execute(
                    "UPDATE slice_map SET authoritative = 1
                     WHERE binary_sha256 = ?1 AND slice_id = ?2",
                    params![&bin_hex, &slice_id_str],
                )?;
            }
        } else {
            tx.execute(
                "INSERT INTO slice_map(binary_sha256, slice_id, slice_sha256, authoritative)
                 VALUES (?1, ?2, ?3, 1)",
                params![&bin_hex, &slice_id_str, &slice_hex],
            )?;
        }

        let max_att_id: i64 = tx.query_row(
            "SELECT COALESCE(MAX(att_id), 0) FROM \"check\"",
            [],
            |row| row.get(0),
        )?;
        let attestation_id = (max_att_id as u64) + 1;

        let next_seq = self.head_seq + 1;
        let event = TrustEvent::CheckCompleted {
            attestation_id,
            claim_id,
            mode,
            nonce: payload.nonce,
            slice_sha256: zone2b_slice_sha256,
            payload_bytes: payload_bytes.to_vec(),
            signature,
            fail_feedback: fail_feedback.cloned(),
        };
        let new_hash = append_event_in_tx(&tx, next_seq, &self.head_hash, &event)?;

        tx.execute(
            "UPDATE check_nonces SET completed = 1 WHERE nonce = ?1",
            params![payload.nonce.as_slice()],
        )?;

        let reason_str = payload
            .verdict
            .inconclusive_reason()
            .map(|r| r.as_str().to_string());

        tx.execute(
            "INSERT INTO attestation(
                att_id, nonce, claim_id, mode, verdict, inconclusive_reason,
                isolation_tier, fn_hash_alg, fn_content_hash, coverage_hit,
                coverage_total, assumptions_count, payload, signature, key_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                attestation_id as i64,
                payload.nonce.as_slice(),
                claim_id as i64,
                mode.as_str(),
                payload.verdict.as_str(),
                reason_str.as_deref(),
                payload.isolation_tier.as_str(),
                payload.fn_content_hash.alg as i64,
                payload.fn_content_hash.hash.to_hex(),
                payload.coverage.hit_blocks as i64,
                payload.coverage.total_blocks as i64,
                payload.assumptions.len() as i64,
                payload_bytes,
                signature.as_slice(),
                payload.key_id.as_slice(),
            ],
        )?;

        let (fail_obs, fail_pc, fail_hex) = match fail_feedback {
            Some(fb) => (
                Some(fb.observable.as_str().to_string()),
                Some(fb.target_pc as i64),
                Some(fb.diverging_input_hex()),
            ),
            None => (None, None, None),
        };

        tx.execute(
            "INSERT INTO \"check\"(
                claim_id, mode, verdict, att_id, reason, nonce, checked_items,
                payload, signature, key_id, isolation_tier,
                fn_hash_alg, fn_content_hash, coverage_hit, coverage_total,
                assumptions_count, fail_input_hex, fail_observable, fail_pc,
                created_seq
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
            params![
                claim_id as i64,
                mode.as_str(),
                payload.verdict.as_str(),
                attestation_id as i64,
                reason_str.as_deref(),
                payload.nonce.as_slice(),
                checked_items.map(i64::from),
                payload_bytes,
                signature.as_slice(),
                payload.key_id.as_slice(),
                payload.isolation_tier.as_str(),
                payload.fn_content_hash.alg.as_str(),
                payload.fn_content_hash.hash.to_hex(),
                payload.coverage.hit_blocks as i64,
                payload.coverage.total_blocks as i64,
                payload.assumptions.len() as i64,
                fail_hex.as_deref(),
                fail_obs.as_deref(),
                fail_pc,
                next_seq as i64,
            ],
        )?;

        // INV-ATT-1: Only `Pass` raises a claim to `Verified` (and never downgrades `Human`, INV-CLM-2).
        match payload.verdict {
            Verdict::Pass => {
                tx.execute(
                    "UPDATE claim
                     SET tier = CASE WHEN tier = 'human' THEN 'human' ELSE 'verified' END,
                         isolation_tier = ?2,
                         attested_fn_hash_alg = ?3,
                         attested_fn_hash = ?4,
                         assumptions_count = ?5
                     WHERE id = ?1",
                    params![
                        claim_id as i64,
                        payload.isolation_tier.as_str(),
                        payload.fn_content_hash.alg as i64,
                        payload.fn_content_hash.hash.to_hex(),
                        payload.assumptions.len() as i64,
                    ],
                )?;
            }
            Verdict::Fail => {
                tx.execute(
                    "UPDATE claim SET contradicted = 1 WHERE id = ?1",
                    params![claim_id as i64],
                )?;
            }
            Verdict::Inconclusive(_) | Verdict::Unsupported => {}
        }

        update_meta_in_tx(&tx, next_seq, &new_hash)?;
        tx.commit()?;

        self.advance_head_and_checkpoint(next_seq, new_hash)?;

        Ok(AttestationCommitOutcome {
            attestation_id,
            claims_seq: next_seq,
        })
    }

    /// Atomically commit a batch of `fn_content_hash`-transferred claims (§4.3).
    ///
    /// Enforces unconditionally at the store boundary:
    /// 1. `fn_content_hash` is non-zero `LyseFnHashV1`.
    /// 2. ZERO attestation or `"check"` rows are copied or inserted (`attested_fn_hash = NULL`).
    /// 3. `effective_tier` NEVER exceeds `ClaimTier::Evidenced`.
    /// 4. Every transferred claim appends a hash-chained `TrustEvent::ClaimTransferred` event
    ///    and advances `trust/CHECKPOINT` atomically.
    pub fn apply_claim_transfers(
        &mut self,
        transfers: &[PlannedTransferClaim],
    ) -> Result<Vec<u64>, StoreError> {
        self.ensure_writable()?;
        if transfers.is_empty() {
            return Ok(Vec::new());
        }

        // Defense-in-depth validation before opening the transaction.
        for item in transfers {
            if item.fn_content_hash.alg != FnHashAlg::LyseFnHashV1
                || item.fn_content_hash.hash == Sha256::ZERO
            {
                return Err(StoreError::ValidationFailed);
            }
            if !matches!(item.effective_tier, ClaimTier::Guess | ClaimTier::Evidenced) {
                return Err(StoreError::ValidationFailed);
            }
            item.value
                .validate()
                .map_err(|_| StoreError::ValidationFailed)?;
            if let ClaimValue::Const(ref c) = item.value
                && item.dst_fn_id.entry_va != c.va
            {
                return Err(StoreError::ValidationFailed);
            }
        }

        let tx = self.conn.unchecked_transaction()?;
        let mut cur_seq = self.head_seq;
        let mut cur_hash = self.head_hash;
        let mut new_ids = Vec::with_capacity(transfers.len());

        for item in transfers {
            let dst_slice_hex = item.dst_slice_sha256.as_sha256().to_hex();
            let dst_bin_hex = item.dst_fn_id.binary_sha256.as_sha256().to_hex();
            let dst_slice_id_str = item.dst_fn_id.slice_id.to_string();
            let dst_entry_va_i64 = item.dst_fn_id.entry_va as i64;
            let kind_str = item.value.kind().as_str();

            // INV-ID-1: Enforce functional mapping (binary_sha256, slice_id) -> slice_sha256.
            if let Some(existing_slice) = tx
                .query_row(
                    "SELECT slice_sha256 FROM slice_map WHERE binary_sha256 = ?1 AND slice_id = ?2",
                    params![&dst_bin_hex, &dst_slice_id_str],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
            {
                if existing_slice != dst_slice_hex {
                    return Err(StoreError::SliceMappingConflict);
                }
            } else {
                tx.execute(
                    "INSERT INTO slice_map(binary_sha256, slice_id, slice_sha256, authoritative)
                     VALUES (?1, ?2, ?3, 0)",
                    params![&dst_bin_hex, &dst_slice_id_str, &dst_slice_hex],
                )?;
            }

            let max_rev: i64 = tx.query_row(
                "SELECT COALESCE(MAX(rev), 0) FROM claim
                 WHERE slice_sha256 = ?1 AND entry_va = ?2 AND kind = ?3",
                params![&dst_slice_hex, dst_entry_va_i64, kind_str],
                |row| row.get(0),
            )?;
            let base_rev = max_rev as u64;
            let new_rev = base_rev + 1;

            let max_claim_id: i64 =
                tx.query_row("SELECT COALESCE(MAX(id), 0) FROM claim", [], |row| {
                    row.get(0)
                })?;
            let new_claim_id = (max_claim_id as u64) + 1;

            let claim_hash = lyse_proto::claim::compute_claim_hash(
                &item.dst_fn_id,
                &item.dst_slice_sha256,
                new_rev,
                &item.value,
            );

            let mut idemp_h = Sha256Hasher::new();
            idemp_h.update(b"lyse-claim-transfer-v1");
            idemp_h.update(&item.src_claim_id.to_le_bytes());
            idemp_h.update(item.src_slice_sha256.as_bytes());
            idemp_h.update(item.dst_slice_sha256.as_bytes());
            idemp_h.update(&item.dst_fn_id.entry_va.to_le_bytes());
            idemp_h.update(&[item.fn_content_hash.alg as u8]);
            idemp_h.update(item.fn_content_hash.hash.as_bytes());
            idemp_h.update(&new_rev.to_le_bytes());
            let idempotency_key = Sha256(idemp_h.finalize());
            let idemp_hex = idempotency_key.to_hex();

            cur_seq += 1;
            let event = TrustEvent::ClaimTransferred {
                new_claim_id,
                src_claim_id: item.src_claim_id,
                src_slice_sha256: item.src_slice_sha256,
                src_entry_va: item.src_entry_va,
                dst_fn_id: item.dst_fn_id,
                dst_slice_sha256: item.dst_slice_sha256,
                fn_content_hash: item.fn_content_hash,
                rev: new_rev,
                idempotency_key,
                value: item.value.clone(),
                src_tier: item.src_tier,
                effective_tier: item.effective_tier,
                claim_hash,
            };
            cur_hash = append_event_in_tx(&tx, cur_seq, &cur_hash, &event)?;

            let value_text = claim_value_table_display(new_claim_id, &item.value);
            let full_value_blob = encode_claim_value(&item.value);
            let claim_value_blob: &[u8] = match &item.value {
                ClaimValue::Impl(_) => &[],
                _ => &full_value_blob,
            };
            let claimed_hash_hex = item.fn_content_hash.hash.to_hex();

            // §4.3 constraint 2 & 3:
            // - `tier` is strictly `guess` or `evidenced` (verified above).
            // - `isolation_tier`, `attested_fn_hash_alg`, `attested_fn_hash` are NULL.
            // - `assumptions_count` is 0; ZERO rows inserted into `attestation` or `"check"`.
            tx.execute(
                "INSERT INTO claim(
                    id, slice_sha256, binary_sha256, slice_id, entry_va, kind, value,
                    tier, rev, retracted, contradicted, value_blob, claim_hash,
                    idempotency_key, base_rev, origin, isolation_tier,
                    claimed_fn_hash_alg, claimed_fn_hash,
                    attested_fn_hash_alg, attested_fn_hash, assumptions_count, created_seq
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                    ?8, ?9, 0, 0, ?10, ?11,
                    ?12, ?13, 'transfer', NULL,
                    ?14, ?15,
                    NULL, NULL, 0, ?16
                 )",
                params![
                    new_claim_id as i64,
                    &dst_slice_hex,
                    &dst_bin_hex,
                    &dst_slice_id_str,
                    dst_entry_va_i64,
                    kind_str,
                    &value_text,
                    item.effective_tier.as_str(),
                    new_rev as i64,
                    claim_value_blob,
                    claim_hash.to_hex(),
                    &idemp_hex,
                    base_rev as i64,
                    item.fn_content_hash.alg as i64,
                    &claimed_hash_hex,
                    cur_seq as i64,
                ],
            )?;

            if let ClaimValue::Impl(imp) = &item.value {
                tx.execute(
                    "INSERT INTO claim_impl(claim_id, source, value_blob) VALUES (?1, ?2, ?3)",
                    params![new_claim_id as i64, &imp.source, &full_value_blob],
                )?;
            }

            new_ids.push(new_claim_id);
        }

        update_meta_in_tx(&tx, cur_seq, &cur_hash)?;
        tx.commit()?;

        self.advance_head_and_checkpoint(cur_seq, cur_hash)?;
        Ok(new_ids)
    }

    /// List all stored claims belonging to `slice_sha256`, deterministically ordered.
    pub fn list_claims_for_slice(
        &self,
        slice_sha256: &SliceSha256,
    ) -> Result<Vec<StoredClaim>, StoreError> {
        let slice_hex = slice_sha256.as_sha256().to_hex();
        let mut stmt = self.conn.prepare(
            "SELECT id FROM claim WHERE slice_sha256 = ?1
             ORDER BY entry_va ASC, kind ASC, rev ASC, id ASC",
        )?;
        let ids: Vec<u64> = stmt
            .query_map(params![&slice_hex], |r| Ok(r.get::<_, i64>(0)? as u64))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(c) = query_claim(&self.conn, id)? {
                out.push(c);
            }
        }
        Ok(out)
    }

    /// Look up a claim by ID.
    pub fn get_claim(&self, claim_id: u64) -> Result<Option<StoredClaim>, StoreError> {
        query_claim(&self.conn, claim_id)
    }

    /// Look up the current `(slice_sha256, authoritative)` mapping for `(binary_sha256, slice_id)`.
    pub fn get_slice_mapping(
        &self,
        binary_sha256: &BinarySha256,
        slice_id: SliceId,
    ) -> Result<Option<(SliceSha256, bool)>, StoreError> {
        let bin_hex = binary_sha256.as_sha256().to_hex();
        let slice_id_str = slice_id.to_string();
        let row: Option<(String, i64)> = self
            .conn
            .query_row(
                "SELECT slice_sha256, authoritative FROM slice_map
                 WHERE binary_sha256 = ?1 AND slice_id = ?2",
                params![&bin_hex, &slice_id_str],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((s, auth)) => {
                let slice = s
                    .parse::<SliceSha256>()
                    .map_err(|_| StoreError::ChainCorrupted(0))?;
                Ok(Some((slice, auth != 0)))
            }
        }
    }

    /// Look up a proposal by ID.
    pub fn get_proposal(&self, proposal_id: u64) -> Result<Option<StoredProposal>, StoreError> {
        let row: Option<(i64, i64, i64)> = self
            .conn
            .query_row(
                "SELECT claim_id, created_seq, confirmed FROM proposals WHERE proposal_id = ?1",
                params![proposal_id as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((claim_id, created_seq, confirmed)) => {
                let claim =
                    query_claim(&self.conn, claim_id as u64)?.ok_or(StoreError::NotFound)?;
                Ok(Some(StoredProposal {
                    proposal_id,
                    claim,
                    created_seq: created_seq as u64,
                    confirmed: confirmed != 0,
                }))
            }
        }
    }

    /// Fetch all enrolled human public keys (`key_id`, `VerifyingKey`).
    pub fn list_human_keys(&self) -> Result<Vec<([u8; 16], VerifyingKey)>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT key_id, pubkey FROM human_keys ORDER BY enrolled_seq ASC")?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let kid_vec: Vec<u8> = row.get(0)?;
            let pk_vec: Vec<u8> = row.get(1)?;
            let kid: [u8; 16] = kid_vec
                .try_into()
                .map_err(|_| StoreError::ChainCorrupted(0))?;
            let pk_arr: [u8; 32] = pk_vec
                .try_into()
                .map_err(|_| StoreError::ChainCorrupted(0))?;
            let vk = VerifyingKey::from_bytes(&pk_arr)
                .map_err(|_| StoreError::Crypto(CryptoError::InvalidPublicKey))?;
            out.push((kid, vk));
        }
        Ok(out)
    }

    /// Fetch a stored attestation by ID from `"check"`.
    pub fn get_attestation(&self, att_id: u64) -> Result<Option<StoredAttestation>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT att_id, nonce, claim_id, mode, verdict, reason,
                        isolation_tier, payload, signature, key_id
                 FROM \"check\" WHERE att_id = ?1 AND payload IS NOT NULL",
                params![att_id as i64],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)? as u64,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Vec<u8>>(7)?,
                        r.get::<_, Vec<u8>>(8)?,
                        r.get::<_, Vec<u8>>(9)?,
                    ))
                },
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((
                att_id,
                nonce_v,
                claim_id,
                mode_s,
                verdict_s,
                reason_s,
                iso_s,
                payload_bytes,
                sig_v,
                kid_v,
            )) => {
                let nonce: [u8; 32] = nonce_v
                    .try_into()
                    .map_err(|_| StoreError::ChainCorrupted(0))?;
                let signature: [u8; 64] = sig_v
                    .try_into()
                    .map_err(|_| StoreError::ChainCorrupted(0))?;
                let key_id: [u8; 16] = kid_v
                    .try_into()
                    .map_err(|_| StoreError::ChainCorrupted(0))?;
                let mode = mode_s
                    .parse::<CheckMode>()
                    .map_err(|_| StoreError::ChainCorrupted(0))?;
                let verdict = parse_verdict(&verdict_s, reason_s.as_deref())
                    .ok_or(StoreError::ChainCorrupted(0))?;
                let isolation_tier = iso_s
                    .parse::<IsolationTier>()
                    .map_err(|_| StoreError::ChainCorrupted(0))?;
                Ok(Some(StoredAttestation {
                    att_id,
                    nonce,
                    claim_id,
                    mode,
                    verdict,
                    isolation_tier,
                    payload_bytes,
                    signature,
                    key_id,
                }))
            }
        }
    }

    /// Publish an immutable rollback-journal snapshot if the rate-limit interval has elapsed.
    pub fn publish_snapshot_rate_limited(&mut self) -> Result<bool, StoreError> {
        if self.rollback_locked {
            return Err(StoreError::RollbackDetected);
        }
        if self.published_seq == self.head_seq && self.published_db_path().exists() {
            return Ok(false);
        }
        if let Some(last) = self.last_published_at
            && last.elapsed() < self.publish_min_interval
        {
            return Ok(false);
        }
        self.publish_snapshot_now()?;
        Ok(true)
    }

    /// Immediately publish an immutable rollback-journal (`PRAGMA journal_mode = DELETE`)
    /// snapshot into `<state>/trust-pub/claims.db` (`0444`, zero `-wal`/`-shm`, INV-DB-1, INV-DB-2).
    pub fn publish_snapshot_now(&mut self) -> Result<(), StoreError> {
        if self.rollback_locked {
            return Err(StoreError::RollbackDetected);
        }
        ensure_dir_mode(&self.pub_dir, 0o755)?;
        let n = SNAPSHOT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .pub_dir
            .join(format!(".claims.db.tmp.{}.{n}", std::process::id()));
        let final_path = self.published_db_path();

        let res = (|| -> Result<(), StoreError> {
            let tmp_str = tmp_path.to_str().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 snapshot path")
            })?;
            // `VACUUM INTO` produces a clean, self-contained rollback-journal database
            // without creating any -wal or -shm files next to `tmp_path`.
            self.conn.execute("VACUUM INTO ?1", params![tmp_str])?;

            // Verify rollback-journal header bytes (bytes 18..20 must be 0x01, 0x01)
            // and sync the fresh inode before chmod + rename (INV-DB-1). The snapshot is
            // rebuildable from `trust/claims.db`, so a plain data sync is enough.
            let mut f = File::open(&tmp_path)?;
            let mut hdr = [0u8; 20];
            f.read_exact(&mut hdr)?;
            if hdr[18] != 1 || hdr[19] != 1 {
                return Err(StoreError::Io(io::Error::other(
                    "published snapshot is not in rollback-journal format",
                )));
            }
            sync_file_data(&f)?;
            f.set_permissions(fs::Permissions::from_mode(0o444))?;
            drop(f);

            fs::rename(&tmp_path, &final_path)?;
            sync_dir_data(&self.pub_dir)?;
            Ok(())
        })();

        if res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        } else {
            self.last_published_at = Some(Instant::now());
            self.published_seq = self.head_seq;
        }
        res
    }

    fn advance_head_and_checkpoint(
        &mut self,
        seq: u64,
        head_hash: Sha256,
    ) -> Result<(), StoreError> {
        self.head_seq = seq;
        self.head_hash = head_hash;
        let cp = self.secrets.sign_checkpoint(seq, &head_hash);
        cp.write_atomic(&self.checkpoint_path)?;
        Ok(())
    }
}

/// Standalone hash-chain + `CHECKPOINT` verifier for `lyse-trust checkpoint-verify` (INV-DB-4).
pub fn verify_database_chain(
    db_path: &Path,
    checkpoint_path: &Path,
    vk: &VerifyingKey,
) -> Result<ChainVerification, StoreError> {
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    verify_chain_on_conn(&conn, checkpoint_path, vk)
}

/// Read a proposal from a published or private `claims.db` in read-only mode (for `lyse-trust confirm`).
pub fn read_proposal_readonly(
    db_path: &Path,
    proposal_id: u64,
    immutable: bool,
) -> Result<Option<StoredProposal>, StoreError> {
    let conn = if immutable {
        let uri = format!("file:{}?mode=ro&immutable=1", db_path.display());
        Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )?
    } else {
        Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?
    };
    let row: Option<(i64, i64, i64)> = conn
        .query_row(
            "SELECT claim_id, created_seq, confirmed FROM proposals WHERE proposal_id = ?1",
            params![proposal_id as i64],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    match row {
        None => Ok(None),
        Some((claim_id, created_seq, confirmed)) => {
            let claim = query_claim(&conn, claim_id as u64)?.ok_or(StoreError::NotFound)?;
            Ok(Some(StoredProposal {
                proposal_id,
                claim,
                created_seq: created_seq as u64,
                confirmed: confirmed != 0,
            }))
        }
    }
}

/// Read a claim from a published or private `claims.db` in read-only mode (for `lyse-trust retract`).
pub fn read_claim_readonly(
    db_path: &Path,
    claim_id: u64,
    immutable: bool,
) -> Result<Option<StoredClaim>, StoreError> {
    let conn = if immutable {
        let uri = format!("file:{}?mode=ro&immutable=1", db_path.display());
        Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )?
    } else {
        Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?
    };
    query_claim(&conn, claim_id)
}

fn verify_chain_on_conn(
    conn: &Connection,
    checkpoint_path: &Path,
    vk: &VerifyingKey,
) -> Result<ChainVerification, StoreError> {
    let mut stmt =
        conn.prepare("SELECT seq, prev_hash, event_hash, payload FROM event ORDER BY seq ASC")?;
    let mut rows = stmt.query([])?;

    let mut expected_seq = 1u64;
    let mut prev_hash = Sha256::ZERO;
    let mut hash_at_seq: Option<(u64, Sha256)> = None;

    let cp_opt = if checkpoint_path.exists() {
        let cp = CheckpointRecord::read_file(checkpoint_path)?;
        if !cp.verify(vk) {
            return Err(StoreError::Crypto(CryptoError::InvalidCheckpointSignature));
        }
        Some(cp)
    } else {
        None
    };

    let target_cp_seq = cp_opt.map(|c| c.seq);

    while let Some(row) = rows.next()? {
        let seq_i: i64 = row.get(0)?;
        if seq_i < 1 || (seq_i as u64) != expected_seq {
            return Err(StoreError::ChainCorrupted(expected_seq));
        }
        let seq = seq_i as u64;
        let stored_prev: Vec<u8> = row.get(1)?;
        let stored_hash: Vec<u8> = row.get(2)?;
        let payload: Vec<u8> = row.get(3)?;

        if stored_prev.as_slice() != prev_hash.as_bytes() {
            return Err(StoreError::ChainCorrupted(seq));
        }
        let computed = compute_event_hash(prev_hash.as_bytes(), &payload);
        if stored_hash.as_slice() != computed.as_bytes() {
            return Err(StoreError::ChainCorrupted(seq));
        }
        // Verify payload decodes cleanly and carries matching seq.
        let (decoded_seq, _) =
            TrustEvent::decode_canonical(&payload).map_err(|_| StoreError::ChainCorrupted(seq))?;
        if decoded_seq != seq {
            return Err(StoreError::ChainCorrupted(seq));
        }

        if target_cp_seq == Some(seq) {
            hash_at_seq = Some((seq, computed));
        }

        prev_hash = computed;
        expected_seq += 1;
    }

    let db_head_seq = expected_seq - 1;
    let db_head_hash = prev_hash;

    match cp_opt {
        None => {
            if db_head_seq > 0 {
                // Non-empty DB with missing CHECKPOINT file -> refuse (potential rollback/tamper).
                return Err(StoreError::RollbackDetected);
            }
            Ok(ChainVerification {
                db_head_seq: 0,
                db_head_hash: Sha256::ZERO,
                checkpoint_seq: 0,
                checkpoint_head_hash: Sha256::ZERO,
                recovered_ahead: false,
            })
        }
        Some(cp) => {
            if db_head_seq < cp.seq {
                return Err(StoreError::RollbackDetected);
            }
            if cp.seq == 0 {
                if cp.head_hash != Sha256::ZERO {
                    return Err(StoreError::RollbackDetected);
                }
            } else {
                match hash_at_seq {
                    Some((s, h)) if s == cp.seq && h == cp.head_hash => {}
                    _ => return Err(StoreError::RollbackDetected),
                }
            }
            Ok(ChainVerification {
                db_head_seq,
                db_head_hash,
                checkpoint_seq: cp.seq,
                checkpoint_head_hash: cp.head_hash,
                recovered_ahead: db_head_seq > cp.seq,
            })
        }
    }
}

fn read_chain_head_unchecked(conn: &Connection) -> Result<(u64, Sha256), StoreError> {
    let row: Option<(i64, Vec<u8>)> = conn
        .query_row(
            "SELECT seq, event_hash FROM event ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        None => Ok((0, Sha256::ZERO)),
        Some((seq, hash_v)) => {
            let arr: [u8; 32] = hash_v.try_into().unwrap_or([0u8; 32]);
            Ok((seq.max(0) as u64, Sha256::from_bytes(arr)))
        }
    }
}

fn append_event_in_tx(
    tx: &rusqlite::Transaction<'_>,
    seq: u64,
    prev_hash: &Sha256,
    event: &TrustEvent,
) -> Result<Sha256, StoreError> {
    let payload = event.encode_canonical(seq);
    let event_hash = compute_event_hash(prev_hash.as_bytes(), &payload);
    tx.execute(
        "INSERT INTO event(seq, prev_hash, event_hash, payload) VALUES (?1, ?2, ?3, ?4)",
        params![
            seq as i64,
            prev_hash.as_bytes().as_slice(),
            event_hash.as_bytes().as_slice(),
            &payload,
        ],
    )?;
    Ok(event_hash)
}

fn update_meta_in_tx(
    tx: &rusqlite::Transaction<'_>,
    seq: u64,
    head_hash: &Sha256,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES ('claims_seq', ?1)",
        params![seq.to_string()],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES ('head_hash', ?1)",
        params![head_hash.to_hex()],
    )?;
    Ok(())
}

fn ensure_claim_schema_columns(conn: &Connection) -> Result<(), StoreError> {
    let mut stmt = conn.prepare("PRAGMA table_info(claim)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    if !cols.iter().any(|c| c == "claimed_fn_hash_alg") {
        conn.execute(
            "ALTER TABLE claim ADD COLUMN claimed_fn_hash_alg INTEGER",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "claimed_fn_hash") {
        conn.execute("ALTER TABLE claim ADD COLUMN claimed_fn_hash TEXT", [])?;
    }
    Ok(())
}

fn query_claim(conn: &Connection, claim_id: u64) -> Result<Option<StoredClaim>, StoreError> {
    let row = conn
        .query_row(
            "SELECT id, slice_sha256, binary_sha256, slice_id, entry_va, kind,
                    tier, rev, retracted, contradicted, value_blob, claim_hash,
                    origin, created_seq, attested_fn_hash_alg, attested_fn_hash,
                    claimed_fn_hash_alg, claimed_fn_hash
             FROM claim WHERE id = ?1",
            params![claim_id as i64],
            |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)? as u64,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, i64>(7)? as u64,
                    r.get::<_, i64>(8)? != 0,
                    r.get::<_, i64>(9)? != 0,
                    r.get::<_, Vec<u8>>(10)?,
                    r.get::<_, String>(11)?,
                    r.get::<_, String>(12)?,
                    r.get::<_, i64>(13)? as u64,
                    r.get::<_, Option<i64>>(14)?,
                    r.get::<_, Option<String>>(15)?,
                    r.get::<_, Option<i64>>(16)?,
                    r.get::<_, Option<String>>(17)?,
                ))
            },
        )
        .optional()?;

    match row {
        None => Ok(None),
        Some((
            id,
            slice_s,
            bin_s,
            slice_id_s,
            entry_va,
            kind_s,
            tier_s,
            rev,
            retracted,
            contradicted,
            value_blob,
            claim_hash_s,
            origin,
            created_seq,
            fn_alg_opt,
            fn_hash_opt,
            claimed_alg_opt,
            claimed_hash_opt,
        )) => {
            let slice_sha256 = slice_s
                .parse::<SliceSha256>()
                .map_err(|_| StoreError::ChainCorrupted(0))?;
            let binary_sha256 = bin_s
                .parse::<BinarySha256>()
                .map_err(|_| StoreError::ChainCorrupted(0))?;
            let slice_id = slice_id_s
                .parse::<SliceId>()
                .map_err(|_| StoreError::ChainCorrupted(0))?;
            let kind = kind_s
                .parse::<ClaimKind>()
                .map_err(|_| StoreError::ChainCorrupted(0))?;
            let tier = parse_tier(&tier_s).ok_or(StoreError::ChainCorrupted(0))?;
            let value = if kind == ClaimKind::Impl {
                let impl_blob: Option<Vec<u8>> = conn
                    .query_row(
                        "SELECT value_blob FROM claim_impl WHERE claim_id = ?1",
                        params![id as i64],
                        |r| r.get(0),
                    )
                    .optional()?;
                let raw_blob = match impl_blob {
                    Some(b) if !b.is_empty() => b,
                    _ => value_blob,
                };
                decode_claim_value(&raw_blob).map_err(|_| StoreError::ChainCorrupted(0))?
            } else {
                decode_claim_value(&value_blob).map_err(|_| StoreError::ChainCorrupted(0))?
            };
            let claim_hash = Sha256::from_bytes(
                hex_decode_lower_fixed::<32>(&claim_hash_s).ok_or(StoreError::ChainCorrupted(0))?,
            );
            let attested_fn_hash = match (fn_alg_opt, fn_hash_opt) {
                (Some(alg_i), Some(h_s)) => {
                    let alg =
                        FnHashAlg::from_u8(alg_i as u8).ok_or(StoreError::ChainCorrupted(0))?;
                    let hash = h_s
                        .parse::<Sha256>()
                        .map_err(|_| StoreError::ChainCorrupted(0))?;
                    Some(FnContentHash { alg, hash })
                }
                _ => None,
            };
            let claimed_fn_hash = match (claimed_alg_opt, claimed_hash_opt) {
                (Some(alg_i), Some(h_s)) => {
                    let alg =
                        FnHashAlg::from_u8(alg_i as u8).ok_or(StoreError::ChainCorrupted(0))?;
                    let hash = h_s
                        .parse::<Sha256>()
                        .map_err(|_| StoreError::ChainCorrupted(0))?;
                    Some(FnContentHash { alg, hash })
                }
                _ => None,
            };
            Ok(Some(StoredClaim {
                id,
                fn_id: FnId {
                    binary_sha256,
                    slice_id,
                    entry_va,
                },
                slice_sha256,
                kind,
                value,
                tier,
                rev,
                retracted,
                contradicted,
                claim_hash,
                origin_human: origin == "human",
                created_seq,
                claimed_fn_hash,
                attested_fn_hash,
            }))
        }
    }
}

fn parse_tier(s: &str) -> Option<ClaimTier> {
    match s {
        "guess" => Some(ClaimTier::Guess),
        "evidenced" => Some(ClaimTier::Evidenced),
        "verified" => Some(ClaimTier::Verified),
        "human" => Some(ClaimTier::Human),
        _ => None,
    }
}

fn parse_verdict(v: &str, reason: Option<&str>) -> Option<Verdict> {
    use lyse_proto::attest::InconclusiveReason;
    match v {
        "pass" => Some(Verdict::Pass),
        "fail" => Some(Verdict::Fail),
        "unsupported" => Some(Verdict::Unsupported),
        "inconclusive" => {
            let r = match reason? {
                "low_coverage" => InconclusiveReason::LowCoverage,
                "fp_simd" => InconclusiveReason::FpSimd,
                "unsupported_insn" => InconclusiveReason::UnsupportedInsn,
                "budget_exhausted" => InconclusiveReason::BudgetExhausted,
                "unstubbed_call" => InconclusiveReason::UnstubbedCall,
                "fn_hash_mismatch" => InconclusiveReason::FnHashMismatch,
                _ => return None,
            };
            Some(Verdict::Inconclusive(r))
        }
        _ => None,
    }
}
