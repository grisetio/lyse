#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use lyse_proto::attest::CheckMode;
use lyse_proto::claim::ClaimValue;
use lyse_proto::id::{BinarySha256, FnId, JobId, JobKind, JobState, Sha256, SliceSha256};
use lyse_proto::manifest::FnRenderKind;
use lyse_proto::wire::{
    DaemonRequest, ErrorCode, MAX_FRAME_LEN, MAX_T2_BATCH_VAS, TypedError, WireCodec,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

use crate::util::{
    SnapshotError, StagedSnapshot, ensure_dir_mode, generate_job_id, now_unix_ms,
    publish_sqlite_snapshot, stage_sqlite_snapshot,
};

pub const DEFAULT_JOBS_PUBLISH_INTERVAL: Duration = Duration::from_millis(50);

pub const PRIORITY_INTERACTIVE: i64 = 0;

pub const PRIORITY_BACKGROUND_T2: i64 = 5;

pub const PRIORITY_BACKGROUND: i64 = 10;

const JOBS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS job (
    job_id TEXT PRIMARY KEY,
    job_key TEXT NOT NULL,
    kind TEXT NOT NULL,
    slice_sha256 TEXT,
    state TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 0,
    payload BLOB NOT NULL,
    result_id INTEGER,
    error_code INTEGER,
    error_detail INTEGER,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_job_active_key
    ON job(job_key)
    WHERE state IN ('queued', 'running');

CREATE INDEX IF NOT EXISTS idx_job_queue
    ON job(state, priority, created_ms, job_id);
"#;

#[derive(Debug)]
pub enum JobStoreError {
    Io(io::Error),
    Sqlite(rusqlite::Error),
    Codec(String),
}

impl fmt::Display for JobStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "job store I/O error: {e}"),
            Self::Sqlite(e) => write!(f, "job store SQLite error: {e}"),
            Self::Codec(msg) => write!(f, "job payload codec error: {msg}"),
        }
    }
}

impl std::error::Error for JobStoreError {}

impl From<io::Error> for JobStoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rusqlite::Error> for JobStoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

impl From<SnapshotError> for JobStoreError {
    fn from(e: SnapshotError) -> Self {
        match e {
            SnapshotError::Io(io) => Self::Io(io),
            SnapshotError::Sqlite(sq) => Self::Sqlite(sq),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobPayload {
    OpenPending {
        expected_size: u64,
    },
    OpenSample {
        binary_sha256: BinarySha256,
        file_size: u64,
    },
    ViewMiss {
        slice_sha256: SliceSha256,
        entry_va: u64,
        kind: FnRenderKind,
    },
    DecompT3 {
        slice_sha256: SliceSha256,
        entry_va: u64,
    },
    Claim {
        fn_id: FnId,
        slice_sha256: SliceSha256,
        base_rev: u64,
        idempotency_key: Sha256,
        value: ClaimValue,
        propose_human: bool,
    },
    RetractClaim {
        slice_sha256: SliceSha256,
        claim_id: u64,
    },
    Check {
        claim_id: u64,
        mode: CheckMode,
    },
    DecompT2Batch {
        slice_sha256: SliceSha256,
        entry_vas: Vec<u64>,
    },
    ViewDeep {
        slice_sha256: SliceSha256,
        entry_va: u64,
    },
    Preanalyze {
        slice_sha256: SliceSha256,
    },
}

impl JobPayload {
    pub fn encode(&self) -> Result<Vec<u8>, JobStoreError> {
        let mut out = Vec::with_capacity(64);
        match self {
            Self::OpenPending { expected_size } => {
                out.push(1);
                out.extend_from_slice(&expected_size.to_le_bytes());
            }
            Self::OpenSample {
                binary_sha256,
                file_size,
            } => {
                out.push(2);
                out.extend_from_slice(binary_sha256.as_bytes());
                out.extend_from_slice(&file_size.to_le_bytes());
            }
            Self::ViewMiss {
                slice_sha256,
                entry_va,
                kind,
            } => {
                out.push(3);
                out.extend_from_slice(slice_sha256.as_bytes());
                out.extend_from_slice(&entry_va.to_le_bytes());
                out.push(kind.as_u8());
            }
            Self::DecompT3 {
                slice_sha256,
                entry_va,
            } => {
                out.push(4);
                out.extend_from_slice(slice_sha256.as_bytes());
                out.extend_from_slice(&entry_va.to_le_bytes());
            }
            Self::Claim {
                fn_id,
                slice_sha256,
                base_rev,
                idempotency_key,
                value,
                propose_human,
            } => {
                out.push(5);
                let req = DaemonRequest::Claim {
                    fn_id: *fn_id,
                    slice_sha256: *slice_sha256,
                    base_rev: *base_rev,
                    idempotency_key: *idempotency_key,
                    value: value.clone(),
                    propose_human: *propose_human,
                };
                let frame = req
                    .encode_frame()
                    .map_err(|e| JobStoreError::Codec(e.to_string()))?;
                out.extend_from_slice(&frame);
            }
            Self::RetractClaim {
                slice_sha256,
                claim_id,
            } => {
                out.push(6);
                out.extend_from_slice(slice_sha256.as_bytes());
                out.extend_from_slice(&claim_id.to_le_bytes());
            }
            Self::Check { claim_id, mode } => {
                out.push(7);
                out.extend_from_slice(&claim_id.to_le_bytes());
                out.push(mode.as_u8());
            }
            Self::DecompT2Batch {
                slice_sha256,
                entry_vas,
            } => {
                if entry_vas.is_empty() || entry_vas.len() > MAX_T2_BATCH_VAS {
                    return Err(JobStoreError::Codec("bad DecompT2Batch size".into()));
                }
                out.push(8);
                out.extend_from_slice(slice_sha256.as_bytes());
                out.extend_from_slice(&(entry_vas.len() as u16).to_le_bytes());
                for va in entry_vas {
                    out.extend_from_slice(&va.to_le_bytes());
                }
            }
            Self::ViewDeep {
                slice_sha256,
                entry_va,
            } => {
                out.push(9);
                out.extend_from_slice(slice_sha256.as_bytes());
                out.extend_from_slice(&entry_va.to_le_bytes());
            }
            Self::Preanalyze { slice_sha256 } => {
                out.push(10);
                out.extend_from_slice(slice_sha256.as_bytes());
            }
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, JobStoreError> {
        let (&tag, rest) = bytes
            .split_first()
            .ok_or_else(|| JobStoreError::Codec("empty job payload".into()))?;
        match tag {
            1 => {
                if rest.len() != 8 {
                    return Err(JobStoreError::Codec("bad OpenPending length".into()));
                }
                Ok(Self::OpenPending {
                    expected_size: u64::from_le_bytes(rest[..8].try_into().unwrap()),
                })
            }
            2 => {
                if rest.len() != 40 {
                    return Err(JobStoreError::Codec("bad OpenSample length".into()));
                }
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&rest[..32]);
                let file_size = u64::from_le_bytes(rest[32..40].try_into().unwrap());
                Ok(Self::OpenSample {
                    binary_sha256: BinarySha256::from_bytes(hash),
                    file_size,
                })
            }
            3 => {
                if rest.len() != 41 {
                    return Err(JobStoreError::Codec("bad ViewMiss length".into()));
                }
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&rest[..32]);
                let entry_va = u64::from_le_bytes(rest[32..40].try_into().unwrap());
                let kind = FnRenderKind::from_u8(rest[40])
                    .ok_or_else(|| JobStoreError::Codec("invalid FnRenderKind".into()))?;
                Ok(Self::ViewMiss {
                    slice_sha256: SliceSha256::from_bytes(hash),
                    entry_va,
                    kind,
                })
            }
            4 => {
                if rest.len() != 40 {
                    return Err(JobStoreError::Codec("bad DecompT3 length".into()));
                }
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&rest[..32]);
                let entry_va = u64::from_le_bytes(rest[32..40].try_into().unwrap());
                Ok(Self::DecompT3 {
                    slice_sha256: SliceSha256::from_bytes(hash),
                    entry_va,
                })
            }
            5 => {
                let req = DaemonRequest::decode_frame(rest, MAX_FRAME_LEN)
                    .map_err(|e| JobStoreError::Codec(e.to_string()))?;
                match req {
                    DaemonRequest::Claim {
                        fn_id,
                        slice_sha256,
                        base_rev,
                        idempotency_key,
                        value,
                        propose_human,
                    } => Ok(Self::Claim {
                        fn_id,
                        slice_sha256,
                        base_rev,
                        idempotency_key,
                        value,
                        propose_human,
                    }),
                    _ => Err(JobStoreError::Codec(
                        "unexpected DaemonRequest variant in Claim payload".into(),
                    )),
                }
            }
            6 => {
                if rest.len() != 40 {
                    return Err(JobStoreError::Codec("bad RetractClaim length".into()));
                }
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&rest[..32]);
                let claim_id = u64::from_le_bytes(rest[32..40].try_into().unwrap());
                Ok(Self::RetractClaim {
                    slice_sha256: SliceSha256::from_bytes(hash),
                    claim_id,
                })
            }
            7 => {
                if rest.len() != 9 {
                    return Err(JobStoreError::Codec("bad Check length".into()));
                }
                let claim_id = u64::from_le_bytes(rest[..8].try_into().unwrap());
                let mode = CheckMode::from_u8(rest[8])
                    .ok_or_else(|| JobStoreError::Codec("invalid CheckMode".into()))?;
                Ok(Self::Check { claim_id, mode })
            }
            8 => {
                if rest.len() < 34 {
                    return Err(JobStoreError::Codec("bad DecompT2Batch length".into()));
                }
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&rest[..32]);
                let n = u16::from_le_bytes([rest[32], rest[33]]) as usize;
                let body = &rest[34..];
                if n == 0 || n > MAX_T2_BATCH_VAS || body.len() != n * 8 {
                    return Err(JobStoreError::Codec("bad DecompT2Batch length".into()));
                }
                let entry_vas = body
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .map(|c| u64::from_le_bytes(*c))
                    .collect();
                Ok(Self::DecompT2Batch {
                    slice_sha256: SliceSha256::from_bytes(hash),
                    entry_vas,
                })
            }
            9 => {
                if rest.len() != 40 {
                    return Err(JobStoreError::Codec("bad ViewDeep length".into()));
                }
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&rest[..32]);
                let entry_va = u64::from_le_bytes(rest[32..40].try_into().unwrap());
                Ok(Self::ViewDeep {
                    slice_sha256: SliceSha256::from_bytes(hash),
                    entry_va,
                })
            }
            10 => {
                let hash: [u8; 32] = rest
                    .try_into()
                    .map_err(|_| JobStoreError::Codec("bad Preanalyze length".into()))?;
                Ok(Self::Preanalyze {
                    slice_sha256: SliceSha256::from_bytes(hash),
                })
            }
            other => Err(JobStoreError::Codec(format!(
                "unknown job payload tag: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRecord {
    pub job_id: JobId,
    pub job_key: Sha256,
    pub kind: JobKind,
    pub slice_sha256: Option<SliceSha256>,
    pub state: JobState,
    pub result_id: Option<u64>,
    pub error: Option<TypedError>,
    pub created_ms: u64,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedJob {
    pub job_id: JobId,
    pub kind: JobKind,
    pub slice_sha256: Option<SliceSha256>,
    pub payload: JobPayload,
}

pub struct JobStore {
    conn: Connection,
    daemon_dir: PathBuf,
    pub_dir: PathBuf,
    publish_min_interval: Duration,
    last_published_at: Option<Instant>,
    dirty: bool,
}

impl JobStore {
    pub fn open(state_dir: &Path, publish_min_interval: Duration) -> Result<Self, JobStoreError> {
        let daemon_dir = state_dir.join("daemon");
        let pub_dir = state_dir.join("pub");
        ensure_dir_mode(&daemon_dir, 0o700)?;
        ensure_dir_mode(&pub_dir, 0o755)?;

        let db_path = daemon_dir.join("jobs.db");
        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;",
        )?;
        conn.execute_batch(JOBS_SCHEMA_SQL)?;

        let mut store = Self {
            conn,
            daemon_dir,
            pub_dir,
            publish_min_interval,
            last_published_at: None,
            dirty: true,
        };

        if !store.published_db_path().exists() {
            store.publish_snapshot_now()?;
        }

        Ok(store)
    }

    pub fn private_db_path(&self) -> PathBuf {
        self.daemon_dir.join("jobs.db")
    }

    pub fn published_db_path(&self) -> PathBuf {
        self.pub_dir.join("jobs.db")
    }

    pub fn reset_running_to_queued(&mut self) -> Result<usize, JobStoreError> {
        let now = now_unix_ms() as i64;
        let updated = self.conn.execute(
            "UPDATE job SET state = 'queued', updated_ms = ?1 WHERE state = 'running'",
            params![now],
        )?;
        if updated > 0 {
            self.dirty = true;
        }
        Ok(updated)
    }

    pub fn enqueue_or_coalesce(
        &mut self,
        kind: JobKind,
        slice_sha256: Option<SliceSha256>,
        job_key: Sha256,
        priority: i64,
        payload: &JobPayload,
    ) -> Result<(JobId, bool), JobStoreError> {
        let key_hex = job_key.to_hex();
        let slice_hex = slice_sha256.map(|s| s.to_string());
        let payload_bytes = payload.encode()?;
        let now = now_unix_ms() as i64;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Some(existing_str) = tx
            .query_row(
                "SELECT job_id FROM job
                 WHERE job_key = ?1 AND state IN ('queued', 'running')
                 LIMIT 1",
                params![&key_hex],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            let existing_id: JobId = existing_str
                .parse()
                .map_err(|e| JobStoreError::Codec(format!("stored job_id corrupt: {e}")))?;
            tx.commit()?;
            return Ok((existing_id, true));
        }

        let new_id = generate_job_id()?;
        let new_id_str = new_id.to_string();

        tx.execute(
            "INSERT INTO job(
                job_id, job_key, kind, slice_sha256, state, priority,
                payload, result_id, error_code, error_detail, created_ms, updated_ms
             ) VALUES (?1, ?2, ?3, ?4, 'queued', ?5, ?6, NULL, NULL, NULL, ?7, ?7)",
            params![
                &new_id_str,
                &key_hex,
                kind.as_str(),
                slice_hex.as_deref(),
                priority,
                &payload_bytes,
                now,
            ],
        )?;
        tx.commit()?;
        self.dirty = true;
        Ok((new_id, false))
    }

    pub fn claim_next_queued(&mut self) -> Result<Option<QueuedJob>, JobStoreError> {
        let now = now_unix_ms() as i64;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let row: Option<(String, String, Option<String>, Vec<u8>)> = tx
            .query_row(
                "SELECT job_id, kind, slice_sha256, payload
                 FROM job
                 WHERE state = 'queued'
                   AND (priority != ?1 OR NOT EXISTS (
                        SELECT 1 FROM job f
                        WHERE f.state IN ('queued', 'running') AND f.priority < ?1))
                 ORDER BY priority ASC, created_ms ASC, job_id ASC
                 LIMIT 1",
                params![PRIORITY_BACKGROUND_T2],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        let Some((id_s, kind_s, slice_opt, payload_bytes)) = row else {
            tx.commit()?;
            return Ok(None);
        };

        tx.execute(
            "UPDATE job SET state = 'running', updated_ms = ?2 WHERE job_id = ?1",
            params![&id_s, now],
        )?;
        tx.commit()?;
        self.dirty = true;

        let job_id: JobId = id_s
            .parse()
            .map_err(|e| JobStoreError::Codec(format!("invalid job_id: {e}")))?;
        let kind: JobKind = kind_s
            .parse()
            .map_err(|e| JobStoreError::Codec(format!("invalid job kind: {e}")))?;
        let slice_sha256 = match slice_opt {
            Some(s) => Some(
                s.parse::<SliceSha256>()
                    .map_err(|e| JobStoreError::Codec(format!("invalid slice_sha256: {e}")))?,
            ),
            None => None,
        };
        let payload = JobPayload::decode(&payload_bytes)?;

        Ok(Some(QueuedJob {
            job_id,
            kind,
            slice_sha256,
            payload,
        }))
    }

    pub fn requeue_job(&mut self, job_id: JobId) -> Result<(), JobStoreError> {
        let now = now_unix_ms() as i64;
        self.conn.execute(
            "UPDATE job SET state = 'queued', updated_ms = ?2
             WHERE job_id = ?1 AND state = 'running'",
            params![job_id.to_string(), now],
        )?;
        self.dirty = true;
        Ok(())
    }

    pub fn update_payload(
        &mut self,
        job_id: JobId,
        payload: &JobPayload,
    ) -> Result<(), JobStoreError> {
        let bytes = payload.encode()?;
        let now = now_unix_ms() as i64;
        self.conn.execute(
            "UPDATE job SET payload = ?2, updated_ms = ?3 WHERE job_id = ?1",
            params![job_id.to_string(), &bytes, now],
        )?;
        self.dirty = true;
        Ok(())
    }

    pub fn update_slice(
        &mut self,
        job_id: JobId,
        slice_sha256: SliceSha256,
    ) -> Result<(), JobStoreError> {
        let now = now_unix_ms() as i64;
        self.conn.execute(
            "UPDATE job SET slice_sha256 = ?2, updated_ms = ?3 WHERE job_id = ?1",
            params![job_id.to_string(), slice_sha256.to_string(), now],
        )?;
        self.dirty = true;
        Ok(())
    }

    pub fn mark_done(
        &mut self,
        job_id: JobId,
        result_id: Option<u64>,
    ) -> Result<(), JobStoreError> {
        let now = now_unix_ms() as i64;
        self.conn.execute(
            "UPDATE job
             SET state = 'done', result_id = ?2, error_code = NULL, error_detail = NULL, updated_ms = ?3
             WHERE job_id = ?1",
            params![job_id.to_string(), result_id.map(|v| v as i64), now],
        )?;
        self.dirty = true;
        Ok(())
    }

    pub fn mark_failed(&mut self, job_id: JobId, err: TypedError) -> Result<(), JobStoreError> {
        let now = now_unix_ms() as i64;
        self.conn.execute(
            "UPDATE job
             SET state = 'failed', error_code = ?2, error_detail = ?3, updated_ms = ?4
             WHERE job_id = ?1",
            params![
                job_id.to_string(),
                err.code.as_u16() as i64,
                err.detail as i64,
                now
            ],
        )?;
        self.dirty = true;
        Ok(())
    }

    pub fn mark_canceled(&mut self, job_id: JobId) -> Result<(), JobStoreError> {
        let now = now_unix_ms() as i64;
        self.conn.execute(
            "UPDATE job SET state = 'canceled', updated_ms = ?2 WHERE job_id = ?1",
            params![job_id.to_string(), now],
        )?;
        self.dirty = true;
        Ok(())
    }

    pub fn get_job(&self, job_id: JobId) -> Result<Option<JobRecord>, JobStoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT job_id, job_key, kind, slice_sha256, state, result_id,
                        error_code, error_detail, created_ms, updated_ms
                 FROM job WHERE job_id = ?1",
                params![job_id.to_string()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<i64>>(5)?,
                        r.get::<_, Option<i64>>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, i64>(9)?,
                    ))
                },
            )
            .optional()?;

        match row {
            None => Ok(None),
            Some((
                id_s,
                key_s,
                kind_s,
                slice_opt,
                state_s,
                result_id_opt,
                err_code_opt,
                err_detail_opt,
                created_ms,
                updated_ms,
            )) => {
                let jid: JobId = id_s
                    .parse()
                    .map_err(|e| JobStoreError::Codec(format!("bad job_id: {e}")))?;
                let jkey: Sha256 = key_s
                    .parse()
                    .map_err(|e| JobStoreError::Codec(format!("bad job_key: {e}")))?;
                let kind: JobKind = kind_s
                    .parse()
                    .map_err(|e| JobStoreError::Codec(format!("bad job kind: {e}")))?;
                let slice_sha256 = match slice_opt {
                    Some(s) => Some(
                        s.parse::<SliceSha256>()
                            .map_err(|e| JobStoreError::Codec(format!("bad slice_sha256: {e}")))?,
                    ),
                    None => None,
                };
                let state: JobState = state_s
                    .parse()
                    .map_err(|e| JobStoreError::Codec(format!("bad job state: {e}")))?;
                let error = err_code_opt.and_then(|c| {
                    let code = ErrorCode::from_u16(c as u16)?;
                    Some(TypedError::new(code, err_detail_opt.unwrap_or(0) as u64))
                });
                Ok(Some(JobRecord {
                    job_id: jid,
                    job_key: jkey,
                    kind,
                    slice_sha256,
                    state,
                    result_id: result_id_opt.map(|v| v as u64),
                    error,
                    created_ms: created_ms as u64,
                    updated_ms: updated_ms as u64,
                }))
            }
        }
    }

    pub fn count_jobs(&self) -> Result<u64, JobStoreError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM job", [], |r| r.get(0))?;
        Ok(count.max(0) as u64)
    }

    pub fn stage_snapshot_rate_limited(&mut self) -> Result<Option<StagedSnapshot>, JobStoreError> {
        if !self.dirty && self.published_db_path().exists() {
            return Ok(None);
        }
        if let Some(last) = self.last_published_at
            && last.elapsed() < self.publish_min_interval
        {
            return Ok(None);
        }
        let staged = stage_sqlite_snapshot(&self.conn, &self.pub_dir, "jobs.db")?;
        self.last_published_at = Some(Instant::now());
        self.dirty = false;
        Ok(Some(staged))
    }

    pub fn stage_snapshot_if_dirty(&mut self) -> Result<Option<StagedSnapshot>, JobStoreError> {
        if !self.dirty && self.published_db_path().exists() {
            return Ok(None);
        }
        self.stage_snapshot_now().map(Some)
    }

    pub fn stage_snapshot_now(&mut self) -> Result<StagedSnapshot, JobStoreError> {
        let staged = stage_sqlite_snapshot(&self.conn, &self.pub_dir, "jobs.db")?;
        self.last_published_at = Some(Instant::now());
        self.dirty = false;
        Ok(staged)
    }

    pub fn publish_snapshot_rate_limited(&mut self) -> Result<bool, JobStoreError> {
        match self.stage_snapshot_rate_limited()? {
            Some(staged) => {
                staged.finalize()?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    pub fn publish_snapshot_now(&mut self) -> Result<(), JobStoreError> {
        publish_sqlite_snapshot(&self.conn, &self.pub_dir, "jobs.db")?;
        self.last_published_at = Some(Instant::now());
        self.dirty = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "lyse-jobs-unit-{tag}-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn decomp_t2_batch_payload_roundtrips_and_rejects_bad_sizes() {
        let slice = SliceSha256::digest(b"slice");
        let p = JobPayload::DecompT2Batch {
            slice_sha256: slice,
            entry_vas: vec![0x1000, 0x2000, u64::MAX],
        };
        let bytes = p.encode().unwrap();
        assert_eq!(bytes.len(), 1 + 32 + 2 + 3 * 8);
        assert_eq!(JobPayload::decode(&bytes).unwrap(), p);

        for n in [0, MAX_T2_BATCH_VAS + 1] {
            let bad = JobPayload::DecompT2Batch {
                slice_sha256: slice,
                entry_vas: vec![1; n],
            };
            assert!(bad.encode().is_err());
        }
        assert!(JobPayload::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut zero = bytes.clone();
        zero[33] = 0;
        zero[34] = 0;
        assert!(JobPayload::decode(&zero).is_err());
    }

    #[test]
    fn view_deep_and_preanalyze_payloads_roundtrip_and_reject_bad_lengths() {
        let slice = SliceSha256::digest(b"slice");
        let deep = JobPayload::ViewDeep {
            slice_sha256: slice,
            entry_va: u64::MAX - 7,
        };
        let bytes = deep.encode().unwrap();
        assert_eq!(bytes.len(), 1 + 32 + 8);
        assert_eq!(bytes[0], 9);
        assert_eq!(JobPayload::decode(&bytes).unwrap(), deep);
        assert!(JobPayload::decode(&bytes[..bytes.len() - 1]).is_err());

        let pre = JobPayload::Preanalyze {
            slice_sha256: slice,
        };
        let bytes = pre.encode().unwrap();
        assert_eq!(bytes.len(), 1 + 32);
        assert_eq!(bytes[0], 10);
        assert_eq!(JobPayload::decode(&bytes).unwrap(), pre);
        assert!(JobPayload::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut long = bytes.clone();
        long.push(0);
        assert!(JobPayload::decode(&long).is_err());
    }

    #[test]
    fn background_t2_is_claimed_only_without_active_foreground_jobs() {
        let state = temp_state("gate");
        let mut js = JobStore::open(&state, Duration::from_millis(50)).unwrap();
        let slice = SliceSha256::digest(b"s");
        let bg = JobPayload::DecompT2Batch {
            slice_sha256: slice,
            entry_vas: vec![1],
        };
        let fg = JobPayload::ViewMiss {
            slice_sha256: slice,
            entry_va: 2,
            kind: FnRenderKind::C,
        };
        let (bg_id, _) = js
            .enqueue_or_coalesce(
                JobKind::DecompT2,
                Some(slice),
                Sha256::digest(b"bg"),
                PRIORITY_BACKGROUND_T2,
                &bg,
            )
            .unwrap();
        let (fg_id, _) = js
            .enqueue_or_coalesce(
                JobKind::DecompT2,
                Some(slice),
                Sha256::digest(b"fg"),
                PRIORITY_INTERACTIVE,
                &fg,
            )
            .unwrap();
        let (t3_id, _) = js
            .enqueue_or_coalesce(
                JobKind::DecompT3,
                Some(slice),
                Sha256::digest(b"t3"),
                PRIORITY_BACKGROUND,
                &JobPayload::DecompT3 {
                    slice_sha256: slice,
                    entry_va: 3,
                },
            )
            .unwrap();

        assert_eq!(js.claim_next_queued().unwrap().unwrap().job_id, fg_id);
        assert_eq!(js.claim_next_queued().unwrap().unwrap().job_id, t3_id);
        assert!(js.claim_next_queued().unwrap().is_none());

        js.mark_done(fg_id, None).unwrap();
        let next = js.claim_next_queued().unwrap().unwrap();
        assert_eq!(next.job_id, bg_id);
        assert_eq!(next.payload, bg);

        drop(js);
        let _ = std::fs::remove_dir_all(&state);
    }
}
