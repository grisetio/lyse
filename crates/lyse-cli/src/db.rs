#![forbid(unsafe_code)]

//! Read-only immutable SQLite snapshot access, INV-GEN-1 verification, authorizer,
//! and progress handler (§3.3, §4.2, INV-DB-2).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use lyse_proto::claim::{DomainParamType, InputParamDomain};
use lyse_proto::handle::{Handle, HandleKind};
use lyse_proto::hash::hex_encode;
use lyse_proto::id::{JobId, SliceSha256};
use lyse_proto::manifest::Manifest;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row};

use crate::env::LyseEnv;
use crate::error::CliError;

/// Default `lyse q` timeout in milliseconds (§3.3).
pub const DEFAULT_QUERY_TIMEOUT_MS: u64 = 2000;

/// Build a SQLite `file:<path>?immutable=1&mode=ro` URI safely percent-encoding
/// URI-special characters (`%`, `?`, `#`).
pub fn sqlite_immutable_ro_uri(path: &Path) -> Result<String, CliError> {
    let raw = path.to_str().ok_or_else(|| {
        CliError::internal("E_INTERNAL: non-UTF-8 path cannot be opened as SQLite URI")
    })?;
    let mut uri = String::with_capacity(raw.len() + 32);
    uri.push_str("file:");
    for b in raw.bytes() {
        match b {
            b'%' => uri.push_str("%25"),
            b'?' => uri.push_str("%3f"),
            b'#' => uri.push_str("%23"),
            _ => uri.push(b as char),
        }
    }
    uri.push_str("?immutable=1&mode=ro");
    Ok(uri)
}

/// Open an existing SQLite snapshot with `immutable=1&mode=ro` and `NO_MUTEX` (INV-DB-2).
pub fn open_immutable_ro(path: &Path) -> Result<Connection, CliError> {
    if !path.is_file() {
        return Err(CliError::not_found(format!(
            "E_NOT_FOUND: sqlite snapshot {} not found",
            path.display()
        )));
    }
    let uri = sqlite_immutable_ro_uri(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    Connection::open_with_flags(&uri, flags).map_err(|e| {
        CliError::integrity(format!(
            "E_INTEGRITY_FAILURE: cannot open sqlite snapshot {}: {e}",
            path.display()
        ))
    })
}

/// Attach `claims.db` as schema `claims` using `immutable=1&mode=ro`.
/// Returns `Ok(true)` if attached, `Ok(false)` if `claims.db` does not exist.
pub fn attach_claims_ro(conn: &Connection, claims_db: &Path) -> Result<bool, CliError> {
    if !claims_db.is_file() {
        return Ok(false);
    }
    let uri = sqlite_immutable_ro_uri(claims_db)?;
    conn.execute("ATTACH DATABASE ?1 AS claims", [&uri])
        .map_err(|e| {
            CliError::integrity(format!(
                "E_INTEGRITY_FAILURE: cannot attach claims snapshot: {e}"
            ))
        })?;
    Ok(true)
}

/// Install the strict `lyse q` authorizer and progress handler timeout (§3.3).
///
/// Denies `ATTACH`, `DETACH`, all write/DDL/transaction operations, extension loading,
/// and every state-mutating `PRAGMA`. Aborts queries that run past `timeout`.
pub fn install_query_guards(conn: &mut Connection, timeout: Duration) -> Result<(), CliError> {
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 262_144);
    let _ = conn.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, 200);

    conn.authorizer(Some(move |ctx: AuthContext<'_>| -> Authorization {
        match ctx.action {
            AuthAction::Select | AuthAction::Recursive => Authorization::Allow,
            AuthAction::Read {
                table_name,
                column_name,
            } => {
                // INV-CLM-1 / INV-RED-6: raw `impl` candidate source must NEVER be
                // readable via `lyse q`; it is shown only via `lyse view claim@<id>`
                // inside untrusted framing.
                if table_name.eq_ignore_ascii_case("claim_impl")
                    || (table_name.eq_ignore_ascii_case("event")
                        && column_name.eq_ignore_ascii_case("payload"))
                {
                    Authorization::Deny
                } else {
                    Authorization::Allow
                }
            }
            AuthAction::Function { function_name } => {
                if function_name.eq_ignore_ascii_case("load_extension") {
                    Authorization::Deny
                } else {
                    Authorization::Allow
                }
            }
            AuthAction::Pragma {
                pragma_name,
                pragma_value,
            } => {
                if pragma_value.is_some() {
                    return Authorization::Deny;
                }
                let lower = pragma_name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "table_info"
                        | "table_xinfo"
                        | "table_list"
                        | "index_list"
                        | "index_info"
                        | "index_xinfo"
                        | "database_list"
                        | "compile_options"
                        | "sqlite_version"
                ) {
                    Authorization::Allow
                } else {
                    Authorization::Deny
                }
            }
            _ => Authorization::Deny,
        }
    }))
    .map_err(|e| {
        CliError::internal(format!(
            "E_INTERNAL: failed to install SQLite authorizer: {e}"
        ))
    })?;

    let start = Instant::now();
    conn.progress_handler(1000, Some(move || start.elapsed() >= timeout))
        .map_err(|e| {
            CliError::internal(format!(
                "E_INTERNAL: failed to install SQLite progress handler: {e}"
            ))
        })?;
    Ok(())
}

/// Resolve query timeout from `LYSE_QUERY_TIMEOUT_MS` (default 2000 ms).
pub fn query_timeout_from_env() -> Duration {
    let ms = std::env::var("LYSE_QUERY_TIMEOUT_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_QUERY_TIMEOUT_MS);
    Duration::from_millis(ms)
}

/// Opened workspace snapshot with `MANIFEST` parsed and `INV-GEN-1` verified.
pub struct WorkspaceSnapshot {
    pub slice_sha256: SliceSha256,
    pub ws_dir: PathBuf,
    pub manifest: Manifest,
    pub facts: Connection,
}

impl WorkspaceSnapshot {
    /// Open the resolved workspace, parse `MANIFEST`, open `facts.db` read-only immutable,
    /// and enforce `INV-GEN-1` (`facts.meta.gen >= MANIFEST.gen`, else exit 9).
    pub fn open(env: &LyseEnv) -> Result<Self, CliError> {
        let (slice_sha256, ws_dir) = env.resolve_workspace()?;
        Self::open_dir(slice_sha256, ws_dir)
    }

    pub fn open_dir(slice_sha256: SliceSha256, ws_dir: PathBuf) -> Result<Self, CliError> {
        let manifest_path = ws_dir.join("MANIFEST");
        let manifest_text = fs::read_to_string(&manifest_path).map_err(|_| {
            CliError::integrity(format!(
                "E_INTEGRITY_FAILURE: missing or unreadable MANIFEST at {}",
                manifest_path.display()
            ))
        })?;
        let manifest = Manifest::parse(&manifest_text).map_err(|e| {
            CliError::integrity(format!("E_INTEGRITY_FAILURE: invalid MANIFEST: {e}"))
        })?;
        if manifest.slice_sha256 != slice_sha256 {
            return Err(CliError::integrity(
                "E_INTEGRITY_FAILURE: MANIFEST slice_sha256 does not match workspace directory",
            ));
        }

        let facts_path = ws_dir.join("facts.db");
        if !facts_path.is_file() {
            return Err(CliError::integrity(format!(
                "E_INTEGRITY_FAILURE: missing facts.db at {}",
                facts_path.display()
            )));
        }
        let facts = open_immutable_ro(&facts_path)?;

        let facts_gen = read_meta_gen(&facts)?;
        if facts_gen < manifest.generation {
            return Err(CliError::integrity(format!(
                "E_INTEGRITY_FAILURE: INV-GEN-1 violation (facts.meta.gen={facts_gen} < MANIFEST.gen={})",
                manifest.generation
            )));
        }

        Ok(Self {
            slice_sha256,
            ws_dir,
            manifest,
            facts,
        })
    }

    pub fn lookup_meta(&self, key: &str) -> Result<Option<String>, CliError> {
        let mut stmt = self
            .facts
            .prepare("SELECT value FROM meta WHERE key = ?1")
            .map_err(|e| CliError::integrity(format!("E_INTEGRITY_FAILURE: meta query: {e}")))?;
        let val = stmt
            .query_row([key], |row| Ok(value_ref_to_string(row.get_ref_unwrap(0))))
            .optional()
            .map_err(|e| CliError::integrity(format!("E_INTEGRITY_FAILURE: meta read: {e}")))?;
        Ok(val)
    }

    pub fn lookup_fn(&self, entry_va: u64) -> Result<Option<FnRow>, CliError> {
        let va_i64 = entry_va as i64;
        let primary_sql = "SELECT entry_va, c_need_gen, asm_need_gen, fn_hash_alg, fn_content_hash FROM fn WHERE entry_va = ?1";
        if let Ok(mut stmt) = self.facts.prepare(primary_sql) {
            return stmt
                .query_row([va_i64], |row| {
                    Ok(FnRow {
                        entry_va: row.get::<_, i64>(0)? as u64,
                        c_need_gen: row.get::<_, i64>(1)? as u64,
                        asm_need_gen: row.get::<_, i64>(2)? as u64,
                        fn_hash_alg: row.get::<_, Option<String>>(3)?,
                        fn_content_hash: row.get::<_, Option<String>>(4)?,
                    })
                })
                .optional()
                .map_err(|e| CliError::internal(format!("E_INTERNAL: fn query failed: {e}")));
        }

        // Fallback for `tests/perf/queries.sql` schema (`fn_hash_ver`, `fn_hash`).
        let fallback_sql = "SELECT entry_va, c_need_gen, asm_need_gen, fn_hash_ver, fn_hash FROM fn WHERE entry_va = ?1";
        let mut stmt = self.facts.prepare(fallback_sql).map_err(|e| {
            CliError::integrity(format!("E_INTEGRITY_FAILURE: fn schema error: {e}"))
        })?;
        stmt.query_row([va_i64], |row| {
            let alg = match row.get::<_, Option<i64>>(3)? {
                Some(1) => Some("lyse-fnhash-v1".to_string()),
                Some(2) => Some("range-v1".to_string()),
                _ => None,
            };
            let hash = match row.get_ref_unwrap(4) {
                ValueRef::Blob(b) => Some(hex_encode(b)),
                ValueRef::Text(t) => std::str::from_utf8(t).ok().map(|s| s.to_string()),
                _ => None,
            };
            Ok(FnRow {
                entry_va: row.get::<_, i64>(0)? as u64,
                c_need_gen: row.get::<_, i64>(1)? as u64,
                asm_need_gen: row.get::<_, i64>(2)? as u64,
                fn_hash_alg: alg,
                fn_content_hash: hash,
            })
        })
        .optional()
        .map_err(|e| CliError::internal(format!("E_INTERNAL: fn lookup failed: {e}")))
    }

    pub fn lookup_seg(&self, va: u64) -> Result<Option<SegRow>, CliError> {
        let mut stmt = self
            .facts
            .prepare(
                "SELECT va, size, file_off, file_size, kind \
                 FROM seg WHERE va <= ?1 ORDER BY va DESC LIMIT 1",
            )
            .map_err(|e| CliError::integrity(format!("E_INTEGRITY_FAILURE: seg schema: {e}")))?;
        stmt.query_row([va as i64], |row| {
            Ok(SegRow {
                va: row.get::<_, i64>(0)? as u64,
                size: row.get::<_, i64>(1)? as u64,
                file_off: row.get::<_, i64>(2)? as u64,
                file_size: row.get::<_, i64>(3)? as u64,
                kind: row.get::<_, String>(4)?,
            })
        })
        .optional()
        .map_err(|e| CliError::internal(format!("E_INTERNAL: seg lookup failed: {e}")))
    }

    pub fn lookup_handle(&self, handle: &Handle) -> Result<Option<HandleRow>, CliError> {
        let h_str = handle.to_string();
        match handle.kind {
            HandleKind::Str => {
                if let Ok(mut stmt) = self
                    .facts
                    .prepare("SELECT file_off, byte_len, blob_rel FROM str WHERE handle = ?1")
                {
                    return stmt
                        .query_row([&h_str], |row| {
                            Ok(HandleRow {
                                file_off: row.get::<_, i64>(0)? as u64,
                                byte_len: row.get::<_, i64>(1)? as u64,
                                blob_rel: row.get::<_, Option<String>>(2)?,
                            })
                        })
                        .optional()
                        .map_err(|e| CliError::internal(format!("E_INTERNAL: str query: {e}")));
                }
                let mut stmt = self
                    .facts
                    .prepare("SELECT file_off, len FROM str WHERE handle = ?1")
                    .map_err(|e| {
                        CliError::integrity(format!("E_INTEGRITY_FAILURE: str schema: {e}"))
                    })?;
                stmt.query_row([&h_str], |row| {
                    Ok(HandleRow {
                        file_off: row.get::<_, i64>(0)? as u64,
                        byte_len: row.get::<_, i64>(1)? as u64,
                        blob_rel: None,
                    })
                })
                .optional()
                .map_err(|e| CliError::internal(format!("E_INTERNAL: str query: {e}")))
            }
            HandleKind::Sym => {
                // Function and data symbols live in `sym`; import names in `imp`.
                // Older snapshots have no `sym` table, so a prepare failure falls through.
                if let Ok(mut stmt) = self
                    .facts
                    .prepare("SELECT file_off, byte_len FROM sym WHERE handle = ?1")
                {
                    let found = stmt
                        .query_row([&h_str], |row| {
                            Ok(HandleRow {
                                file_off: row.get::<_, i64>(0)? as u64,
                                byte_len: row.get::<_, i64>(1)? as u64,
                                blob_rel: None,
                            })
                        })
                        .optional()
                        .map_err(|e| CliError::internal(format!("E_INTERNAL: sym query: {e}")))?;
                    if found.is_some() {
                        return Ok(found);
                    }
                }
                if let Ok(mut stmt) = self.facts.prepare(
                    "SELECT file_off, byte_len FROM imp WHERE handle = ?1 AND byte_len > 0",
                ) {
                    return stmt
                        .query_row([&h_str], |row| {
                            Ok(HandleRow {
                                file_off: row.get::<_, i64>(0)? as u64,
                                byte_len: row.get::<_, i64>(1)? as u64,
                                blob_rel: None,
                            })
                        })
                        .optional()
                        .map_err(|e| CliError::internal(format!("E_INTERNAL: imp query: {e}")));
                }
                let mut stmt = self
                    .facts
                    .prepare("SELECT file_off, len FROM imp WHERE sym = ?1")
                    .map_err(|e| {
                        CliError::integrity(format!("E_INTEGRITY_FAILURE: imp schema: {e}"))
                    })?;
                stmt.query_row([&h_str], |row| {
                    Ok(HandleRow {
                        file_off: row.get::<_, i64>(0)? as u64,
                        byte_len: row.get::<_, i64>(1)? as u64,
                        blob_rel: None,
                    })
                })
                .optional()
                .map_err(|e| CliError::internal(format!("E_INTERNAL: imp query: {e}")))
            }
        }
    }
}

fn read_meta_gen(facts: &Connection) -> Result<u64, CliError> {
    let mut stmt = facts
        .prepare("SELECT value FROM meta WHERE key = 'gen'")
        .map_err(|e| {
            CliError::integrity(format!(
                "E_INTEGRITY_FAILURE: facts.db missing meta table: {e}"
            ))
        })?;

    let raw = stmt
        .query_row([], |row| match row.get_ref_unwrap(0) {
            ValueRef::Integer(i) => Ok(Some(i.to_string())),
            ValueRef::Text(t) => Ok(std::str::from_utf8(t).ok().map(|s| s.to_string())),
            _ => Ok(None),
        })
        .optional()
        .map_err(|e| {
            CliError::integrity(format!(
                "E_INTEGRITY_FAILURE: cannot read facts.meta.gen: {e}"
            ))
        })?
        .flatten()
        .ok_or_else(|| CliError::integrity("E_INTEGRITY_FAILURE: facts.db missing meta.gen row"))?;

    raw.trim()
        .parse::<u64>()
        .map_err(|_| CliError::integrity("E_INTEGRITY_FAILURE: facts.meta.gen is not a valid u64"))
}

pub fn value_ref_to_string(val: ValueRef<'_>) -> String {
    match val {
        ValueRef::Null => String::new(),
        ValueRef::Integer(i) => i.to_string(),
        ValueRef::Real(f) => f.to_string(),
        ValueRef::Text(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        ValueRef::Blob(bytes) => hex_encode(bytes),
    }
}

#[derive(Debug, Clone)]
pub struct FnRow {
    pub entry_va: u64,
    pub c_need_gen: u64,
    pub asm_need_gen: u64,
    pub fn_hash_alg: Option<String>,
    pub fn_content_hash: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SegRow {
    pub va: u64,
    pub size: u64,
    pub file_off: u64,
    pub file_size: u64,
    pub kind: String,
}

#[derive(Debug, Clone)]
pub struct HandleRow {
    pub file_off: u64,
    pub byte_len: u64,
    pub blob_rel: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ClaimRow {
    pub claim_id: String,
    pub binary_sha256: String,
    pub slice_id: String,
    pub slice_sha256: String,
    pub entry_va: u64,
    pub kind: String,
    pub rev: u64,
    pub value: String,
    pub tier: String,
    pub contradicted: bool,
    pub retracted: bool,
    pub fn_hash_alg: Option<String>,
    pub fn_content_hash: Option<String>,
    pub assumptions_count: u32,
    pub isolation_tier: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CheckRow {
    pub att_id: String,
    pub claim_id: String,
    pub verdict: String,
    pub payload: Option<Vec<u8>>,
    pub signature: Option<Vec<u8>>,
    pub isolation_tier: Option<String>,
    pub fn_hash_alg: Option<String>,
    pub fn_content_hash: Option<String>,
    pub assumptions_count: Option<u32>,
    pub fail_input_hex: Option<String>,
    pub fail_observable: Option<String>,
    pub fail_pc: Option<u64>,
    /// Closed inconclusive reason (`lyse-trust` schema only).
    pub reason: Option<String>,
    pub coverage_hit: Option<u32>,
    pub coverage_total: Option<u32>,
    pub checked_items: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct JobRow {
    pub job_id: String,
    pub kind: String,
    pub slice_sha256: Option<String>,
    pub state: String,
    pub error_code: Option<i64>,
    pub created_ms: Option<i64>,
    pub updated_ms: Option<i64>,
}

fn fn_hash_alg_from_value(val: ValueRef<'_>) -> Option<String> {
    match val {
        ValueRef::Null => None,
        ValueRef::Integer(1) => Some("lyse-fnhash-v1".to_string()),
        ValueRef::Integer(2) => Some("range-v1".to_string()),
        ValueRef::Text(bytes) => std::str::from_utf8(bytes)
            .ok()
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        _ => None,
    }
}

fn map_full_claim_row(row: &Row<'_>) -> rusqlite::Result<ClaimRow> {
    Ok(ClaimRow {
        claim_id: value_ref_to_string(row.get_ref_unwrap(0)),
        binary_sha256: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
        slice_id: row
            .get::<_, Option<String>>(2)?
            .unwrap_or_else(|| "-".to_string()),
        slice_sha256: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
        entry_va: row.get::<_, i64>(4)? as u64,
        kind: row.get::<_, String>(5)?,
        rev: row.get::<_, i64>(6)? as u64,
        value: row.get::<_, String>(7)?,
        tier: row.get::<_, String>(8)?,
        contradicted: row.get::<_, i64>(9)? != 0,
        retracted: row.get::<_, i64>(10)? != 0,
        fn_hash_alg: fn_hash_alg_from_value(row.get_ref_unwrap(11)),
        fn_content_hash: row.get::<_, Option<String>>(12)?,
        assumptions_count: row.get::<_, Option<i64>>(13)?.unwrap_or(0) as u32,
        isolation_tier: row.get::<_, Option<String>>(14)?,
    })
}

fn map_light_claim_row(row: &Row<'_>) -> rusqlite::Result<ClaimRow> {
    Ok(ClaimRow {
        claim_id: value_ref_to_string(row.get_ref_unwrap(0)),
        binary_sha256: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
        slice_id: row
            .get::<_, Option<String>>(2)?
            .unwrap_or_else(|| "-".to_string()),
        slice_sha256: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
        entry_va: row.get::<_, i64>(4)? as u64,
        kind: row.get::<_, String>(5)?,
        rev: row.get::<_, i64>(6)? as u64,
        value: row.get::<_, String>(7)?,
        tier: row.get::<_, String>(8)?,
        contradicted: row.get::<_, i64>(9)? != 0,
        retracted: row.get::<_, i64>(10)? != 0,
        fn_hash_alg: None,
        fn_content_hash: None,
        assumptions_count: 0,
        isolation_tier: None,
    })
}

pub fn load_fn_claims(
    claims_conn: &Connection,
    slice_sha256: &str,
    entry_va: u64,
) -> Result<Vec<ClaimRow>, CliError> {
    let va_i64 = entry_va as i64;
    let full_sql = "SELECT claim_id, binary_sha256, slice_id, slice_sha256, entry_va, kind, rev, value, tier, contradicted, retracted, fn_hash_alg, fn_content_hash, assumptions_count, isolation_tier \
                    FROM claim WHERE slice_sha256 = ?1 AND entry_va = ?2 ORDER BY kind, rev ASC";
    if let Ok(mut stmt) = claims_conn.prepare(full_sql) {
        let rows = stmt
            .query_map(rusqlite::params![slice_sha256, va_i64], map_full_claim_row)
            .map_err(|e| CliError::internal(format!("E_INTERNAL: claims query: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| CliError::internal(format!("E_INTERNAL: claims row: {e}")))?);
        }
        return Ok(out);
    }

    let trust_sql = "SELECT id, binary_sha256, slice_id, slice_sha256, entry_va, kind, rev, value, tier, contradicted, retracted, attested_fn_hash_alg, attested_fn_hash, assumptions_count, isolation_tier \
                     FROM claim WHERE slice_sha256 = ?1 AND entry_va = ?2 ORDER BY kind, rev ASC";
    if let Ok(mut stmt) = claims_conn.prepare(trust_sql) {
        let rows = stmt
            .query_map(rusqlite::params![slice_sha256, va_i64], map_full_claim_row)
            .map_err(|e| CliError::internal(format!("E_INTERNAL: claims query: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| CliError::internal(format!("E_INTERNAL: claims row: {e}")))?);
        }
        return Ok(out);
    }

    let light_sql = "SELECT id, binary_sha256, slice_id, slice_sha256, entry_va, kind, rev, value, tier, contradicted, retracted \
                     FROM claim WHERE slice_sha256 = ?1 AND entry_va = ?2 ORDER BY kind, rev ASC";
    let mut stmt = claims_conn
        .prepare(light_sql)
        .map_err(|e| CliError::integrity(format!("E_INTEGRITY_FAILURE: claim schema: {e}")))?;
    let rows = stmt
        .query_map(rusqlite::params![slice_sha256, va_i64], map_light_claim_row)
        .map_err(|e| CliError::internal(format!("E_INTERNAL: claims query: {e}")))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| CliError::internal(format!("E_INTERNAL: claims row: {e}")))?);
    }
    Ok(out)
}

pub fn load_claim_by_id(
    claims_conn: &Connection,
    claim_id: &str,
) -> Result<Option<ClaimRow>, CliError> {
    let full_sql = "SELECT claim_id, binary_sha256, slice_id, slice_sha256, entry_va, kind, rev, value, tier, contradicted, retracted, fn_hash_alg, fn_content_hash, assumptions_count, isolation_tier \
                    FROM claim WHERE claim_id = ?1";
    if let Ok(mut stmt) = claims_conn.prepare(full_sql) {
        return stmt
            .query_row([claim_id], map_full_claim_row)
            .optional()
            .map_err(|e| CliError::internal(format!("E_INTERNAL: claim lookup: {e}")));
    }

    let trust_sql = "SELECT id, binary_sha256, slice_id, slice_sha256, entry_va, kind, rev, value, tier, contradicted, retracted, attested_fn_hash_alg, attested_fn_hash, assumptions_count, isolation_tier \
                     FROM claim WHERE id = ?1";
    if let Ok(mut stmt) = claims_conn.prepare(trust_sql) {
        return stmt
            .query_row([claim_id], map_full_claim_row)
            .optional()
            .map_err(|e| CliError::internal(format!("E_INTERNAL: claim lookup: {e}")));
    }

    let light_sql = "SELECT id, binary_sha256, slice_id, slice_sha256, entry_va, kind, rev, value, tier, contradicted, retracted \
                     FROM claim WHERE id = ?1";
    let mut stmt = claims_conn
        .prepare(light_sql)
        .map_err(|e| CliError::integrity(format!("E_INTEGRITY_FAILURE: claim schema: {e}")))?;
    stmt.query_row([claim_id], map_light_claim_row)
        .optional()
        .map_err(|e| CliError::internal(format!("E_INTERNAL: claim lookup: {e}")))
}

/// Read the raw candidate C source of an `impl` claim from `claim_impl` (INV-CLM-1 / INV-RED-6).
///
/// Returns `Ok(None)` if the table or row is absent (legacy synthetic DB fallback).
pub fn load_claim_impl_source(
    claims_conn: &Connection,
    claim_id: &str,
) -> Result<Option<String>, CliError> {
    let Ok(mut stmt) = claims_conn.prepare("SELECT source FROM claim_impl WHERE claim_id = ?1")
    else {
        return Ok(None);
    };
    stmt.query_row([claim_id], |row| row.get::<_, String>(0))
        .optional()
        .map_err(|e| CliError::internal(format!("E_INTERNAL: claim_impl lookup: {e}")))
}

/// Input domain of an `impl` claim, decoded from its canonical value blob
/// (`claim_impl.value_blob`, else `claim.value_blob`).
///
/// Returns `None` when the claim has no blob, is not an `impl`, or the blob is malformed.
pub fn load_claim_input_domain(
    claims_conn: &Connection,
    claim_id: &str,
) -> Option<Vec<InputParamDomain>> {
    let queries = [
        "SELECT value_blob FROM claim_impl WHERE claim_id = ?1",
        "SELECT value_blob FROM claim WHERE id = ?1",
        "SELECT value_blob FROM claim WHERE claim_id = ?1",
    ];
    for sql in queries {
        let Ok(mut stmt) = claims_conn.prepare(sql) else {
            continue;
        };
        let blob = stmt
            .query_row([claim_id], |r| r.get::<_, Option<Vec<u8>>>(0))
            .optional()
            .ok()
            .flatten()
            .flatten();
        if let Some(domain) = blob.as_deref().and_then(decode_impl_input_domain) {
            return Some(domain);
        }
    }
    None
}

/// The candidate C source of an `impl` claim: `claim_impl.source`, else decoded from
/// the canonical value blob. `None` for other claim kinds or an unknown claim.
pub fn load_impl_candidate_source(claims_conn: &Connection, claim_id: &str) -> Option<String> {
    if let Ok(Some(src)) = load_claim_impl_source(claims_conn, claim_id)
        && !src.is_empty()
    {
        return Some(src);
    }
    let queries = [
        "SELECT value_blob FROM claim_impl WHERE claim_id = ?1",
        "SELECT value_blob FROM claim WHERE id = ?1",
        "SELECT value_blob FROM claim WHERE claim_id = ?1",
    ];
    for sql in queries {
        let Ok(mut stmt) = claims_conn.prepare(sql) else {
            continue;
        };
        let blob = stmt
            .query_row([claim_id], |r| r.get::<_, Option<Vec<u8>>>(0))
            .optional()
            .ok()
            .flatten()
            .flatten();
        if let Some(src) = blob.as_deref().and_then(decode_impl_source) {
            return Some(src);
        }
    }
    None
}

/// The source field of a canonical `impl` claim value blob (tag 5, u32 LE length, bytes).
pub fn decode_impl_source(blob: &[u8]) -> Option<String> {
    let (&tag, rest) = blob.split_first()?;
    if tag != 5 || rest.len() < 4 {
        return None;
    }
    let (len, rest) = rest.split_at(4);
    let len = u32::from_le_bytes(len.try_into().ok()?) as usize;
    let src = rest.get(..len)?;
    String::from_utf8(src.to_vec())
        .ok()
        .filter(|s| !s.is_empty())
}

/// Decode the input domain from a canonical `impl` claim value blob
/// (`lyse-trust` `encode_claim_value`: tag 5, source, stub spec, input domain).
pub fn decode_impl_input_domain(blob: &[u8]) -> Option<Vec<InputParamDomain>> {
    struct Rd<'a>(&'a [u8]);
    impl<'a> Rd<'a> {
        fn take(&mut self, n: usize) -> Option<&'a [u8]> {
            if self.0.len() < n {
                return None;
            }
            let (head, rest) = self.0.split_at(n);
            self.0 = rest;
            Some(head)
        }
        fn u8(&mut self) -> Option<u8> {
            self.take(1).map(|b| b[0])
        }
        fn u32(&mut self) -> Option<u32> {
            self.take(4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        }
        fn i64(&mut self) -> Option<i64> {
            self.take(8)
                .and_then(|b| <[u8; 8]>::try_from(b).ok())
                .map(i64::from_le_bytes)
        }
        fn skip_len_bytes(&mut self) -> Option<()> {
            let n = self.u32()? as usize;
            self.take(n).map(|_| ())
        }
    }
    let mut r = Rd(blob);
    if r.u8()? != 5 {
        return None;
    }
    r.skip_len_bytes()?;
    let stubs = r.u32()?;
    if stubs as usize > lyse_proto::claim::MAX_STUB_ENTRIES {
        return None;
    }
    for _ in 0..stubs {
        match r.u8()? {
            1 => r.take(8)?,
            2 => r.take(2)?,
            _ => return None,
        };
        r.skip_len_bytes()?;
        r.u8()?;
        match r.u8()? {
            1 => {
                r.take(8)?;
            }
            2 => {
                r.u8()?;
            }
            3 | 4 => {}
            _ => return None,
        }
    }
    let count = r.u32()?;
    if count as usize > lyse_proto::claim::MAX_INPUT_PARAMS {
        return None;
    }
    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let param_index = r.u8()?;
        let param_type = DomainParamType::from_u8(r.u8()?)?;
        let min_val = r.i64()?;
        let max_val = r.i64()?;
        let allow_null = r.u8()? != 0;
        let n = r.u32()?;
        if n as usize > lyse_proto::claim::MAX_BOUNDARY_VALUES {
            return None;
        }
        let mut boundary_values = Vec::with_capacity(n as usize);
        for _ in 0..n {
            boundary_values.push(r.i64()?);
        }
        out.push(InputParamDomain {
            param_index,
            param_type,
            min_val,
            max_val,
            allow_null,
            boundary_values,
        });
    }
    r.0.is_empty().then_some(out)
}

fn map_full_check_row(row: &Row<'_>) -> rusqlite::Result<CheckRow> {
    Ok(CheckRow {
        att_id: value_ref_to_string(row.get_ref_unwrap(0)),
        claim_id: value_ref_to_string(row.get_ref_unwrap(1)),
        verdict: row.get::<_, String>(2)?,
        payload: row.get::<_, Option<Vec<u8>>>(3)?,
        signature: row.get::<_, Option<Vec<u8>>>(4)?,
        isolation_tier: row.get::<_, Option<String>>(5)?,
        fn_hash_alg: fn_hash_alg_from_value(row.get_ref_unwrap(6)),
        fn_content_hash: row.get::<_, Option<String>>(7)?,
        assumptions_count: row.get::<_, Option<i64>>(8)?.map(|v| v as u32),
        fail_input_hex: row.get::<_, Option<String>>(9)?,
        fail_observable: row.get::<_, Option<String>>(10)?,
        fail_pc: row.get::<_, Option<i64>>(11)?.map(|v| v as u64),
        reason: None,
        coverage_hit: None,
        coverage_total: None,
        checked_items: None,
    })
}

/// [`map_full_check_row`] plus `reason`, `coverage_hit`, `coverage_total`, `checked_items` (columns 12..=15).
fn map_check_row_with_outcome(row: &Row<'_>) -> rusqlite::Result<CheckRow> {
    let mut ck = map_full_check_row(row)?;
    ck.reason = row.get::<_, Option<String>>(12)?.filter(|s| !s.is_empty());
    ck.coverage_hit = row
        .get::<_, Option<i64>>(13)?
        .and_then(|v| u32::try_from(v).ok());
    ck.coverage_total = row
        .get::<_, Option<i64>>(14)?
        .and_then(|v| u32::try_from(v).ok());
    ck.checked_items = row
        .get::<_, Option<i64>>(15)?
        .and_then(|v| u64::try_from(v).ok());
    Ok(ck)
}

pub fn load_checks_for_claim(
    claims_conn: &Connection,
    claim_id: &str,
) -> Result<Vec<CheckRow>, CliError> {
    let full_sql = "SELECT att_id, claim_id, verdict, payload, signature, isolation_tier, fn_hash_alg, fn_content_hash, assumptions_count, fail_input_hex, fail_observable, fail_pc \
                    FROM \"check\" WHERE claim_id = ?1 ORDER BY created_seq ASC";
    if let Ok(mut stmt) = claims_conn.prepare(full_sql) {
        let rows = stmt
            .query_map([claim_id], map_full_check_row)
            .map_err(|e| CliError::internal(format!("E_INTERNAL: check query: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| CliError::internal(format!("E_INTERNAL: check row: {e}")))?);
        }
        return Ok(out);
    }

    let light_sql =
        "SELECT att_id, claim_id, verdict FROM \"check\" WHERE claim_id = ?1 ORDER BY id ASC";
    let mut stmt = claims_conn
        .prepare(light_sql)
        .map_err(|e| CliError::integrity(format!("E_INTEGRITY_FAILURE: check schema: {e}")))?;
    let rows = stmt
        .query_map([claim_id], |row| {
            Ok(CheckRow {
                att_id: value_ref_to_string(row.get_ref_unwrap(0)),
                claim_id: value_ref_to_string(row.get_ref_unwrap(1)),
                verdict: row.get::<_, String>(2)?,
                payload: None,
                signature: None,
                isolation_tier: None,
                fn_hash_alg: None,
                fn_content_hash: None,
                assumptions_count: None,
                fail_input_hex: None,
                fail_observable: None,
                fail_pc: None,
                reason: None,
                coverage_hit: None,
                coverage_total: None,
                checked_items: None,
            })
        })
        .map_err(|e| CliError::internal(format!("E_INTERNAL: check query: {e}")))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| CliError::internal(format!("E_INTERNAL: check row: {e}")))?);
    }
    Ok(out)
}

/// Current `claims_seq` of a published `claims.db` snapshot.
///
/// Reads `meta.claims_seq`, falling back to the highest `"check".created_seq`, then 0.
pub fn read_claims_seq(claims_conn: &Connection) -> u64 {
    let from_meta = claims_conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'claims_seq'",
            [],
            |row| row.get::<_, String>(0),
        )
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok());
    if let Some(seq) = from_meta {
        return seq;
    }
    claims_conn
        .query_row(
            "SELECT COALESCE(MAX(created_seq), 0) FROM \"check\"",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|v| v.max(0) as u64)
        .unwrap_or(0)
}

/// Attested `"check"` rows for one `lyse check` request, oldest first.
///
/// Only rows of the requested `mode` (`bytes` or `equiv`) that carry an attestation
/// (`att_id IS NOT NULL`) and were committed after `after_seq` qualify. Write-time
/// mechanical rows (`mode = 'mech'`, `att_id IS NULL`) and rows of the other mode never
/// match. A snapshot whose schema has no `mode` column cannot prove the mode, so it
/// yields no rows.
pub fn load_attested_checks_for_request(
    claims_conn: &Connection,
    claim_id: &str,
    mode: &str,
    after_seq: u64,
) -> Result<Vec<CheckRow>, CliError> {
    if mode == "mech" {
        return Ok(Vec::new());
    }
    const FILTER: &str = "FROM \"check\" \
               WHERE claim_id = ?1 AND mode = ?2 AND mode <> 'mech' AND att_id IS NOT NULL AND created_seq > ?3 \
               ORDER BY created_seq ASC, att_id ASC";
    let with_outcome = format!(
        "SELECT att_id, claim_id, verdict, payload, signature, isolation_tier, fn_hash_alg, fn_content_hash, assumptions_count, fail_input_hex, fail_observable, fail_pc, reason, coverage_hit, coverage_total, checked_items {FILTER}"
    );
    let base = format!(
        "SELECT att_id, claim_id, verdict, payload, signature, isolation_tier, fn_hash_alg, fn_content_hash, assumptions_count, fail_input_hex, fail_observable, fail_pc {FILTER}"
    );
    type MapFn = fn(&Row<'_>) -> rusqlite::Result<CheckRow>;
    let (mut stmt, map): (_, MapFn) = match claims_conn.prepare(&with_outcome) {
        Ok(stmt) => (stmt, map_check_row_with_outcome),
        Err(_) => match claims_conn.prepare(&base) {
            Ok(stmt) => (stmt, map_full_check_row),
            Err(_) => return Ok(Vec::new()),
        },
    };
    let after = i64::try_from(after_seq).unwrap_or(i64::MAX);
    let rows = stmt
        .query_map(rusqlite::params![claim_id, mode, after], map)
        .map_err(|e| CliError::internal(format!("E_INTERNAL: check query: {e}")))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| CliError::internal(format!("E_INTERNAL: check row: {e}")))?);
    }
    Ok(out)
}

pub fn load_check_by_att_id(
    claims_conn: &Connection,
    att_id: &str,
) -> Result<Option<CheckRow>, CliError> {
    let with_outcome = "SELECT att_id, claim_id, verdict, payload, signature, isolation_tier, fn_hash_alg, fn_content_hash, assumptions_count, fail_input_hex, fail_observable, fail_pc, reason, coverage_hit, coverage_total, checked_items \
                        FROM \"check\" WHERE att_id = ?1";
    let full_sql = "SELECT att_id, claim_id, verdict, payload, signature, isolation_tier, fn_hash_alg, fn_content_hash, assumptions_count, fail_input_hex, fail_observable, fail_pc \
                    FROM \"check\" WHERE att_id = ?1";
    type MapFn = fn(&Row<'_>) -> rusqlite::Result<CheckRow>;
    let (mut stmt, map): (_, MapFn) = match claims_conn.prepare(with_outcome) {
        Ok(stmt) => (stmt, map_check_row_with_outcome),
        Err(_) => {
            let stmt = claims_conn.prepare(full_sql).map_err(|e| {
                CliError::integrity(format!("E_INTEGRITY_FAILURE: check table schema: {e}"))
            })?;
            (stmt, map_full_check_row)
        }
    };
    stmt.query_row([att_id], map)
        .optional()
        .map_err(|e| CliError::internal(format!("E_INTERNAL: att lookup failed: {e}")))
}

pub fn load_all_signed_checks(
    claims_conn: &Connection,
    slice_sha256: Option<&str>,
) -> Result<Vec<CheckRow>, CliError> {
    let mut out = Vec::new();
    if let Some(ws) = slice_sha256 {
        let by_claim_id = "SELECT ck.att_id, ck.claim_id, ck.verdict, ck.payload, ck.signature, ck.isolation_tier, ck.fn_hash_alg, ck.fn_content_hash, ck.assumptions_count, ck.fail_input_hex, ck.fail_observable, ck.fail_pc \
                           FROM \"check\" AS ck JOIN claim AS cl ON cl.claim_id = ck.claim_id \
                           WHERE cl.slice_sha256 = ?1 AND ck.payload IS NOT NULL";
        let by_id = "SELECT ck.att_id, ck.claim_id, ck.verdict, ck.payload, ck.signature, ck.isolation_tier, ck.fn_hash_alg, ck.fn_content_hash, ck.assumptions_count, ck.fail_input_hex, ck.fail_observable, ck.fail_pc \
                     FROM \"check\" AS ck JOIN claim AS cl ON cl.id = ck.claim_id \
                     WHERE cl.slice_sha256 = ?1 AND ck.payload IS NOT NULL";
        let mut stmt = match claims_conn.prepare(by_claim_id) {
            Ok(s) => s,
            Err(_) => match claims_conn.prepare(by_id) {
                Ok(s) => s,
                Err(_) => return Ok(Vec::new()),
            },
        };
        let rows = stmt
            .query_map([ws], map_full_check_row)
            .map_err(|e| CliError::internal(format!("E_INTERNAL: verify check query: {e}")))?;
        for r in rows {
            out.push(r.map_err(|e| CliError::internal(format!("E_INTERNAL: check row: {e}")))?);
        }
    } else {
        let sql = "SELECT att_id, claim_id, verdict, payload, signature, isolation_tier, fn_hash_alg, fn_content_hash, assumptions_count, fail_input_hex, fail_observable, fail_pc \
                   FROM \"check\" WHERE payload IS NOT NULL";
        let Ok(mut stmt) = claims_conn.prepare(sql) else {
            return Ok(Vec::new());
        };
        let rows = stmt
            .query_map([], map_full_check_row)
            .map_err(|e| CliError::internal(format!("E_INTERNAL: verify check query: {e}")))?;
        for r in rows {
            out.push(r.map_err(|e| CliError::internal(format!("E_INTERNAL: check row: {e}")))?);
        }
    }
    Ok(out)
}

pub fn load_job_from_snapshot(jobs_db: &Path, job_id: &JobId) -> Result<Option<JobRow>, CliError> {
    if !jobs_db.is_file() {
        return Ok(None);
    }
    let conn = open_immutable_ro(jobs_db)?;
    let mut stmt = conn
        .prepare(
            "SELECT job_id, kind, slice_sha256, state, error_code, created_ms, updated_ms \
             FROM job WHERE job_id = ?1",
        )
        .map_err(|e| CliError::integrity(format!("E_INTEGRITY_FAILURE: jobs.db schema: {e}")))?;
    stmt.query_row([job_id.to_string()], |row| {
        Ok(JobRow {
            job_id: row.get::<_, String>(0)?,
            kind: row.get::<_, String>(1)?,
            slice_sha256: row.get::<_, Option<String>>(2)?,
            state: row.get::<_, String>(3)?,
            error_code: row.get::<_, Option<i64>>(4)?,
            created_ms: row.get::<_, Option<i64>>(5)?,
            updated_ms: row.get::<_, Option<i64>>(6)?,
        })
    })
    .optional()
    .map_err(|e| CliError::internal(format!("E_INTERNAL: job lookup: {e}")))
}

// ---------------------------------------------------------------------------
// Agent-facing context queries (view trailers, status triage, idx search).
//
// Every helper introspects the live schema with `PRAGMA table_info` so older
// synthetic snapshots (no `sym` table, no `fn.sym`, legacy column names) degrade
// to fewer facts instead of failing.
// ---------------------------------------------------------------------------

/// Lowercase column names of `table`, or an empty list when the table is absent.
pub fn table_columns(conn: &Connection, table: &str) -> Vec<String> {
    let sql = format!("PRAGMA table_info(\"{table}\")");
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return Vec::new();
    };
    rows.filter_map(Result::ok)
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

/// Column sets of the `facts.db` tables the context queries read.
pub struct FactsSchema {
    pub fn_cols: Vec<String>,
    pub call_cols: Vec<String>,
    pub xref_cols: Vec<String>,
    pub str_cols: Vec<String>,
    pub imp_cols: Vec<String>,
    pub sym_cols: Vec<String>,
    pub seg_cols: Vec<String>,
}

pub(crate) fn has(cols: &[String], name: &str) -> bool {
    cols.iter().any(|c| c == name)
}

/// First of `candidates` present in `cols`, qualified by `alias`, else `fallback`.
pub(crate) fn pick(cols: &[String], alias: &str, candidates: &[&str], fallback: &str) -> String {
    candidates
        .iter()
        .find(|c| has(cols, c))
        .map(|c| format!("{alias}.{c}"))
        .unwrap_or_else(|| fallback.to_string())
}

impl FactsSchema {
    pub fn load(conn: &Connection) -> Self {
        Self {
            fn_cols: table_columns(conn, "fn"),
            call_cols: table_columns(conn, "call"),
            xref_cols: table_columns(conn, "xref"),
            str_cols: table_columns(conn, "str"),
            imp_cols: table_columns(conn, "imp"),
            sym_cols: table_columns(conn, "sym"),
            seg_cols: table_columns(conn, "seg"),
        }
    }

    pub(crate) fn has_call_graph(&self) -> bool {
        has(&self.call_cols, "caller_va") && has(&self.call_cols, "callee_va")
    }

    /// `str.va` joins `xref.to_va`; needed for every string cross-reference.
    pub(crate) fn has_str_va(&self) -> bool {
        has(&self.str_cols, "va") && has(&self.xref_cols, "to_va")
    }

    /// Expression for the function that owns an `xref` row aliased `x`.
    fn xref_fn_expr(&self) -> Option<String> {
        if has(&self.xref_cols, "fn_va") {
            Some("x.fn_va".to_string())
        } else if has(&self.xref_cols, "from_va") && has(&self.fn_cols, "entry_va") {
            Some(
                "(SELECT f2.entry_va FROM fn f2 WHERE f2.entry_va <= x.from_va ORDER BY f2.entry_va DESC LIMIT 1)"
                    .to_string(),
            )
        } else {
            None
        }
    }

    pub(crate) fn lib_expr(&self, alias: &str) -> String {
        pick(&self.fn_cols, alias, &["lib", "is_lib"], "0")
    }

    pub(crate) fn flags_expr(&self, alias: &str) -> String {
        pick(&self.fn_cols, alias, &["flags"], "0")
    }

    pub(crate) fn hash_expr(&self, alias: &str) -> String {
        pick(
            &self.fn_cols,
            alias,
            &["fn_content_hash", "fn_hash"],
            "NULL",
        )
    }

    /// Expression matching an `imp` row aliased `i` to a callee VA expression.
    pub(crate) fn imp_match(&self, callee: &str) -> Option<String> {
        let mut conds = Vec::new();
        for col in ["slot_va", "stub_va"] {
            if has(&self.imp_cols, col) {
                conds.push(format!("i.{col} = {callee}"));
            }
        }
        if conds.is_empty() {
            None
        } else {
            Some(conds.join(" OR "))
        }
    }
}

pub(crate) fn sql_u64(v: Option<i64>) -> u64 {
    v.unwrap_or(0).max(0) as u64
}

/// `fn.flags` as the `u32` bitmask it is written as; out-of-range values read as 0.
pub(crate) fn sql_flags(v: Option<i64>) -> u32 {
    v.and_then(|f| u32::try_from(f).ok()).unwrap_or(0)
}

pub(crate) fn opt_text(val: ValueRef<'_>) -> Option<String> {
    match val {
        ValueRef::Null => None,
        other => Some(value_ref_to_string(other)).filter(|s| !s.is_empty()),
    }
}

fn short_hash(full: Option<String>) -> Option<String> {
    full.map(|h| {
        let h = h.rsplit(':').next().unwrap_or(&h).to_string();
        h.chars().take(12).collect()
    })
}

pub(crate) fn ctx_err(what: &str, e: rusqlite::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: {what} query failed: {e}"))
}

/// Maximum callers listed in a function context trailer.
pub const CTX_MAX_CALLERS: usize = 12;
/// Maximum callees listed in a function context trailer.
pub const CTX_MAX_CALLEES: usize = 16;
/// Maximum referenced strings listed in a function context trailer.
pub const CTX_MAX_STRS: usize = 12;

/// Facts about one function for the `lyse view 0xVA` context trailer.
///
/// Every text field holds host-derived text only: allowlisted safe tokens,
/// `sub_<va>` names, or canonical handles (INV-RED-1..7).
#[derive(Debug, Clone, Default)]
pub struct FnContext {
    pub va: u64,
    pub size: u64,
    pub n_blocks: Option<u64>,
    pub lib: bool,
    /// `fn.name` (a safe token for library functions, `sub_<va>` otherwise).
    pub name: Option<String>,
    /// `fn.sym` symbol handle, when the format has one.
    pub sym: Option<String>,
    pub fn_hash_short: Option<String>,
    pub callers: Vec<u64>,
    pub callers_total: u64,
    /// Callee VA plus its raw name candidates (`imp.safe_token`, `fn.name`, `imp.handle`).
    pub callees: Vec<(u64, Option<String>)>,
    pub callees_total: u64,
    /// `str@...` handles referenced by the function.
    pub strs: Vec<String>,
    pub strs_total: u64,
    /// `fn.flags` bitmask (`lyse_proto::FN_FLAG_*`), 0 when the column is absent.
    pub flags: u32,
    /// Non-string data references into read-only segments, ascending by VA.
    pub data_refs: Vec<DataRef>,
}

/// Maximum read-only data references listed in a function context trailer.
pub const CTX_MAX_DATA_REFS: usize = 12;

/// One non-string data reference from a function into a read-only segment.
///
/// Holds only numbers and the closed `seg.perm` label, never target bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataRef {
    pub va: u64,
    pub perm: String,
    /// Offset of `va` in the sample (slice) file.
    pub file_off: u64,
    /// File-backed bytes left in the segment from `va` on.
    pub max_avail: u64,
    /// When T0 also recorded a short `str` run at `va` (e.g., binary tables like the
    /// AES S-box starting with 4 printable bytes `"c|w{"`), holds its `byte_len` so
    /// callers can distinguish NUL-terminated strings from binary tables.
    pub str_byte_len: Option<u64>,
}

impl WorkspaceSnapshot {
    /// Load the context trailer facts for function `va`, or `None` if `fn` has no row.
    pub fn load_fn_context(&self, va: u64) -> Result<Option<FnContext>, CliError> {
        let schema = FactsSchema::load(&self.facts);
        load_fn_context_with(&self.facts, &schema, va)
    }

    /// Single-pass triage summary for `lyse status`.
    pub fn load_triage_summary(&self) -> Result<TriageSummary, CliError> {
        let schema = FactsSchema::load(&self.facts);
        load_triage_summary_with(&self.facts, &schema, Some(&self.manifest))
    }

    /// Every string with its referencing functions, for `view idx/strings.tsv` search.
    pub fn load_strings_with_xrefs(
        &self,
        referenced_only: bool,
    ) -> Result<Vec<StrXrefRow>, CliError> {
        let schema = FactsSchema::load(&self.facts);
        load_strings_with_xrefs_with(&self.facts, &schema, referenced_only)
    }

    /// Function rows with graph degrees, for `view idx/functions.tsv` filtering.
    pub fn load_functions_for_view(
        &self,
        app_only: bool,
        sort: FnSort,
    ) -> Result<Vec<FnViewRow>, CliError> {
        let schema = FactsSchema::load(&self.facts);
        load_functions_for_view_with(&self.facts, &schema, app_only, sort)
    }

    /// Every function with its name and `f.sym` backing range, application functions
    /// first, for `lyse view --match` (no graph degrees, so it stays a single scan).
    pub fn load_fn_match_rows(&self) -> Result<Vec<FnMatchRow>, CliError> {
        let schema = FactsSchema::load(&self.facts);
        if !has(&schema.fn_cols, "entry_va") {
            return Ok(Vec::new());
        }
        let (join, off, len) = sym_backing_exprs(&schema);
        let lib = schema.lib_expr("f");
        let sql = format!(
            "SELECT f.entry_va, {name}, {sym}, {off}, {len} FROM fn f {join} \
             ORDER BY {lib} <> 0, f.entry_va",
            name = pick(&schema.fn_cols, "f", &["name"], "NULL"),
            sym = pick(&schema.fn_cols, "f", &["sym"], "NULL"),
            join = join.unwrap_or(""),
        );
        let mut stmt = self
            .facts
            .prepare(&sql)
            .map_err(|e| ctx_err("fn match", e))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(FnMatchRow {
                    va: r.get::<_, i64>(0)? as u64,
                    name: opt_text(r.get_ref_unwrap(1)),
                    sym: opt_text(r.get_ref_unwrap(2)),
                    sym_file_off: r.get::<_, Option<i64>>(3)?.map(|v| v.max(0) as u64),
                    sym_byte_len: r.get::<_, Option<i64>>(4)?.map(|v| v.max(0) as u64),
                })
            })
            .map_err(|e| ctx_err("fn match", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| ctx_err("fn match", e))?);
        }
        Ok(out)
    }

    /// The first `limit` application function VAs by entry VA, and the total count.
    pub fn load_app_fn_vas(&self, limit: usize) -> Result<(Vec<u64>, u64), CliError> {
        let schema = FactsSchema::load(&self.facts);
        if !has(&schema.fn_cols, "entry_va") {
            return Ok((Vec::new(), 0));
        }
        let lib = schema.lib_expr("f");
        let mut stmt = self
            .facts
            .prepare(&format!(
                "SELECT f.entry_va FROM fn f WHERE {lib} = 0 ORDER BY f.entry_va LIMIT ?1"
            ))
            .map_err(|e| ctx_err("app fns", e))?;
        let rows = stmt
            .query_map([limit as i64], |r| r.get::<_, i64>(0))
            .map_err(|e| ctx_err("app fns", e))?;
        let mut vas = Vec::new();
        for r in rows {
            vas.push(r.map_err(|e| ctx_err("app fns", e))? as u64);
        }
        let total = self
            .facts
            .query_row(
                &format!("SELECT COUNT(*) FROM fn f WHERE {lib} = 0"),
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v.max(0) as u64)
            .map_err(|e| ctx_err("app fns", e))?;
        Ok((vas, total))
    }

    /// Breadth-first call-graph slice: `seeds`, then the application functions they call
    /// directly, up to `depth` levels and `cap` VAs in total, in BFS order.
    pub fn expand_app_callees(
        &self,
        seeds: &[u64],
        depth: u8,
        cap: usize,
    ) -> Result<Vec<u64>, CliError> {
        let mut out: Vec<u64> = Vec::with_capacity(cap.min(64));
        for &s in seeds {
            if out.len() < cap && !out.contains(&s) {
                out.push(s);
            }
        }
        let schema = FactsSchema::load(&self.facts);
        if depth == 0 || !schema.has_call_graph() || !has(&schema.fn_cols, "entry_va") {
            return Ok(out);
        }
        let sql = format!(
            "SELECT DISTINCT c.callee_va FROM call c JOIN fn f ON f.entry_va = c.callee_va \
             WHERE c.caller_va = ?1 AND {lib} = 0 ORDER BY c.callee_va",
            lib = schema.lib_expr("f"),
        );
        let mut stmt = self
            .facts
            .prepare(&sql)
            .map_err(|e| ctx_err("call slice", e))?;
        let mut frontier: Vec<u64> = out.clone();
        for _ in 0..depth {
            let mut next = Vec::new();
            for &caller in &frontier {
                let rows = stmt
                    .query_map([caller as i64], |r| r.get::<_, i64>(0))
                    .map_err(|e| ctx_err("call slice", e))?;
                for r in rows {
                    let callee = r.map_err(|e| ctx_err("call slice", e))? as u64;
                    if out.len() >= cap {
                        return Ok(out);
                    }
                    if !out.contains(&callee) {
                        out.push(callee);
                        next.push(callee);
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
        Ok(out)
    }

    /// Stub targets for the non-application callees of `va`: an allowlisted import safe
    /// token when one names the callee, else `0x<va>`. Falls back to every callee when
    /// all of them are application functions.
    pub fn load_stub_targets(&self, va: u64, limit: usize) -> Result<Vec<String>, CliError> {
        let schema = FactsSchema::load(&self.facts);
        if !schema.has_call_graph() {
            return Ok(Vec::new());
        }
        let tok = match (
            schema.imp_match("c.callee_va"),
            has(&schema.imp_cols, "safe_token"),
        ) {
            (Some(cond), true) => format!("(SELECT i.safe_token FROM imp i WHERE {cond} LIMIT 1)"),
            _ => "NULL".to_string(),
        };
        let is_app = if has(&schema.fn_cols, "entry_va") {
            format!(
                "EXISTS (SELECT 1 FROM fn f WHERE f.entry_va = c.callee_va AND {} = 0)",
                schema.lib_expr("f")
            )
        } else {
            "0".to_string()
        };
        let fn_name = if has(&schema.fn_cols, "name") {
            "(SELECT f.name FROM fn f WHERE f.entry_va = c.callee_va)"
        } else {
            "NULL"
        };
        let sql = format!(
            "SELECT c.callee_va, {tok}, {is_app}, {fn_name} \
             FROM (SELECT DISTINCT callee_va FROM call WHERE caller_va = ?1 AND callee_va <> 0 ORDER BY callee_va) AS c"
        );
        let mut stmt = self
            .facts
            .prepare(&sql)
            .map_err(|e| ctx_err("stub targets", e))?;
        let rows = stmt
            .query_map([va as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    opt_text(r.get_ref_unwrap(1)),
                    r.get::<_, Option<i64>>(2)?.unwrap_or(0) != 0,
                    opt_text(r.get_ref_unwrap(3)),
                ))
            })
            .map_err(|e| ctx_err("stub targets", e))?;
        let mut external = Vec::new();
        let mut internal = Vec::new();
        for r in rows {
            let (callee, tok, app, name) = r.map_err(|e| ctx_err("stub targets", e))?;
            // `--stub` accepts only allowlisted import tokens; anything else is a VA.
            let allowlisted = |t: &String| lyse_proto::token::lookup_safe_token(t).is_some();
            let target = tok
                .filter(allowlisted)
                .or_else(|| name.filter(|n| !app && allowlisted(n)))
                .unwrap_or_else(|| format!("0x{callee:x}"));
            if app {
                internal.push(target);
            } else {
                external.push(target);
            }
        }
        let all = if external.is_empty() {
            internal
        } else {
            external
        };
        let mut out: Vec<String> = Vec::new();
        for t in all {
            if out.len() < limit && !out.contains(&t) {
                out.push(t);
            }
        }
        Ok(out)
    }
}

/// One `fn` row for `lyse view --match`: names, handle, and `f.sym` backing range.
#[derive(Debug, Clone)]
pub struct FnMatchRow {
    pub va: u64,
    pub name: Option<String>,
    pub sym: Option<String>,
    pub sym_file_off: Option<u64>,
    pub sym_byte_len: Option<u64>,
}

fn load_fn_context_with(
    conn: &Connection,
    schema: &FactsSchema,
    va: u64,
) -> Result<Option<FnContext>, CliError> {
    if !has(&schema.fn_cols, "entry_va") {
        return Ok(None);
    }
    let va_i = va as i64;
    let sql = format!(
        "SELECT {size}, {blocks}, {lib}, {name}, {sym}, {hash}, {flags} FROM fn f WHERE f.entry_va = ?1",
        size = pick(&schema.fn_cols, "f", &["size"], "0"),
        blocks = pick(&schema.fn_cols, "f", &["n_blocks"], "NULL"),
        lib = schema.lib_expr("f"),
        name = pick(&schema.fn_cols, "f", &["name"], "NULL"),
        sym = pick(&schema.fn_cols, "f", &["sym"], "NULL"),
        hash = schema.hash_expr("f"),
        flags = schema.flags_expr("f"),
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| ctx_err("fn context", e))?;
    let base = stmt
        .query_row([va_i], |r| {
            Ok(FnContext {
                va,
                size: sql_u64(r.get::<_, Option<i64>>(0)?),
                n_blocks: r.get::<_, Option<i64>>(1)?.map(|v| v.max(0) as u64),
                lib: r.get::<_, Option<i64>>(2)?.unwrap_or(0) != 0,
                name: opt_text(r.get_ref_unwrap(3)),
                sym: opt_text(r.get_ref_unwrap(4)),
                fn_hash_short: short_hash(opt_text(r.get_ref_unwrap(5))),
                flags: sql_flags(r.get::<_, Option<i64>>(6)?),
                ..FnContext::default()
            })
        })
        .optional()
        .map_err(|e| ctx_err("fn context", e))?;
    let Some(mut ctx) = base else {
        return Ok(None);
    };

    if schema.has_call_graph() {
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT caller_va FROM call WHERE callee_va = ?1 AND caller_va <> 0 \
                 ORDER BY caller_va LIMIT ?2",
            )
            .map_err(|e| ctx_err("callers", e))?;
        let rows = stmt
            .query_map(rusqlite::params![va_i, CTX_MAX_CALLERS as i64], |r| {
                r.get::<_, i64>(0)
            })
            .map_err(|e| ctx_err("callers", e))?;
        for r in rows {
            ctx.callers
                .push(r.map_err(|e| ctx_err("callers", e))? as u64);
        }
        ctx.callers_total = conn
            .query_row(
                "SELECT COUNT(DISTINCT caller_va) FROM call WHERE callee_va = ?1 AND caller_va <> 0",
                [va_i],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v.max(0) as u64)
            .map_err(|e| ctx_err("callers", e))?;

        let tok = match (
            schema.imp_match("c.callee_va"),
            has(&schema.imp_cols, "safe_token"),
        ) {
            (Some(cond), true) => format!("(SELECT i.safe_token FROM imp i WHERE {cond} LIMIT 1)"),
            _ => "NULL".to_string(),
        };
        let imp_handle = match (
            schema.imp_match("c.callee_va"),
            has(&schema.imp_cols, "handle"),
        ) {
            (Some(cond), true) => format!("(SELECT i.handle FROM imp i WHERE {cond} LIMIT 1)"),
            _ => "NULL".to_string(),
        };
        let fn_name = if has(&schema.fn_cols, "name") {
            "(SELECT f.name FROM fn f WHERE f.entry_va = c.callee_va)".to_string()
        } else {
            "NULL".to_string()
        };
        let sql = format!(
            "SELECT c.callee_va, {tok}, {fn_name}, {imp_handle} \
             FROM (SELECT DISTINCT callee_va FROM call WHERE caller_va = ?1 ORDER BY callee_va LIMIT ?2) AS c"
        );
        let mut stmt = conn.prepare(&sql).map_err(|e| ctx_err("callees", e))?;
        let rows = stmt
            .query_map(rusqlite::params![va_i, CTX_MAX_CALLEES as i64], |r| {
                let callee = r.get::<_, i64>(0)? as u64;
                let tok = opt_text(r.get_ref_unwrap(1));
                let name = opt_text(r.get_ref_unwrap(2));
                let handle = opt_text(r.get_ref_unwrap(3));
                Ok((callee, safe_callee_name(tok, name, handle)))
            })
            .map_err(|e| ctx_err("callees", e))?;
        for r in rows {
            ctx.callees.push(r.map_err(|e| ctx_err("callees", e))?);
        }
        ctx.callees_total = conn
            .query_row(
                "SELECT COUNT(DISTINCT callee_va) FROM call WHERE caller_va = ?1",
                [va_i],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v.max(0) as u64)
            .map_err(|e| ctx_err("callees", e))?;
    }

    if schema.has_str_va() && has(&schema.str_cols, "handle") {
        let owner = if has(&schema.xref_cols, "fn_va") {
            Some("x.fn_va = ?1".to_string())
        } else if has(&schema.xref_cols, "from_va") {
            Some(format!(
                "x.from_va >= ?1 AND x.from_va < ?1 + {}",
                ctx.size.max(1)
            ))
        } else {
            None
        };
        if let Some(owner) = owner {
            let sql = format!(
                "SELECT s.va, s.handle FROM xref x JOIN str s ON s.va = x.to_va WHERE {owner} \
                 GROUP BY s.va ORDER BY s.va LIMIT ?2"
            );
            let mut stmt = conn.prepare(&sql).map_err(|e| ctx_err("strs", e))?;
            let rows = stmt
                .query_map(rusqlite::params![va_i, CTX_MAX_STRS as i64], |r| {
                    r.get::<_, String>(1)
                })
                .map_err(|e| ctx_err("strs", e))?;
            for r in rows {
                let h = r.map_err(|e| ctx_err("strs", e))?;
                if is_canonical_handle(&h) {
                    ctx.strs.push(h);
                }
            }
            let sql = format!(
                "SELECT COUNT(DISTINCT s.va) FROM xref x JOIN str s ON s.va = x.to_va WHERE {owner}"
            );
            ctx.strs_total = conn
                .query_row(&sql, [va_i], |r| r.get::<_, i64>(0))
                .map(|v| v.max(0) as u64)
                .map_err(|e| ctx_err("strs", e))?;
        }
    }

    ctx.data_refs = load_data_refs(conn, schema, va)?;
    Ok(Some(ctx))
}

/// Non-string data `xref` targets of `va` inside read-only segments (`r--`, `rodata`,
/// `const`, or `r-x` outside any function body such as Mach-O `__TEXT,__const`), via the
/// `(fn_va, from_va)` index and a `LIMIT`, so it stays cheap on any binary size.
/// Returns only VAs, offsets, optional short-string lengths, and the closed `seg.perm` label.
fn load_data_refs(
    conn: &Connection,
    schema: &FactsSchema,
    va: u64,
) -> Result<Vec<DataRef>, CliError> {
    let seg = &schema.seg_cols;
    if !has(&schema.xref_cols, "fn_va")
        || !has(&schema.xref_cols, "to_va")
        || !has(seg, "va")
        || !has(seg, "file_off")
        || !has(seg, "file_size")
    {
        return Ok(Vec::new());
    }
    let perm = pick(seg, "s", &["perm", "perms"], "NULL");
    let kind = pick(seg, "s", &["kind"], "NULL");
    let has_str_va = has(&schema.str_cols, "va");
    let has_str_len = has_str_va && has(&schema.str_cols, "byte_len");
    let (str_join, str_filter, str_len_expr) = if has_str_len {
        (
            "LEFT JOIN str st ON st.va = x.to_va",
            "AND (st.va IS NULL OR st.byte_len <= 16)",
            "st.byte_len",
        )
    } else if has_str_va {
        (
            "",
            "AND NOT EXISTS (SELECT 1 FROM str st WHERE st.va = x.to_va)",
            "NULL",
        )
    } else {
        ("", "", "NULL")
    };
    let rx_outside_fn = if has(&schema.fn_cols, "entry_va") && has(&schema.fn_cols, "size") {
        format!(
            "OR ({perm} = 'r-x' AND NOT EXISTS (\
                SELECT 1 FROM fn f \
                WHERE f.entry_va = (SELECT MAX(f2.entry_va) FROM fn f2 WHERE f2.entry_va <= x.to_va) \
                  AND x.to_va < f.entry_va + f.size\
            ))"
        )
    } else {
        String::new()
    };
    let not_code = if has(&schema.xref_cols, "kind") {
        "AND x.kind NOT IN ('call', 'branch')"
    } else {
        ""
    };
    let sql = format!(
        "SELECT x.to_va, {perm}, s.file_off + (x.to_va - s.va), s.file_size - (x.to_va - s.va), {str_len_expr} \
         FROM xref x \
         JOIN seg s ON s.va = (SELECT s2.va FROM seg s2 WHERE s2.va <= x.to_va ORDER BY s2.va DESC LIMIT 1) \
         {str_join} \
         WHERE x.fn_va = ?1 AND x.to_va < s.va + s.file_size \
           AND ({perm} = 'r--' OR {kind} IN ('rodata', 'const') {rx_outside_fn}) {str_filter} {not_code} \
         GROUP BY x.to_va ORDER BY x.to_va LIMIT ?2",
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| ctx_err("data refs", e))?;
    let rows = stmt
        .query_map(
            rusqlite::params![va as i64, CTX_MAX_DATA_REFS as i64],
            |r| {
                Ok(DataRef {
                    va: r.get::<_, i64>(0)? as u64,
                    perm: opt_text(r.get_ref_unwrap(1)).unwrap_or_default(),
                    file_off: sql_u64(r.get::<_, Option<i64>>(2)?),
                    max_avail: sql_u64(r.get::<_, Option<i64>>(3)?),
                    str_byte_len: r.get::<_, Option<i64>>(4)?.map(|v| v.max(0) as u64),
                })
            },
        )
        .map_err(|e| ctx_err("data refs", e))?;
    let mut out = Vec::new();
    for r in rows {
        let d = r.map_err(|e| ctx_err("data refs", e))?;
        if d.max_avail > 0 {
            out.push(d);
        }
    }
    Ok(out)
}

/// `true` iff `s` is an exact canonical `str@`/`sym@` handle (never raw target text).
pub fn is_canonical_handle(s: &str) -> bool {
    s.parse::<Handle>().is_ok_and(|h| h.to_string() == s)
}

/// Pick a printable callee name: an allowlisted safe token, else a canonical handle.
pub(crate) fn safe_callee_name(
    tok: Option<String>,
    fn_name: Option<String>,
    imp_handle: Option<String>,
) -> Option<String> {
    tok.filter(|t| lyse_proto::token::is_safe_token(t))
        .or_else(|| fn_name.filter(|n| lyse_proto::token::is_safe_token(n)))
        .or_else(|| imp_handle.filter(|h| is_canonical_handle(h)))
}

/// One ranked application function in the `lyse status` triage block.
#[derive(Debug, Clone)]
pub struct TopFn {
    pub va: u64,
    pub size: u64,
    pub blocks: Option<u64>,
    pub in_deg: u64,
    pub out_deg: u64,
    pub strs: u64,
    pub sym_present: bool,
    /// `fn.flags` bitmask (`lyse_proto::FN_FLAG_*`).
    pub flags: u32,
}

/// `lyse status` triage facts.
#[derive(Debug, Clone, Default)]
pub struct TriageSummary {
    pub format: Option<String>,
    /// `(name, count)` in display order; tables missing from the snapshot are omitted.
    pub counts: Vec<(&'static str, u64)>,
    pub top_fns: Vec<TopFn>,
    /// `true` when `top_fns` lists every application function (small binaries).
    pub all_app_fns: bool,
    /// Allowlisted import safe tokens with their distinct caller counts.
    pub safe_imports: Vec<(String, u64)>,
    pub safe_imports_total: u64,
}

/// Functions listed in the triage block.
pub const TRIAGE_TOP_FNS: usize = 8;
/// At or below this many application functions, the triage block lists all of them.
pub const TRIAGE_ALL_APP_FNS: usize = 24;
/// Safe-token imports listed in the triage block.
pub const TRIAGE_SAFE_IMPORTS: usize = 25;

fn degree_ctes(schema: &FactsSchema) -> Option<&'static str> {
    schema.has_call_graph().then_some(
        "ind AS (SELECT callee_va AS va, COUNT(DISTINCT caller_va) AS n FROM call WHERE caller_va <> 0 GROUP BY callee_va), \
         outd AS (SELECT caller_va AS va, COUNT(DISTINCT callee_va) AS n FROM call GROUP BY caller_va)",
    )
}

/// Above this function count, `lyse status` reads table counts from `MANIFEST`
/// and avoids full-table `call`/`xref` `GROUP BY` scans so G-READ stays <= 5 ms.
const TRIAGE_FULL_SCAN_MAX_FNS: u64 = 2_000;

fn load_triage_summary_with(
    conn: &Connection,
    schema: &FactsSchema,
    manifest: Option<&Manifest>,
) -> Result<TriageSummary, CliError> {
    let mut out = TriageSummary {
        format: conn
            .query_row("SELECT value FROM meta WHERE key = 'format'", [], |r| {
                Ok(opt_text(r.get_ref_unwrap(0)))
            })
            .optional()
            .ok()
            .flatten()
            .flatten(),
        ..TriageSummary::default()
    };

    let manifest_total_fns = manifest.map(|m| m.app_fns.saturating_add(m.lib_fns));
    let large_snapshot = manifest_total_fns.is_some_and(|n| n > TRIAGE_FULL_SCAN_MAX_FNS);

    if large_snapshot {
        let m = manifest.expect("checked Some");
        let idx_rows = |names: &[&str]| -> Option<u64> {
            names
                .iter()
                .find_map(|name| m.idx_files.get(*name).map(|e| e.rows))
        };
        if let Some(n) = idx_rows(&["segments.tsv", "segs.tsv"]) {
            out.counts.push(("segs", n));
        }
        out.counts.push(("app_fns", m.app_fns));
        out.counts.push(("lib_fns", m.lib_fns));
        if let Some(n) = idx_rows(&["imports.tsv", "imps.tsv"]) {
            out.counts.push(("imps", n));
        }
        if has(&schema.imp_cols, "safe_token")
            && let Ok(n) = conn.query_row(
                "SELECT COUNT(*) FROM imp WHERE safe_token IS NOT NULL AND safe_token <> ''",
                [],
                |r| r.get::<_, i64>(0),
            )
        {
            out.counts.push(("safe_imps", n.max(0) as u64));
        }
        if let Some(n) = idx_rows(&["strings.tsv", "strs.tsv"]) {
            out.counts.push(("strs", n));
        }
        if let Some(n) = idx_rows(&["calls.tsv"]) {
            out.counts.push(("calls", n));
        }
        if let Some(n) = idx_rows(&["xrefs.tsv"]) {
            out.counts.push(("xrefs", n));
        }
    } else {
        // Counts in one statement; absent tables are skipped.
        let mut parts: Vec<(&'static str, String)> = Vec::new();
        if !schema.seg_cols.is_empty() {
            parts.push(("segs", "(SELECT COUNT(*) FROM seg)".into()));
        }
        if !schema.fn_cols.is_empty() {
            parts.push((
                "app_fns",
                format!(
                    "(SELECT COUNT(*) FROM fn f WHERE {} = 0)",
                    schema.lib_expr("f")
                ),
            ));
            parts.push((
                "lib_fns",
                format!(
                    "(SELECT COUNT(*) FROM fn f WHERE {} <> 0)",
                    schema.lib_expr("f")
                ),
            ));
        }
        if !schema.imp_cols.is_empty() {
            parts.push(("imps", "(SELECT COUNT(*) FROM imp)".into()));
            if has(&schema.imp_cols, "safe_token") {
                parts.push((
                    "safe_imps",
                    "(SELECT COUNT(*) FROM imp WHERE safe_token IS NOT NULL AND safe_token <> '')"
                        .into(),
                ));
            }
        }
        if !schema.sym_cols.is_empty() {
            parts.push(("syms", "(SELECT COUNT(*) FROM sym)".into()));
        }
        if !schema.str_cols.is_empty() {
            parts.push(("strs", "(SELECT COUNT(*) FROM str)".into()));
            if schema.has_str_va() {
                parts.push((
                    "xref_strs",
                    "(SELECT COUNT(*) FROM str s WHERE EXISTS (SELECT 1 FROM xref x WHERE x.to_va = s.va))"
                        .into(),
                ));
            }
        }
        if !schema.call_cols.is_empty() {
            parts.push(("calls", "(SELECT COUNT(*) FROM call)".into()));
        }
        if !schema.xref_cols.is_empty() {
            parts.push(("xrefs", "(SELECT COUNT(*) FROM xref)".into()));
        }
        if !parts.is_empty() {
            let sql = format!(
                "SELECT {}",
                parts
                    .iter()
                    .map(|(_, e)| e.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let vals: Vec<u64> = conn
                .query_row(&sql, [], |r| {
                    (0..parts.len())
                        .map(|i| r.get::<_, Option<i64>>(i).map(sql_u64))
                        .collect()
                })
                .map_err(|e| ctx_err("triage counts", e))?;
            out.counts = parts.iter().map(|(n, _)| *n).zip(vals).collect();
        }
    }

    // Small binaries list every application function; others list the top few.
    let app_fns = out
        .counts
        .iter()
        .find(|(k, _)| *k == "app_fns")
        .map(|(_, n)| *n)
        .or_else(|| manifest.map(|m| m.app_fns));
    out.all_app_fns = app_fns.is_some_and(|n| n <= TRIAGE_ALL_APP_FNS as u64);
    let top_limit = if out.all_app_fns {
        TRIAGE_ALL_APP_FNS
    } else {
        TRIAGE_TOP_FNS
    };

    // Top application functions: full call-graph degree ranking on small/medium
    // binaries, or indexed sample + per-row degree lookups on very large binaries.
    if has(&schema.fn_cols, "entry_va") {
        if large_snapshot {
            let sql = format!(
                "SELECT f.entry_va, {size}, {blocks}, {sym}, {flags} \
                 FROM fn f WHERE {lib} = 0 ORDER BY f.entry_va ASC LIMIT {top_limit}",
                size = pick(&schema.fn_cols, "f", &["size"], "0"),
                blocks = pick(&schema.fn_cols, "f", &["n_blocks"], "NULL"),
                sym = pick(&schema.fn_cols, "f", &["sym"], "NULL"),
                flags = schema.flags_expr("f"),
                lib = schema.lib_expr("f"),
            );
            let mut stmt = conn.prepare(&sql).map_err(|e| ctx_err("top fns", e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(TopFn {
                        va: r.get::<_, i64>(0)? as u64,
                        size: sql_u64(r.get::<_, Option<i64>>(1)?),
                        blocks: r.get::<_, Option<i64>>(2)?.map(|v| v.max(0) as u64),
                        in_deg: 0,
                        out_deg: 0,
                        strs: 0,
                        sym_present: !matches!(r.get_ref_unwrap(3), ValueRef::Null),
                        flags: sql_flags(r.get::<_, Option<i64>>(4)?),
                    })
                })
                .map_err(|e| ctx_err("top fns", e))?;
            for r in rows {
                out.top_fns.push(r.map_err(|e| ctx_err("top fns", e))?);
            }
            if schema.has_call_graph() {
                let mut in_stmt = conn
                    .prepare(
                        "SELECT COUNT(DISTINCT caller_va) FROM call WHERE callee_va = ?1 AND caller_va <> 0",
                    )
                    .map_err(|e| ctx_err("top fn in_deg", e))?;
                let mut out_stmt = conn
                    .prepare("SELECT COUNT(DISTINCT callee_va) FROM call WHERE caller_va = ?1")
                    .map_err(|e| ctx_err("top fn out_deg", e))?;
                for f in &mut out.top_fns {
                    let va_i = f.va as i64;
                    f.in_deg = in_stmt
                        .query_row([va_i], |r| r.get::<_, i64>(0))
                        .map(|v| v.max(0) as u64)
                        .map_err(|e| ctx_err("top fn in_deg", e))?;
                    f.out_deg = out_stmt
                        .query_row([va_i], |r| r.get::<_, i64>(0))
                        .map(|v| v.max(0) as u64)
                        .map_err(|e| ctx_err("top fn out_deg", e))?;
                }
            }
        } else {
            let (with, joins, ind, outd) = match degree_ctes(schema) {
                Some(ctes) => (
                    format!("WITH {ctes} "),
                    "LEFT JOIN ind ON ind.va = f.entry_va LEFT JOIN outd ON outd.va = f.entry_va",
                    "COALESCE(ind.n, 0)",
                    "COALESCE(outd.n, 0)",
                ),
                None => (String::new(), "", "0", "0"),
            };
            let sql = format!(
                "{with}SELECT f.entry_va, {size}, {blocks}, {ind}, {outd}, {sym}, {flags} \
                 FROM fn f {joins} WHERE {lib} = 0 \
                 ORDER BY {ind} + {outd} DESC, {size} DESC, f.entry_va ASC LIMIT {top_limit}",
                size = pick(&schema.fn_cols, "f", &["size"], "0"),
                blocks = pick(&schema.fn_cols, "f", &["n_blocks"], "NULL"),
                sym = pick(&schema.fn_cols, "f", &["sym"], "NULL"),
                flags = schema.flags_expr("f"),
                lib = schema.lib_expr("f"),
            );
            let mut stmt = conn.prepare(&sql).map_err(|e| ctx_err("top fns", e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(TopFn {
                        va: r.get::<_, i64>(0)? as u64,
                        size: sql_u64(r.get::<_, Option<i64>>(1)?),
                        blocks: r.get::<_, Option<i64>>(2)?.map(|v| v.max(0) as u64),
                        in_deg: sql_u64(r.get::<_, Option<i64>>(3)?),
                        out_deg: sql_u64(r.get::<_, Option<i64>>(4)?),
                        strs: 0,
                        sym_present: !matches!(r.get_ref_unwrap(5), ValueRef::Null),
                        flags: sql_flags(r.get::<_, Option<i64>>(6)?),
                    })
                })
                .map_err(|e| ctx_err("top fns", e))?;
            for r in rows {
                out.top_fns.push(r.map_err(|e| ctx_err("top fns", e))?);
            }
        }
        if schema.has_str_va() && has(&schema.xref_cols, "fn_va") {
            let mut stmt = conn
                .prepare(
                    "SELECT COUNT(DISTINCT s.va) FROM xref x JOIN str s ON s.va = x.to_va WHERE x.fn_va = ?1",
                )
                .map_err(|e| ctx_err("top fn strs", e))?;
            for f in &mut out.top_fns {
                f.strs = stmt
                    .query_row([f.va as i64], |r| r.get::<_, i64>(0))
                    .map(|v| v.max(0) as u64)
                    .map_err(|e| ctx_err("top fn strs", e))?;
            }
        }
    }

    // Allowlisted imports ranked by distinct callers via indexed `idx_call_callee` lookups
    // (avoiding an unindexed `slot_va = callee_va OR stub_va = callee_va` nested-loop join).
    if has(&schema.imp_cols, "safe_token") {
        let has_stub = has(&schema.imp_cols, "stub_va");
        let has_slot = has(&schema.imp_cols, "slot_va");
        let callers_expr = if !schema.has_call_graph() || (!has_stub && !has_slot) {
            "0".to_string()
        } else if has_stub && has_slot {
            "SUM(\
                (SELECT COUNT(DISTINCT c.caller_va) FROM call c WHERE c.callee_va = i.stub_va)\
                + CASE WHEN i.slot_va IS NOT NULL AND (i.stub_va IS NULL OR i.slot_va <> i.stub_va)\
                       THEN (SELECT COUNT(DISTINCT c.caller_va) FROM call c WHERE c.callee_va = i.slot_va)\
                       ELSE 0 END\
             )"
            .to_string()
        } else {
            let col = if has_stub { "stub_va" } else { "slot_va" };
            format!(
                "SUM((SELECT COUNT(DISTINCT c.caller_va) FROM call c WHERE c.callee_va = i.{col}))"
            )
        };
        let sql = format!(
            "SELECT i.safe_token, {callers_expr} AS n FROM imp i \
             WHERE i.safe_token IS NOT NULL AND i.safe_token <> '' \
             GROUP BY i.safe_token ORDER BY n DESC, i.safe_token ASC"
        );
        let mut stmt = conn.prepare(&sql).map_err(|e| ctx_err("safe imports", e))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, sql_u64(r.get::<_, Option<i64>>(1)?)))
            })
            .map_err(|e| ctx_err("safe imports", e))?;
        for r in rows {
            let (tok, n) = r.map_err(|e| ctx_err("safe imports", e))?;
            if !lyse_proto::token::is_safe_token(&tok) {
                continue;
            }
            out.safe_imports_total += 1;
            if out.safe_imports.len() < TRIAGE_SAFE_IMPORTS {
                out.safe_imports.push((tok, n));
            }
        }
    }

    Ok(out)
}

/// One `str` row with the functions that reference it.
#[derive(Debug, Clone)]
pub struct StrXrefRow {
    pub handle: String,
    pub va: Option<u64>,
    pub file_off: u64,
    pub byte_len: u64,
    pub enc: String,
    pub blob_rel: Option<String>,
    /// Distinct referencing function entry VAs, ascending.
    pub fn_vas: Vec<u64>,
}

fn load_strings_with_xrefs_with(
    conn: &Connection,
    schema: &FactsSchema,
    referenced_only: bool,
) -> Result<Vec<StrXrefRow>, CliError> {
    let cols = &schema.str_cols;
    if !has(cols, "handle") || !has(cols, "file_off") {
        return Ok(Vec::new());
    }
    let va = if has(cols, "va") {
        "s.va".to_string()
    } else if has(cols, "loc_kind") && has(cols, "loc_val") {
        "CASE WHEN s.loc_kind = 'va' THEN s.loc_val END".to_string()
    } else {
        "NULL".to_string()
    };
    let sql = format!(
        "SELECT s.handle, {va}, s.file_off, {len}, {enc}, {blob} FROM str s ORDER BY {va}, s.handle",
        len = pick(cols, "s", &["byte_len", "len"], "0"),
        enc = pick(cols, "s", &["enc"], "'utf8'"),
        blob = pick(cols, "s", &["blob_rel"], "NULL"),
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| ctx_err("strings", e))?;
    let rows = stmt
        .query_map([], |r| {
            Ok(StrXrefRow {
                handle: r.get::<_, String>(0)?,
                va: r.get::<_, Option<i64>>(1)?.map(|v| v as u64),
                file_off: sql_u64(r.get::<_, Option<i64>>(2)?),
                byte_len: sql_u64(r.get::<_, Option<i64>>(3)?),
                enc: r
                    .get::<_, Option<String>>(4)?
                    .unwrap_or_else(|| "utf8".to_string()),
                blob_rel: r.get::<_, Option<String>>(5)?,
                fn_vas: Vec::new(),
            })
        })
        .map_err(|e| ctx_err("strings", e))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| ctx_err("strings", e))?);
    }

    let mut refs: std::collections::HashMap<u64, Vec<u64>> = std::collections::HashMap::new();
    if schema.has_str_va()
        && let Some(owner) = schema.xref_fn_expr()
    {
        let sql = format!(
            "SELECT DISTINCT x.to_va, {owner} FROM xref x WHERE x.to_va IN (SELECT va FROM str)"
        );
        let mut stmt = conn.prepare(&sql).map_err(|e| ctx_err("string xrefs", e))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Option<i64>>(1)?))
            })
            .map_err(|e| ctx_err("string xrefs", e))?;
        for r in rows {
            let (to, owner) = r.map_err(|e| ctx_err("string xrefs", e))?;
            if let Some(f) = owner.filter(|&f| f != 0) {
                refs.entry(to).or_default().push(f as u64);
            }
        }
    }
    for row in &mut out {
        if let Some(va) = row.va
            && let Some(mut fns) = refs.remove(&va)
        {
            fns.sort_unstable();
            fns.dedup();
            row.fn_vas = fns;
        }
    }
    if referenced_only {
        out.retain(|r| !r.fn_vas.is_empty());
    }
    Ok(out)
}

/// Sort order for `lyse view idx/functions.tsv --sort`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FnSort {
    Va,
    Size,
    /// `in_deg + out_deg` descending, then size descending.
    Centrality,
}

impl FnSort {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "va" => Some(Self::Va),
            "size" => Some(Self::Size),
            "centrality" => Some(Self::Centrality),
            _ => None,
        }
    }
}

/// One function row for filtered `lyse view idx/functions.tsv` output.
#[derive(Debug, Clone)]
pub struct FnViewRow {
    pub va: u64,
    pub size: u64,
    pub lib: bool,
    pub name: Option<String>,
    pub sym: Option<String>,
    pub sym_file_off: Option<u64>,
    pub sym_byte_len: Option<u64>,
    pub blocks: Option<u64>,
    pub in_deg: u64,
    pub out_deg: u64,
    pub strs: u64,
    pub hash12: Option<String>,
    pub flags: u32,
}

/// SQL resolving the backing bytes of `f.sym` the way `lookup_handle` does: the `sym`
/// table first, then `imp`. Returns `(join, file_off expr, byte_len expr)`.
fn sym_backing_exprs(schema: &FactsSchema) -> (Option<&'static str>, String, String) {
    let fn_sym = has(&schema.fn_cols, "sym");
    let has_sym_tbl = fn_sym
        && has(&schema.sym_cols, "handle")
        && has(&schema.sym_cols, "file_off")
        && has(&schema.sym_cols, "byte_len");
    let has_imp_tbl = fn_sym
        && has(&schema.imp_cols, "handle")
        && has(&schema.imp_cols, "file_off")
        && has(&schema.imp_cols, "byte_len");
    let join = has_sym_tbl.then_some("LEFT JOIN sym sy ON sy.handle = f.sym");
    let imp_off_subq =
        "(SELECT im.file_off FROM imp im WHERE im.handle = f.sym AND im.byte_len > 0 LIMIT 1)";
    let imp_len_subq =
        "(SELECT im.byte_len FROM imp im WHERE im.handle = f.sym AND im.byte_len > 0 LIMIT 1)";
    let (off, len) = match (has_sym_tbl, has_imp_tbl) {
        (true, true) => (
            format!("COALESCE(sy.file_off, {imp_off_subq})"),
            format!("COALESCE(sy.byte_len, {imp_len_subq})"),
        ),
        (true, false) => ("sy.file_off".to_string(), "sy.byte_len".to_string()),
        (false, true) => (imp_off_subq.to_string(), imp_len_subq.to_string()),
        (false, false) => ("NULL".to_string(), "NULL".to_string()),
    };
    (join, off, len)
}

fn load_functions_for_view_with(
    conn: &Connection,
    schema: &FactsSchema,
    app_only: bool,
    sort: FnSort,
) -> Result<Vec<FnViewRow>, CliError> {
    if !has(&schema.fn_cols, "entry_va") {
        return Ok(Vec::new());
    }
    let mut ctes: Vec<String> = Vec::new();
    let mut joins: Vec<String> = Vec::new();
    let (ind, outd) = if let Some(deg) = degree_ctes(schema) {
        ctes.push(deg.to_string());
        joins.push("LEFT JOIN ind ON ind.va = f.entry_va".into());
        joins.push("LEFT JOIN outd ON outd.va = f.entry_va".into());
        ("COALESCE(ind.n, 0)", "COALESCE(outd.n, 0)")
    } else {
        ("0", "0")
    };
    let strs = if schema.has_str_va() && has(&schema.xref_cols, "fn_va") {
        ctes.push(
            "sx AS (SELECT x.fn_va AS va, COUNT(DISTINCT x.to_va) AS n FROM xref x JOIN str s ON s.va = x.to_va GROUP BY x.fn_va)"
                .into(),
        );
        joins.push("LEFT JOIN sx ON sx.va = f.entry_va".into());
        "COALESCE(sx.n, 0)"
    } else {
        "0"
    };
    let fn_sym = has(&schema.fn_cols, "sym");
    let (sym_join, sym_off, sym_len) = sym_backing_exprs(schema);
    if let Some(j) = sym_join {
        joins.push(j.into());
    }
    let size = pick(&schema.fn_cols, "f", &["size"], "0");
    let lib = schema.lib_expr("f");
    let order = match sort {
        FnSort::Va => "f.entry_va ASC".to_string(),
        FnSort::Size => format!("{size} DESC, f.entry_va ASC"),
        FnSort::Centrality => format!("{ind} + {outd} DESC, {size} DESC, f.entry_va ASC"),
    };
    let flags_expr = if has(&schema.fn_cols, "flags") {
        "COALESCE(f.flags, 0)"
    } else {
        "0"
    };
    let sql = format!(
        "{with}SELECT f.entry_va, {size}, {lib}, {name}, {sym}, {sym_off}, {sym_len}, {blocks}, {ind}, {outd}, {strs}, {hash}, {flags_expr} \
         FROM fn f {joins} {filter} ORDER BY {order}",
        with = if ctes.is_empty() {
            String::new()
        } else {
            format!("WITH {} ", ctes.join(", "))
        },
        name = pick(&schema.fn_cols, "f", &["name"], "NULL"),
        sym = if fn_sym { "f.sym" } else { "NULL" },
        blocks = pick(&schema.fn_cols, "f", &["n_blocks"], "NULL"),
        hash = schema.hash_expr("f"),
        joins = joins.join(" "),
        filter = if app_only {
            format!("WHERE {lib} = 0")
        } else {
            String::new()
        },
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| ctx_err("functions", e))?;
    let rows = stmt
        .query_map([], |r| {
            Ok(FnViewRow {
                va: r.get::<_, i64>(0)? as u64,
                size: sql_u64(r.get::<_, Option<i64>>(1)?),
                lib: r.get::<_, Option<i64>>(2)?.unwrap_or(0) != 0,
                name: opt_text(r.get_ref_unwrap(3)),
                sym: opt_text(r.get_ref_unwrap(4)),
                sym_file_off: r.get::<_, Option<i64>>(5)?.map(|v| v.max(0) as u64),
                sym_byte_len: r.get::<_, Option<i64>>(6)?.map(|v| v.max(0) as u64),
                blocks: r.get::<_, Option<i64>>(7)?.map(|v| v.max(0) as u64),
                in_deg: sql_u64(r.get::<_, Option<i64>>(8)?),
                out_deg: sql_u64(r.get::<_, Option<i64>>(9)?),
                strs: sql_u64(r.get::<_, Option<i64>>(10)?),
                hash12: short_hash(opt_text(r.get_ref_unwrap(11))),
                flags: r.get::<_, Option<i64>>(12)?.unwrap_or(0).max(0) as u32,
            })
        })
        .map_err(|e| ctx_err("functions", e))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| ctx_err("functions", e))?);
    }
    Ok(out)
}

/// `(state, result_id, slice_sha256)` of a job in the published `pub/jobs.db` snapshot.
pub fn load_job_outcome(
    jobs_db: &Path,
    job_id: &JobId,
) -> Option<(String, Option<u64>, Option<String>)> {
    if !jobs_db.is_file() {
        return None;
    }
    let conn = open_immutable_ro(jobs_db).ok()?;
    let cols = table_columns(&conn, "job");
    let sql = format!(
        "SELECT j.state, {rid}, {slice} FROM job j WHERE j.job_id = ?1",
        rid = pick(&cols, "j", &["result_id"], "NULL"),
        slice = pick(&cols, "j", &["slice_sha256"], "NULL"),
    );
    conn.query_row(&sql, [job_id.to_string()], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<i64>>(1)?.map(|v| v as u64),
            r.get::<_, Option<String>>(2)?,
        ))
    })
    .optional()
    .ok()
    .flatten()
}

/// Function rows `(entry_va, content_hash)` of application functions, for transfer diffs.
pub fn load_app_fn_hashes(conn: &Connection) -> Vec<(u64, String)> {
    let cols = table_columns(conn, "fn");
    if !has(&cols, "entry_va") {
        return Vec::new();
    }
    let hash = pick(&cols, "f", &["fn_content_hash", "fn_hash"], "NULL");
    let lib = pick(&cols, "f", &["lib", "is_lib"], "0");
    let sql = format!(
        "SELECT f.entry_va, {hash} FROM fn f WHERE {lib} = 0 AND {hash} IS NOT NULL ORDER BY f.entry_va"
    );
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)? as u64,
            value_ref_to_string(r.get_ref_unwrap(1)),
        ))
    }) else {
        return Vec::new();
    };
    rows.filter_map(Result::ok).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Canonical `impl` value blob as `lyse-trust` `encode_claim_value` writes it.
    fn impl_blob(stubs: &[(u8, Vec<u8>)], domain: &[InputParamDomain]) -> Vec<u8> {
        let mut out = vec![5u8];
        let src = b"int f(int x) { return x; }";
        out.extend_from_slice(&(src.len() as u32).to_le_bytes());
        out.extend_from_slice(src);
        out.extend_from_slice(&(stubs.len() as u32).to_le_bytes());
        for (behavior, target) in stubs {
            out.extend_from_slice(target);
            out.extend_from_slice(&3u32.to_le_bytes());
            out.extend_from_slice(b"foo");
            out.push(2); // arity
            out.push(*behavior);
            match behavior {
                1 => out.extend_from_slice(&7u64.to_le_bytes()),
                2 => out.push(1),
                _ => {}
            }
        }
        out.extend_from_slice(&(domain.len() as u32).to_le_bytes());
        for p in domain {
            out.push(p.param_index);
            out.push(p.param_type.as_u8());
            out.extend_from_slice(&p.min_val.to_le_bytes());
            out.extend_from_slice(&p.max_val.to_le_bytes());
            out.push(u8::from(p.allow_null));
            out.extend_from_slice(&(p.boundary_values.len() as u32).to_le_bytes());
            for bv in &p.boundary_values {
                out.extend_from_slice(&bv.to_le_bytes());
            }
        }
        out
    }

    fn domain() -> Vec<InputParamDomain> {
        vec![
            InputParamDomain {
                param_index: 0,
                param_type: DomainParamType::PtrConstBuf,
                min_val: 0,
                max_val: 256,
                allow_null: true,
                boundary_values: vec![0, 16],
            },
            InputParamDomain {
                param_index: 1,
                param_type: DomainParamType::I64,
                min_val: -5,
                max_val: 5,
                allow_null: false,
                boundary_values: Vec::new(),
            },
        ]
    }

    #[test]
    fn decodes_impl_input_domain_after_stub_spec() {
        let mut va = vec![1u8];
        va.extend_from_slice(&0x401000u64.to_le_bytes());
        let mut tok = vec![2u8];
        tok.extend_from_slice(&3u16.to_le_bytes());
        let stubs = [(1u8, va.clone()), (2, tok), (3, va.clone()), (4, va)];
        assert_eq!(
            decode_impl_input_domain(&impl_blob(&stubs, &domain())),
            Some(domain())
        );
        assert_eq!(
            decode_impl_input_domain(&impl_blob(&[], &[])),
            Some(Vec::new())
        );
    }

    #[test]
    fn rejects_malformed_impl_blobs() {
        let good = impl_blob(&[], &domain());
        // Not an impl value, truncated, trailing garbage, unknown param type.
        let mut name = good.clone();
        name[0] = 1;
        assert_eq!(decode_impl_input_domain(&name), None);
        assert_eq!(decode_impl_input_domain(&good[..good.len() - 1]), None);
        let mut long = good.clone();
        long.push(0);
        assert_eq!(decode_impl_input_domain(&long), None);
        let mut bad_type = good.clone();
        // tag + len + source + stub count + param count, then param_index, param_type.
        let type_at = 1 + 4 + 26 + 4 + 4 + 1;
        bad_type[type_at] = 99;
        assert_eq!(decode_impl_input_domain(&bad_type), None);
        assert_eq!(decode_impl_input_domain(&[]), None);
    }

    #[test]
    fn loads_input_domain_from_claim_impl_then_claim() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE claim(id INTEGER PRIMARY KEY, value_blob BLOB NOT NULL);
             CREATE TABLE claim_impl(claim_id INTEGER PRIMARY KEY, source TEXT NOT NULL, value_blob BLOB NOT NULL);",
        )
        .unwrap();
        let blob = impl_blob(&[], &domain());
        conn.execute(
            "INSERT INTO claim VALUES (1, x''), (2, ?1), (3, x'01')",
            [&blob],
        )
        .unwrap();
        conn.execute("INSERT INTO claim_impl VALUES (1, 'src', ?1)", [&blob])
            .unwrap();
        assert_eq!(load_claim_input_domain(&conn, "1"), Some(domain()));
        assert_eq!(load_claim_input_domain(&conn, "2"), Some(domain()));
        assert_eq!(load_claim_input_domain(&conn, "3"), None);
        assert_eq!(load_claim_input_domain(&conn, "4"), None);
    }
}
