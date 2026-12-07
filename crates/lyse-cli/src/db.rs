#![forbid(unsafe_code)]

//! Read-only immutable SQLite snapshot access, INV-GEN-1 verification, authorizer,
//! and progress handler (§3.3, §4.2, INV-DB-2).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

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
                if let Ok(mut stmt) = self
                    .facts
                    .prepare("SELECT file_off, byte_len FROM imp WHERE handle = ?1")
                {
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
    })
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
    let sql = "SELECT att_id, claim_id, verdict, payload, signature, isolation_tier, fn_hash_alg, fn_content_hash, assumptions_count, fail_input_hex, fail_observable, fail_pc \
               FROM \"check\" \
               WHERE claim_id = ?1 AND mode = ?2 AND mode <> 'mech' AND att_id IS NOT NULL AND created_seq > ?3 \
               ORDER BY created_seq ASC, att_id ASC";
    let Ok(mut stmt) = claims_conn.prepare(sql) else {
        return Ok(Vec::new());
    };
    let after = i64::try_from(after_seq).unwrap_or(i64::MAX);
    let rows = stmt
        .query_map(rusqlite::params![claim_id, mode, after], map_full_check_row)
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
    let full_sql = "SELECT att_id, claim_id, verdict, payload, signature, isolation_tier, fn_hash_alg, fn_content_hash, assumptions_count, fail_input_hex, fail_observable, fail_pc \
                    FROM \"check\" WHERE att_id = ?1";
    let mut stmt = claims_conn.prepare(full_sql).map_err(|e| {
        CliError::integrity(format!("E_INTEGRITY_FAILURE: check table schema: {e}"))
    })?;
    stmt.query_row([att_id], map_full_check_row)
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
