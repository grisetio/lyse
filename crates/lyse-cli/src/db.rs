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
        reason: None,
        coverage_hit: None,
        coverage_total: None,
    })
}

/// [`map_full_check_row`] plus `reason`, `coverage_hit`, `coverage_total` (columns 12..=14).
fn map_check_row_with_outcome(row: &Row<'_>) -> rusqlite::Result<CheckRow> {
    let mut ck = map_full_check_row(row)?;
    ck.reason = row.get::<_, Option<String>>(12)?.filter(|s| !s.is_empty());
    ck.coverage_hit = row
        .get::<_, Option<i64>>(13)?
        .and_then(|v| u32::try_from(v).ok());
    ck.coverage_total = row
        .get::<_, Option<i64>>(14)?
        .and_then(|v| u32::try_from(v).ok());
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
        "SELECT att_id, claim_id, verdict, payload, signature, isolation_tier, fn_hash_alg, fn_content_hash, assumptions_count, fail_input_hex, fail_observable, fail_pc, reason, coverage_hit, coverage_total {FILTER}"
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

fn has(cols: &[String], name: &str) -> bool {
    cols.iter().any(|c| c == name)
}

/// First of `candidates` present in `cols`, qualified by `alias`, else `fallback`.
fn pick(cols: &[String], alias: &str, candidates: &[&str], fallback: &str) -> String {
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

    fn has_call_graph(&self) -> bool {
        has(&self.call_cols, "caller_va") && has(&self.call_cols, "callee_va")
    }

    /// `str.va` joins `xref.to_va`; needed for every string cross-reference.
    fn has_str_va(&self) -> bool {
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

    fn lib_expr(&self, alias: &str) -> String {
        pick(&self.fn_cols, alias, &["lib", "is_lib"], "0")
    }

    fn hash_expr(&self, alias: &str) -> String {
        pick(
            &self.fn_cols,
            alias,
            &["fn_content_hash", "fn_hash"],
            "NULL",
        )
    }

    /// Expression matching an `imp` row aliased `i` to a callee VA expression.
    fn imp_match(&self, callee: &str) -> Option<String> {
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

fn sql_u64(v: Option<i64>) -> u64 {
    v.unwrap_or(0).max(0) as u64
}

fn opt_text(val: ValueRef<'_>) -> Option<String> {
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

fn ctx_err(what: &str, e: rusqlite::Error) -> CliError {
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
        "SELECT {size}, {blocks}, {lib}, {name}, {sym}, {hash} FROM fn f WHERE f.entry_va = ?1",
        size = pick(&schema.fn_cols, "f", &["size"], "0"),
        blocks = pick(&schema.fn_cols, "f", &["n_blocks"], "NULL"),
        lib = schema.lib_expr("f"),
        name = pick(&schema.fn_cols, "f", &["name"], "NULL"),
        sym = pick(&schema.fn_cols, "f", &["sym"], "NULL"),
        hash = schema.hash_expr("f"),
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

    Ok(Some(ctx))
}

/// `true` iff `s` is an exact canonical `str@`/`sym@` handle (never raw target text).
pub fn is_canonical_handle(s: &str) -> bool {
    s.parse::<Handle>().is_ok_and(|h| h.to_string() == s)
}

/// Pick a printable callee name: an allowlisted safe token, else a canonical handle.
fn safe_callee_name(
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
}

/// `lyse status` triage facts.
#[derive(Debug, Clone, Default)]
pub struct TriageSummary {
    pub format: Option<String>,
    /// `(name, count)` in display order; tables missing from the snapshot are omitted.
    pub counts: Vec<(&'static str, u64)>,
    pub top_fns: Vec<TopFn>,
    /// Allowlisted import safe tokens with their distinct caller counts.
    pub safe_imports: Vec<(String, u64)>,
    pub safe_imports_total: u64,
}

/// Functions listed in the triage block.
pub const TRIAGE_TOP_FNS: usize = 8;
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

    // Top application functions: full call-graph degree ranking on small/medium
    // binaries, or indexed sample + per-row degree lookups on very large binaries.
    if has(&schema.fn_cols, "entry_va") {
        if large_snapshot {
            let sql = format!(
                "SELECT f.entry_va, {size}, {blocks}, {sym} \
                 FROM fn f WHERE {lib} = 0 ORDER BY f.entry_va ASC LIMIT {TRIAGE_TOP_FNS}",
                size = pick(&schema.fn_cols, "f", &["size"], "0"),
                blocks = pick(&schema.fn_cols, "f", &["n_blocks"], "NULL"),
                sym = pick(&schema.fn_cols, "f", &["sym"], "NULL"),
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
                "{with}SELECT f.entry_va, {size}, {blocks}, {ind}, {outd}, {sym} \
                 FROM fn f {joins} WHERE {lib} = 0 \
                 ORDER BY {ind} + {outd} DESC, {size} DESC, f.entry_va ASC LIMIT {TRIAGE_TOP_FNS}",
                size = pick(&schema.fn_cols, "f", &["size"], "0"),
                blocks = pick(&schema.fn_cols, "f", &["n_blocks"], "NULL"),
                sym = pick(&schema.fn_cols, "f", &["sym"], "NULL"),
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
    let has_sym_tbl = fn_sym
        && has(&schema.sym_cols, "handle")
        && has(&schema.sym_cols, "file_off")
        && has(&schema.sym_cols, "byte_len");
    let has_imp_tbl = fn_sym
        && has(&schema.imp_cols, "handle")
        && has(&schema.imp_cols, "file_off")
        && has(&schema.imp_cols, "byte_len");
    if has_sym_tbl {
        joins.push("LEFT JOIN sym sy ON sy.handle = f.sym".into());
    }
    let imp_off_subq =
        "(SELECT im.file_off FROM imp im WHERE im.handle = f.sym AND im.byte_len > 0 LIMIT 1)";
    let imp_len_subq =
        "(SELECT im.byte_len FROM imp im WHERE im.handle = f.sym AND im.byte_len > 0 LIMIT 1)";
    let (sym_off, sym_len) = match (has_sym_tbl, has_imp_tbl) {
        (true, true) => (
            format!("COALESCE(sy.file_off, {imp_off_subq})"),
            format!("COALESCE(sy.byte_len, {imp_len_subq})"),
        ),
        (true, false) => ("sy.file_off".to_string(), "sy.byte_len".to_string()),
        (false, true) => (imp_off_subq.to_string(), imp_len_subq.to_string()),
        (false, false) => ("NULL".to_string(), "NULL".to_string()),
    };
    let size = pick(&schema.fn_cols, "f", &["size"], "0");
    let lib = schema.lib_expr("f");
    let order = match sort {
        FnSort::Va => "f.entry_va ASC".to_string(),
        FnSort::Size => format!("{size} DESC, f.entry_va ASC"),
        FnSort::Centrality => format!("{ind} + {outd} DESC, {size} DESC, f.entry_va ASC"),
    };
    let sql = format!(
        "{with}SELECT f.entry_va, {size}, {lib}, {name}, {sym}, {sym_off}, {sym_len}, {blocks}, {ind}, {outd}, {strs}, {hash} \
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
