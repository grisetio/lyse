#![forbid(unsafe_code)]

//! Whole-graph `facts.db` reads for `lyse diff`, `lyse query paths|consts|suspicious`,
//! and `--rodata` table extents.
//!
//! Every value returned here is a VA, a number, a closed label, a hex hash, an
//! allowlisted safe token, a `sub_<va>` name, or a canonical `str@`/`sym@` handle;
//! no target text is ever read (INV-RED-1..7).

use std::collections::HashMap;

use rusqlite::{OptionalExtension, params};

use crate::db::{
    FactsSchema, WorkspaceSnapshot, ctx_err, has, is_canonical_handle, opt_text, pick, sql_flags,
    sql_u64,
};
use crate::error::CliError;

/// The 12 hex digits after `#` of a canonical handle: SHA-256 of the raw bytes, so two
/// workspaces agree on it whenever the underlying string or symbol is identical.
pub fn handle_hash12(h: &str) -> Option<&str> {
    if !is_canonical_handle(h) {
        return None;
    }
    h.rsplit_once('#').map(|(_, hash)| hash)
}

/// `true` for an allowlisted safe token or a host-derived `sub_<hex>` name.
pub fn is_printable_name(s: &str) -> bool {
    lyse_proto::token::is_safe_token(s)
        || s.strip_prefix("sub_")
            .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// One function row for cross-workspace diffing.
#[derive(Debug, Clone)]
pub struct DiffFn {
    pub va: u64,
    pub size: u64,
    pub lib: bool,
    pub blocks: Option<u64>,
    /// Safe token or `sub_<va>` name only.
    pub name: Option<String>,
    /// Canonical `fn.sym` handle.
    pub sym: Option<String>,
    pub hash: Option<String>,
    pub flags: u32,
}

impl DiffFn {
    /// VA-independent symbol identity: the hash part of `fn.sym`.
    pub fn sym_key(&self) -> Option<&str> {
        self.sym.as_deref().and_then(handle_hash12)
    }

    /// Printable name: a safe token (never `sub_<va>`, which differs across builds).
    pub fn token(&self) -> Option<&str> {
        self.name
            .as_deref()
            .filter(|n| lyse_proto::token::is_safe_token(n))
    }
}

/// One file-backed segment.
#[derive(Debug, Clone)]
pub struct SegInfo {
    pub va: u64,
    pub file_off: u64,
    pub file_size: u64,
    /// Closed `seg.perm` label (`r-x`, `r--`, ...).
    pub perm: String,
    /// Closed `seg.kind` label (`text`, `rodata`, ...).
    pub kind: String,
}

impl SegInfo {
    pub fn is_code(&self) -> bool {
        self.perm.contains('x') || matches!(self.kind.as_str(), "text" | "code")
    }

    pub fn is_rodata(&self) -> bool {
        !self.is_code() && (self.perm == "r--" || matches!(self.kind.as_str(), "rodata" | "const"))
    }
}

/// One import with its printable name and a VA-independent identity.
#[derive(Debug, Clone)]
pub struct ImportRow {
    pub slot_va: u64,
    pub stub_va: Option<u64>,
    /// Allowlisted safe token.
    pub token: Option<String>,
    /// Canonical `imp.handle`.
    pub handle: Option<String>,
}

impl ImportRow {
    /// `tok:<safe_token>` or `imp:<hash12>`; identical names agree across workspaces.
    pub fn key(&self) -> Option<String> {
        if let Some(t) = self.token.as_deref() {
            return Some(format!("tok:{t}"));
        }
        self.handle
            .as_deref()
            .and_then(handle_hash12)
            .map(|h| format!("imp:{h}"))
    }

    /// Safe token, else canonical handle.
    pub fn label(&self) -> Option<&str> {
        self.token.as_deref().or(self.handle.as_deref())
    }
}

/// Every fact `lyse diff` compares, for one workspace.
#[derive(Debug, Default)]
pub struct DiffFacts {
    /// Sorted by VA.
    pub fns: Vec<DiffFn>,
    /// `(caller_va, callee_va)` in caller, then call-site order.
    pub calls: Vec<(u64, u64)>,
    pub imports: Vec<ImportRow>,
    /// Function VA to the hash12 of every string it references (sorted, deduplicated).
    pub fn_strs: HashMap<u64, Vec<String>>,
    /// `(hash12, canonical handle)` of every string, ordered by VA.
    pub strs: Vec<(String, String)>,
    pub segs: Vec<SegInfo>,
}

impl WorkspaceSnapshot {
    /// Bytes from `va` to the next referenced object (an `xref` target, string,
    /// symbol, or function entry), capped at `max_avail`: the likely extent of a data
    /// table at `va`. The extent also stops at the next sample-backed string, symbol, or
    /// import-name bytes after `file_off`, so a table preview never includes the bytes
    /// behind a handle (INV-RED-7). VA probes are indexed `MIN` lookups.
    pub fn data_extent(&self, schema: &FactsSchema, va: u64, file_off: u64, max_avail: u64) -> u64 {
        self.extent_until(schema, va, file_off, max_avail, true)
    }

    /// Bytes from `va` to the next `xref` target, symbol, function entry, or sample-backed
    /// `sym`/`imp` name bytes, capped at `max_avail`: the length a `--data` binding of the
    /// table at `va` may cover. Unlike [`Self::data_extent`] it does not stop at `str`
    /// rows that nothing references, which T0's blind scanner finds inside binary tables
    /// (any 4 printable bytes of an S-box); a referenced string is an `xref` target and
    /// still stops it. Only for lengths in `--data` specs, never for printed bytes.
    pub fn bind_extent(&self, schema: &FactsSchema, va: u64, file_off: u64, max_avail: u64) -> u64 {
        self.extent_until(schema, va, file_off, max_avail, false)
    }

    /// Shared body of [`Self::data_extent`] (`stop_at_str`) and [`Self::bind_extent`].
    fn extent_until(
        &self,
        schema: &FactsSchema,
        va: u64,
        file_off: u64,
        max_avail: u64,
        stop_at_str: bool,
    ) -> u64 {
        let min_after = |probes: &[String], from: u64| -> Option<u64> {
            let mut next: Option<u64> = None;
            for sql in probes {
                if let Ok(Some(v)) = self
                    .facts
                    .query_row(sql, [from as i64], |r| r.get::<_, Option<i64>>(0))
                    && v > 0
                {
                    let v = v as u64;
                    next = Some(next.map_or(v, |n| n.min(v)));
                }
            }
            next
        };
        let mut by_va: Vec<String> = Vec::new();
        if has(&schema.xref_cols, "to_va") {
            by_va.push("SELECT MIN(to_va) FROM xref WHERE to_va > ?1".into());
        }
        if stop_at_str && has(&schema.str_cols, "va") {
            by_va.push("SELECT MIN(va) FROM str WHERE va > ?1".into());
        }
        if has(&schema.sym_cols, "va") {
            by_va.push("SELECT MIN(va) FROM sym WHERE va > ?1".into());
        }
        if has(&schema.fn_cols, "entry_va") {
            by_va.push("SELECT MIN(entry_va) FROM fn WHERE entry_va > ?1".into());
        }
        let mut by_off: Vec<String> = Vec::new();
        if stop_at_str && has(&schema.str_cols, "file_off") {
            let sample_backed = if has(&schema.str_cols, "blob_rel") {
                " AND (blob_rel IS NULL OR blob_rel = '')"
            } else {
                ""
            };
            by_off.push(format!(
                "SELECT MIN(file_off) FROM str WHERE file_off > ?1{sample_backed}"
            ));
        }
        for table in ["sym", "imp"] {
            let cols = if table == "sym" {
                &schema.sym_cols
            } else {
                &schema.imp_cols
            };
            if has(cols, "file_off") && has(cols, "byte_len") {
                by_off.push(format!(
                    "SELECT MIN(file_off) FROM {table} WHERE file_off > ?1 AND byte_len > 0"
                ));
            }
        }
        let mut extent = max_avail;
        if let Some(n) = min_after(&by_va, va) {
            extent = extent.min(n.saturating_sub(va));
        }
        if let Some(n) = min_after(&by_off, file_off) {
            extent = extent.min(n.saturating_sub(file_off));
        }
        extent
    }

    /// File-backed segments ordered by VA.
    pub fn segments(&self, schema: &FactsSchema) -> Result<Vec<SegInfo>, CliError> {
        let seg = &schema.seg_cols;
        if !has(seg, "va") || !has(seg, "file_off") || !has(seg, "file_size") {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT s.va, s.file_off, s.file_size, {perm}, {kind} FROM seg s ORDER BY s.va",
            perm = pick(seg, "s", &["perm", "perms"], "NULL"),
            kind = pick(seg, "s", &["kind"], "NULL"),
        );
        let mut stmt = self.facts.prepare(&sql).map_err(|e| ctx_err("seg", e))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(SegInfo {
                    va: r.get::<_, i64>(0)? as u64,
                    file_off: sql_u64(r.get::<_, Option<i64>>(1)?),
                    file_size: sql_u64(r.get::<_, Option<i64>>(2)?),
                    perm: closed_label(opt_text(r.get_ref_unwrap(3))),
                    kind: closed_label(opt_text(r.get_ref_unwrap(4))),
                })
            })
            .map_err(|e| ctx_err("seg", e))?;
        collect(rows, "seg")
    }

    /// Every import with its safe token and handle.
    pub fn imports(&self, schema: &FactsSchema) -> Result<Vec<ImportRow>, CliError> {
        let imp = &schema.imp_cols;
        if !has(imp, "slot_va") {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT i.slot_va, {stub}, {tok}, {handle} FROM imp i ORDER BY i.slot_va",
            stub = pick(imp, "i", &["stub_va"], "NULL"),
            tok = pick(imp, "i", &["safe_token"], "NULL"),
            handle = pick(imp, "i", &["handle", "sym"], "NULL"),
        );
        let mut stmt = self.facts.prepare(&sql).map_err(|e| ctx_err("imp", e))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ImportRow {
                    slot_va: r.get::<_, i64>(0)? as u64,
                    stub_va: r
                        .get::<_, Option<i64>>(1)?
                        .filter(|v| *v > 0)
                        .map(|v| v as u64),
                    token: opt_text(r.get_ref_unwrap(2))
                        .filter(|t| lyse_proto::token::is_safe_token(t)),
                    handle: opt_text(r.get_ref_unwrap(3)).filter(|h| is_canonical_handle(h)),
                })
            })
            .map_err(|e| ctx_err("imp", e))?;
        collect(rows, "imp")
    }

    /// Load every fact `lyse diff` compares.
    pub fn load_diff_facts(&self) -> Result<DiffFacts, CliError> {
        let schema = FactsSchema::load(&self.facts);
        let mut facts = DiffFacts::default();
        if has(&schema.fn_cols, "entry_va") {
            let sql = format!(
                "SELECT f.entry_va, {size}, {lib}, {blocks}, {name}, {sym}, {hash}, {flags} \
                 FROM fn f ORDER BY f.entry_va",
                size = pick(&schema.fn_cols, "f", &["size"], "0"),
                lib = schema.lib_expr("f"),
                blocks = pick(&schema.fn_cols, "f", &["n_blocks"], "NULL"),
                name = pick(&schema.fn_cols, "f", &["name"], "NULL"),
                sym = pick(&schema.fn_cols, "f", &["sym"], "NULL"),
                hash = schema.hash_expr("f"),
                flags = schema.flags_expr("f"),
            );
            let mut stmt = self.facts.prepare(&sql).map_err(|e| ctx_err("fn", e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(DiffFn {
                        va: r.get::<_, i64>(0)? as u64,
                        size: sql_u64(r.get::<_, Option<i64>>(1)?),
                        lib: r.get::<_, Option<i64>>(2)?.unwrap_or(0) != 0,
                        blocks: r.get::<_, Option<i64>>(3)?.map(|v| v.max(0) as u64),
                        name: opt_text(r.get_ref_unwrap(4)).filter(|n| is_printable_name(n)),
                        sym: opt_text(r.get_ref_unwrap(5)).filter(|s| is_canonical_handle(s)),
                        hash: opt_text(r.get_ref_unwrap(6)).filter(|h| {
                            h.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b':' || b == b'-')
                        }),
                        flags: sql_flags(r.get::<_, Option<i64>>(7)?),
                    })
                })
                .map_err(|e| ctx_err("fn", e))?;
            facts.fns = collect(rows, "fn")?;
        }
        if schema.has_call_graph() {
            let order = if has(&schema.call_cols, "site_va") {
                "caller_va, site_va"
            } else {
                "caller_va"
            };
            let mut stmt = self
                .facts
                .prepare(&format!(
                    "SELECT caller_va, callee_va FROM call WHERE caller_va <> 0 AND callee_va <> 0 ORDER BY {order}"
                ))
                .map_err(|e| ctx_err("call", e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
                })
                .map_err(|e| ctx_err("call", e))?;
            facts.calls = collect(rows, "call")?;
        }
        facts.imports = self.imports(&schema)?;
        if has(&schema.str_cols, "handle") && has(&schema.str_cols, "va") {
            let mut stmt = self
                .facts
                .prepare("SELECT handle FROM str ORDER BY va")
                .map_err(|e| ctx_err("str", e))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| ctx_err("str", e))?;
            for h in collect(rows, "str")? {
                if let Some(k) = handle_hash12(&h) {
                    facts.strs.push((k.to_string(), h.clone()));
                }
            }
        }
        if schema.has_str_va() && has(&schema.xref_cols, "fn_va") && has(&schema.str_cols, "handle")
        {
            let mut stmt = self
                .facts
                .prepare(
                    "SELECT DISTINCT x.fn_va, s.handle FROM xref x JOIN str s ON s.va = x.to_va",
                )
                .map_err(|e| ctx_err("str xref", e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?))
                })
                .map_err(|e| ctx_err("str xref", e))?;
            for (fva, h) in collect(rows, "str xref")? {
                if let Some(k) = handle_hash12(&h) {
                    facts.fn_strs.entry(fva).or_default().push(k.to_string());
                }
            }
            for v in facts.fn_strs.values_mut() {
                v.sort();
                v.dedup();
            }
        }
        facts.segs = self.segments(&schema)?;
        Ok(facts)
    }

    /// Distinct direct callers of `va` (indexed by `call(callee_va, site_va)`).
    pub fn callers_of(&self, va: u64) -> Result<Vec<u64>, CliError> {
        let mut stmt = self
            .facts
            .prepare(
                "SELECT DISTINCT caller_va FROM call WHERE callee_va = ?1 AND caller_va <> 0 ORDER BY caller_va",
            )
            .map_err(|e| ctx_err("callers", e))?;
        let rows = stmt
            .query_map([va as i64], |r| r.get::<_, i64>(0))
            .map_err(|e| ctx_err("callers", e))?;
        Ok(collect(rows, "callers")?
            .into_iter()
            .map(|v| v as u64)
            .collect())
    }

    /// `(entry_va, size)` of the function whose body contains `va`.
    pub fn fn_containing(&self, va: u64) -> Result<Option<(u64, u64)>, CliError> {
        let row = self
            .facts
            .prepare(
                "SELECT entry_va, size FROM fn WHERE entry_va <= ?1 ORDER BY entry_va DESC LIMIT 1",
            )
            .map_err(|e| ctx_err("fn containing", e))?
            .query_row([va as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    sql_u64(r.get::<_, Option<i64>>(1)?),
                ))
            })
            .optional()
            .map_err(|e| ctx_err("fn containing", e))?;
        Ok(row.filter(|(entry, size)| va - entry < (*size).max(1)))
    }

    /// Printable name of the function at `va` (safe token or `sub_<va>`).
    pub fn fn_label(&self, va: u64) -> Option<String> {
        self.facts
            .prepare("SELECT name FROM fn WHERE entry_va = ?1")
            .ok()?
            .query_row([va as i64], |r| Ok(opt_text(r.get_ref_unwrap(0))))
            .optional()
            .ok()
            .flatten()
            .flatten()
            .filter(|n| is_printable_name(n))
    }

    /// The highest `xref` target at or below `va` within `window` bytes: the start of
    /// the referenced object that contains `va`.
    pub fn object_start(&self, va: u64, window: u64) -> Result<Option<u64>, CliError> {
        let lo = va.saturating_sub(window) as i64;
        self.facts
            .prepare("SELECT MAX(to_va) FROM xref WHERE to_va <= ?1 AND to_va >= ?2")
            .map_err(|e| ctx_err("object start", e))?
            .query_row(params![va as i64, lo], |r| r.get::<_, Option<i64>>(0))
            .map(|v| v.map(|v| v as u64))
            .map_err(|e| ctx_err("object start", e))
    }

    /// Distinct functions with a data `xref` to exactly `va`.
    pub fn fns_referencing(&self, va: u64, limit: usize) -> Result<Vec<u64>, CliError> {
        let mut stmt = self
            .facts
            .prepare(
                "SELECT DISTINCT fn_va FROM xref WHERE to_va = ?1 AND fn_va <> 0 ORDER BY fn_va LIMIT ?2",
            )
            .map_err(|e| ctx_err("xref fns", e))?;
        let rows = stmt
            .query_map(params![va as i64, limit as i64], |r| r.get::<_, i64>(0))
            .map_err(|e| ctx_err("xref fns", e))?;
        Ok(collect(rows, "xref fns")?
            .into_iter()
            .map(|v| v as u64)
            .collect())
    }

    /// Canonical handle of the string whose bytes contain `va`.
    pub fn str_containing(&self, va: u64) -> Option<String> {
        self.facts
            .prepare("SELECT va, byte_len, handle FROM str WHERE va <= ?1 ORDER BY va DESC LIMIT 1")
            .ok()?
            .query_row([va as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    sql_u64(r.get::<_, Option<i64>>(1)?),
                    r.get::<_, String>(2)?,
                ))
            })
            .optional()
            .ok()
            .flatten()
            .filter(|(s, len, h)| va - s < (*len).max(1) && is_canonical_handle(h))
            .map(|(_, _, h)| h)
    }

    /// VAs named `needle` (case-insensitive, leading `_` ignored): imports by safe token
    /// (both slot and stub), symbols by safe token, functions by safe-token name, or the
    /// exact canonical handle `needle`. Returns `(va, label)` pairs.
    pub fn resolve_named_targets(
        &self,
        schema: &FactsSchema,
        needle: &str,
    ) -> Result<Vec<(u64, String)>, CliError> {
        let norm = |s: &str| s.trim_start_matches('_').to_ascii_lowercase();
        let want = norm(needle);
        let mut out: Vec<(u64, String)> = Vec::new();
        let push = |va: u64, label: &str, out: &mut Vec<(u64, String)>| {
            if va != 0 && !out.iter().any(|(v, _)| *v == va) {
                out.push((va, label.to_string()));
            }
        };
        for imp in self.imports(schema)? {
            let hit = imp.token.as_deref().is_some_and(|t| norm(t) == want)
                || imp.handle.as_deref() == Some(needle);
            if let (true, Some(label)) = (hit, imp.label()) {
                push(imp.slot_va, label, &mut out);
                if let Some(stub) = imp.stub_va {
                    push(stub, label, &mut out);
                }
            }
        }
        if has(&schema.sym_cols, "va") && has(&schema.sym_cols, "handle") {
            let tok = pick(&schema.sym_cols, "s", &["safe_token"], "NULL");
            let mut stmt = self
                .facts
                .prepare(&format!(
                    "SELECT s.va, {tok}, s.handle FROM sym s WHERE s.va IS NOT NULL"
                ))
                .map_err(|e| ctx_err("sym", e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        opt_text(r.get_ref_unwrap(1)),
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| ctx_err("sym", e))?;
            for (va, tok, handle) in collect(rows, "sym")? {
                let tok = tok.filter(|t| lyse_proto::token::is_safe_token(t));
                if tok.as_deref().is_some_and(|t| norm(t) == want) || handle == needle {
                    let label = tok.unwrap_or(handle);
                    if lyse_proto::token::is_safe_token(&label) || is_canonical_handle(&label) {
                        push(va, &label, &mut out);
                    }
                }
            }
        }
        if has(&schema.fn_cols, "name") {
            let sym = pick(&schema.fn_cols, "f", &["sym"], "NULL");
            let mut stmt = self
                .facts
                .prepare(&format!("SELECT f.entry_va, f.name, {sym} FROM fn f"))
                .map_err(|e| ctx_err("fn names", e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        opt_text(r.get_ref_unwrap(1)),
                        opt_text(r.get_ref_unwrap(2)),
                    ))
                })
                .map_err(|e| ctx_err("fn names", e))?;
            for (va, name, sym) in collect(rows, "fn names")? {
                if let Some(n) = name
                    .as_deref()
                    .filter(|n| lyse_proto::token::is_safe_token(n) && norm(n) == want)
                {
                    push(va, n, &mut out);
                } else if sym.as_deref() == Some(needle) && is_canonical_handle(needle) {
                    push(va, needle, &mut out);
                }
            }
        }
        out.sort_by_key(|(va, _)| *va);
        Ok(out)
    }
}

/// Closed segment labels only: short lowercase ASCII, else `-`.
fn closed_label(s: Option<String>) -> String {
    s.filter(|v| {
        !v.is_empty()
            && v.len() <= 16
            && v.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
    })
    .unwrap_or_else(|| "-".to_string())
}

fn collect<T>(
    rows: impl Iterator<Item = rusqlite::Result<T>>,
    what: &str,
) -> Result<Vec<T>, CliError> {
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| ctx_err(what, e))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(sql: &str) -> WorkspaceSnapshot {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE seg(va INTEGER, size INTEGER, file_off INTEGER, file_size INTEGER, perm TEXT, kind TEXT);
             CREATE TABLE str(va INTEGER PRIMARY KEY, file_off INTEGER, byte_len INTEGER, blob_rel TEXT);
             CREATE TABLE imp(slot_va INTEGER PRIMARY KEY, stub_va INTEGER, file_off INTEGER, byte_len INTEGER);
             CREATE TABLE sym(handle TEXT PRIMARY KEY, va INTEGER, file_off INTEGER, byte_len INTEGER);
             CREATE TABLE xref(fn_va INTEGER, to_va INTEGER);
             CREATE TABLE fn(entry_va INTEGER PRIMARY KEY, size INTEGER);",
        )
        .unwrap();
        conn.execute_batch(sql).unwrap();
        let slice = lyse_proto::id::SliceSha256::digest(b"graph-extent");
        WorkspaceSnapshot {
            slice_sha256: slice,
            ws_dir: std::env::temp_dir(),
            manifest: lyse_proto::manifest::Manifest {
                manifest_version: lyse_proto::manifest::MANIFEST_VERSION,
                slice_sha256: slice,
                generation: 1,
                claims_seq: 0,
                tier: lyse_proto::attest::IsolationTier::MicrovmStrict,
                app_fns: 0,
                lib_fns: 0,
                pseudocode_fns: 0,
                asm_fns: 0,
                idx_files: std::collections::BTreeMap::new(),
            },
            facts: conn,
        }
    }

    // Segment 0x402000 at file offset 0, a table at 0x402020 (off 0x20) referenced by code.
    const TABLE_VA: u64 = 0x402020;
    const TABLE_OFF: u64 = 0x20;
    const AVAIL: u64 = 0x3e0;

    #[test]
    fn bind_extent_spans_unreferenced_strings_that_data_extent_stops_at() {
        // A 4-byte printable run T0 indexed at +87 inside the table; nothing references it.
        let snap = snapshot(
            "INSERT INTO str VALUES (4202615, 119, 4, NULL);
             INSERT INTO xref VALUES (4198400, 4202528), (4198400, 4202784);",
        );
        let schema = FactsSchema::load(&snap.facts);
        assert_eq!(
            snap.data_extent(&schema, TABLE_VA, TABLE_OFF, AVAIL),
            87,
            "previews stop before the string bytes (INV-RED-7)"
        );
        assert_eq!(snap.bind_extent(&schema, TABLE_VA, TABLE_OFF, AVAIL), 256);
    }

    #[test]
    fn bind_extent_stops_at_referenced_strings_symbols_imports_and_functions() {
        // A referenced string right after the 256-byte table.
        let snap = snapshot(
            "INSERT INTO str VALUES (4202784, 288, 8, NULL);
             INSERT INTO xref VALUES (4198400, 4202528), (4198400, 4202784);",
        );
        let schema = FactsSchema::load(&snap.facts);
        assert_eq!(snap.bind_extent(&schema, TABLE_VA, TABLE_OFF, AVAIL), 256);

        // Sample-backed `sym` name bytes (by file offset only) at +100.
        let snap = snapshot("INSERT INTO sym VALUES ('sym@x', NULL, 132, 6);");
        let schema = FactsSchema::load(&snap.facts);
        assert_eq!(snap.bind_extent(&schema, TABLE_VA, TABLE_OFF, AVAIL), 100);

        // Import name bytes at +64 (offset 96); the zero-length row at +32 is ignored.
        let snap = snapshot(
            "INSERT INTO imp VALUES (1, NULL, 64, 0);
             INSERT INTO imp VALUES (2, NULL, 96, 5);",
        );
        let schema = FactsSchema::load(&snap.facts);
        assert_eq!(snap.bind_extent(&schema, TABLE_VA, TABLE_OFF, AVAIL), 64);

        // A function entry at +32, a symbol VA at +16.
        let snap = snapshot("INSERT INTO fn VALUES (4202560, 16);");
        let schema = FactsSchema::load(&snap.facts);
        assert_eq!(snap.bind_extent(&schema, TABLE_VA, TABLE_OFF, AVAIL), 32);
        let snap = snapshot("INSERT INTO sym VALUES ('sym@y', 4202544, NULL, 0);");
        let schema = FactsSchema::load(&snap.facts);
        assert_eq!(snap.bind_extent(&schema, TABLE_VA, TABLE_OFF, AVAIL), 16);

        // Nothing after the table: the segment's file-backed end.
        let snap = snapshot("");
        let schema = FactsSchema::load(&snap.facts);
        assert_eq!(snap.bind_extent(&schema, TABLE_VA, TABLE_OFF, AVAIL), AVAIL);
    }
}
