#![forbid(unsafe_code)]

//! `lyse q '<sql>' [--verify]` (§3.3, INV-OUT-1, INV-OUT-2), plus the built-in audit
//! queries `lyse query paths|consts|suspicious` (see [`crate::cmds::audit`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{self, Write};

use lexopt::prelude::*;
use lyse_proto::exit_code::ExitCode;
use lyse_proto::hash::hex_encode;
use rusqlite::types::ValueRef;
use rusqlite::{Error as SqlError, ErrorCode as SqlErrorCode};

use crate::attest::TrustVerifier;
use crate::cmds::audit::{AuditKind, AuditOpts, mov_imm_sites};
use crate::cmds::semantics::{
    AlgoTag, WorkspaceSemantics, algo_for_imm, is_aarch64_format, scan_workspace, workspace_format,
};
use crate::cmds::view::read_exact_at;
use crate::cmds::{flag_value, parse_hex_va};
use crate::db::{
    FactsSchema, FnSort, WorkspaceSnapshot, attach_claims_ro, install_query_guards,
    load_check_by_att_id, open_immutable_ro, query_timeout_from_env, table_columns,
};
use crate::env::LyseEnv;
use crate::error::CliError;
use crate::graph::{SegInfo, is_printable_name};
use crate::output::{BoundedSpillWriter, Budget};

/// Flag summary printed after a parse error (one line).
const FLAGS_HINT: &str = "'<sql>' [--header] [--hex] [--verify] | paths --to <import|0xVA> [--max-depth N] | consts <hex|0xIMM|text>... | suspicious [--limit N]";

const USAGE: &str = "\
usage: lyse q '<sql>' [--header] [--hex] [--verify]
       lyse query paths --to <import|sym@...|0xVA> [--max-depth 1..16]   shortest call paths from roots
       lyse query consts <hex bytes|0xIMM|text> [--limit N]             functions using a constant
       lyse query consts <0xIMM|decimal> <0xIMM|decimal>... [--limit N]  functions holding all of them
       lyse query suspicious [--limit N]                                ranked audit starting points
  `q` and `query` are the same verb; a first argument other than paths|consts|suspicious is SQL.";

/// `lyse q` / `lyse query`: read-only SQL, or one of the built-in audit queries.
pub fn execute(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
    verb: &str,
) -> Result<ExitCode, CliError> {
    let mut positional: Vec<String> = Vec::new();
    let mut verify = false;
    let mut header = false;
    let mut hex = false;
    let mut audit = AuditOpts::default();

    while let Some(arg) = parser
        .next()
        .map_err(|e| crate::cmds::parse_err(verb, e, FLAGS_HINT))?
    {
        match arg {
            Long("ws") => *ws_flag = Some(flag_value(parser)?),
            Short('h') | Long("help") => return crate::cmds::print_verb_help(USAGE),
            Long("verify") => verify = true,
            Long("header") => header = true,
            Long("hex") => hex = true,
            Long("to") => audit.to = Some(flag_value(parser)?),
            Long("max-depth") => {
                let v = flag_value(parser)?;
                audit.max_depth = Some(
                    v.parse::<usize>()
                        .ok()
                        .filter(|d| (1..=16).contains(d))
                        .ok_or_else(|| {
                            CliError::usage(format!(
                                "E_INVALID_REQUEST: invalid --max-depth '{v}' (expected 1..=16)"
                            ))
                        })?,
                );
            }
            Long("limit") => {
                let v = flag_value(parser)?;
                audit.limit = Some(
                    v.parse::<usize>()
                        .ok()
                        .filter(|n| (1..=100).contains(n))
                        .ok_or_else(|| {
                            CliError::usage(format!(
                                "E_INVALID_REQUEST: invalid --limit '{v}' (expected 1..=100)"
                            ))
                        })?,
                );
            }
            Value(val) => {
                let s = val
                    .into_string()
                    .map_err(|_| CliError::usage("E_INVALID_REQUEST: non-UTF-8 argument"))?;
                positional.push(s);
            }
            _ => return Err(crate::cmds::unexpected_arg(verb, arg, FLAGS_HINT)),
        }
    }

    let sub = positional.first().map(String::as_str);
    if let Some(kind) = sub.and_then(AuditKind::parse) {
        if verify || header || hex {
            return Err(CliError::usage(format!(
                "E_INVALID_REQUEST: --verify, --header, and --hex apply to SQL, not `{verb} {}`",
                positional[0]
            )));
        }
        let env = LyseEnv::from_process(ws_flag.clone());
        return match kind {
            AuditKind::Paths => crate::cmds::audit::run(&env, kind, &positional[1..], &audit),
            AuditKind::Consts => run_enriched_consts(&env, &positional[1..], &audit),
            AuditKind::Suspicious => run_enriched_suspicious(&env, &positional[1..], &audit),
        };
    }
    if audit.to.is_some() || audit.max_depth.is_some() || audit.limit.is_some() {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: --to, --max-depth, and --limit apply to `query paths|consts|suspicious`",
        ));
    }
    if positional.len() > 1 {
        return Err(CliError::usage(format!(
            "E_INVALID_REQUEST: `{verb}` takes one quoted SQL statement\n# hint: lyse {verb} {FLAGS_HINT}"
        )));
    }
    let sql = positional.pop();
    run_sql(ws_flag, sql, verify, header, hex)
}

fn run_sql(
    ws_flag: &mut Option<String>,
    sql: Option<String>,
    verify: bool,
    header: bool,
    hex: bool,
) -> Result<ExitCode, CliError> {
    let sql = sql.ok_or_else(|| {
        CliError::usage("E_INVALID_REQUEST: usage: lyse q '<sql>' [--header] [--hex] [--verify]")
    })?;
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: SQL query must not be empty",
        ));
    }
    if has_multiple_statements(trimmed) {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: only a single SQL statement is permitted",
        ));
    }

    let env = LyseEnv::from_process(ws_flag.clone());
    let mut snap = WorkspaceSnapshot::open(&env)?;

    // Attach claims.db BEFORE installing the authorizer (which forbids ATTACH).
    let claims_attached = attach_claims_ro(&snap.facts, &env.claims_db())?;

    let timeout = query_timeout_from_env();
    install_query_guards(&mut snap.facts, timeout)?;

    let mut stmt = match snap.facts.prepare(trimmed) {
        Ok(stmt) => stmt,
        Err(e) => {
            if is_schema_error(&e) {
                let hint = schema_hint(&env, &snap.ws_dir);
                let _ = writeln!(io::stderr(), "{hint}");
            }
            return Err(map_sql_err(e));
        }
    };
    let col_count = stmt.column_count();
    let col_names: Vec<String> = (0..col_count)
        .map(|i| stmt.column_name(i).unwrap_or("").to_ascii_lowercase())
        .collect();

    let payload_col = col_names.iter().position(|c| c == "payload");
    let sig_col = col_names.iter().position(|c| c == "signature");
    let att_id_col = col_names.iter().position(|c| c == "att_id");

    let verifier = if verify {
        Some(TrustVerifier::load(&env.trust_pub_path)?)
    } else {
        None
    };
    let mut att_ids_to_verify: BTreeSet<String> = BTreeSet::new();

    // `--hex`: integer columns named `va` or `*_va` print as `0x...`.
    let hex_cols: Vec<bool> = col_names
        .iter()
        .map(|c| hex && (c == "va" || c.ends_with("_va")))
        .collect();

    let mut spill = BoundedSpillWriter::new(snap.ws_dir.clone(), "q");
    if header {
        spill.push_line(format!("# {}", col_names.join("\t")))?;
    }
    let mut rows = stmt.query([]).map_err(map_sql_err)?;
    let mut row_count: usize = 0;
    let mut saw_sym_handle = false;

    while let Some(row) = rows.next().map_err(map_sql_err)? {
        row_count += 1;
        if let Some(ref v) = verifier {
            if let (Some(p_idx), Some(s_idx)) = (payload_col, sig_col) {
                match (row.get_ref_unwrap(p_idx), row.get_ref_unwrap(s_idx)) {
                    (ValueRef::Blob(p), ValueRef::Blob(s)) => {
                        v.verify_attestation(p, s)?;
                    }
                    (ValueRef::Null, ValueRef::Null) => {}
                    _ => {
                        return Err(CliError::integrity(
                            "E_INTEGRITY_FAILURE: attestation row missing binary payload or signature",
                        ));
                    }
                }
            } else if let Some(a_idx) = att_id_col {
                match row.get_ref_unwrap(a_idx) {
                    ValueRef::Text(bytes) => {
                        if let Ok(s) = std::str::from_utf8(bytes)
                            && !s.is_empty()
                        {
                            att_ids_to_verify.insert(s.to_string());
                        }
                    }
                    ValueRef::Integer(i) => {
                        att_ids_to_verify.insert(i.to_string());
                    }
                    _ => {}
                }
            }
        }

        let mut line = String::with_capacity(col_count * 16);
        for (i, &as_hex) in hex_cols.iter().enumerate() {
            if i > 0 {
                line.push('\t');
            }
            match row.get_ref_unwrap(i) {
                ValueRef::Integer(v) if as_hex => {
                    use core::fmt::Write as _;
                    let _ = write!(line, "0x{:x}", v as u64);
                }
                cell => append_tsv_cell(&mut line, cell),
            }
        }
        if !saw_sym_handle && line.contains("sym@") {
            saw_sym_handle = true;
        }
        spill.push_line(line)?;
    }

    drop(rows);
    drop(stmt);

    // If `--verify` saw `att_id` rows without inline payload/signature, verify each via claims.db.
    if let Some(ref v) = verifier
        && !att_ids_to_verify.is_empty()
        && claims_attached
    {
        let claims_conn = open_immutable_ro(&env.claims_db())?;
        for att_id in &att_ids_to_verify {
            let ck = load_check_by_att_id(&claims_conn, att_id)?.ok_or_else(|| {
                CliError::integrity(format!(
                    "E_INTEGRITY_FAILURE: att@{att_id} referenced in query not found"
                ))
            })?;
            let (Some(payload), Some(sig)) = (ck.payload.as_deref(), ck.signature.as_deref())
            else {
                return Err(CliError::integrity(format!(
                    "E_INTEGRITY_FAILURE: att@{att_id} missing payload or signature"
                )));
            };
            v.verify_attestation(payload, sig)?;
        }
    }

    let mut out = io::stdout().lock();
    spill.finish(&mut out)?;
    writeln!(out, "{}", snap.manifest.format_footer()).map_err(io_err)?;
    if saw_sym_handle {
        let _ = writeln!(
            io::stderr(),
            "# note: this binary is NOT stripped — sym@ handles hold redacted symbol names (fn.name is sub_<va>); do not guess by size/shape; run: lyse view idx/functions.tsv --match <name> (or --deref-syms)"
        );
    } else if row_count == 0 {
        let lower = trimmed.to_ascii_lowercase();
        if let Some(needle) = fn_name_needle(trimmed) {
            let _ = writeln!(
                io::stderr(),
                "# 0 rows: binary symbols are redacted as sym@ handles; inspect directly via: lyse view --match {needle} --c --wait"
            );
        } else if lower.contains("name") || lower.contains("like") || lower.contains("str") {
            let _ = writeln!(
                io::stderr(),
                "# 0 rows: binary symbols and strings are redacted as sym@/str@ handles (fn.name is sub_<va>); search framed text via: lyse view idx/functions.tsv --match <name> (or --deref-syms) | lyse view idx/strings.tsv --match <text>"
            );
        }
    }
    Ok(ExitCode::Success)
}

/// For a query on `fn` that filters by `name`, the first SQL string literal with `%`
/// wildcards removed, when it is a plain identifier-like needle safe to echo in a
/// command hint. The literal is the agent's own query text, never target data.
fn fn_name_needle(sql: &str) -> Option<String> {
    let lower = sql.to_ascii_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .collect();
    let on_fn = words
        .windows(2)
        .any(|w| matches!(w[0], "from" | "join") && w[1] == "fn");
    if !on_fn || !words.contains(&"name") {
        return None;
    }
    let mut literals = sql.split('\'').skip(1).step_by(2);
    let lit = literals.next()?;
    let needle: String = lit.chars().filter(|&c| c != '%').collect();
    let safe = !needle.is_empty()
        && !needle.starts_with('-')
        && needle.len() <= 64
        && needle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':' | b'@'));
    safe.then_some(needle)
}

fn append_tsv_cell(dst: &mut String, val: ValueRef<'_>) {
    match val {
        ValueRef::Null => {}
        ValueRef::Integer(i) => {
            use core::fmt::Write as _;
            let _ = write!(dst, "{i}");
        }
        ValueRef::Real(f) => {
            use core::fmt::Write as _;
            let _ = write!(dst, "{f}");
        }
        ValueRef::Text(bytes) => {
            let s = String::from_utf8_lossy(bytes);
            for ch in s.chars() {
                match ch {
                    '\t' => dst.push_str("\\t"),
                    '\n' => dst.push_str("\\n"),
                    '\r' => dst.push_str("\\r"),
                    _ => dst.push(ch),
                }
            }
        }
        ValueRef::Blob(bytes) => {
            dst.push_str(&lyse_proto::hash::hex_encode(bytes));
        }
    }
}

/// Detect whether `sql` contains any non-whitespace/non-comment tokens after a top-level `;`.
fn has_multiple_statements(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut saw_semi = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        // Line comment `-- ... \n`
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if saw_semi {
            return true;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b';' => saw_semi = true,
            _ => {}
        }
        i += 1;
    }
    false
}

fn is_schema_error(err: &SqlError) -> bool {
    let msg = err.to_string();
    msg.contains("no such table") || msg.contains("no such column")
}

/// One-line live schema of `facts.db` and attached `claims` tables for SQL error hints.
///
/// Table and column names come from the host-written DDL, never from target data.
fn schema_hint(env: &LyseEnv, ws_dir: &std::path::Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    let describe = |path: &std::path::Path, prefix: &str, parts: &mut Vec<String>| {
        let Ok(conn) = open_immutable_ro(path) else {
            return;
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        ) else {
            return;
        };
        let Ok(names) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
            return;
        };
        for name in names.filter_map(Result::ok) {
            if name == "claim_impl" || name == "event" {
                continue;
            }
            let cols = table_columns(&conn, &name);
            let shown = if name == "check" {
                "\"check\"".to_string()
            } else {
                name.clone()
            };
            parts.push(format!("{prefix}{shown}({})", cols.join(",")));
        }
    };
    describe(&ws_dir.join("facts.db"), "", &mut parts);
    describe(&env.claims_db(), "claims.", &mut parts);
    format!("# schema: {}", parts.join(" "))
}

fn map_sql_err(err: SqlError) -> CliError {
    match &err {
        SqlError::SqliteFailure(ffi, _) => match ffi.code {
            SqlErrorCode::OperationInterrupted => {
                CliError::timeout("E_TIMEOUT: SQL query exceeded timeout limit")
            }
            SqlErrorCode::AuthorizationForStatementDenied => {
                CliError::usage("E_UNAUTHORIZED: SQL statement denied by read-only authorizer")
            }
            _ => CliError::usage(format!("E_INVALID_REQUEST: SQL error: {err}")),
        },
        _ => CliError::usage(format!("E_INVALID_REQUEST: SQL error: {err}")),
    }
}

fn io_err(e: io::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: stdout write failed: {}", e.kind()))
}

// ---------------------------------------------------------------------------
// Semantically enriched `lyse query consts` & `lyse query suspicious`
// ---------------------------------------------------------------------------

const DEFAULT_CONST_HITS: usize = 40;
const DEFAULT_SUSPICIOUS: usize = 20;
const MAX_CONST_HITS: usize = 512;
const MAX_SCAN_SEG_BYTES: u64 = 256 * 1024 * 1024;
const OBJECT_WINDOW: u64 = 4096;

struct EnrichedReport {
    head: Vec<String>,
    rows: Vec<String>,
    tail: Vec<String>,
    exit: ExitCode,
}

impl EnrichedReport {
    fn write<W: Write>(&self, out: &mut W) -> Result<(), CliError> {
        let budget = Budget {
            lines: Budget::FULL.lines - 1,
            bytes: Budget::FULL.bytes - 256,
        };
        let room = budget
            .saturating_sub(Budget::of_lines(&self.head))
            .saturating_sub(Budget::of_lines(&self.tail))
            .saturating_sub(Budget {
                lines: 1,
                bytes: 96,
            });
        let mut lines: Vec<&str> = self.head.iter().map(String::as_str).collect();
        let mut used = Budget { lines: 0, bytes: 0 };
        let mut shown = 0usize;
        for row in &self.rows {
            let cost = Budget::of_lines(std::slice::from_ref(row));
            if used.lines + cost.lines > room.lines || used.bytes + cost.bytes > room.bytes {
                break;
            }
            used.lines += cost.lines;
            used.bytes += cost.bytes;
            lines.push(row.as_str());
            shown += 1;
        }
        let note;
        if shown < self.rows.len() {
            note = format!(
                "# truncated: {} more entries (output cap; narrow with --limit)",
                self.rows.len() - shown
            );
            lines.push(&note);
        }
        lines.extend(self.tail.iter().map(String::as_str));
        for l in lines {
            writeln!(out, "{l}").map_err(io_err)?;
        }
        Ok(())
    }
}

fn va_label(snap: &WorkspaceSnapshot, va: u64) -> String {
    match snap.fn_label(va) {
        Some(n) if n != format!("sub_{va:x}") => format!("0x{va:x}={n}"),
        _ => format!("0x{va:x}"),
    }
}

fn sem_suffix(sem: &WorkspaceSemantics, va: u64) -> String {
    let Some(s) = sem.get(va) else {
        return String::new();
    };
    let mut out = String::new();
    if !s.algos.is_empty() {
        out.push_str(&format!(" algo={}", s.algo_csv()));
    }
    if !s.audits.is_empty() {
        out.push_str(&format!(" audit={}", s.audit_csv()));
    }
    out
}

struct ConstNeedle {
    bytes: Vec<u8>,
    desc: String,
}

fn parse_const_needles(arg: &str) -> Result<(Vec<ConstNeedle>, Option<u64>), CliError> {
    let bad = |m: &str| CliError::usage(format!("E_INVALID_REQUEST: query consts: {m}"));
    let is_hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
    let hex_bytes = |s: &str| -> Vec<u8> {
        s.as_bytes()
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap_or("00"), 16).unwrap_or(0))
            .collect()
    };
    if arg.starts_with("0x") || arg.starts_with("0X") {
        let v = parse_hex_va(arg)?;
        let mut out = Vec::new();
        if let Ok(w) = u32::try_from(v) {
            out.push(ConstNeedle {
                bytes: w.to_le_bytes().to_vec(),
                desc: format!("u32le {}", hex_encode(&w.to_le_bytes())),
            });
            if w.swap_bytes() != w {
                out.push(ConstNeedle {
                    bytes: w.to_be_bytes().to_vec(),
                    desc: format!("u32be {}", hex_encode(&w.to_be_bytes())),
                });
            }
        } else {
            out.push(ConstNeedle {
                bytes: v.to_le_bytes().to_vec(),
                desc: format!("u64le {}", hex_encode(&v.to_le_bytes())),
            });
            out.push(ConstNeedle {
                bytes: v.to_be_bytes().to_vec(),
                desc: format!("u64be {}", hex_encode(&v.to_be_bytes())),
            });
        }
        return Ok((out, Some(v)));
    }
    let explicit_hex = arg.strip_prefix("hex:");
    if let Some(h) = explicit_hex
        .or_else(|| (is_hex(arg) && arg.len().is_multiple_of(2) && arg.len() >= 4).then_some(arg))
    {
        let h: String = h.chars().filter(|c| !c.is_whitespace()).collect();
        if !is_hex(&h) || !h.len().is_multiple_of(2) || h.len() < 4 || h.len() > 128 {
            return Err(bad("hex patterns need 2..=64 bytes of even-length hex"));
        }
        let bytes = hex_bytes(&h);
        return Ok((
            vec![ConstNeedle {
                desc: format!("bytes {}", hex_encode(&bytes)),
                bytes,
            }],
            None,
        ));
    }
    let text = arg.strip_prefix("str:").unwrap_or(arg);
    if text.len() < 3 || text.len() > 256 {
        return Err(bad("text patterns need 3..=256 bytes"));
    }
    let utf8 = text.as_bytes().to_vec();
    let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    Ok((
        vec![
            ConstNeedle {
                desc: format!("text utf8 {}B", utf8.len()),
                bytes: utf8,
            },
            ConstNeedle {
                desc: format!("text utf16le {}B", utf16.len()),
                bytes: utf16,
            },
        ],
        None,
    ))
}

fn find_all_bytes(hay: &[u8], needle: &[u8], cap: usize) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || hay.len() < needle.len() {
        return out;
    }
    let first = needle[0];
    let last = hay.len() - needle.len();
    let mut i = 0usize;
    while i <= last {
        match hay[i..=last].iter().position(|&b| b == first) {
            None => break,
            Some(p) => {
                let at = i + p;
                if &hay[at..at + needle.len()] == needle {
                    out.push(at);
                    if out.len() >= cap {
                        break;
                    }
                }
                i = at + 1;
            }
        }
    }
    out
}

/// Most needles one `lyse query consts` accepts.
const MAX_CONST_NEEDLES: usize = 8;
/// Constant sites listed per needle on one all-of row.
const ALL_OF_SITES_PER_NEEDLE: usize = 4;

const CONSTS_USAGE: &str = "E_INVALID_REQUEST: usage: lyse query consts [hex bytes|0xIMM|str:text|<algo_tag>] [--limit N] | lyse query consts <0xIMM|decimal> <0xIMM|decimal>... (functions holding all, up to 8)";

/// An integer immediate needle: `0x<hex>` always; with `decimal`, also `[-]<digits>`
/// (two's complement for negatives).
fn parse_imm_needle(arg: &str, decimal: bool) -> Option<u64> {
    if arg.starts_with("0x") || arg.starts_with("0X") {
        return parse_hex_va(arg).ok();
    }
    if !decimal {
        return None;
    }
    match arg.strip_prefix('-') {
        Some(d) if !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()) => {
            arg.parse::<i64>().ok().map(|v| v as u64)
        }
        Some(_) => None,
        None if !arg.is_empty() && arg.bytes().all(|b| b.is_ascii_digit()) => arg.parse().ok(),
        None => None,
    }
}

/// ` algo=xxhash64 5/5,simd-vector` from the indexed `fn_algo` table, or empty.
fn indexed_algo_suffix(snap: &WorkspaceSnapshot, fn_va: u64) -> String {
    let tags = snap.load_fn_algo_tags(fn_va);
    if tags.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = tags
        .iter()
        .map(|t| {
            if t.total > 1 {
                format!("{} {}/{}", t.tag.as_str(), t.hits, t.total)
            } else {
                t.tag.as_str().to_string()
            }
        })
        .collect();
    format!(" algo={}", parts.join(","))
}

/// `-neg` when the stored immediate is a negation of the searched constant.
fn neg_label(stored: u64, searched: u64) -> &'static str {
    if stored == searched { "" } else { "-neg" }
}

fn print_report(snap: &WorkspaceSnapshot, report: &EnrichedReport) -> Result<ExitCode, CliError> {
    let mut out = io::stdout().lock();
    report.write(&mut out)?;
    writeln!(out, "{}", snap.manifest.format_footer()).map_err(io_err)?;
    Ok(report.exit)
}

/// `lyse query consts 0xIMM` answered from the `fn_imm` index (`idx_fn_imm_val`): one
/// row per instruction immediate. `None` when the index holds no match, so the caller
/// runs the byte search (the constant may live only in `.rodata`).
fn indexed_single_const(
    snap: &WorkspaceSnapshot,
    v: u64,
    limit: usize,
) -> Result<Option<EnrichedReport>, CliError> {
    let hits = snap.query_fn_imms(v, MAX_CONST_HITS);
    if hits.is_empty() {
        return Ok(None);
    }
    let capped = hits.len() >= MAX_CONST_HITS;
    let mut per_fn: BTreeMap<u64, usize> = BTreeMap::new();
    for h in &hits {
        *per_fn.entry(h.fn_va).or_default() += 1;
    }
    let mut suffix: HashMap<u64, String> = HashMap::new();
    let mut labels: HashMap<u64, String> = HashMap::new();
    for &f in per_fn.keys() {
        suffix.insert(f, indexed_algo_suffix(snap, f));
        labels.insert(f, va_label(snap, f));
    }
    let rows: Vec<String> = hits
        .iter()
        .take(limit)
        .map(|h| {
            format!(
                "0x{:x} imm{} code fn={} (+0x{:x}) w={}{}",
                h.insn_va,
                neg_label(h.val, v),
                labels[&h.fn_va],
                h.insn_va.wrapping_sub(h.fn_va),
                u32::from(h.width) * 8,
                suffix[&h.fn_va]
            )
        })
        .collect();
    let tag_hdr = algo_for_imm(v)
        .map(|t| format!(" tag={}", t.as_str()))
        .unwrap_or_default();
    let mut head = vec![format!(
        "# consts imm 0x{v:x}{tag_hdr}: indexed fn_imm hits={}{} fns={}",
        hits.len(),
        if capped { " (capped)" } else { "" },
        per_fn.len()
    )];
    let addr_fns = snap.fns_referencing(v, 16)?;
    if !addr_fns.is_empty() {
        let f: Vec<String> = addr_fns.iter().map(|va| va_label(snap, *va)).collect();
        head.push(format!("# referenced as an address by: {}", f.join(" ")));
    }
    let mut ranked: Vec<(u64, usize)> = per_fn.into_iter().collect();
    ranked.sort_by_key(|&(va, n)| (std::cmp::Reverse(n), va));
    let items: Vec<String> = ranked
        .iter()
        .take(16)
        .map(|(va, n)| format!("{}(imm={n})", labels[va]))
        .collect();
    head.push(format!("# fns: {}", items.join(" ")));
    let mut tail = Vec::new();
    if hits.len() > rows.len() {
        tail.push(format!(
            "# {} more hit(s) not listed (--limit up to 100)",
            hits.len() - rows.len()
        ));
    }
    let le = match u32::try_from(v) {
        Ok(w) => hex_encode(&w.to_le_bytes()),
        Err(_) => hex_encode(&v.to_le_bytes()),
    };
    tail.push(format!(
        "# instruction immediates only; data/.rodata copies: lyse query consts hex:{le}"
    ));
    let vas: Vec<String> = ranked
        .iter()
        .take(4)
        .map(|(va, _)| format!("0x{va:x}"))
        .collect();
    tail.push(format!("next: lyse view {} --c --rodata", vas.join(" ")));
    Ok(Some(EnrichedReport {
        head,
        rows,
        tail,
        exit: ExitCode::Success,
    }))
}

/// `lyse query consts 0xA 0xB ...` answered from the `fn_imm` index: the functions whose
/// instruction immediates hold every constant (SQL `INTERSECT` on `idx_fn_imm_val`),
/// each with the instruction sites of every constant.
fn indexed_all_of_consts(snap: &WorkspaceSnapshot, vals: &[u64], limit: usize) -> EnrichedReport {
    let needles = vals
        .iter()
        .map(|v| format!("0x{v:x}"))
        .collect::<Vec<_>>()
        .join(" ");
    let (hits, more) = snap.query_fn_imms_all_of(vals, limit, ALL_OF_SITES_PER_NEEDLE);
    if hits.is_empty() {
        let counts: Vec<String> = vals
            .iter()
            .map(|&v| format!("0x{v:x} fns={}", snap.count_fn_imm_fns(v)))
            .collect();
        return EnrichedReport {
            head: vec![format!(
                "# consts all-of {needles}: no function holds all {} constants as instruction immediates (indexed fn_imm)",
                vals.len()
            )],
            rows: Vec::new(),
            tail: vec![
                format!("# per constant: {}", counts.join(" ")),
                "# data/.rodata copies are not indexed; one constant at a time: lyse query consts 0xIMM".to_string(),
            ],
            exit: ExitCode::NotFound,
        };
    }
    let mut rows: Vec<String> = Vec::new();
    for f in &hits {
        let mut line = va_label(snap, f.fn_va);
        for (v, at) in vals.iter().zip(&f.per_val) {
            let shown: Vec<String> = at
                .sites
                .iter()
                .map(|h| format!("0x{:x}{}", h.insn_va, neg_label(h.val, *v)))
                .collect();
            line.push_str(&format!(" 0x{v:x}@{}", shown.join(",")));
            if at.total > at.sites.len() {
                line.push_str(&format!("+{}", at.total - at.sites.len()));
            }
        }
        line.push_str(&indexed_algo_suffix(snap, f.fn_va));
        rows.push(line);
    }
    let head = vec![format!(
        "# consts all-of {needles}: indexed fn_imm fns={}{}",
        hits.len(),
        if more { "+ (raise --limit)" } else { "" }
    )];
    let vas: Vec<String> = hits
        .iter()
        .take(4)
        .map(|f| format!("0x{:x}", f.fn_va))
        .collect();
    EnrichedReport {
        head,
        rows,
        tail: vec![format!("next: lyse view {} --c --rodata", vas.join(" "))],
        exit: ExitCode::Success,
    }
}

/// Byte-search result of one `query consts` needle.
struct ConstScan {
    needles: Vec<ConstNeedle>,
    imm: Option<u64>,
    imm_tag: Option<AlgoTag>,
    rows: Vec<String>,
    /// Function VA -> (code hits, data hits).
    per_fn: BTreeMap<u64, (usize, usize)>,
    n_code: usize,
    n_data: usize,
    truncated: bool,
    addr_fns: Vec<u64>,
}

/// Search the sample's segments for one needle (bytes, text, or an immediate in either
/// byte order, plus AArch64 `movz`/`movk` sequences) and attribute every hit to the
/// function that contains or references it.
fn scan_const(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    sem: &WorkspaceSemantics,
    arg: &str,
    limit: usize,
) -> Result<ConstScan, CliError> {
    let (needles, imm) = parse_const_needles(arg)?;
    let schema = FactsSchema::load(&snap.facts);
    let segs: Vec<SegInfo> = snap
        .segments(&schema)?
        .into_iter()
        .filter(|s| s.file_size > 0 && s.file_size <= MAX_SCAN_SEG_BYTES)
        .collect();
    let sample_path = env.sample_path(&snap.slice_sha256);
    let sample = File::open(&sample_path).map_err(|_| {
        CliError::integrity(format!(
            "E_INTEGRITY_FAILURE: missing sample file {}",
            sample_path.display()
        ))
    })?;

    // AArch64 code builds immediates with `movz`/`movn` + `movk`; decode those too.
    const MOV_IMM_NEEDLE: usize = usize::MAX;
    let mov_target = imm.filter(|_| is_aarch64_format(workspace_format(snap).as_deref()));
    let mut hits: Vec<(u64, usize, usize)> = Vec::new();
    let mut truncated = false;
    for (si, seg) in segs.iter().enumerate() {
        let mut buf = vec![0u8; seg.file_size as usize];
        if read_exact_at(&sample, &mut buf, seg.file_off).is_err() {
            continue;
        }
        if let Some(v) = mov_target
            && seg.is_code()
        {
            let left = MAX_CONST_HITS.saturating_sub(hits.len());
            if left == 0 {
                truncated = true;
            } else {
                let found = mov_imm_sites(&buf, seg.va, v, left);
                if found.len() >= left {
                    truncated = true;
                }
                hits.extend(found.into_iter().map(|va| (va, MOV_IMM_NEEDLE, si)));
            }
        }
        for (ni, n) in needles.iter().enumerate() {
            let left = MAX_CONST_HITS.saturating_sub(hits.len());
            if left == 0 {
                truncated = true;
                break;
            }
            for off in find_all_bytes(&buf, &n.bytes, left) {
                hits.push((seg.va + off as u64, ni, si));
            }
        }
    }
    hits.sort_unstable();
    hits.dedup_by_key(|h| h.0);
    if hits.len() >= MAX_CONST_HITS {
        truncated = true;
    }

    let mut per_fn: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
    let mut rows: Vec<String> = Vec::new();
    let (mut n_code, mut n_data) = (0usize, 0usize);
    for &(va, ni, si) in &hits {
        let seg = &segs[si];
        let in_fn = snap.fn_containing(va)?;
        let label = if ni == MOV_IMM_NEEDLE {
            "mov-imm"
        } else {
            needles[ni].desc.split(' ').next().unwrap_or("")
        };
        let line = match (seg.is_code(), in_fn) {
            (true, Some((fn_va, _))) => {
                n_code += 1;
                per_fn.entry(fn_va).or_default().0 += 1;
                format!(
                    "0x{va:x} {label} code fn={} (+0x{:x}){}",
                    va_label(snap, fn_va),
                    va - fn_va,
                    sem_suffix(sem, fn_va)
                )
            }
            (true, None) if ni == MOV_IMM_NEEDLE => {
                n_code += 1;
                format!("0x{va:x} {label} code")
            }
            _ => {
                n_data += 1;
                let obj = snap.object_start(va, OBJECT_WINDOW)?;
                let fns = match obj {
                    Some(o) => snap.fns_referencing(o, 16)?,
                    None => Vec::new(),
                };
                for f in &fns {
                    per_fn.entry(*f).or_default().1 += 1;
                }
                let mut l = format!("0x{va:x} {label} {}", seg.kind);
                if let Some(o) = obj {
                    l.push_str(&format!(" obj=0x{o:x}+0x{:x}", va - o));
                }
                if !fns.is_empty() {
                    let f: Vec<String> = fns
                        .iter()
                        .map(|v| match sem.get(*v).filter(|s| !s.algos.is_empty()) {
                            Some(s) => format!("0x{v:x}[{}]", s.algo_csv()),
                            None => format!("0x{v:x}"),
                        })
                        .collect();
                    l.push_str(&format!(" fns={}", f.join(",")));
                }
                if let Some(h) = snap.str_containing(va) {
                    l.push_str(&format!(" str={h}"));
                }
                l
            }
        };
        if rows.len() < limit {
            rows.push(line);
        }
    }

    let mut addr_fns: Vec<u64> = Vec::new();
    if let Some(v) = imm {
        addr_fns = snap.fns_referencing(v, 16)?;
        for f in &addr_fns {
            per_fn.entry(*f).or_default().1 += 1;
        }
    }

    // For recognized algorithm immediates, also surface functions tagged with that algo in
    // cached renders (e.g. ARM64 movz/movk-synthesized constants absent as contiguous bytes).
    let imm_tag = imm.and_then(algo_for_imm);
    if let Some(tag) = imm_tag {
        for s in sem.by_fn.values() {
            if s.algos.contains(&tag) && !per_fn.contains_key(&s.va) {
                n_code += 1;
                per_fn.entry(s.va).or_default().0 += 1;
                if rows.len() < limit {
                    rows.push(format!(
                        "0x{:x} imm code fn={}{}",
                        s.va,
                        va_label(snap, s.va),
                        sem_suffix(sem, s.va)
                    ));
                }
            }
        }
    }
    Ok(ConstScan {
        needles,
        imm,
        imm_tag,
        rows,
        per_fn,
        n_code,
        n_data,
        truncated,
        addr_fns,
    })
}

/// `lyse query consts A B ...` on a snapshot without the `fn_imm` index (or with a
/// non-integer needle): one byte search per needle, then the functions attributed to
/// every needle.
fn byte_all_of_consts(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    sem: &WorkspaceSemantics,
    args: &[String],
    limit: usize,
) -> Result<EnrichedReport, CliError> {
    let mut descs: Vec<String> = Vec::new();
    let mut per_needle: Vec<BTreeMap<u64, (usize, usize)>> = Vec::new();
    for arg in args {
        // Decimal integers are immediates here, not hex byte strings.
        let arg = match parse_imm_needle(arg, true) {
            Some(v) => format!("0x{v:x}"),
            None => arg.clone(),
        };
        let scan = scan_const(env, snap, sem, &arg, 0)?;
        descs.push(match scan.imm {
            Some(v) => format!("0x{v:x}"),
            None => scan
                .needles
                .first()
                .map(|n| n.desc.clone())
                .unwrap_or_default(),
        });
        per_needle.push(scan.per_fn);
    }
    let mut common: Vec<u64> = per_needle
        .first()
        .map(|m| m.keys().copied().collect())
        .unwrap_or_default();
    common.retain(|va| per_needle.iter().all(|m| m.contains_key(va)));
    let header = descs.join(" | ");
    if common.is_empty() {
        let counts: Vec<String> = descs
            .iter()
            .zip(&per_needle)
            .map(|(d, m)| format!("{d} fns={}", m.len()))
            .collect();
        return Ok(EnrichedReport {
            head: vec![format!(
                "# consts all-of {header}: no function holds all {} constants (byte search)",
                args.len()
            )],
            rows: Vec::new(),
            tail: vec![format!("# per constant: {}", counts.join(" | "))],
            exit: ExitCode::NotFound,
        });
    }
    let rows: Vec<String> = common
        .iter()
        .take(limit)
        .map(|va| {
            let counts: Vec<String> = per_needle
                .iter()
                .map(|m| {
                    let (c, d) = m[va];
                    format!("(code={c},data={d})")
                })
                .collect();
            format!(
                "{} {}{}",
                va_label(snap, *va),
                counts.join(" "),
                sem_suffix(sem, *va)
            )
        })
        .collect();
    let vas: Vec<String> = common
        .iter()
        .take(4)
        .map(|va| format!("0x{va:x}"))
        .collect();
    Ok(EnrichedReport {
        head: vec![format!(
            "# consts all-of {header}: byte search fns={}",
            common.len()
        )],
        rows,
        tail: vec![format!("next: lyse view {} --c --rodata", vas.join(" "))],
        exit: ExitCode::Success,
    })
}

fn run_enriched_consts(
    env: &LyseEnv,
    args: &[String],
    opts: &AuditOpts,
) -> Result<ExitCode, CliError> {
    if opts.to.is_some() || opts.max_depth.is_some() {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: --to/--max-depth does not apply to `query consts`",
        ));
    }
    if args.len() > MAX_CONST_NEEDLES {
        return Err(CliError::usage(CONSTS_USAGE));
    }
    let limit = opts.limit.unwrap_or(DEFAULT_CONST_HITS);
    let snap = WorkspaceSnapshot::open(env)?;

    // Indexed instruction immediates (`fn_imm`) answer integer needles without reading
    // the sample. One needle with no indexed match still runs the byte search below.
    let multi = args.len() > 1;
    let imm_vals: Option<Vec<u64>> = (!args.is_empty())
        .then(|| {
            args.iter()
                .map(|a| parse_imm_needle(a, multi))
                .collect::<Option<Vec<u64>>>()
        })
        .flatten();
    if let Some(vals) = imm_vals.as_deref()
        && snap.fn_imm_indexed()
    {
        if let [v] = vals {
            if let Some(report) = indexed_single_const(&snap, *v, limit)? {
                return print_report(&snap, &report);
            }
        } else {
            return print_report(&snap, &indexed_all_of_consts(&snap, vals, limit));
        }
    }

    let sem = scan_workspace(env, &snap);

    if multi {
        let report = byte_all_of_consts(env, &snap, &sem, args, limit)?;
        return print_report(&snap, &report);
    }

    // No argument: list detected algorithm / constant signatures across the workspace.
    if args.is_empty() {
        let top = sem.top_algo_fns(limit);
        let head = vec![format!(
            "# consts: detected algorithm/constant tags in {} function(s)",
            top.len()
        )];
        let rows: Vec<String> = top
            .iter()
            .map(|s| format!("{}{}", va_label(&snap, s.va), sem_suffix(&sem, s.va)))
            .collect();
        let mut tail = Vec::new();
        if let Some(first) = top.first() {
            tail.push(format!("next: lyse dossier 0x{:x}", first.va));
        }
        let report = EnrichedReport {
            head,
            rows,
            tail,
            exit: if top.is_empty() {
                ExitCode::NotFound
            } else {
                ExitCode::Success
            },
        };
        return print_report(&snap, &report);
    }

    let arg = &args[0];

    // Closed algorithm tag filter (e.g. `lyse query consts xxhash64`).
    if !arg.starts_with("str:")
        && !arg.starts_with("hex:")
        && !arg.starts_with("0x")
        && !arg.starts_with("0X")
        && let Some(tag) = AlgoTag::parse(arg)
    {
        let matched: Vec<_> = sem
            .by_fn
            .values()
            .filter(|s| s.algos.contains(&tag))
            .take(limit)
            .collect();
        let head = vec![format!(
            "# consts tag={}: {} matching function(s)",
            tag.as_str(),
            matched.len()
        )];
        let rows: Vec<String> = matched
            .iter()
            .map(|s| format!("{}{}", va_label(&snap, s.va), sem_suffix(&sem, s.va)))
            .collect();
        let mut tail = Vec::new();
        if let Some(first) = matched.first() {
            tail.push(format!("next: lyse dossier 0x{:x}", first.va));
        }
        let report = EnrichedReport {
            head,
            rows,
            tail,
            exit: if matched.is_empty() {
                ExitCode::NotFound
            } else {
                ExitCode::Success
            },
        };
        return print_report(&snap, &report);
    }

    let ConstScan {
        needles,
        imm: _,
        imm_tag,
        rows,
        per_fn,
        n_code,
        n_data,
        truncated,
        addr_fns,
    } = scan_const(env, &snap, &sem, arg, limit)?;

    let tag_hdr = imm_tag
        .map(|t| format!(" tag={}", t.as_str()))
        .unwrap_or_default();
    let mut head = vec![format!(
        "# consts {}{tag_hdr}: hits={} (code={n_code} data={n_data}{}) fns={}",
        needles
            .iter()
            .map(|n| n.desc.as_str())
            .collect::<Vec<_>>()
            .join(" | "),
        n_code + n_data,
        if truncated { ", capped" } else { "" },
        per_fn.len()
    )];
    if !addr_fns.is_empty() {
        let f: Vec<String> = addr_fns.iter().map(|v| va_label(&snap, *v)).collect();
        head.push(format!("# referenced as an address by: {}", f.join(" ")));
    }
    let mut ranked: Vec<(&u64, &(usize, usize))> = per_fn.iter().collect();
    ranked.sort_by_key(|(va, (c, d))| (std::cmp::Reverse(c + d), **va));
    if !ranked.is_empty() {
        let items: Vec<String> = ranked
            .iter()
            .take(16)
            .map(|(va, (c, d))| {
                let tag_part = match sem.get(**va).filter(|s| !s.algos.is_empty()) {
                    Some(s) => format!("[{}]", s.algo_csv()),
                    None => String::new(),
                };
                format!("{}{tag_part}(code={c},data={d})", va_label(&snap, **va))
            })
            .collect();
        head.push(format!("# fns: {}", items.join(" ")));
    }
    let mut tail = Vec::new();
    let total_hits = n_code + n_data;
    if total_hits > rows.len() {
        tail.push(format!(
            "# {} more hit(s) not listed (--limit up to 100)",
            total_hits - rows.len()
        ));
    }
    if !ranked.is_empty() {
        let vas: Vec<String> = ranked
            .iter()
            .take(4)
            .map(|(va, _)| format!("0x{va:x}"))
            .collect();
        tail.push(format!("next: lyse view {} --c --rodata", vas.join(" ")));
    }
    let exit = if total_hits == 0 && addr_fns.is_empty() {
        ExitCode::NotFound
    } else {
        ExitCode::Success
    };
    let report = EnrichedReport {
        head,
        rows,
        tail,
        exit,
    };
    print_report(&snap, &report)
}

const DANGER_IMPORTS: &[(&str, u32, &[&str])] = &[
    (
        "exec",
        8,
        &[
            "system",
            "popen",
            "execve",
            "execv",
            "execvp",
            "execvpe",
            "execl",
            "execlp",
            "execle",
            "posix_spawn",
            "posix_spawnp",
            "fork",
            "vfork",
            "winexec",
            "shellexecutea",
            "shellexecutew",
            "createprocessa",
            "createprocessw",
        ],
    ),
    (
        "memprot",
        5,
        &[
            "mprotect",
            "mmap",
            "ptrace",
            "virtualalloc",
            "virtualprotect",
            "writeprocessmemory",
            "createremotethread",
        ],
    ),
    (
        "dynload",
        5,
        &[
            "dlopen",
            "dlsym",
            "loadlibrarya",
            "loadlibraryw",
            "loadlibraryexa",
            "loadlibraryexw",
            "getprocaddress",
        ],
    ),
    (
        "net",
        4,
        &[
            "socket",
            "connect",
            "bind",
            "listen",
            "accept",
            "send",
            "recv",
            "sendto",
            "recvfrom",
            "getaddrinfo",
            "gethostbyname",
            "wsastartup",
            "internetopena",
            "internetopenw",
            "urldownloadtofilea",
            "urldownloadtofilew",
        ],
    ),
    (
        "unsafe-copy",
        3,
        &[
            "strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf", "sscanf", "fscanf",
            "alloca", "lstrcpya", "lstrcpyw",
        ],
    ),
    (
        "cmp",
        2,
        &["strcmp", "strncmp", "memcmp", "strcasecmp", "strncasecmp"],
    ),
];

fn danger_of_token(token: &str) -> Option<(&'static str, u32, String)> {
    let mut n = token.trim_start_matches('_').to_ascii_lowercase();
    if let Some(rest) = n.strip_prefix("isoc99_") {
        n = rest.to_string();
    }
    if let Some(rest) = n.strip_suffix("_chk") {
        n = rest.to_string();
    }
    DANGER_IMPORTS
        .iter()
        .find(|(_, _, names)| names.contains(&n.as_str()))
        .map(|(class, w, _)| (*class, *w, n))
}

const FLAG_WEIGHTS: [(u32, u32); 6] = [
    (lyse_proto::FN_FLAG_CRYPTO_ISA, 8),
    (lyse_proto::FN_FLAG_CRYPTO_CONST, 8),
    (lyse_proto::FN_FLAG_BITMIX, 4),
    (lyse_proto::FN_FLAG_SWITCH, 3),
    (lyse_proto::FN_FLAG_RODATA_REF, 2),
    (lyse_proto::FN_FLAG_LOOP, 1),
];

fn run_enriched_suspicious(
    env: &LyseEnv,
    args: &[String],
    opts: &AuditOpts,
) -> Result<ExitCode, CliError> {
    if !args.is_empty() || opts.to.is_some() || opts.max_depth.is_some() {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: usage: lyse query suspicious [--limit 1..100]",
        ));
    }
    let limit = opts.limit.unwrap_or(DEFAULT_SUSPICIOUS);
    let snap = WorkspaceSnapshot::open(env)?;
    let schema = FactsSchema::load(&snap.facts);
    let fn_rows = snap.load_functions_for_view(true, FnSort::Va)?;
    let app: HashSet<u64> = fn_rows.iter().map(|r| r.va).collect();
    let sem = scan_workspace(env, &snap);

    let mut danger: HashMap<u64, BTreeMap<String, u32>> = HashMap::new();
    if schema.has_call_graph() {
        for imp in snap.imports(&schema)? {
            let Some((_, weight, name)) = imp.token.as_deref().and_then(danger_of_token) else {
                continue;
            };
            let mut seen: HashSet<u64> = HashSet::new();
            let mut work: Vec<(u64, u8)> = [Some(imp.slot_va), imp.stub_va]
                .into_iter()
                .flatten()
                .map(|v| (v, 0))
                .collect();
            while let Some((callee, hop)) = work.pop() {
                for c in snap.callers_of(callee)? {
                    if !seen.insert(c) {
                        continue;
                    }
                    if app.contains(&c) {
                        danger.entry(c).or_default().insert(name.clone(), weight);
                    } else if hop == 0 {
                        work.push((c, 1));
                    }
                }
            }
        }
    }

    let mut scored: Vec<(u32, &crate::db::FnViewRow)> = fn_rows
        .iter()
        .map(|r| {
            let flags: u32 = FLAG_WEIGHTS
                .iter()
                .filter(|(bit, _)| r.flags & bit != 0)
                .map(|(_, w)| w)
                .sum();
            let blocks = r.blocks.unwrap_or(r.size / 16);
            let complexity = (blocks / 8).min(8) as u32
                + (r.out_deg / 4).min(4) as u32
                + (r.strs / 4).min(3) as u32;
            let d: u32 = danger
                .get(&r.va)
                .map_or(0, |m| m.values().sum::<u32>().min(20));
            let s_score: u32 = sem
                .get(r.va)
                .map_or(0, |s| (s.algo_score() + s.audit_score()).min(24));
            (flags + complexity + d + s_score, r)
        })
        .collect();
    scored.sort_by_key(|(s, r)| (std::cmp::Reverse(*s), std::cmp::Reverse(r.size), r.va));

    let head = vec![format!(
        "# suspicious: top {} of {} app functions (score = fn.flags + blocks/calls/strs + dangerous imports + algo/audit)",
        limit.min(scored.len()),
        scored.len()
    )];
    let mut rows = Vec::new();
    for (score, r) in scored.iter().take(limit) {
        let mut line = format!(
            "0x{:x} score={score} sz={} blk={} in={} out={} strs={}",
            r.va,
            r.size,
            r.blocks.map_or_else(|| "-".to_string(), |b| b.to_string()),
            r.in_deg,
            r.out_deg,
            r.strs
        );
        let tags = lyse_proto::format_fn_flags(r.flags);
        if r.flags != 0 && tags != "-" {
            line.push_str(&format!(" tags={tags}"));
        }
        if let Some(m) = danger.get(&r.va) {
            let calls: Vec<&str> = m.keys().map(String::as_str).collect();
            line.push_str(&format!(" calls={}", calls.join(",")));
        }
        line.push_str(&sem_suffix(&sem, r.va));
        if let Some(n) = r.name.as_deref().filter(|n| is_printable_name(n)) {
            line.push_str(&format!(" name={n}"));
        }
        rows.push(line);
    }
    let mut tail = Vec::new();
    let top: Vec<String> = scored
        .iter()
        .take(3)
        .map(|(_, r)| format!("0x{:x}", r.va))
        .collect();
    if !top.is_empty() {
        tail.push(format!(
            "next: lyse dossier {} | lyse view {} --c --rodata",
            top[0],
            top.join(" ")
        ));
    }
    let report = EnrichedReport {
        head,
        rows,
        tail,
        exit: ExitCode::Success,
    };
    let mut out = io::stdout().lock();
    report.write(&mut out)?;
    writeln!(out, "{}", snap.manifest.format_footer()).map_err(io_err)?;
    Ok(report.exit)
}

#[cfg(test)]
mod tests {
    use super::{fn_name_needle, parse_imm_needle};

    #[test]
    fn fn_name_needle_strips_wildcards_and_needs_fn_and_name() {
        assert_eq!(
            fn_name_needle("SELECT entry_va FROM fn WHERE name LIKE '%decrypt%'").as_deref(),
            Some("decrypt")
        );
        assert_eq!(
            fn_name_needle("select * from fn f where f.name = 'main'").as_deref(),
            Some("main")
        );
        assert_eq!(
            fn_name_needle("SELECT c.* FROM call c JOIN fn ON fn.entry_va = c.callee_va WHERE fn.name LIKE 'aes_%'")
                .as_deref(),
            Some("aes_")
        );
        // Not on `fn`, no `name`, no literal, only wildcards, or unsafe to echo.
        assert_eq!(fn_name_needle("SELECT * FROM str WHERE name = 'x'"), None);
        assert_eq!(fn_name_needle("SELECT * FROM fn WHERE size > 10"), None);
        assert_eq!(fn_name_needle("SELECT name FROM fn"), None);
        assert_eq!(
            fn_name_needle("SELECT * FROM fn WHERE name LIKE '%%'"),
            None
        );
        assert_eq!(
            fn_name_needle("SELECT * FROM fn WHERE name LIKE '%a b%'"),
            None
        );
        assert_eq!(fn_name_needle("SELECT * FROM fn WHERE name = '-x'"), None);
        assert_eq!(fn_name_needle("SELECT * FROM fnx WHERE name = 'x'"), None);
    }

    #[test]
    fn parse_imm_needle_accepts_full_i64_range() {
        assert_eq!(
            parse_imm_needle("-9223372036854775808", true),
            Some(0x8000_0000_0000_0000u64)
        );
        assert_eq!(parse_imm_needle("-1", true), Some(u64::MAX));
        assert_eq!(parse_imm_needle("-0", true), Some(0));
        assert_eq!(parse_imm_needle("4660", true), Some(0x1234));
        assert_eq!(parse_imm_needle("0x1234", false), Some(0x1234));
        assert_eq!(parse_imm_needle("-9223372036854775809", true), None);
        assert_eq!(parse_imm_needle("-", true), None);
        assert_eq!(parse_imm_needle("--1", true), None);
        assert_eq!(parse_imm_needle("-1", false), None);
    }
}
