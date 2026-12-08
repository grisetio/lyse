#![forbid(unsafe_code)]

//! `lyse q '<sql>' [--verify]` (§3.3, INV-OUT-1, INV-OUT-2), plus the built-in audit
//! queries `lyse query paths|consts|suspicious` (see [`crate::cmds::audit`]).

use std::collections::BTreeSet;
use std::io::{self, Write};

use lexopt::prelude::*;
use lyse_proto::exit_code::ExitCode;
use rusqlite::types::ValueRef;
use rusqlite::{Error as SqlError, ErrorCode as SqlErrorCode};

use crate::attest::TrustVerifier;
use crate::cmds::audit::{AuditKind, AuditOpts};
use crate::cmds::flag_value;
use crate::db::{
    WorkspaceSnapshot, attach_claims_ro, install_query_guards, load_check_by_att_id,
    open_immutable_ro, query_timeout_from_env, table_columns,
};
use crate::env::LyseEnv;
use crate::error::CliError;
use crate::output::BoundedSpillWriter;

/// Flag summary printed after a parse error (one line).
const FLAGS_HINT: &str = "'<sql>' [--header] [--hex] [--verify] | paths --to <import|0xVA> [--max-depth N] | consts <hex|0xIMM|text> | suspicious [--limit N]";

const USAGE: &str = "\
usage: lyse q '<sql>' [--header] [--hex] [--verify]
       lyse query paths --to <import|sym@...|0xVA> [--max-depth 1..16]   shortest call paths from roots
       lyse query consts <hex bytes|0xIMM|text> [--limit N]             functions using a constant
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
        return crate::cmds::audit::run(&env, kind, &positional[1..], &audit);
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

#[cfg(test)]
mod tests {
    use super::fn_name_needle;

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
}
