#![forbid(unsafe_code)]

//! `lyse q '<sql>' [--verify]` (§3.3, INV-OUT-1, INV-OUT-2).

use std::collections::BTreeSet;
use std::io::{self, Write};

use lexopt::prelude::*;
use lyse_proto::exit_code::ExitCode;
use rusqlite::types::ValueRef;
use rusqlite::{Error as SqlError, ErrorCode as SqlErrorCode};

use crate::attest::TrustVerifier;
use crate::db::{
    WorkspaceSnapshot, attach_claims_ro, install_query_guards, load_check_by_att_id,
    open_immutable_ro, query_timeout_from_env,
};
use crate::env::LyseEnv;
use crate::error::CliError;
use crate::output::BoundedSpillWriter;

pub fn execute(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<ExitCode, CliError> {
    let mut sql: Option<String> = None;
    let mut verify = false;

    while let Some(arg) = parser
        .next()
        .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
    {
        match arg {
            Long("ws") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                *ws_flag = Some(v);
            }
            Long("verify") => verify = true,
            Value(val) if sql.is_none() => {
                let s = val
                    .into_string()
                    .map_err(|_| CliError::usage("E_INVALID_REQUEST: non-UTF-8 SQL string"))?;
                sql = Some(s);
            }
            _ => {
                return Err(CliError::usage(format!(
                    "E_INVALID_REQUEST: unexpected argument to `q`: {}",
                    arg.unexpected()
                )));
            }
        }
    }

    let sql =
        sql.ok_or_else(|| CliError::usage("E_INVALID_REQUEST: usage: lyse q '<sql>' [--verify]"))?;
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

    let mut stmt = snap.facts.prepare(trimmed).map_err(map_sql_err)?;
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

    let mut spill = BoundedSpillWriter::new(snap.ws_dir.clone(), "q");
    let mut rows = stmt.query([]).map_err(map_sql_err)?;

    while let Some(row) = rows.next().map_err(map_sql_err)? {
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
        for i in 0..col_count {
            if i > 0 {
                line.push('\t');
            }
            append_tsv_cell(&mut line, row.get_ref_unwrap(i));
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
    Ok(ExitCode::Success)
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
