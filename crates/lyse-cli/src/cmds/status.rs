#![forbid(unsafe_code)]

//! `lyse status [job_id] [--verify]` (§3.1, §3.2, §3.9, INV-OUT-2, INV-CAP-1).

use std::fs;
use std::io::{self, Write};

use lexopt::prelude::*;
use lyse_proto::caps::{CapabilityMatrix, HostOsIsa, SupportLevel};
use lyse_proto::exit_code::ExitCode;
use lyse_proto::id::JobId;
use lyse_proto::wire::{DaemonRequest, DaemonResponse};

use crate::attest::TrustVerifier;
use crate::cmds::semantics::{self, WorkspaceSemantics};
use crate::daemon::send_request;
use crate::db::{
    DbFnProfile, FnAlgoSummary, TriageSummary, WorkspaceSnapshot, format_profile_counts,
    is_generic_algo, load_all_signed_checks, load_job_from_snapshot, open_immutable_ro,
};
use crate::env::LyseEnv;
use crate::error::CliError;

/// Flag summary printed after a parse error (one line).
const FLAGS_HINT: &str = "[job_id] [--verify]";

pub fn execute(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<ExitCode, CliError> {
    let mut job_id_arg: Option<String> = None;
    let mut verify = false;

    while let Some(arg) = parser
        .next()
        .map_err(|e| crate::cmds::parse_err("status", e, FLAGS_HINT))?
    {
        match arg {
            Short('h') | Long("help") => {
                return crate::cmds::print_verb_help("usage: lyse status [job_id] [--verify]");
            }
            Long("ws") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                *ws_flag = Some(v);
            }
            Long("verify") => verify = true,
            Value(val) if job_id_arg.is_none() => {
                let s = val
                    .into_string()
                    .map_err(|_| CliError::usage("E_INVALID_REQUEST: non-UTF-8 job_id"))?;
                job_id_arg = Some(s);
            }
            _ => return Err(crate::cmds::unexpected_arg("status", arg, FLAGS_HINT)),
        }
    }

    let env = LyseEnv::from_process(ws_flag.clone());

    if let Some(raw_jid) = job_id_arg {
        let job_id: JobId = raw_jid
            .parse()
            .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
        return status_job(&env, job_id);
    }

    status_workspace(&env, verify)
}

fn status_job(env: &LyseEnv, job_id: JobId) -> Result<ExitCode, CliError> {
    let mut out = io::stdout().lock();

    // §3.9: check published `pub/jobs.db` snapshot first (read-direct, G-READ).
    if let Some(row) = load_job_from_snapshot(&env.jobs_db(), &job_id)? {
        writeln!(out, "job_id={}", row.job_id).map_err(io_err)?;
        writeln!(out, "kind={}", row.kind).map_err(io_err)?;
        if let Some(ref ws) = row.slice_sha256 {
            writeln!(out, "slice_sha256={ws}").map_err(io_err)?;
        }
        writeln!(out, "state={}", row.state).map_err(io_err)?;
        if let Some(code) = row.error_code {
            writeln!(out, "error_code={code}").map_err(io_err)?;
        }
        if let Some(created) = row.created_ms {
            writeln!(out, "created_ms={created}").map_err(io_err)?;
        }
        if let Some(updated) = row.updated_ms {
            writeln!(out, "updated_ms={updated}").map_err(io_err)?;
        }
        if let Ok(snap) = WorkspaceSnapshot::open(env) {
            writeln!(out, "{}", snap.manifest.format_footer()).map_err(io_err)?;
        }
        return Ok(ExitCode::Success);
    }

    // Fall back to `lysed.sock` if job is newer than published snapshot (§3.9).
    let resp = send_request(&env.daemon_sock(), &DaemonRequest::JobStatus { job_id })?;
    match resp {
        DaemonResponse::JobStatus {
            job_id,
            kind,
            state,
            result_id,
            error,
        } => {
            writeln!(out, "job_id={job_id}").map_err(io_err)?;
            writeln!(out, "kind={kind}").map_err(io_err)?;
            writeln!(out, "state={state}").map_err(io_err)?;
            if let Some(rid) = result_id {
                writeln!(out, "result_id={rid}").map_err(io_err)?;
            }
            if let Some(err) = error {
                writeln!(out, "error={err}").map_err(io_err)?;
            }
            if let Ok(snap) = WorkspaceSnapshot::open(env) {
                writeln!(out, "{}", snap.manifest.format_footer()).map_err(io_err)?;
            }
            Ok(ExitCode::Success)
        }
        DaemonResponse::Error(err) => Err(CliError::from_typed_error(err)),
        DaemonResponse::Unsupported { reasons } => {
            let rs: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
            Err(CliError::unsupported(format!(
                "E_UNSUPPORTED({})",
                rs.join(",")
            )))
        }
        DaemonResponse::JobAccepted { .. } => Err(CliError::internal(
            "E_INTERNAL: unexpected JobAccepted response to JobStatus",
        )),
        DaemonResponse::SolveTransform(_) | DaemonResponse::EvalFn(_) => Err(CliError::internal(
            "E_INTERNAL: unexpected solver response to JobStatus",
        )),
    }
}

fn status_workspace(env: &LyseEnv, verify: bool) -> Result<ExitCode, CliError> {
    let snap = WorkspaceSnapshot::open(env)?;
    let triage = snap.load_triage_summary()?;
    // Keep `status` within the G-READ 5 ms p50 gate on huge (20k-fn) snapshots: above
    // the cap only the bounded one-pass constant scan runs (`algo:` only); `dossier
    // --audit`, `query consts`, and `query suspicious` still run the full scan on demand.
    //
    // When the indexed `fn_algo` table is populated it answers `algo:` directly: small
    // snapshots run only the audit-hint scan, large ones skip the byte scan entirely.
    // Older snapshots (table absent or empty) keep the byte scanners.
    let total_fns = snap.manifest.app_fns.saturating_add(snap.manifest.lib_fns);
    let small = total_fns <= SEMANTIC_SCAN_MAX_FNS;
    let indexed = snap.load_fn_algo_summary(TRIAGE_SEMANTIC_HITS);
    let sem = match (&indexed, small) {
        (Some(_), true) => semantics::scan_workspace_audits(env, &snap),
        (Some(_), false) => WorkspaceSemantics::default(),
        (None, true) => semantics::scan_workspace(env, &snap),
        (None, false) => semantics::scan_large_binary_algos(env, &snap),
    };
    let (algo_line, has_specific) = match &indexed {
        Some(summary) => (format_indexed_algo(summary), summary.has_specific()),
        None => (
            sem.format_status_algo(TRIAGE_SEMANTIC_HITS),
            sem.by_fn
                .values()
                .any(|s| s.algos.iter().any(|t| !t.is_generic())),
        ),
    };
    // No recognized crypto/hash anywhere: name the functions whose arithmetic profile
    // looks like an unrecognized round function instead. The exact ranking reads every
    // `fn_profile` row (~1.8k instructions per row), so above the cap `status` points to
    // `dossier --audit`, which lists them without a latency budget.
    let outliers_line = if !has_specific && snap.manifest.app_fns > ALGO_OUTLIER_MIN_APP_FNS {
        match snap.count_fn_profiles() {
            0 => None,
            n if n <= STATUS_OUTLIER_SCAN_MAX_ROWS => {
                format_algo_outliers(&snap.load_fn_algo_outliers(ALGO_OUTLIERS))
            }
            n => Some(format!(
                "algo_outliers: {n} profiled fns; ranked list: lyse dossier --audit"
            )),
        }
    } else {
        None
    };
    let algo_lines: Vec<String> = algo_line.into_iter().chain(outliers_line).collect();
    let mut out = io::stdout().lock();

    writeln!(out, "workspace={}", snap.slice_sha256).map_err(io_err)?;
    writeln!(out, "gen={}", snap.manifest.generation).map_err(io_err)?;
    writeln!(out, "claims_seq={}", snap.manifest.claims_seq).map_err(io_err)?;
    writeln!(out, "tier={}", snap.manifest.tier).map_err(io_err)?;

    // Capability matrix summary from `pub/caps.tsv` (§8.1, INV-CAP-1). Degraded cells
    // are listed only for this workspace's target format when `meta.format` is known.
    let caps_path = env.caps_tsv();
    if caps_path.is_file() {
        let caps_text = fs::read_to_string(&caps_path).map_err(|_| {
            CliError::integrity(format!(
                "E_INTEGRITY_FAILURE: cannot read {}",
                caps_path.display()
            ))
        })?;
        let matrix = CapabilityMatrix::from_tsv(&caps_text).map_err(|e| {
            CliError::integrity(format!("E_INTEGRITY_FAILURE: invalid pub/caps.tsv: {e}"))
        })?;
        let host = current_host_os_isa();
        let format = triage.format.as_deref();
        let mut supported = 0usize;
        let mut degraded = 0usize;
        let mut unsupported = 0usize;
        let mut degraded_notes: Vec<String> = Vec::new();
        for (k, cell) in matrix.iter() {
            if Some(k.host) != host {
                continue;
            }
            match cell.level {
                SupportLevel::Supported => supported += 1,
                SupportLevel::Degraded => {
                    degraded += 1;
                    if format.is_none_or(|f| f == k.target.as_str()) {
                        let rs: Vec<&str> = cell.reasons.iter().map(|r| r.as_str()).collect();
                        degraded_notes.push(format!("{}:{}({})", k.target, k.op, rs.join(",")));
                    }
                }
                SupportLevel::Unsupported => unsupported += 1,
            }
        }
        writeln!(
            out,
            "caps: supported={supported} degraded={degraded} unsupported={unsupported}"
        )
        .map_err(io_err)?;
        if !degraded_notes.is_empty() {
            writeln!(out, "caps_degraded={}", degraded_notes.join(" ")).map_err(io_err)?;
        }
    }

    write_triage(&triage, &algo_lines, &sem, &mut out)?;

    // §3.2: `--verify` checks Ed25519 signatures of workspace attestations against `trust.pub`.
    if verify {
        let verifier = TrustVerifier::load(&env.trust_pub_path)?;
        let claims_path = env.claims_db();
        let mut verified_count = 0usize;
        if claims_path.is_file() {
            let claims_conn = open_immutable_ro(&claims_path)?;
            let slice_str = snap.slice_sha256.to_string();
            let checks = load_all_signed_checks(&claims_conn, Some(&slice_str))?;
            for ck in checks {
                let (Some(payload), Some(sig)) = (ck.payload.as_deref(), ck.signature.as_deref())
                else {
                    return Err(CliError::integrity(format!(
                        "E_INTEGRITY_FAILURE: att@{} missing payload or signature",
                        ck.att_id
                    )));
                };
                verifier.verify_attestation(payload, sig)?;
                verified_count += 1;
            }
        }
        writeln!(out, "attestations_verified={verified_count}").map_err(io_err)?;
    }

    if let Some(line) = verified_claims_line(env, &snap) {
        writeln!(out, "{line}").map_err(io_err)?;
    }

    // Sibling workspaces (earlier versions, other slices) so `lyse diff` needs no lookup.
    let (siblings, total) = sibling_workspaces(&env.ws_root(), &snap.slice_sha256.to_string());
    if !siblings.is_empty() {
        writeln!(
            out,
            "sibling_ws({total}, newest first): {}; compare: lyse diff {}",
            siblings.join(" "),
            siblings[0]
        )
        .map_err(io_err)?;
    }
    for line in HINT_LINES {
        writeln!(out, "{line}").map_err(io_err)?;
    }

    // INV-OUT-2 exact coverage footer (also carries the coverage counts).
    writeln!(out, "{}", snap.manifest.format_footer()).map_err(io_err)?;
    Ok(ExitCode::Success)
}

/// Most verified claims listed by `lyse status`.
const MAX_VERIFIED_CLAIMS: usize = 8;

/// `verified_claims(N): 0x401300[impl:pass] ...`: active (not retracted, not
/// contradicted) claims on this workspace that carry a signed `pass` check, lowest VA
/// first, at most [`MAX_VERIFIED_CLAIMS`]. Only hex VAs and closed kind and verdict
/// labels are printed, never claim values (INV-RED-6). `None` when there are none.
///
/// Skips `claims.db` entirely when the manifest records no claims, so a fresh
/// workspace pays nothing (G-READ).
fn verified_claims_line(env: &LyseEnv, snap: &WorkspaceSnapshot) -> Option<String> {
    if snap.manifest.claims_seq == 0 {
        return None;
    }
    let claims_path = env.claims_db();
    if !claims_path.is_file() {
        return None;
    }
    let conn = open_immutable_ro(&claims_path).ok()?;
    // Driven by the few attested `check` rows via `check_att` (`att_id >= i64::MIN` uses
    // the index on both INTEGER and TEXT `att_id` columns, skipping NULL unsigned checks),
    // each joined to its claim by key. `trust-pub/claims.db` keys claims by `id`; older
    // layouts by `claim_id`.
    let sql = |key: &str| {
        format!(
            "SELECT DISTINCT cl.entry_va, cl.kind FROM \"check\" AS ck \
             CROSS JOIN claim AS cl ON cl.{key} = ck.claim_id \
             WHERE ck.att_id >= -9223372036854775808 AND ck.verdict = 'pass' \
             AND ck.payload IS NOT NULL AND ck.signature IS NOT NULL \
             AND cl.slice_sha256 = ?1 AND cl.retracted = 0 AND cl.contradicted = 0 \
             ORDER BY cl.entry_va, cl.kind"
        )
    };
    let mut stmt = conn
        .prepare(&sql("id"))
        .or_else(|_| conn.prepare(&sql("claim_id")))
        .ok()?;
    let rows = stmt
        .query_map([snap.slice_sha256.to_string()], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        })
        .ok()?;
    let mut total = 0usize;
    let mut shown: Vec<String> = Vec::new();
    for (va, kind) in rows.flatten() {
        if !is_closed_label(&kind) {
            continue;
        }
        total += 1;
        if shown.len() < MAX_VERIFIED_CLAIMS {
            shown.push(format!("0x{:x}[{kind}:pass]", va as u64));
        }
    }
    (total > 0).then(|| format!("verified_claims({total}): {}", shown.join(" ")))
}

/// Most sibling workspaces listed by `lyse status`.
const MAX_SIBLINGS: usize = 4;
/// Hex digits of a listed sibling workspace (enough for `--ws` and `lyse diff`).
const SIBLING_PREFIX_LEN: usize = 16;

/// Up to [`MAX_SIBLINGS`] other workspace prefixes under `ws_root`, newest `MANIFEST`
/// first, and how many there are. Names are 64-hex slice digests only, so nothing
/// target-derived is listed; one `read_dir` plus one `stat` per workspace.
pub(crate) fn sibling_workspaces(ws_root: &std::path::Path, current: &str) -> (Vec<String>, usize) {
    let Ok(entries) = fs::read_dir(ws_root) else {
        return (Vec::new(), 0);
    };
    let mut found: Vec<(std::time::SystemTime, String)> = Vec::new();
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        if name == current
            || name.len() != 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            continue;
        }
        let Ok(meta) = fs::metadata(e.path().join("MANIFEST")) else {
            continue;
        };
        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        found.push((mtime, name[..SIBLING_PREFIX_LEN].to_string()));
    }
    let total = found.len();
    found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let list = found
        .into_iter()
        .take(MAX_SIBLINGS)
        .map(|(_, p)| p)
        .collect();
    (list, total)
}

/// Largest snapshot (app + lib functions) whose semantics `lyse status` scans in full.
const SEMANTIC_SCAN_MAX_FNS: u64 = 2_000;

/// Most semantic `algo:` / `audit_hints:` functions surfaced in `lyse status`.
const TRIAGE_SEMANTIC_HITS: usize = 6;

/// `algo_outliers:` appears only on workspaces with more than this many app functions.
const ALGO_OUTLIER_MIN_APP_FNS: u64 = 32;

/// Most `algo_outliers:` functions surfaced in `lyse status`.
const ALGO_OUTLIERS: usize = 3;

/// Largest `fn_profile` table `lyse status` ranks for `algo_outliers:` within G-READ
/// (~7M instructions, about 0.5 ms). Lifting it needs an index on the ranking
/// expression in `facts.db`.
const STATUS_OUTLIER_SCAN_MAX_ROWS: usize = 4_096;

/// `algo: 0x411320[xxhash64 5/5, sole] 0x401800[crc32; simd-vector]` from the indexed
/// `fn_algo` table: closed tag labels, corroborated `hits/total` when the signature has
/// more than one feature, and `, sole` when exactly one application function in the
/// workspace carries that specific crypto/hash tag. `None` when no function is listed.
fn format_indexed_algo(s: &FnAlgoSummary) -> Option<String> {
    if s.fns.is_empty() {
        return None;
    }
    let items: Vec<String> = s
        .fns
        .iter()
        .map(|(va, tags)| {
            let parts: Vec<String> = tags
                .iter()
                .map(|t| {
                    let mut p = t.tag.as_str().to_string();
                    if t.total > 1 {
                        p.push_str(&format!(" {}/{}", t.hits, t.total));
                    }
                    if !is_generic_algo(t.tag) && s.specific_fns.get(&t.tag) == Some(&1) {
                        p.push_str(", sole");
                    }
                    p
                })
                .collect();
            format!("0x{va:x}[{}]", parts.join("; "))
        })
        .collect();
    Some(format!("algo: {}", items.join(" ")))
}

/// `algo_outliers: 0x401200[rot=4,mul=3,xor=5,loop=1] ...` from `fn_profile` counters.
fn format_algo_outliers(rows: &[DbFnProfile]) -> Option<String> {
    if rows.is_empty() {
        return None;
    }
    let items: Vec<String> = rows
        .iter()
        .map(|p| format!("0x{:x}[{}]", p.fn_va, format_profile_counts(p)))
        .collect();
    Some(format!("algo_outliers: {}", items.join(" ")))
}

/// Compact triage block: only enums, numbers, VAs, and allowlisted safe tokens.
fn write_triage<W: Write>(
    t: &TriageSummary,
    algo_lines: &[String],
    sem: &WorkspaceSemantics,
    out: &mut W,
) -> Result<(), CliError> {
    if let Some(f) = t.format.as_deref().filter(|f| is_closed_label(f)) {
        writeln!(out, "format={f}").map_err(io_err)?;
    }
    if !t.counts.is_empty() {
        let parts: Vec<String> = t.counts.iter().map(|(k, v)| format!("{k}={v}")).collect();
        writeln!(out, "counts: {}", parts.join(" ")).map_err(io_err)?;
    }
    if t.all_app_fns && !t.top_fns.is_empty() {
        writeln!(
            out,
            "app_fns_listed=all ({}); view them all: lyse view --all --c --wait",
            t.top_fns.len()
        )
        .map_err(io_err)?;
    }
    for f in &t.top_fns {
        let mut line = format!("top_fn 0x{:x} sz={}", f.va, f.size);
        if let Some(b) = f.blocks {
            line.push_str(&format!(" blk={b}"));
        }
        line.push_str(&format!(
            " in={} out={} strs={} sym={}",
            f.in_deg,
            f.out_deg,
            f.strs,
            u8::from(f.sym_present)
        ));
        let tags = lyse_proto::format_fn_flags(f.flags);
        if f.flags != 0 && tags != "-" {
            line.push_str(&format!(" tags={tags}"));
        }
        writeln!(out, "{line}").map_err(io_err)?;
    }
    if !t.safe_imports.is_empty() {
        let parts: Vec<String> = t
            .safe_imports
            .iter()
            .map(|(tok, n)| format!("{tok}={n}"))
            .collect();
        writeln!(
            out,
            "safe_imports({} of {}, callers): {}",
            t.safe_imports.len(),
            t.safe_imports_total,
            parts.join(" ")
        )
        .map_err(io_err)?;
    }
    for line in algo_lines {
        writeln!(out, "{line}").map_err(io_err)?;
    }
    if let Some(line) = sem.format_status_audit(TRIAGE_SEMANTIC_HITS) {
        writeln!(out, "{line}").map_err(io_err)?;
    }
    writeln!(out, "{SCHEMA_LINE}").map_err(io_err)?;
    Ok(())
}

/// `meta.format` values are closed enum labels such as `elf-x86_64`.
fn is_closed_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

const SCHEMA_LINE: &str = "schema: fn(entry_va,size,name,lib,n_blocks,sym,flags) call(caller_va,site_va,callee_va) xref(from_va,to_va,fn_va,kind) str(va,len,enc,handle) imp(slot_va,stub_va,handle,safe_token) sym(handle,va,safe_token) seg(va,size,perm,kind) claims.claim(id,entry_va,kind,value,tier,rev,retracted) claims.\"check\"(claim_id,mode,verdict,att_id)";

/// Runtime reference: the highest-leverage commands, three compact lines (INV-OUT-1).
/// view, claim, and check block by default (bounded); `--no-wait` returns a job ID.
const HINT_LINES: [&str; 3] = [
    "tips: dossier 0xVA|--audit|--diff <ws> | view 0xVA --c --depth 2 --rodata --deref-syms | view --match <pat> --c | view --all --c | view 0xVA --c --outline | --t3",
    "tips: diff [<ws_old> [ws_new]] | query paths --to <import|0xVA> | query consts <hex|0xIMM|text> | query suspicious | q '<sql>' --header --hex | view idx/strings.tsv --match <s>",
    "tips: claim impl 0xVA '<C>' [--data 0xVA:LEN[:u32]] --check equiv (blocks; verdict = exit code) | mem 0xVA <len> --u8|--u32|--u64 (C array) | calc 'void calc(){out_hex(p,n);out_u64(v);}' [--data 0xVA:BYTES[:u8|u32|u64] as dat_<va>] [--ascii] (sandboxed hex; --ascii adds framed text; CONCAT44/SUB84/ZEXT48, inv_sbox,rotl/rotr,bswap,modinv,gf2_solve_u64,gf2_inv_bytes,gf256_mul/inv,load_le/be,memcpy built in) | solve 0xVA [--summary|--in buf0:16 --ascii] | open <bin> --preanalyze | --no-wait queues",
];

fn current_host_os_isa() -> Option<HostOsIsa> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        Some(HostOsIsa::MacosArm64)
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        Some(HostOsIsa::LinuxArm64)
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        Some(HostOsIsa::LinuxX86_64)
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "x86_64")
    )))]
    {
        None
    }
}

fn io_err(e: io::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: stdout write failed: {}", e.kind()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `scripts/surface-check.py` compiles the first `calc '...'` tip after injecting
    /// declarations for `p`, `n`, and `v`, so that snippet must stay exactly this.
    #[test]
    fn calc_tip_stays_compilable_and_teaches_data_names() {
        let tips = HINT_LINES.join("\n");
        let first = tips.find("calc '").expect("calc tip");
        assert!(
            tips[first..].starts_with("calc 'void calc(){out_hex(p,n);out_u64(v);}'"),
            "{tips}"
        );
        let snippet = "void calc(){out_hex(p,n);out_u64(v);}";
        assert!(!["<", ">", "C17", "c17"].iter().any(|w| snippet.contains(w)));
        let calc_line = HINT_LINES[2];
        for want in [
            "--data 0xVA:BYTES[:u8|u32|u64] as dat_<va>",
            "[--ascii]",
            "inv_sbox,rotl/rotr,bswap,modinv,gf2_solve_u64,gf2_inv_bytes,gf256_mul/inv,load_le/be,memcpy",
        ] {
            assert!(calc_line.contains(want), "missing {want:?} in {calc_line}");
        }
        // The pure-static solver is advertised next to `calc`, after its tip.
        let solve = calc_line
            .find("solve 0xVA [--summary|--in buf0:16 --ascii]")
            .expect("solve tip");
        assert!(solve > calc_line.find("calc '").unwrap());
        // The tips stay a small share of the 3500-byte status budget.
        assert!(tips.len() < 1100, "{} bytes", tips.len());
    }
}
