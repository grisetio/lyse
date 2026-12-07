#![forbid(unsafe_code)]

//! `lyse view <target> [--c | --asm] [--wait] [--timeout <s>] [--verify] [--max-bytes <n>]`
//! (§3.1, §3.2, §3.5, §4.4, §6.5, §7.1).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::FileExt;
use std::path::{Component, Path, PathBuf};

use lexopt::prelude::*;
use lyse_frame::{DEFAULT_MAX_BYTES, FrameKind, frame, sha256};
use lyse_proto::attest::{IsolationTier, Verdict};
use lyse_proto::claim::{ClaimCandidate, ClaimKind, ClaimTier, select_winning_claim};
use lyse_proto::exit_code::ExitCode;
use lyse_proto::handle::{Handle, HandleKind};
use lyse_proto::hash::hex_encode;
use lyse_proto::id::JobState;
use lyse_proto::manifest::{FnFileHeader, FnRenderKind};
use lyse_proto::wire::{DaemonRequest, DaemonResponse};

use crate::attest::TrustVerifier;
use crate::cmds::{
    parse_claim_tier, parse_hex_va, parse_isolation_tier, parse_max_bytes, parse_timeout_secs,
};
use crate::daemon::{DEFAULT_WAIT_TIMEOUT_SECS, send_request, wait_for_job};
use crate::db::{
    CheckRow, ClaimRow, FnRow, WorkspaceSnapshot, load_check_by_att_id, load_checks_for_claim,
    load_claim_by_id, load_claim_impl_source, load_fn_claims, open_immutable_ro,
};
use crate::env::LyseEnv;
use crate::error::CliError;
use crate::output::{write_fn_file_bounded, write_idx_file_bounded};

/// Hard safety cap when reading raw handle bytes from a sample or blob before hashing/framing.
const MAX_HANDLE_READ_BYTES: u64 = 1024 * 1024;

pub fn execute(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<ExitCode, CliError> {
    let mut target: Option<String> = None;
    let mut want_c = false;
    let mut want_asm = false;
    let mut wait = false;
    let mut timeout_secs: Option<u32> = None;
    let mut verify = false;
    let mut max_bytes: usize = DEFAULT_MAX_BYTES;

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
            Long("c") => want_c = true,
            Long("asm") => want_asm = true,
            Long("wait") => wait = true,
            Long("verify") => verify = true,
            Long("timeout") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                timeout_secs = Some(parse_timeout_secs(&v)?);
            }
            Long("max-bytes") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                max_bytes = parse_max_bytes(&v)?;
            }
            Value(val) if target.is_none() => {
                let s = val
                    .into_string()
                    .map_err(|_| CliError::usage("E_INVALID_REQUEST: non-UTF-8 view target"))?;
                target = Some(s);
            }
            _ => {
                return Err(CliError::usage(format!(
                    "E_INVALID_REQUEST: unexpected argument to `view`: {}",
                    arg.unexpected()
                )));
            }
        }
    }

    if want_c && want_asm {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: --c and --asm are mutually exclusive",
        ));
    }

    let target = target.ok_or_else(|| {
        CliError::usage(
            "E_INVALID_REQUEST: usage: lyse view <0xVA|idx/NAME|claim@ID|att@ID|str@...|sym@...> [--c|--asm] [--wait] [--timeout <s>] [--verify] [--max-bytes <n>]",
        )
    })?;

    let env = LyseEnv::from_process(ws_flag.clone());

    if target.starts_with("0x") || target.starts_with("0X") {
        let va = parse_hex_va(&target)?;
        let kind = if want_asm {
            FnRenderKind::Asm
        } else {
            FnRenderKind::C
        };
        return view_function(&env, va, kind, wait, timeout_secs, verify);
    }

    if let Some(idx_name) = target.strip_prefix("idx/") {
        return view_idx(&env, idx_name);
    }

    if let Some(claim_id) = target.strip_prefix("claim@") {
        if claim_id.is_empty() {
            return Err(CliError::usage("E_INVALID_REQUEST: empty claim id"));
        }
        return view_claim(&env, claim_id, verify, max_bytes);
    }

    if let Some(att_id) = target.strip_prefix("att@") {
        if att_id.is_empty() {
            return Err(CliError::usage("E_INVALID_REQUEST: empty attestation id"));
        }
        return view_attestation(&env, att_id);
    }

    if target.starts_with("str@") || target.starts_with("sym@") {
        return view_handle(&env, &target, max_bytes);
    }

    Err(CliError::usage(format!(
        "E_INVALID_REQUEST: unrecognized view target '{target}'"
    )))
}

fn view_function(
    env: &LyseEnv,
    va: u64,
    kind: FnRenderKind,
    wait: bool,
    timeout_secs: Option<u32>,
    verify: bool,
) -> Result<ExitCode, CliError> {
    let snap = WorkspaceSnapshot::open(env)?;
    let fn_row = snap.lookup_fn(va)?.ok_or_else(|| {
        CliError::not_found(format!(
            "E_NOT_FOUND: function 0x{va:x} not found in facts.db"
        ))
    })?;

    let need_gen = match kind {
        FnRenderKind::C => fn_row.c_need_gen,
        FnRenderKind::Asm => fn_row.asm_need_gen,
    };

    if let Some((path, content)) = read_fresh_fn_file(&snap.ws_dir, va, kind, need_gen) {
        let mut out = io::stdout().lock();
        write_fn_file_bounded(&path, &content, &mut out)?;
        print_fn_claims_trailer(env, &snap, &fn_row, verify, &mut out)?;
        return Ok(ExitCode::Success);
    }

    // Miss (file absent or header gen < need_gen, INV-GEN-2): dispatch to lysed.sock.
    let sock = env.daemon_sock();
    let t_secs = timeout_secs.unwrap_or(if wait { DEFAULT_WAIT_TIMEOUT_SECS } else { 0 });
    let req = DaemonRequest::ViewMiss {
        slice_sha256: snap.slice_sha256,
        entry_va: va,
        kind,
        wait,
        timeout_secs: t_secs,
    };
    let resp = send_request(&sock, &req)?;

    let mut out = io::stdout().lock();
    match resp {
        DaemonResponse::JobAccepted { job_id, .. } => {
            if !wait {
                writeln!(out, "{job_id}").map_err(io_err)?;
                return Ok(ExitCode::Miss);
            }
            let terminal = wait_for_job(&sock, job_id, t_secs)?;
            match terminal.state {
                JobState::Done => {
                    // Reopen snapshot to check newly published file.
                    let fresh_snap = WorkspaceSnapshot::open(env)?;
                    let fresh_fn = fresh_snap.lookup_fn(va)?.ok_or_else(|| {
                        CliError::not_found(format!("E_NOT_FOUND: function 0x{va:x} not found"))
                    })?;
                    let fresh_need = match kind {
                        FnRenderKind::C => fresh_fn.c_need_gen,
                        FnRenderKind::Asm => fresh_fn.asm_need_gen,
                    };
                    if let Some((path, content)) =
                        read_fresh_fn_file(&fresh_snap.ws_dir, va, kind, fresh_need)
                    {
                        write_fn_file_bounded(&path, &content, &mut out)?;
                        print_fn_claims_trailer(env, &fresh_snap, &fresh_fn, verify, &mut out)?;
                        Ok(ExitCode::Success)
                    } else {
                        writeln!(out, "{job_id}").map_err(io_err)?;
                        Ok(ExitCode::Miss)
                    }
                }
                JobState::Failed | JobState::Canceled => {
                    if let Some(err) = terminal.error {
                        Err(CliError::job_failed(format!("job {job_id} failed: {err}")))
                    } else {
                        Err(CliError::job_failed(format!("job {job_id} failed")))
                    }
                }
                _ => Err(CliError::internal(
                    "E_INTERNAL: non-terminal job after wait",
                )),
            }
        }
        DaemonResponse::Unsupported { reasons } => {
            let rs: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
            Err(CliError::unsupported(format!(
                "E_UNSUPPORTED({})",
                rs.join(",")
            )))
        }
        DaemonResponse::Error(err) => Err(CliError::from_typed_error(err)),
        DaemonResponse::JobStatus { .. } => Err(CliError::internal(
            "E_INTERNAL: unexpected JobStatus response to ViewMiss",
        )),
    }
}

/// Read `fn/<addr>.{c,asm}` and verify INV-GEN-2 freshness (`header.gen >= need_gen`).
fn read_fresh_fn_file(
    ws_dir: &Path,
    va: u64,
    kind: FnRenderKind,
    need_gen: u64,
) -> Option<(PathBuf, String)> {
    let ext = kind.as_str();
    let fn_dir = ws_dir.join("fn");
    let candidates = [
        fn_dir.join(format!("0x{va:x}.{ext}")),
        fn_dir.join(format!("{va:x}.{ext}")),
        fn_dir.join(format!("{va:016x}.{ext}")),
    ];

    for path in candidates {
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let Some(first_line) = content.lines().next() else {
            continue;
        };
        let Ok(header) = FnFileHeader::parse_line(first_line) else {
            continue;
        };
        if header.entry_va == va && header.kind == kind && header.generation >= need_gen {
            return Some((path, content));
        }
    }
    None
}

/// Build and print the CLI-side claims/tier trailer for a viewed function
/// (INV-CLM-2, INV-CLM-3, INV-ID-3, INV-TIER-2, INV-ATT-5).
fn print_fn_claims_trailer<W: Write>(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    fn_row: &FnRow,
    verify: bool,
    out: &mut W,
) -> Result<(), CliError> {
    let claims_path = env.claims_db();
    if !claims_path.is_file() {
        return Ok(());
    }
    let claims_conn = open_immutable_ro(&claims_path)?;
    let slice_str = snap.slice_sha256.to_string();
    let claims = load_fn_claims(&claims_conn, &slice_str, fn_row.entry_va)?;
    if claims.is_empty() {
        return Ok(());
    }

    let verifier = if verify {
        Some(TrustVerifier::load(&env.trust_pub_path)?)
    } else {
        None
    };

    // Load checks for every claim on this function and optionally verify signatures.
    let mut checks_by_claim: BTreeMap<String, Vec<CheckRow>> = BTreeMap::new();
    for cl in &claims {
        let checks = load_checks_for_claim(&claims_conn, &cl.claim_id)?;
        if let Some(ref v) = verifier {
            for ck in &checks {
                if let (Some(payload), Some(sig)) = (ck.payload.as_deref(), ck.signature.as_deref())
                {
                    v.verify_attestation(payload, sig)?;
                }
            }
        }
        checks_by_claim.insert(cl.claim_id.clone(), checks);
    }

    // Group claims by kind in deterministic order.
    let mut by_kind: BTreeMap<String, Vec<&ClaimRow>> = BTreeMap::new();
    for cl in &claims {
        by_kind.entry(cl.kind.clone()).or_default().push(cl);
    }

    writeln!(
        out,
        "// --- lyse claims trailer (fn=0x{:x}) ---",
        fn_row.entry_va
    )
    .map_err(io_err)?;

    for (kind_name, group) in &by_kind {
        let mut candidates = Vec::with_capacity(group.len());
        let mut stale_flags = Vec::with_capacity(group.len());

        for cl in group {
            let tier = parse_claim_tier(&cl.tier);
            let cl_checks = checks_by_claim
                .get(&cl.claim_id)
                .map(|v| v.as_slice())
                .unwrap_or(&[]);
            let latest_pass = cl_checks
                .iter()
                .rev()
                .find(|ck| ck.verdict.eq_ignore_ascii_case("pass"));
            let iso = parse_isolation_tier(
                cl.isolation_tier
                    .as_deref()
                    .or_else(|| latest_pass.and_then(|ck| ck.isolation_tier.as_deref())),
            );
            let stale_verified = is_claim_verified_stale(tier, fn_row, cl, cl_checks);
            let effective_assumptions = if cl.assumptions_count > 0 {
                cl.assumptions_count
            } else {
                latest_pass.and_then(|ck| ck.assumptions_count).unwrap_or(0)
            };
            stale_flags.push((stale_verified, effective_assumptions));
            candidates.push(ClaimCandidate {
                rev: cl.rev,
                tier,
                isolation_tier: iso,
                contradicted: cl.contradicted,
                retracted: cl.retracted,
                stale_verified,
            });
        }

        let sel = select_winning_claim(&candidates);
        if let Some(win_idx) = sel.winner {
            let win = group[win_idx];
            let (win_stale, win_assump) = stale_flags[win_idx];
            let win_tier_label =
                format_claim_tier_label(&candidates[win_idx], win_stale, win_assump);
            let display_val = safe_trailer_value(win);
            if sel.has_conflict {
                writeln!(
                    out,
                    "// claim {kind_name}: {display_val} [tier={win_tier_label} id=claim@{} rev={} conflict=true]",
                    win.claim_id, win.rev
                )
                .map_err(io_err)?;
            } else {
                writeln!(
                    out,
                    "// claim {kind_name}: {display_val} [tier={win_tier_label} id=claim@{} rev={}]",
                    win.claim_id, win.rev
                )
                .map_err(io_err)?;
            }

            // INV-CLM-2: keep every conflicting and contradicted claim visible.
            for (i, cl) in group.iter().enumerate() {
                if i == win_idx || cl.retracted {
                    continue;
                }
                let (st, assump) = stale_flags[i];
                let tier_label = format_claim_tier_label(&candidates[i], st, assump);
                let val = safe_trailer_value(cl);
                let contra = if cl.contradicted {
                    " contradicted=true"
                } else {
                    ""
                };
                writeln!(
                    out,
                    "//   conflict {kind_name}: {val} [tier={tier_label} id=claim@{} rev={}{contra}]",
                    cl.claim_id, cl.rev
                )
                .map_err(io_err)?;
            }
        }
    }

    // INV-CLM-2 & INV-ATT-5: surface every failed check with stingy failure feedback only.
    for cl in &claims {
        if let Some(checks) = checks_by_claim.get(&cl.claim_id) {
            for ck in checks {
                if ck.verdict.eq_ignore_ascii_case("fail") {
                    let mut line = format!(
                        "//   failed-check claim@{} att@{} verdict=fail",
                        cl.claim_id, ck.att_id
                    );
                    if let Some(ref obs) = ck.fail_observable {
                        line.push_str(&format!(" observable={obs}"));
                    }
                    if let Some(pc) = ck.fail_pc {
                        line.push_str(&format!(" pc=0x{pc:x}"));
                    }
                    if let Some(ref inp) = ck.fail_input_hex {
                        line.push_str(&format!(" input_hex={inp}"));
                    }
                    writeln!(out, "{line}").map_err(io_err)?;
                }
            }
        }
    }

    Ok(())
}

fn is_claim_verified_stale(
    tier: ClaimTier,
    fn_row: &FnRow,
    cl: &ClaimRow,
    checks: &[CheckRow],
) -> bool {
    if tier != ClaimTier::Verified {
        return false;
    }
    let (Some(cur_alg), Some(cur_hash)) = (&fn_row.fn_hash_alg, &fn_row.fn_content_hash) else {
        return false;
    };
    if let (Some(cl_alg), Some(cl_hash)) = (&cl.fn_hash_alg, &cl.fn_content_hash) {
        return cl_alg != cur_alg || cl_hash != cur_hash;
    }
    // Fall back to latest passing check's attested hash if present.
    for ck in checks.iter().rev() {
        if ck.verdict.eq_ignore_ascii_case("pass")
            && let (Some(ck_alg), Some(ck_hash)) = (&ck.fn_hash_alg, &ck.fn_content_hash)
        {
            return ck_alg != cur_alg || ck_hash != cur_hash;
        }
    }
    false
}

fn format_claim_tier_label(
    cand: &ClaimCandidate,
    stale_verified: bool,
    assumptions: u32,
) -> String {
    match cand.tier {
        ClaimTier::Human => "human".to_string(),
        ClaimTier::Verified if stale_verified => {
            format!("verified-stale(assumptions={assumptions})")
        }
        ClaimTier::Verified => match cand.isolation_tier {
            Some(IsolationTier::ProcessJailedDegraded) => {
                format!("verified(degraded,assumptions={assumptions})")
            }
            _ => format!("verified(assumptions={assumptions})"),
        },
        ClaimTier::Evidenced => "evidenced".to_string(),
        ClaimTier::Guess => "guess".to_string(),
    }
}

/// Never print raw `impl` candidate source in trailers (INV-CLM-1: shown only via `lyse view claim@<id>` framed).
fn safe_trailer_value(cl: &ClaimRow) -> String {
    if cl.kind.eq_ignore_ascii_case(ClaimKind::Impl.as_str()) {
        format!("claim@{}", cl.claim_id)
    } else {
        cl.value.clone()
    }
}

fn view_idx(env: &LyseEnv, idx_name: &str) -> Result<ExitCode, CliError> {
    if idx_name.is_empty()
        || idx_name.len() > 64
        || idx_name.contains('/')
        || idx_name.contains('\\')
        || idx_name.contains("..")
        || idx_name.starts_with('.')
    {
        return Err(CliError::usage(format!(
            "E_INVALID_REQUEST: invalid idx file name '{idx_name}'"
        )));
    }

    let snap = WorkspaceSnapshot::open(env)?;
    let path = snap.ws_dir.join("idx").join(idx_name);
    let content = fs::read_to_string(&path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            CliError::not_found(format!("E_NOT_FOUND: idx/{idx_name} not found"))
        } else {
            CliError::internal(format!(
                "E_INTERNAL: cannot read idx/{idx_name}: {}",
                e.kind()
            ))
        }
    })?;

    let mut out = io::stdout().lock();
    write_idx_file_bounded(&path, &content, &mut out)?;
    Ok(ExitCode::Success)
}

fn view_claim(
    env: &LyseEnv,
    claim_id: &str,
    verify: bool,
    max_bytes: usize,
) -> Result<ExitCode, CliError> {
    let claims_path = env.claims_db();
    let conn = open_immutable_ro(&claims_path)?;
    let cl = load_claim_by_id(&conn, claim_id)?
        .ok_or_else(|| CliError::not_found(format!("E_NOT_FOUND: claim@{claim_id} not found")))?;
    let checks = load_checks_for_claim(&conn, &cl.claim_id)?;

    if verify {
        let verifier = TrustVerifier::load(&env.trust_pub_path)?;
        for ck in &checks {
            if let (Some(payload), Some(sig)) = (ck.payload.as_deref(), ck.signature.as_deref()) {
                verifier.verify_attestation(payload, sig)?;
            }
        }
    }

    let mut out = io::stdout().lock();
    writeln!(out, "claim_id=claim@{}", cl.claim_id).map_err(io_err)?;
    writeln!(out, "binary_sha256={}", cl.binary_sha256).map_err(io_err)?;
    writeln!(out, "slice_id={}", cl.slice_id).map_err(io_err)?;
    writeln!(out, "slice_sha256={}", cl.slice_sha256).map_err(io_err)?;
    writeln!(out, "entry_va=0x{:x}", cl.entry_va).map_err(io_err)?;
    writeln!(out, "kind={}", cl.kind).map_err(io_err)?;
    writeln!(out, "rev={}", cl.rev).map_err(io_err)?;
    writeln!(out, "tier={}", cl.tier).map_err(io_err)?;
    writeln!(out, "contradicted={}", cl.contradicted).map_err(io_err)?;
    writeln!(out, "retracted={}", cl.retracted).map_err(io_err)?;
    if let Some(ref iso) = cl.isolation_tier {
        writeln!(out, "isolation_tier={iso}").map_err(io_err)?;
    }
    if cl.assumptions_count > 0 {
        writeln!(out, "assumptions_count={}", cl.assumptions_count).map_err(io_err)?;
    }

    // INV-CLM-1 & INV-RED-6: `impl` candidate source MUST be read from `claim_impl`
    // (falling back to `claim.value` only for legacy synthetic DBs) and framed via lyse_frame.
    if cl.kind.eq_ignore_ascii_case("impl") {
        let impl_source =
            load_claim_impl_source(&conn, &cl.claim_id)?.unwrap_or_else(|| cl.value.clone());
        let framed = frame(FrameKind::ClaimImpl, impl_source.as_bytes(), max_bytes)
            .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
        writeln!(out, "{}", framed.rendered).map_err(io_err)?;
    } else {
        writeln!(out, "value={}", cl.value).map_err(io_err)?;
    }

    for ck in &checks {
        writeln!(out, "check att@{} verdict={}", ck.att_id, ck.verdict).map_err(io_err)?;
    }

    Ok(ExitCode::Success)
}

fn view_attestation(env: &LyseEnv, att_id: &str) -> Result<ExitCode, CliError> {
    let claims_path = env.claims_db();
    let conn = open_immutable_ro(&claims_path)?;
    let ck = load_check_by_att_id(&conn, att_id)?
        .ok_or_else(|| CliError::not_found(format!("E_NOT_FOUND: att@{att_id} not found")))?;

    let payload_blob = ck.payload.as_deref().ok_or_else(|| {
        CliError::integrity(format!(
            "E_INTEGRITY_FAILURE: att@{att_id} has missing payload blob"
        ))
    })?;
    let sig_blob = ck.signature.as_deref().ok_or_else(|| {
        CliError::integrity(format!(
            "E_INTEGRITY_FAILURE: att@{att_id} has missing Ed25519 signature"
        ))
    })?;

    // §3.2: ALWAYS verify Ed25519 signature against pinned trust.pub; exit 9 on mismatch.
    let verifier = TrustVerifier::load(&env.trust_pub_path)?;
    let payload = verifier.verify_attestation(payload_blob, sig_blob)?;

    let zones: Vec<&str> = payload.evidence_zones.iter().map(|z| z.as_str()).collect();
    let assumptions: Vec<&str> = payload.assumptions.iter().map(|a| a.as_str()).collect();

    let mut out = io::stdout().lock();
    writeln!(out, "att_id=att@{}", ck.att_id).map_err(io_err)?;
    writeln!(out, "claim_id=claim@{}", ck.claim_id).map_err(io_err)?;
    writeln!(out, "signature=verified").map_err(io_err)?;
    writeln!(out, "schema_version={}", payload.schema_version).map_err(io_err)?;
    writeln!(out, "key_id={}", hex_encode(&payload.key_id)).map_err(io_err)?;
    writeln!(out, "nonce={}", hex_encode(&payload.nonce)).map_err(io_err)?;
    writeln!(out, "binary_sha256={}", payload.binary_sha256).map_err(io_err)?;
    writeln!(out, "slice_id={}", payload.slice_id).map_err(io_err)?;
    writeln!(out, "entry_va=0x{:x}", payload.entry_va).map_err(io_err)?;
    writeln!(
        out,
        "fn_content_hash={}:{}",
        payload.fn_content_hash.alg, payload.fn_content_hash.hash
    )
    .map_err(io_err)?;
    writeln!(out, "claim_hash={}", payload.claim_hash).map_err(io_err)?;
    writeln!(out, "verifier_image_hash={}", payload.verifier_image_hash).map_err(io_err)?;
    writeln!(out, "sleigh_spec_hash={}", payload.sleigh_spec_hash).map_err(io_err)?;
    writeln!(out, "check_spec_hash={}", payload.check_spec_hash).map_err(io_err)?;
    writeln!(out, "stub_spec_hash={}", payload.stub_spec_hash).map_err(io_err)?;
    writeln!(out, "input_domain_hash={}", payload.input_domain_hash).map_err(io_err)?;
    writeln!(out, "seed_commitment={}", payload.seed_commitment).map_err(io_err)?;
    writeln!(
        out,
        "target_arch_abi={}:{}",
        payload.target_arch_abi.triple.as_str(),
        payload.target_arch_abi.data_model.as_str()
    )
    .map_err(io_err)?;
    writeln!(out, "isolation_tier={}", payload.isolation_tier).map_err(io_err)?;
    writeln!(out, "evidence_zones=[{}]", zones.join(",")).map_err(io_err)?;
    writeln!(
        out,
        "coverage={}/{}",
        payload.coverage.hit_blocks, payload.coverage.total_blocks
    )
    .map_err(io_err)?;
    writeln!(
        out,
        "assumptions={} [{}]",
        payload.assumptions.len(),
        assumptions.join(",")
    )
    .map_err(io_err)?;
    writeln!(out, "verdict={}", payload.verdict).map_err(io_err)?;

    if payload.verdict == Verdict::Fail {
        if let Some(ref obs) = ck.fail_observable {
            writeln!(out, "fail_observable={obs}").map_err(io_err)?;
        }
        if let Some(pc) = ck.fail_pc {
            writeln!(out, "fail_pc=0x{pc:x}").map_err(io_err)?;
        }
        if let Some(ref inp) = ck.fail_input_hex {
            writeln!(out, "fail_input_hex={inp}").map_err(io_err)?;
        }
    }

    Ok(ExitCode::Success)
}

fn view_handle(env: &LyseEnv, raw_handle: &str, max_bytes: usize) -> Result<ExitCode, CliError> {
    let handle: Handle = raw_handle
        .parse()
        .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: invalid handle: {e}")))?;
    if handle.to_string() != raw_handle {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: handle must be in canonical form",
        ));
    }

    let snap = WorkspaceSnapshot::open(env)?;
    let row = snap.lookup_handle(&handle)?.ok_or_else(|| {
        CliError::not_found(format!("E_NOT_FOUND: handle {raw_handle} not found"))
    })?;

    if row.byte_len > MAX_HANDLE_READ_BYTES {
        return Err(CliError::integrity(
            "E_INTEGRITY_FAILURE: handle byte_len exceeds safety cap",
        ));
    }

    let backing_path = if let Some(ref rel) = row.blob_rel
        && !rel.is_empty()
    {
        resolve_safe_blob_path(&snap.ws_dir, rel)?
    } else {
        env.sample_path(&snap.slice_sha256)
    };

    let file = File::open(&backing_path).map_err(|_| {
        CliError::integrity(format!(
            "E_INTEGRITY_FAILURE: missing backing file {} for handle {raw_handle}",
            backing_path.display()
        ))
    })?;

    let mut raw = vec![0u8; row.byte_len as usize];
    read_exact_at(&file, &mut raw, row.file_off)?;

    // Verify handle content hash prefix matches raw bytes.
    let digest = sha256(&raw);
    if digest[..6] != handle.hash6 {
        return Err(CliError::integrity(format!(
            "E_INTEGRITY_FAILURE: handle {raw_handle} hash mismatch against backing bytes"
        )));
    }

    let frame_kind = match handle.kind {
        HandleKind::Str => FrameKind::Str,
        HandleKind::Sym => FrameKind::Sym,
    };
    let framed = frame(frame_kind, &raw, max_bytes)
        .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;

    let mut out = io::stdout().lock();
    writeln!(out, "{}", framed.rendered).map_err(io_err)?;
    Ok(ExitCode::Success)
}

fn resolve_safe_blob_path(ws_dir: &Path, rel: &str) -> Result<PathBuf, CliError> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return Err(CliError::integrity(
            "E_INTEGRITY_FAILURE: absolute blob_rel path is forbidden",
        ));
    }
    let mut clean = PathBuf::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(p) => clean.push(p),
            _ => {
                return Err(CliError::integrity(
                    "E_INTEGRITY_FAILURE: invalid blob_rel path traversal",
                ));
            }
        }
    }
    let blob_root = ws_dir.join("blob");
    let candidate = if let Ok(stripped) = clean.strip_prefix("blob") {
        blob_root.join(stripped)
    } else {
        blob_root.join(&clean)
    };
    Ok(candidate)
}

pub fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> Result<(), CliError> {
    while !buf.is_empty() {
        match file.read_at(buf, offset) {
            Ok(0) => {
                return Err(CliError::integrity(
                    "E_INTEGRITY_FAILURE: unexpected EOF reading backing sample/blob",
                ));
            }
            Ok(n) => {
                offset = offset.saturating_add(n as u64);
                buf = &mut buf[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(CliError::internal(format!(
                    "E_INTERNAL: pread failed: {}",
                    e.kind()
                )));
            }
        }
    }
    Ok(())
}

fn io_err(e: io::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: stdout write failed: {}", e.kind()))
}
