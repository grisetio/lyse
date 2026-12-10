#![forbid(unsafe_code)]

//! `lyse dossier 0xVA [--depth 0..3] [--lines S:E] | --audit | --diff <ws>`:
//! single-call Turn-0 semantic triage packets bounded strictly within INV-OUT-1.
//!
//! All metadata, tags, and `.rodata` previews use closed enum labels, allowlisted safe
//! tokens, canonical handles, and hex numbers only (INV-RED-6/7).

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};

use lexopt::prelude::*;
use lyse_proto::exit_code::ExitCode;
use lyse_proto::manifest::FnRenderKind;
use lyse_proto::token::is_safe_token;

use crate::cmds::alg_annotate::annotate_c_lines;
use crate::cmds::rodata::{self, InlineRodataResolver};
use crate::cmds::semantics::{self, FnSemantics, WorkspaceSemantics};
use crate::cmds::view::{filter_nul_terminated_data_refs, read_fresh_fn_file};
use crate::cmds::{flag_value, parse_hex_va, parse_u64_any, print_verb_help};
use crate::db::{DataRef, FnContext, FnSort, WorkspaceSnapshot, is_canonical_handle};
use crate::env::LyseEnv;
use crate::error::CliError;
use crate::output::{Budget, LineRange};

const USAGE: &str = "\
usage: lyse dossier <0xVA> [--depth 0..3] [--lines S[:E]]
       lyse dossier --audit [--lines S[:E]]
       lyse dossier --diff <ws_old>
  0xVA:    complete function packet (algo/audit tags, callers/callees/imports, C + inline .rodata,
           asm summary when C is short or absent, internal closure [default --depth 2], .rodata tables)
  --audit: whole-binary triage packet (top algo/hash fns, top audit-hint fns, top entry points)
  --diff:  sibling diff packet (changed/added/removed fns with # semantic: guard/const/call deltas)";

const FLAGS_HINT: &str = "<0xVA> [--depth 0..3] [--lines S[:E]] | --audit | --diff <ws_old>";

const DEFAULT_DEPTH: u8 = 2;
const MAX_DEPTH: u8 = 3;
const MAX_CLOSURE_FNS: usize = 8;
const SHORT_C_LINES: usize = 30;
const MAX_ROOT_C_WITH_CLOSURE: usize = 72;
const MAX_ASM_SUMMARY_LINES: usize = 24;
const MAX_CALLEE_BODY_LINES: usize = 24;
const MAX_AUDIT_SECTION: usize = 12;
const MAX_ENTRY_POINTS: usize = 12;

/// Reserved budget for `.rodata` tables in a function dossier so code bodies do not starve them.
const DOSSIER_RODATA_RESERVE: Budget = Budget {
    lines: 44,
    bytes: 6 * 1024,
};

pub fn execute(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<ExitCode, CliError> {
    let mut target_va: Option<u64> = None;
    let mut audit = false;
    let mut diff_ws: Option<String> = None;
    let mut depth: Option<u8> = None;
    let mut lines: Option<LineRange> = None;

    while let Some(arg) = parser
        .next()
        .map_err(|e| crate::cmds::parse_err("dossier", e, FLAGS_HINT))?
    {
        match arg {
            Short('h') | Long("help") => return print_verb_help(USAGE),
            Long("ws") => *ws_flag = Some(flag_value(parser)?),
            Long("audit") => audit = true,
            Long("diff") => diff_ws = Some(flag_value(parser)?),
            Long("depth") => {
                let v = flag_value(parser)?;
                let d = v
                    .parse::<u8>()
                    .ok()
                    .filter(|d| *d <= MAX_DEPTH)
                    .ok_or_else(|| {
                        CliError::usage(format!(
                            "E_INVALID_REQUEST: invalid --depth '{v}' (expected 0..={MAX_DEPTH})"
                        ))
                    })?;
                depth = Some(d);
            }
            Long("lines") => lines = Some(LineRange::parse(&flag_value(parser)?)?),
            Value(val) if target_va.is_none() => {
                let s = val
                    .into_string()
                    .map_err(|_| CliError::usage("E_INVALID_REQUEST: non-UTF-8 dossier target"))?;
                let va = if s.starts_with("0x") || s.starts_with("0X") {
                    parse_hex_va(&s)?
                } else if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                    parse_u64_any(&s)?
                } else {
                    return Err(CliError::usage(format!(
                        "E_INVALID_REQUEST: expected 0x<hex> VA, --audit, or --diff <ws>, got '{s}'"
                    )));
                };
                target_va = Some(va);
            }
            _ => return Err(crate::cmds::unexpected_arg("dossier", arg, FLAGS_HINT)),
        }
    }

    let modes =
        usize::from(target_va.is_some()) + usize::from(audit) + usize::from(diff_ws.is_some());
    if modes == 0 {
        return Err(CliError::usage(format!("E_INVALID_REQUEST: {USAGE}")));
    }
    if modes > 1 {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: pass only one of <0xVA>, --audit, or --diff <ws>",
        ));
    }
    if depth.is_some() && target_va.is_none() {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: --depth applies only to `lyse dossier <0xVA>`",
        ));
    }
    if lines.is_some() && diff_ws.is_some() {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: --lines does not apply to `lyse dossier --diff`",
        ));
    }

    let env = LyseEnv::from_process(ws_flag.clone());
    if let Some(old_ws) = diff_ws {
        let mut out = io::stdout().lock();
        crate::cmds::diff::write_dossier_diff(&env, &old_ws, &mut out)?;
        return Ok(ExitCode::Success);
    }
    if audit {
        return run_audit_dossier(&env, lines);
    }
    let va = target_va.expect("mode checked above");
    run_fn_dossier(&env, va, depth.unwrap_or(DEFAULT_DEPTH), lines)
}

// ---------------------------------------------------------------------------
// `lyse dossier 0xVA [--depth 0..3] [--lines S:E]`
// ---------------------------------------------------------------------------

fn run_fn_dossier(
    env: &LyseEnv,
    va: u64,
    depth: u8,
    range: Option<LineRange>,
) -> Result<ExitCode, CliError> {
    let snap = WorkspaceSnapshot::open(env)?;
    let root_ctx = snap.load_fn_context(va)?.ok_or_else(|| {
        CliError::not_found(format!(
            "E_NOT_FOUND: function 0x{va:x} not found in facts.db"
        ))
    })?;

    let closure = snap.expand_app_callees(&[va], depth, MAX_CLOSURE_FNS)?;
    let callees: Vec<u64> = closure.into_iter().filter(|&v| v != va).collect();
    let resolver = InlineRodataResolver::load(env, &snap);

    let root_sem = semantics::scan_function(env, &snap, va);
    let mut callee_ctxs: HashMap<u64, FnContext> = HashMap::new();
    let mut callee_sems: HashMap<u64, FnSemantics> = HashMap::new();
    for &cva in &callees {
        if let Ok(Some(ctx)) = snap.load_fn_context(cva) {
            callee_ctxs.insert(cva, ctx);
        }
        callee_sems.insert(cva, semantics::scan_function(env, &snap, cva));
    }

    // Collect deduplicated `.rodata` C arrays across root + closure functions.
    let mut rodata_lines: Vec<String> = Vec::new();
    // Every deduplicated data reference of root + closure, for the `// bind:` line.
    let mut bind_refs: Vec<DataRef> = Vec::new();
    {
        let mut seen_data: HashSet<u64> = HashSet::new();
        let mut ro_used = Budget { lines: 0, bytes: 0 };
        let mut all_ctxs: Vec<FnContext> = Vec::with_capacity(1 + callees.len());
        all_ctxs.push(root_ctx.clone());
        for &cva in &callees {
            if let Some(ctx) = callee_ctxs.get(&cva) {
                all_ctxs.push(ctx.clone());
            }
        }
        for mut ctx in all_ctxs {
            filter_nul_terminated_data_refs(env, &snap, &mut ctx.data_refs);
            ctx.data_refs.retain(|d| seen_data.insert(d.va));
            bind_refs.extend(ctx.data_refs.iter().cloned());
            let left = DOSSIER_RODATA_RESERVE.saturating_sub(ro_used);
            if left.lines == 0 {
                continue;
            }
            let groups = rodata::previews(env, &snap, &ctx, left);
            for g in groups {
                let cost = Budget::of_lines(&g);
                if ro_used.lines + cost.lines > DOSSIER_RODATA_RESERVE.lines
                    || ro_used.bytes + cost.bytes > DOSSIER_RODATA_RESERVE.bytes
                {
                    break;
                }
                ro_used.lines += cost.lines;
                ro_used.bytes += cost.bytes;
                rodata_lines.extend(g);
            }
        }
    }

    let mut doc: Vec<String> = Vec::new();
    doc.push(format_fn_header(&root_ctx, &root_sem));
    push_ctx_relations(&root_ctx, &mut doc);

    // Root function C + asm summary (if C unavailable or short).
    // When closure callees follow and no explicit `--lines` window is requested, cap root
    // body lines so header + root + closure + `.rodata` all appear in one Turn-0 packet.
    let root_c = read_fresh_fn_file(&snap.ws_dir, va, FnRenderKind::C, 0).map(|(_, c)| c);
    let root_asm = read_fresh_fn_file(&snap.ws_dir, va, FnRenderKind::Asm, 0).map(|(_, c)| c);
    // `dat_<hex>` VAs named by the rendered root and closure bodies.
    let mut rendered_vas: Vec<u64> = Vec::new();
    for text in [root_c.as_deref(), root_asm.as_deref()]
        .into_iter()
        .flatten()
    {
        rendered_vas.extend(rodata::dat_vas_in(text));
    }
    let root_cap = if range.is_none() && !callees.is_empty() {
        Some(MAX_ROOT_C_WITH_CLOSURE)
    } else {
        None
    };
    match (&root_c, &root_asm) {
        (Some(c_text), asm_opt) => {
            let ann_c = annotate_c_lines(&resolver.annotate_content(c_text));
            let c_lines: Vec<&str> = ann_c.lines().collect();
            let take_n = root_cap.map_or(c_lines.len(), |cap| c_lines.len().min(cap));
            doc.push(format!("## c 0x{va:x} ({} lines)", c_lines.len()));
            for l in c_lines.iter().take(take_n) {
                doc.push((*l).to_string());
            }
            if take_n < c_lines.len() {
                doc.push(format!(
                    "// ... {} more C lines (full: lyse view 0x{va:x} --c --lines {}:{} or --outline)",
                    c_lines.len() - take_n,
                    take_n + 1,
                    c_lines.len()
                ));
            }
            if c_lines.len() <= SHORT_C_LINES
                && let Some(asm_text) = asm_opt
            {
                let ann_asm = resolver.annotate_content(asm_text);
                let asm_lines: Vec<&str> = ann_asm.lines().skip(1).collect();
                doc.push(format!(
                    "## asm summary 0x{va:x} ({} of {} lines)",
                    asm_lines.len().min(MAX_ASM_SUMMARY_LINES),
                    asm_lines.len()
                ));
                for l in asm_lines.iter().take(MAX_ASM_SUMMARY_LINES) {
                    doc.push((*l).to_string());
                }
            }
        }
        (None, Some(asm_text)) => {
            let ann_asm = resolver.annotate_content(asm_text);
            let asm_lines: Vec<&str> = ann_asm.lines().collect();
            let take_n = root_cap.map_or(asm_lines.len(), |cap| asm_lines.len().min(cap));
            doc.push(format!(
                "## asm 0x{va:x} (C not cached; {} lines)",
                asm_lines.len()
            ));
            for l in asm_lines.iter().take(take_n) {
                doc.push((*l).to_string());
            }
            if take_n < asm_lines.len() {
                doc.push(format!(
                    "// ... {} more asm lines (full: lyse view 0x{va:x} --asm --lines {}:{})",
                    asm_lines.len() - take_n,
                    take_n + 1,
                    asm_lines.len()
                ));
            }
        }
        (None, None) => {
            doc.push(format!(
                "# no cached C/asm for 0x{va:x}; render with: lyse view 0x{va:x} --c --asm"
            ));
        }
    }

    // Internal closure (depth > 0).
    if !callees.is_empty() {
        let va_list: Vec<String> = callees.iter().map(|v| format!("0x{v:x}")).collect();
        doc.push(format!(
            "## closure (depth={depth}, {} internal callee(s)): {}",
            callees.len(),
            va_list.join(" ")
        ));
        for &cva in &callees {
            let c_sem = callee_sems.get(&cva);
            let mut hdr = format!("// callee 0x{cva:x}");
            if let Some(ctx) = callee_ctxs.get(&cva) {
                hdr.push_str(&format!(" sz={}", ctx.size));
                if let Some(b) = ctx.n_blocks {
                    hdr.push_str(&format!(" blk={b}"));
                }
            }
            if let Some(s) = c_sem {
                if !s.algos.is_empty() {
                    hdr.push_str(&format!(" algo={}", s.algo_csv()));
                }
                if !s.audits.is_empty() {
                    hdr.push_str(&format!(" audit={}", s.audit_csv()));
                }
            }
            doc.push(hdr);
            let rendered = read_fresh_fn_file(&snap.ws_dir, cva, FnRenderKind::C, 0)
                .map(|(_, body)| (body, true))
                .or_else(|| {
                    read_fresh_fn_file(&snap.ws_dir, cva, FnRenderKind::Asm, 0)
                        .map(|(_, body)| (body, false))
                });
            if let Some((body, is_c)) = rendered {
                rendered_vas.extend(rodata::dat_vas_in(&body));
                let mut ann = resolver.annotate_content(&body);
                if is_c {
                    ann = annotate_c_lines(&ann);
                }
                let body_lines: Vec<&str> = ann.lines().skip(1).collect();
                for l in body_lines.iter().take(MAX_CALLEE_BODY_LINES) {
                    doc.push((*l).to_string());
                }
                if body_lines.len() > MAX_CALLEE_BODY_LINES {
                    doc.push(format!(
                        "// ... {} more lines (lyse view 0x{cva:x} --c)",
                        body_lines.len() - MAX_CALLEE_BODY_LINES
                    ));
                }
            } else {
                doc.push(format!("// not cached; lyse view 0x{cva:x} --c"));
            }
        }
    }

    // Referenced `.rodata` tables (placed at the end of the doc, or promoted inside the
    // output budget so they are not dropped when code is long).
    let bind_line = closure_bind_line(&resolver, &snap, &bind_refs, &rendered_vas, &rodata_lines);
    let mut rodata_block = if rodata_lines.is_empty() {
        Vec::new()
    } else {
        let mut v = Vec::with_capacity(rodata_lines.len() + 2);
        v.push(format!("## rodata ({} line(s))", rodata_lines.len()));
        v.extend(rodata_lines);
        v
    };
    rodata_block.extend(bind_line);

    let footer = snap.manifest.format_footer();
    let next_cmd = format!("lyse dossier 0x{va:x} --depth {depth}");
    let mut out = io::stdout().lock();
    emit_packet_bounded(&doc, &rodata_block, range, &next_cmd, &footer, &mut out)?;
    Ok(ExitCode::Success)
}

/// Half-open `[va, va + len)` ranges of `--data 0xVA:LEN:` specs already printed in `rodata_lines`.
fn printed_bind_ranges(rodata_lines: &[String]) -> Vec<(u64, u64)> {
    const NEEDLE: &str = "--data 0x";
    let mut out = Vec::new();
    for line in rodata_lines {
        let mut rest = line.as_str();
        while let Some(pos) = rest.find(NEEDLE) {
            rest = &rest[pos + NEEDLE.len()..];
            let hex_len = rest.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
            let (hex, after_va) = rest.split_at(hex_len);
            let Some(after_colon) = after_va.strip_prefix(':') else {
                continue;
            };
            let dec_len = after_colon
                .bytes()
                .take_while(|b| b.is_ascii_digit())
                .count();
            let dec = &after_colon[..dec_len];
            if let (Ok(va), Ok(len)) = (u64::from_str_radix(hex, 16), dec.parse::<u64>())
                && len > 0
                && let Some(end) = va.checked_add(len)
            {
                out.push((va, end));
            }
        }
    }
    out
}

/// At most one `// bind: --data ...` line for the tables of the root and its closure
/// (`xref` data references, then `dat_<hex>` VAs of the rendered bodies) not covered by
/// a `--data` spec already printed in the `.rodata` previews. Specs and closed tags only.
fn closure_bind_line(
    resolver: &InlineRodataResolver,
    snap: &WorkspaceSnapshot,
    refs: &[DataRef],
    rendered_vas: &[u64],
    rodata_lines: &[String],
) -> Option<String> {
    let printed = printed_bind_ranges(rodata_lines);
    let covered = |va: u64| printed.iter().any(|&(lo, hi)| va >= lo && va < hi);
    let refs: Vec<DataRef> = refs.iter().filter(|d| !covered(d.va)).cloned().collect();
    let vas: Vec<u64> = rendered_vas
        .iter()
        .copied()
        .filter(|&va| !covered(va))
        .collect();
    resolver.compact_bind_line_for_vas(snap, &refs, &vas)
}

fn format_fn_header(ctx: &FnContext, sem: &FnSemantics) -> String {
    let mut h = format!("# dossier 0x{:x} sz={}", ctx.va, ctx.size);
    if let Some(b) = ctx.n_blocks {
        h.push_str(&format!(" blk={b}"));
    }
    if ctx.lib {
        h.push_str(" lib=1");
    }
    if let Some(n) = ctx.name.as_deref().filter(|n| is_safe_token(n)) {
        h.push_str(&format!(" name={n}"));
    }
    if let Some(s) = ctx.sym.as_deref().filter(|s| is_canonical_handle(s)) {
        h.push_str(&format!(" sym={s}"));
    }
    let flags = lyse_proto::format_fn_flags(ctx.flags);
    if ctx.flags != 0 && flags != "-" {
        h.push_str(&format!(" tags={flags}"));
    }
    if !sem.algos.is_empty() {
        h.push_str(&format!(" algo={}", sem.algo_csv()));
    }
    if !sem.audits.is_empty() {
        h.push_str(&format!(" audit={}", sem.audit_csv()));
    }
    h
}

fn push_ctx_relations(ctx: &FnContext, doc: &mut Vec<String>) {
    if ctx.callers_total > 0 {
        let vas: Vec<String> = ctx.callers.iter().map(|v| format!("0x{v:x}")).collect();
        doc.push(format!(
            "// callers({}): {}",
            ctx.callers_total,
            vas.join(" ")
        ));
    }
    if ctx.callees_total > 0 {
        let mut imports = Vec::new();
        let mut fns = Vec::new();
        for (va, name) in &ctx.callees {
            match name.as_deref() {
                Some(n) if is_safe_token(n) => {
                    imports.push(format!("{n}(0x{va:x})"));
                }
                Some(n) if is_canonical_handle(n) => {
                    fns.push(format!("0x{va:x}={n}"));
                }
                _ => fns.push(format!("0x{va:x}")),
            }
        }
        if !imports.is_empty() {
            doc.push(format!(
                "// imports({}): {}",
                imports.len(),
                imports.join(" ")
            ));
        }
        if !fns.is_empty() {
            doc.push(format!("// callees({}): {}", fns.len(), fns.join(" ")));
        }
    }
    if ctx.strs_total > 0 && !ctx.strs.is_empty() {
        doc.push(format!(
            "// strs({}): {}",
            ctx.strs_total,
            ctx.strs.join(" ")
        ));
    }
}

// ---------------------------------------------------------------------------
// `lyse dossier --audit [--lines S:E]`
// ---------------------------------------------------------------------------

fn run_audit_dossier(env: &LyseEnv, range: Option<LineRange>) -> Result<ExitCode, CliError> {
    let snap = WorkspaceSnapshot::open(env)?;
    let triage = snap.load_triage_summary()?;
    let sem: WorkspaceSemantics = semantics::scan_workspace(env, &snap);
    let app_rows = snap.load_functions_for_view(true, FnSort::Centrality)?;
    let by_va: HashMap<u64, &crate::db::FnViewRow> = app_rows.iter().map(|r| (r.va, r)).collect();

    let mut doc: Vec<String> = Vec::new();
    let ws_short = &snap.slice_sha256.to_string()[..16];
    let fmt = triage
        .format
        .as_deref()
        .filter(|f| {
            !f.is_empty()
                && f.len() <= 48
                && f.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/'))
        })
        .unwrap_or("-");
    doc.push(format!(
        "# dossier --audit ws={ws_short} format={fmt} app_fns={} lib_fns={}",
        snap.manifest.app_fns, snap.manifest.lib_fns
    ));

    // 1. Top algorithm / hash / crypto functions.
    let algo_hits = sem.top_algo_fns(MAX_AUDIT_SECTION);
    doc.push(format!("## algo ({})", algo_hits.len()));
    if algo_hits.is_empty() {
        doc.push("  none detected".to_string());
    } else {
        for s in &algo_hits {
            let mut line = format!("  0x{:x}", s.va);
            if let Some(r) = by_va.get(&s.va) {
                line.push_str(&format!(" sz={}", r.size));
                if let Some(b) = r.blocks {
                    line.push_str(&format!(" blk={b}"));
                }
            }
            line.push_str(&format!(" algo={}", s.algo_csv()));
            if !s.audits.is_empty() {
                line.push_str(&format!(" audit={}", s.audit_csv()));
            }
            doc.push(line);
        }
    }

    // 2. Top defensive audit-hint functions with their API calls & guards.
    let audit_hits = sem.top_audit_fns(MAX_AUDIT_SECTION);
    doc.push(format!("## audit ({})", audit_hits.len()));
    if audit_hits.is_empty() {
        doc.push("  none detected".to_string());
    } else {
        for s in &audit_hits {
            let mut line = format!("  0x{:x}", s.va);
            if let Some(r) = by_va.get(&s.va) {
                line.push_str(&format!(" sz={} in={} out={}", r.size, r.in_deg, r.out_deg));
            }
            line.push_str(&format!(" audit={}", s.audit_csv()));
            if !s.apis.is_empty() {
                line.push_str(&format!(" calls={}", s.apis.join(",")));
            }
            if s.guard_count > 0 {
                line.push_str(&format!(" guards={}", s.guard_count));
            }
            doc.push(line);
        }
    }

    // 3. Top non-library entry points (roots with in_deg == 0 first, then highest centrality/size).
    let mut entries: Vec<&crate::db::FnViewRow> = app_rows.iter().collect();
    entries.sort_by_key(|r| {
        (
            r.in_deg > 0,
            std::cmp::Reverse(r.out_deg),
            std::cmp::Reverse(r.size),
            r.va,
        )
    });
    let shown_entries: Vec<_> = entries.into_iter().take(MAX_ENTRY_POINTS).collect();
    doc.push(format!("## entry_points ({})", shown_entries.len()));
    for r in &shown_entries {
        let mut line = format!(
            "  0x{:x} sz={} blk={} in={} out={} strs={}",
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
        if let Some(s) = sem.get(r.va) {
            if !s.algos.is_empty() {
                line.push_str(&format!(" algo={}", s.algo_csv()));
            }
            if !s.audits.is_empty() {
                line.push_str(&format!(" audit={}", s.audit_csv()));
            }
        }
        doc.push(line);
    }

    if let Some(first) = audit_hits
        .first()
        .map(|s| s.va)
        .or_else(|| algo_hits.first().map(|s| s.va))
        .or_else(|| shown_entries.first().map(|r| r.va))
    {
        doc.push(format!("next: lyse dossier 0x{first:x}"));
    }

    let footer = snap.manifest.format_footer();
    let mut out = io::stdout().lock();
    emit_packet_bounded(&doc, &[], range, "lyse dossier --audit", &footer, &mut out)?;
    Ok(ExitCode::Success)
}

// ---------------------------------------------------------------------------
// Bounded packet writer (strict INV-OUT-1: <= 200 lines & <= 32 KiB + footer)
// ---------------------------------------------------------------------------

fn emit_packet_bounded<W: Write>(
    body: &[String],
    reserved_tail: &[String],
    range: Option<LineRange>,
    next_cmd: &str,
    footer: &str,
    out: &mut W,
) -> Result<(), CliError> {
    // Combine body + reserved_tail when a `--lines` window is requested; otherwise reserve
    // room for `reserved_tail` (e.g. `.rodata` tables) so long code never starves them.
    let footer_cost = Budget::of_lines(std::slice::from_ref(&footer));
    let avail = Budget::FULL.saturating_sub(footer_cost);

    let mut emitted: Vec<String> = Vec::new();
    let mut used = Budget { lines: 0, bytes: 0 };

    if let Some(r) = range {
        let mut full: Vec<&str> = Vec::with_capacity(body.len() + reserved_tail.len());
        full.extend(body.iter().map(String::as_str));
        full.extend(reserved_tail.iter().map(String::as_str));
        let total = full.len();
        let inner = Budget {
            lines: avail.lines.saturating_sub(1),
            bytes: avail.bytes.saturating_sub(256),
        };
        if r.start > total {
            let note = format!("# lines {}.. out of range ({total} lines)", r.start);
            if avail.fits(&note, used) {
                emitted.push(note);
            }
        } else {
            if r.start > 1 && !full.is_empty() && inner.fits(full[0], used) {
                used.lines += 1;
                used.bytes += full[0].len() + 1;
                emitted.push(full[0].to_string());
            }
            let want_end = r.end.unwrap_or(total).min(total);
            let mut last = r.start - 1;
            for (i, &line) in full.iter().enumerate().take(want_end).skip(r.start - 1) {
                if !inner.fits(line, used) {
                    break;
                }
                used.lines += 1;
                used.bytes += line.len() + 1;
                emitted.push(line.to_string());
                last = i + 1;
            }
            if last < total {
                let next_start = last + 1;
                let win = (last + 1 - r.start).max(1);
                let next_end = (next_start + win - 1).min(total);
                let note = format!(
                    "# lines ({}..{last} of {total}) next: {next_cmd} --lines {next_start}:{next_end}",
                    r.start
                );
                if avail.fits(&note, used) {
                    emitted.push(note);
                }
            }
        }
    } else {
        let tail_cost = Budget::of_lines(reserved_tail);
        let keep_tail = !reserved_tail.is_empty()
            && tail_cost.lines + 16 <= avail.lines
            && tail_cost.bytes + 1024 <= avail.bytes;
        let body_budget = if keep_tail {
            avail.saturating_sub(tail_cost)
        } else {
            avail
        };
        let inner = Budget {
            lines: body_budget.lines.saturating_sub(1),
            bytes: body_budget.bytes.saturating_sub(256),
        };
        let mut shown_body = 0usize;
        for line in body {
            if !inner.fits(line, used) {
                break;
            }
            used.lines += 1;
            used.bytes += line.len() + 1;
            emitted.push(line.clone());
            shown_body += 1;
        }
        if shown_body < body.len() {
            let next_start = shown_body + 1;
            let next_end = (next_start + 120).min(body.len() + reserved_tail.len());
            let note = format!(
                "# truncated ({shown_body} of {} body lines) next: {next_cmd} --lines {next_start}:{next_end}",
                body.len()
            );
            if body_budget.fits(&note, used) {
                used.lines += 1;
                used.bytes += note.len() + 1;
                emitted.push(note);
            }
        }
        if keep_tail {
            for line in reserved_tail {
                if avail.fits(line, used) {
                    used.lines += 1;
                    used.bytes += line.len() + 1;
                    emitted.push(line.clone());
                }
            }
        }
    }

    emitted.push(footer.to_string());
    for line in &emitted {
        writeln!(out, "{line}").map_err(io_err)?;
    }
    Ok(())
}

fn io_err(e: io::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: stdout write failed: {}", e.kind()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printed_bind_ranges_cover_interior_table_offsets() {
        let lines = vec![
            "// rodata 0x404040 (32B of 256B): 637c... [aes-sbox] (rest: lyse mem 0x404040 256 --u8 | bind: --data 0x404040:256:u8)".to_string(),
            "// rodata 0x405000 (16B): 0102...".to_string(),
        ];
        let ranges = printed_bind_ranges(&lines);
        assert_eq!(ranges, vec![(0x404040, 0x404140)]);
        assert!(
            ranges
                .iter()
                .any(|&(lo, hi)| 0x404041 >= lo && 0x404041 < hi)
        );
        assert!(
            !ranges
                .iter()
                .any(|&(lo, hi)| 0x404140 >= lo && 0x404140 < hi)
        );
    }
}
