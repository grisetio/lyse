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

use crate::cmds::rodata::{self, InlineRodataResolver};
use crate::cmds::semantics::{self, FnSemantics, WorkspaceSemantics};
use crate::cmds::view::read_fresh_fn_file;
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
const MIN_ROOT_BODY_LINES: usize = 60;
const MAX_ASM_SUMMARY_LINES: usize = 24;
const MIN_CALLEE_BODY_LINES: usize = 24;
const MAX_DOSSIER_DATA_REFS: usize = 16;
const MAX_AUDIT_SECTION: usize = 12;
const MAX_ENTRY_POINTS: usize = 12;

/// Reserved budget for compact 1-line data descriptors in a function dossier.
const DOSSIER_RODATA_RESERVE: Budget = Budget {
    lines: 14,
    bytes: 2 * 1024,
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

    // Collect deduplicated data refs across root + closure functions (`.rodata`,
    // initialized `.data`, and non-function `r-x`) as 1-line `--data` descriptors.
    let mut all_data_refs: Vec<DataRef> = Vec::new();
    {
        let mut seen_data: HashSet<u64> = HashSet::new();
        for fva in std::iter::once(va).chain(callees.iter().copied()) {
            for d in rodata::load_dossier_data_refs(env, &snap, fva, MAX_DOSSIER_DATA_REFS) {
                if seen_data.insert(d.va) {
                    all_data_refs.push(d);
                }
            }
        }
    }
    let data_lines_budget = Budget {
        lines: DOSSIER_RODATA_RESERVE.lines.saturating_sub(1),
        bytes: DOSSIER_RODATA_RESERVE.bytes.saturating_sub(64),
    };
    let rodata_lines =
        rodata::format_dossier_data_summary(env, &snap, &all_data_refs, data_lines_budget);

    // Referenced data descriptors (placed at the end of the doc, or promoted inside the
    // output budget so they are not dropped when code is long).
    let rodata_block = if rodata_lines.is_empty() {
        Vec::new()
    } else {
        let mut v = Vec::with_capacity(rodata_lines.len() + 1);
        v.push(format!("## rodata ({} ref(s))", rodata_lines.len()));
        v.extend(rodata_lines);
        v
    };

    let mut header_lines: Vec<String> = Vec::new();
    header_lines.push(format_fn_header(&root_ctx, &root_sem));
    push_ctx_relations(&root_ctx, &mut header_lines);

    // Pre-load & annotate root and closure function bodies so we can measure actual line
    // counts and dynamically distribute the remaining INV-OUT-1 budget across the closure.
    let root_c = read_fresh_fn_file(&snap.ws_dir, va, FnRenderKind::C, 0).map(|(_, c)| c);
    let root_asm = read_fresh_fn_file(&snap.ws_dir, va, FnRenderKind::Asm, 0).map(|(_, c)| c);
    let root_body = match (&root_c, &root_asm) {
        (Some(c_text), asm_opt) => {
            let ann_c = resolver.annotate_content(c_text);
            let lines: Vec<String> = ann_c.lines().map(str::to_string).collect();
            let asm_summary = if lines.len() <= SHORT_C_LINES
                && let Some(asm_text) = asm_opt
            {
                let ann_asm = resolver.annotate_content(asm_text);
                let all_asm: Vec<String> = ann_asm.lines().skip(1).map(str::to_string).collect();
                let total = all_asm.len();
                let shown: Vec<String> = all_asm.into_iter().take(MAX_ASM_SUMMARY_LINES).collect();
                Some((shown, total))
            } else {
                None
            };
            RootBody::Cached {
                is_c: true,
                lines,
                asm_summary,
            }
        }
        (None, Some(asm_text)) => {
            let ann_asm = resolver.annotate_content(asm_text);
            let lines: Vec<String> = ann_asm.lines().map(str::to_string).collect();
            RootBody::Cached {
                is_c: false,
                lines,
                asm_summary: None,
            }
        }
        (None, None) => RootBody::Uncached,
    };

    let mut callee_entries: Vec<CalleeEntry> = Vec::with_capacity(callees.len());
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
        let body = if let Some((_, text)) =
            read_fresh_fn_file(&snap.ws_dir, cva, FnRenderKind::C, 0)
        {
            let ann = resolver.annotate_content(&text);
            Some((true, ann.lines().skip(1).map(str::to_string).collect()))
        } else if let Some((_, text)) = read_fresh_fn_file(&snap.ws_dir, cva, FnRenderKind::Asm, 0)
        {
            let ann = resolver.annotate_content(&text);
            Some((false, ann.lines().skip(1).map(str::to_string).collect()))
        } else {
            None
        };
        callee_entries.push(CalleeEntry {
            va: cva,
            header: hdr,
            body,
        });
    }

    let footer = snap.manifest.format_footer();
    let doc = build_fn_dossier_doc(
        va,
        depth,
        header_lines,
        root_body,
        callee_entries,
        &rodata_block,
        &footer,
        range.is_none(),
    );

    let next_cmd = format!("lyse dossier 0x{va:x} --depth {depth}");
    let mut out = io::stdout().lock();
    emit_packet_bounded(&doc, &rodata_block, range, &next_cmd, &footer, &mut out)?;
    Ok(ExitCode::Success)
}

enum RootBody {
    Cached {
        is_c: bool,
        lines: Vec<String>,
        asm_summary: Option<(Vec<String>, usize)>,
    },
    Uncached,
}

struct CalleeEntry {
    va: u64,
    header: String,
    /// `(is_c, body_lines)` when cached, `None` when not cached.
    body: Option<(bool, Vec<String>)>,
}

/// Assemble the closure-preserving function dossier body lines, dynamically distributing
/// the remaining INV-OUT-1 line budget across root and internal callees when `bound_closure`
/// is true (default mode without explicit `--lines`).
#[allow(clippy::too_many_arguments)]
fn build_fn_dossier_doc(
    va: u64,
    depth: u8,
    header_lines: Vec<String>,
    root_body: RootBody,
    callee_entries: Vec<CalleeEntry>,
    rodata_block: &[String],
    footer: &str,
    bound_closure: bool,
) -> Vec<String> {
    let root_overhead = match &root_body {
        RootBody::Cached { asm_summary, .. } => {
            1 + asm_summary.as_ref().map_or(0, |(shown, _)| 1 + shown.len())
        }
        RootBody::Uncached => 1,
    };
    let closure_overhead = if callee_entries.is_empty() {
        0
    } else {
        1 + callee_entries
            .iter()
            .map(|c| if c.body.is_some() { 1 } else { 2 })
            .sum::<usize>()
    };
    let fixed_overhead = header_lines.len() + root_overhead + closure_overhead;

    let mut lengths: Vec<usize> = Vec::with_capacity(1 + callee_entries.len());
    lengths.push(match &root_body {
        RootBody::Cached { lines, .. } => lines.len(),
        RootBody::Uncached => 0,
    });
    for c in &callee_entries {
        lengths.push(c.body.as_ref().map_or(0, |(_, lines)| lines.len()));
    }

    let alloc = if bound_closure {
        let footer_cost = Budget::of_lines(std::slice::from_ref(&footer));
        let avail = Budget::FULL.saturating_sub(footer_cost);
        let tail_cost = Budget::of_lines(rodata_block);
        let keep_tail = !rodata_block.is_empty()
            && tail_cost.lines + 16 <= avail.lines
            && tail_cost.bytes + 1024 <= avail.bytes;
        let body_cap_lines = if keep_tail {
            avail.lines.saturating_sub(tail_cost.lines)
        } else {
            avail.lines
        }
        .saturating_sub(1);
        let body_budget = body_cap_lines.saturating_sub(fixed_overhead);
        allocate_closure_lines(&lengths, body_budget)
    } else {
        lengths
    };

    let mut doc: Vec<String> = header_lines;
    match root_body {
        RootBody::Cached {
            is_c,
            lines,
            asm_summary,
        } => {
            let take_n = alloc[0].min(lines.len());
            if is_c {
                doc.push(format!("## c 0x{va:x} ({} lines)", lines.len()));
            } else {
                doc.push(format!(
                    "## asm 0x{va:x} (C not cached; {} lines)",
                    lines.len()
                ));
            }
            doc.extend(lines.iter().take(take_n).cloned());
            if take_n < lines.len() {
                let flag = if is_c { "--c" } else { "--asm" };
                doc.push(format!(
                    "# ... ({} more lines; view 0x{va:x} {flag})",
                    lines.len() - take_n
                ));
            }
            if let Some((shown, total)) = asm_summary {
                doc.push(format!(
                    "## asm summary 0x{va:x} ({} of {total} lines)",
                    shown.len()
                ));
                doc.extend(shown);
            }
        }
        RootBody::Uncached => {
            doc.push(format!(
                "# no cached C/asm for 0x{va:x}; render with: lyse view 0x{va:x} --c --asm"
            ));
        }
    }

    if !callee_entries.is_empty() {
        let va_list: Vec<String> = callee_entries
            .iter()
            .map(|c| format!("0x{:x}", c.va))
            .collect();
        doc.push(format!(
            "## closure (depth={depth}, {} internal callee(s)): {}",
            callee_entries.len(),
            va_list.join(" ")
        ));
        for (idx, c) in callee_entries.into_iter().enumerate() {
            doc.push(c.header);
            if let Some((is_c, lines)) = c.body {
                let take_n = alloc[idx + 1].min(lines.len());
                doc.extend(lines.iter().take(take_n).cloned());
                if take_n < lines.len() {
                    let flag = if is_c { "--c" } else { "--asm" };
                    doc.push(format!(
                        "# ... ({} more lines; view 0x{:x} {flag})",
                        lines.len() - take_n,
                        c.va
                    ));
                }
            } else {
                doc.push(format!("// not cached; lyse view 0x{:x} --c", c.va));
            }
        }
    }

    doc
}

/// Dynamically distribute `body_budget` lines across `lengths` (index 0 = root, 1.. = callees).
///
/// - When all bodies fit (`sum(lengths) <= body_budget`), every function prints untruncated.
/// - Otherwise, reserves 1 line per truncated function for its `# ... (N more lines; ...)`
///   marker, guarantees fair minimums (`min(root, 60)`, `min(callee, 24)`) when they fit,
///   and flows all unused slack from short functions proportionally to longer functions.
fn allocate_closure_lines(lengths: &[usize], body_budget: usize) -> Vec<usize> {
    let n = lengths.len();
    if n == 0 || body_budget == 0 {
        return vec![0; n];
    }
    let total: usize = lengths.iter().sum();
    if total <= body_budget {
        return lengths.to_vec();
    }

    let mins: Vec<usize> = lengths
        .iter()
        .enumerate()
        .map(|(i, &len)| {
            let floor = if i == 0 {
                MIN_ROOT_BODY_LINES
            } else {
                MIN_CALLEE_BODY_LINES
            };
            len.min(floor)
        })
        .collect();

    let total_cost = |alloc: &[usize]| -> usize {
        alloc.iter().sum::<usize>() + alloc.iter().zip(lengths).filter(|&(&a, &l)| a < l).count()
    };

    let mut alloc = mins.clone();

    if total_cost(&alloc) > body_budget {
        let non_empty = lengths.iter().filter(|&&l| l > 0).count();
        let eff = body_budget.saturating_sub(non_empty);
        let min_sum: usize = mins.iter().sum();
        if min_sum == 0 || eff == 0 {
            alloc.fill(0);
        } else {
            for i in 0..n {
                alloc[i] = (mins[i] * eff / min_sum).min(lengths[i]);
            }
            let mut order: Vec<usize> = (0..n).collect();
            order.sort_by_key(|&i| (i != 0, std::cmp::Reverse(lengths[i] - alloc[i]), i));
            for i in order {
                if alloc[i] < lengths[i] {
                    alloc[i] += 1;
                    if total_cost(&alloc) > body_budget {
                        alloc[i] -= 1;
                    }
                }
            }
        }
        while total_cost(&alloc) > body_budget {
            if let Some((i, _)) = alloc
                .iter()
                .enumerate()
                .filter(|&(_, &a)| a > 0)
                .max_by_key(|&(i, &a)| (i != 0, a))
            {
                alloc[i] -= 1;
            } else {
                break;
            }
        }
    } else {
        loop {
            let used = total_cost(&alloc);
            if used >= body_budget {
                break;
            }
            let slack = body_budget - used;
            let rem_demand: usize = (0..n).map(|i| lengths[i] - alloc[i]).sum();
            if rem_demand == 0 {
                break;
            }
            if rem_demand <= slack {
                return lengths.to_vec();
            }
            let mut added_any = false;
            let mut remainders: Vec<(usize, usize)> = Vec::new();
            for i in 0..n {
                let need = lengths[i] - alloc[i];
                if need == 0 {
                    continue;
                }
                let share = (slack * need / rem_demand).min(need);
                if share > 0 {
                    alloc[i] += share;
                    added_any = true;
                }
                remainders.push((i, (slack * need) % rem_demand));
            }
            remainders.sort_by_key(|&(i, r)| (std::cmp::Reverse(r), i != 0, i));
            for (i, _) in remainders {
                if alloc[i] < lengths[i] {
                    alloc[i] += 1;
                    if total_cost(&alloc) > body_budget {
                        alloc[i] -= 1;
                    } else {
                        added_any = true;
                    }
                }
            }
            if !added_any {
                break;
            }
        }
    }

    // Printing the final remaining line costs the same (1 line) as a truncation notice.
    for i in 0..n {
        if alloc[i] + 1 == lengths[i] {
            alloc[i] = lengths[i];
        }
    }
    alloc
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
    use crate::output::{DEFAULT_MAX_BYTES, DEFAULT_MAX_LINES};

    fn fake_lines(prefix: &str, count: usize) -> Vec<String> {
        (0..count).map(|i| format!("    {prefix}_{i}();")).collect()
    }

    #[test]
    fn closure_fitting_budget_prints_completely_untruncated() {
        // 5-function closure totaling 120 lines (root=36, callees=30, 26, 16, 12):
        // previously callees of 30 and 26 lines were clipped at 24 lines!
        let lengths = [36, 30, 26, 16, 12];
        assert_eq!(lengths.iter().sum::<usize>(), 120);
        assert_eq!(allocate_closure_lines(&lengths, 155), lengths);

        let root_body = RootBody::Cached {
            is_c: true,
            lines: fake_lines("root", 36),
            asm_summary: None,
        };
        let callees: Vec<CalleeEntry> = [
            (0x401100u64, 30usize),
            (0x401200, 26),
            (0x401300, 16),
            (0x401400, 12),
        ]
        .into_iter()
        .map(|(va, n)| CalleeEntry {
            va,
            header: format!("// callee 0x{va:x} sz=64"),
            body: Some((true, fake_lines(&format!("c_{va:x}"), n))),
        })
        .collect();
        let rodata_block = vec![
            "## rodata (2 ref(s))".to_string(),
            "0x402000 32B [sha256-iv] hex=00 | --data dat_402000=0x402000:32:u32 /* const uint32_t dat_402000[8] */".to_string(),
            "0x402100 1024B [crc32-table] --data dat_402100=0x402100:1024:u32 /* const uint32_t dat_402100[256] */ (full: lyse mem 0x402100 1024 --u32)".to_string(),
        ];
        let footer = "# lyse gen=42 claims=0 tier=microvm-strict";
        let doc = build_fn_dossier_doc(
            0x401000,
            2,
            vec!["# dossier 0x401000 sz=128".to_string()],
            root_body,
            callees,
            &rodata_block,
            footer,
            true,
        );
        let mut buf = Vec::new();
        emit_packet_bounded(
            &doc,
            &rodata_block,
            None,
            "lyse dossier 0x401000 --depth 2",
            footer,
            &mut buf,
        )
        .unwrap();
        let out = String::from_utf8(buf).unwrap();

        assert!(!out.contains("# ... ("), "expected zero truncation:\n{out}");
        assert!(out.contains("root_35();"), "{out}");
        assert!(out.contains("c_401100_29();"), "{out}");
        assert!(out.contains("c_401200_25();"), "{out}");
        assert!(out.contains("c_401300_15();"), "{out}");
        assert!(out.contains("c_401400_11();"), "{out}");
        assert!(out.contains("## rodata (2 ref(s))"), "{out}");
        assert!(out.lines().count() <= DEFAULT_MAX_LINES);
        assert!(out.len() <= DEFAULT_MAX_BYTES);
    }

    #[test]
    fn oversized_closure_allocates_proportionally_with_fair_minimums_and_stays_in_inv_out_1() {
        // Mixed closure: root=120, short callee=8 (slack flows to longer fns), two large callees=80, 60.
        let lengths = [120, 8, 80, 60];
        let alloc = allocate_closure_lines(&lengths, 160);
        assert_eq!(alloc[1], 8, "short callee must stay untruncated: {alloc:?}");
        assert!(alloc[0] >= 60, "root must meet minimum 60: {alloc:?}");
        assert!(alloc[2] >= 24, "callee 2 must meet minimum 24: {alloc:?}");
        assert!(alloc[3] >= 24, "callee 3 must meet minimum 24: {alloc:?}");
        assert!(
            alloc[2] > alloc[3],
            "longer callee gets larger proportional share: {alloc:?}"
        );
        let markers = alloc.iter().zip(lengths).filter(|&(&a, l)| a < l).count();
        assert!(alloc.iter().sum::<usize>() + markers <= 160);

        // Huge 8-function closure (root=200 + 7 callees x 100 = 900 lines) + 10 data descriptors:
        // must stay strictly within INV-OUT-1 (<= 200 lines & <= 32 KiB) and preserve `## rodata`.
        let root_body = RootBody::Cached {
            is_c: true,
            lines: fake_lines("huge_root", 200),
            asm_summary: None,
        };
        let callees: Vec<CalleeEntry> = (0..7u64)
            .map(|i| {
                let va = 0x402000 + i * 0x100;
                CalleeEntry {
                    va,
                    header: format!("// callee 0x{va:x} sz=256"),
                    body: Some((true, fake_lines(&format!("huge_c{i}"), 100))),
                }
            })
            .collect();
        let mut rodata_block = vec!["## rodata (10 ref(s))".to_string()];
        for i in 0..10u64 {
            let dva = 0x410000 + i * 0x400;
            rodata_block.push(format!(
                "0x{dva:x} 1024B --data dat_{dva:x}=0x{dva:x}:1024:u8 /* const uint8_t dat_{dva:x}[1024] */ (full: lyse mem 0x{dva:x} 1024 --u8)"
            ));
        }
        let footer = "# lyse gen=42 claims=0 tier=microvm-strict";
        let doc = build_fn_dossier_doc(
            0x401000,
            2,
            vec!["# dossier 0x401000 sz=512".to_string()],
            root_body,
            callees,
            &rodata_block,
            footer,
            true,
        );
        let mut buf = Vec::new();
        emit_packet_bounded(
            &doc,
            &rodata_block,
            None,
            "lyse dossier 0x401000 --depth 2",
            footer,
            &mut buf,
        )
        .unwrap();
        let out = String::from_utf8(buf).unwrap();

        assert!(
            out.lines().count() <= DEFAULT_MAX_LINES,
            "exceeded 200 lines: {}",
            out.lines().count()
        );
        assert!(
            out.len() <= DEFAULT_MAX_BYTES,
            "exceeded 32 KiB: {}",
            out.len()
        );
        assert!(out.contains("## rodata (10 ref(s))"), "{out}");
        assert!(out.contains("# ... ("), "{out}");
        assert!(out.contains("; view 0x401000 --c)"), "{out}");
        assert_eq!(out.lines().last().unwrap(), footer);
    }
}
