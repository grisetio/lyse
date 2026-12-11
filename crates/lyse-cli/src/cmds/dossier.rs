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
use crate::cmds::view::{
    filter_nul_terminated_data_refs, materialize_fn_renders, need_gen, read_fresh_fn_file,
};
use crate::cmds::{flag_value, parse_hex_va, parse_u64_any, print_verb_help};
use crate::db::{
    DataRef, FnContext, FnSort, WorkspaceSnapshot, format_fn_bounds, format_profile_counts,
    is_canonical_handle,
};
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
/// Most body lines of one closure callee; within the packet budget, shorter callees pass
/// their unused lines on to longer ones ([`plan_callee_lines`]).
const MAX_CALLEE_BODY_LINES: usize = 72;
const MAX_AUDIT_SECTION: usize = 12;
const MAX_ENTRY_POINTS: usize = 12;
/// Most `## algo_outliers` functions in `lyse dossier --audit`.
const MAX_AUDIT_OUTLIERS: usize = 6;
/// Shared bound on the on-demand renders one function dossier waits for.
const DOSSIER_WAIT_SECS: u32 = 15;

/// Reserved budget for `.rodata` tables in a function dossier so code bodies do not starve them.
const DOSSIER_RODATA_RESERVE: Budget = Budget {
    lines: 44,
    bytes: 6 * 1024,
};
/// Whole-output cap of `lyse dossier <0xVA>`, footer included (the `surface-check.py`
/// context gate): closure callees share what the header, root body, and the reserved
/// `## rodata` / `// bind:` trailer leave.
const DOSSIER_FN_CAP: Budget = Budget {
    lines: 150,
    bytes: 10 * 1024,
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
    let mut snap = WorkspaceSnapshot::open(env)?;
    let mut root_ctx = load_root_ctx(&snap, va)?;
    let mut callees = closure_callees(&snap, va, depth)?;
    // Render missing or stale bodies first, so the semantic tags, `.rodata` tables, and
    // `// bind:` line below all reflect the materialized C.
    if let Some(fresh) = materialize_missing(env, &snap, va, &callees, DOSSIER_WAIT_SECS) {
        snap = fresh;
        root_ctx = load_root_ctx(&snap, va)?;
        callees = closure_callees(&snap, va, depth)?;
    }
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
    if let Some(line) = snap.load_fn_bounds(va).as_ref().and_then(format_fn_bounds) {
        doc.push(line);
    }

    // Root function C + asm summary (if C unavailable or short).
    // When closure callees follow and no explicit `--lines` window is requested, cap root
    // body lines so header + root + closure + `.rodata` all appear in one Turn-0 packet.
    let root_c = fresh_body(&snap, va, FnRenderKind::C);
    let root_asm = fresh_body(&snap, va, FnRenderKind::Asm);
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

    // Internal closure (depth > 0): render every callee first, so the `// bind:` line
    // sees their `dat_<hex>` VAs and the trailer cost is known before callees share the
    // remaining budget.
    let mut sections: Vec<CalleeSection> = Vec::with_capacity(callees.len());
    for &cva in &callees {
        let c_sem = callee_sems.get(&cva);
        let mut header = format!("// callee 0x{cva:x}");
        if let Some(ctx) = callee_ctxs.get(&cva) {
            header.push_str(&format!(" sz={}", ctx.size));
            if let Some(b) = ctx.n_blocks {
                header.push_str(&format!(" blk={b}"));
            }
        }
        if let Some(s) = c_sem {
            if !s.algos.is_empty() {
                header.push_str(&format!(" algo={}", s.algo_csv()));
            }
            if !s.audits.is_empty() {
                header.push_str(&format!(" audit={}", s.audit_csv()));
            }
        }
        let rendered = fresh_body(&snap, cva, FnRenderKind::C)
            .map(|body| (body, true))
            .or_else(|| fresh_body(&snap, cva, FnRenderKind::Asm).map(|body| (body, false)));
        let section = if let Some((body, is_c)) = rendered {
            rendered_vas.extend(rodata::dat_vas_in(&body));
            let mut ann = resolver.annotate_content(&body);
            if is_c {
                ann = annotate_c_lines(&ann);
            }
            CalleeSection {
                header,
                body: ann.lines().skip(1).map(str::to_string).collect(),
                view_flag: if is_c { "--c" } else { "--asm" },
                va: cva,
            }
        } else {
            CalleeSection {
                header,
                body: vec![format!("// not cached; lyse view 0x{cva:x} --c")],
                view_flag: "--c",
                va: cva,
            }
        };
        sections.push(section);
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
    let indexed_algo = has_specific_indexed_algo(&snap, va);
    rodata_block.extend(solve_hint_line(
        va,
        &root_ctx,
        &root_sem,
        indexed_algo,
        &rodata_block,
    ));

    let footer = snap.manifest.format_footer();
    if !sections.is_empty() {
        let va_list: Vec<String> = callees.iter().map(|v| format!("0x{v:x}")).collect();
        let closure_header = format!(
            "## closure (depth={depth}, {} internal callee(s)): {}",
            callees.len(),
            va_list.join(" ")
        );
        push_closure(
            &mut doc,
            closure_header,
            &sections,
            range.is_some(),
            &footer,
            &rodata_block,
        );
    }

    let next_cmd = format!("lyse dossier 0x{va:x} --depth {depth}");
    let mut out = io::stdout().lock();
    emit_packet_bounded(
        DOSSIER_FN_CAP,
        &doc,
        &rodata_block,
        range,
        &next_cmd,
        &footer,
        &mut out,
    )?;
    Ok(ExitCode::Success)
}

/// Append the `## closure` header and every callee section to `doc`. A `--lines` window
/// (`paged`) pages through the full document, each callee up to
/// [`MAX_CALLEE_BODY_LINES`]; otherwise callees share the body room [`DOSSIER_FN_CAP`]
/// leaves after `doc`, `footer`, and the reserved `tail` ([`plan_callee_lines`]).
fn push_closure(
    doc: &mut Vec<String>,
    closure_header: String,
    sections: &[CalleeSection],
    paged: bool,
    footer: &str,
    tail: &[String],
) {
    doc.push(closure_header);
    let allot: Vec<usize> = if paged {
        sections
            .iter()
            .map(|s| s.body.len().min(MAX_CALLEE_BODY_LINES))
            .collect()
    } else {
        let (body_budget, _) = body_capacity(DOSSIER_FN_CAP, footer, tail);
        let room = body_lines_room(body_budget).saturating_sub(Budget::of_lines(doc));
        plan_callee_lines(sections, room)
    };
    for (section, &k) in sections.iter().zip(&allot) {
        doc.extend(section.lines(k));
    }
}

/// One closure callee of a function dossier: its `// callee` header and annotated body.
struct CalleeSection {
    header: String,
    body: Vec<String>,
    /// `lyse view` flag of the full body (`--c` or `--asm`).
    view_flag: &'static str,
    va: u64,
}

impl CalleeSection {
    /// Printed lines with the first `k` body lines: header, body, then a note naming the
    /// rest when `k` is short.
    fn lines(&self, k: usize) -> Vec<String> {
        let k = k.min(self.body.len());
        let mut out = Vec::with_capacity(k + 2);
        out.push(self.header.clone());
        out.extend(self.body[..k].iter().cloned());
        if k < self.body.len() {
            out.push(format!(
                "// ... {} more lines (lyse view 0x{:x} {})",
                self.body.len() - k,
                self.va,
                self.view_flag
            ));
        }
        out
    }
}

/// Body lines to print of each callee in `sections` within `room`, by max-min fair
/// sharing: callees are served shortest first, each taking at most an equal share of
/// what is left (lines and bytes, header and truncation note included) and at most
/// [`MAX_CALLEE_BODY_LINES`], so the lines a short callee leaves pass on to longer ones.
fn plan_callee_lines(sections: &[CalleeSection], room: Budget) -> Vec<usize> {
    let mut order: Vec<usize> = (0..sections.len()).collect();
    order.sort_by_key(|&i| (sections[i].body.len(), i));
    let mut allot = vec![0usize; sections.len()];
    let mut left = room;
    for (served, &i) in order.iter().enumerate() {
        let share = left.share(sections.len() - served);
        let section = &sections[i];
        let mut k = section.body.len().min(MAX_CALLEE_BODY_LINES);
        let mut cost = Budget::of_lines(&section.lines(k));
        while k > 0 && (cost.lines > share.lines || cost.bytes > share.bytes) {
            k -= 1;
            cost = Budget::of_lines(&section.lines(k));
        }
        allot[i] = k;
        left = left.saturating_sub(cost);
    }
    allot
}

fn load_root_ctx(snap: &WorkspaceSnapshot, va: u64) -> Result<FnContext, CliError> {
    snap.load_fn_context(va)?.ok_or_else(|| {
        CliError::not_found(format!(
            "E_NOT_FOUND: function 0x{va:x} not found in facts.db"
        ))
    })
}

/// Internal callees of `va` up to `depth`, without `va` itself.
fn closure_callees(snap: &WorkspaceSnapshot, va: u64, depth: u8) -> Result<Vec<u64>, CliError> {
    let closure = snap.expand_app_callees(&[va], depth, MAX_CLOSURE_FNS)?;
    Ok(closure.into_iter().filter(|&v| v != va).collect())
}

/// Body of the published `fn/<va>.<kind>` file when its generation is at least the
/// `need_gen` of `va` in `facts.db` (INV-GEN-2); a stale render reads as missing.
pub(crate) fn fresh_body(snap: &WorkspaceSnapshot, va: u64, kind: FnRenderKind) -> Option<String> {
    let need = snap
        .lookup_fn(va)
        .ok()
        .flatten()
        .map_or(0, |row| need_gen(&row, kind));
    read_fresh_fn_file(&snap.ws_dir, va, kind, need).map(|(_, body)| body)
}

/// Renders the dossier of `root` needs but no fresh file holds: root C and asm, each
/// callee's C, and a callee's asm when its C is missing too.
fn missing_renders(
    snap: &WorkspaceSnapshot,
    root: u64,
    callees: &[u64],
) -> Vec<(u64, FnRenderKind)> {
    let mut out: Vec<(u64, FnRenderKind)> = Vec::new();
    let missing = |va: u64, kind: FnRenderKind| fresh_body(snap, va, kind).is_none();
    for kind in [FnRenderKind::C, FnRenderKind::Asm] {
        if missing(root, kind) {
            out.push((root, kind));
        }
    }
    for &cva in callees {
        if missing(cva, FnRenderKind::C) {
            out.push((cva, FnRenderKind::C));
            if missing(cva, FnRenderKind::Asm) {
                out.push((cva, FnRenderKind::Asm));
            }
        }
    }
    out
}

/// Ask `lysed` for every render in [`missing_renders`] and wait at most `wait_secs` for
/// all of them; the reopened snapshot when anything was dispatched. `None` when nothing
/// is missing, no `lysed` socket exists, or `lysed` cannot render (the dossier then uses
/// whatever fresh files are cached).
fn materialize_missing(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    root: u64,
    callees: &[u64],
    wait_secs: u32,
) -> Option<WorkspaceSnapshot> {
    let targets = missing_renders(snap, root, callees);
    if targets.is_empty() || !env.daemon_sock().exists() {
        return None;
    }
    materialize_fn_renders(env, snap, &targets, wait_secs).ok()
}

/// Half-open `[va, va + len)` ranges of `--data 0xVA:LEN:` specs already printed in `rodata_lines`.
pub(crate) fn printed_bind_ranges(rodata_lines: &[String]) -> Vec<(u64, u64)> {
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
/// a `--data` spec already printed in the `.rodata` previews. Specs, closed tags, and
/// hex previews of small objects whose bytes no `// rodata 0xVA (` line already shows.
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
    let previewed = |va: u64| {
        let head = format!("// rodata 0x{va:x} (");
        !rodata_lines.iter().any(|l| l.starts_with(&head))
    };
    resolver.compact_bind_line_previewing(snap, &refs, &vas, previewed)
}

/// `.rodata` tags of crypto, CRC, and substitution tables (`// rodata` previews and the
/// `// bind:` line).
const SOLVE_TABLE_TAGS: [&str; 4] = ["sbox-256", "gf2-crc-table", "crc32-table", "crc32c-table"];

/// `fn.flags` bits that mark a transform worth solving.
const SOLVE_FN_FLAGS: u32 =
    lyse_proto::FN_FLAG_BITMIX | lyse_proto::FN_FLAG_CRYPTO_CONST | lyse_proto::FN_FLAG_CRYPTO_ISA;

/// True when `fn_algo` records at least one specific (non-generic) algorithm tag for `va`.
pub(crate) fn has_specific_indexed_algo(snap: &WorkspaceSnapshot, va: u64) -> bool {
    snap.load_fn_algo_tags(va)
        .iter()
        .any(|t| !crate::db::is_generic_algo(t.tag))
}

/// One `// solve:` line naming `lyse solve` for a function with crypto, table, or
/// transform indicators: a crypto table tag in `tail` (its `## rodata`, `// rodata`, and
/// `// bind:` lines), a `.rodata` object of at least 16 bytes bound there, a bit-mixing
/// or crypto `fn.flags` bit, or `has_algo` (a specific `algo=` or indexed `fn_algo` hit).
/// The suggested symbolic buffer is a 16- or 32-byte bound object's size (a block or
/// compare target), else 16.
pub(crate) fn solve_hint(va: u64, flags: u32, has_algo: bool, tail: &[String]) -> Option<String> {
    let tagged = tail
        .iter()
        .any(|l| SOLVE_TABLE_TAGS.iter().any(|t| l.contains(t)));
    let table = printed_bind_ranges(tail)
        .iter()
        .any(|&(lo, hi)| hi - lo >= 16);
    let flagged = flags & SOLVE_FN_FLAGS != 0;
    if !(tagged || table || flagged || has_algo) {
        return None;
    }
    let len = crate::cmds::solve::block_object(tail, &[16, 32]).map_or(16, |(_, len)| len);
    Some(format!(
        "// solve: lyse solve 0x{va:x} --summary | lyse solve 0x{va:x} --in buf0:{len} --ascii"
    ))
}

/// Dossier wrapper around [`solve_hint`] combining `sem.algos` and indexed `fn_algo` hits.
fn solve_hint_line(
    va: u64,
    ctx: &FnContext,
    sem: &FnSemantics,
    indexed_algo: bool,
    tail: &[String],
) -> Option<String> {
    let has_algo = sem.algos.iter().any(|t| !t.is_generic()) || indexed_algo;
    solve_hint(va, ctx.flags, has_algo, tail)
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

    // 1b. Functions whose `fn_profile` counters look like an unrecognized round function
    // (indexed snapshots only), besides those already listed above.
    let outliers: Vec<_> = snap
        .load_fn_algo_outliers(MAX_AUDIT_OUTLIERS + algo_hits.len())
        .into_iter()
        .filter(|p| !algo_hits.iter().any(|s| s.va == p.fn_va))
        .take(MAX_AUDIT_OUTLIERS)
        .collect();
    if !outliers.is_empty() {
        doc.push(format!("## algo_outliers ({})", outliers.len()));
        for p in &outliers {
            let mut line = format!("  0x{:x}", p.fn_va);
            if let Some(r) = by_va.get(&p.fn_va) {
                line.push_str(&format!(" sz={}", r.size));
            }
            line.push_str(&format!(" {}", format_profile_counts(p)));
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
    emit_packet_bounded(
        Budget::FULL,
        &doc,
        &[],
        range,
        "lyse dossier --audit",
        &footer,
        &mut out,
    )?;
    Ok(ExitCode::Success)
}

// ---------------------------------------------------------------------------
// Bounded packet writer (strict INV-OUT-1: <= 200 lines & <= 32 KiB + footer)
// ---------------------------------------------------------------------------

/// Body budget of a packet within `cap`, after `footer` and, when it fits with room to
/// spare, the reserved tail (`.rodata` tables): `(body_budget, keep_tail)`.
fn body_capacity(cap: Budget, footer: &str, reserved_tail: &[String]) -> (Budget, bool) {
    let avail = cap.saturating_sub(Budget::of_lines(std::slice::from_ref(&footer)));
    let tail_cost = Budget::of_lines(reserved_tail);
    let keep_tail = !reserved_tail.is_empty()
        && tail_cost.lines + 16 <= avail.lines
        && tail_cost.bytes + 1024 <= avail.bytes;
    let body_budget = if keep_tail {
        avail.saturating_sub(tail_cost)
    } else {
        avail
    };
    (body_budget, keep_tail)
}

/// Body lines of `body_budget` once one line and 256 bytes are held back for the
/// truncation note.
fn body_lines_room(body_budget: Budget) -> Budget {
    Budget {
        lines: body_budget.lines.saturating_sub(1),
        bytes: body_budget.bytes.saturating_sub(256),
    }
}

fn emit_packet_bounded<W: Write>(
    cap: Budget,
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
    let avail = cap.saturating_sub(footer_cost);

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
        let (body_budget, keep_tail) = body_capacity(cap, footer, reserved_tail);
        let inner = body_lines_room(body_budget);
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

    /// `n` distinct lines of `width` bytes each, prefixed by `tag`.
    fn filler(tag: &str, n: usize, width: usize) -> Vec<String> {
        (0..n)
            .map(|i| {
                let mut l = format!("{tag} line {i};");
                while l.len() < width {
                    l.push(' ');
                }
                l
            })
            .collect()
    }

    fn callee(va: u64, body_lines: usize) -> CalleeSection {
        CalleeSection {
            header: format!("// callee 0x{va:x} sz=512 blk=12"),
            body: filler(&format!("    v_{va:x}"), body_lines, 48),
            view_flag: "--c",
            va,
        }
    }

    /// The function dossier as `run_fn_dossier` assembles and prints it: header and root
    /// lines, the closure, then the `## rodata` / `// bind:` trailer and the footer.
    fn render_fn_dossier(
        root: &[String],
        sections: &[CalleeSection],
        tail: &[String],
    ) -> (Vec<String>, String) {
        let footer = "# lyse gen=2 tier=microvm-strict coverage: pseudocode 9/9 app functions; 0 library filtered; asm 9/9";
        let mut doc = vec!["# dossier 0x401000 sz=900 blk=40 algo=aes".to_string()];
        doc.extend(root.iter().cloned());
        push_closure(
            &mut doc,
            "## closure (depth=2, N internal callee(s))".to_string(),
            sections,
            false,
            footer,
            tail,
        );
        let mut out = Vec::new();
        emit_packet_bounded(
            DOSSIER_FN_CAP,
            &doc,
            tail,
            None,
            "lyse dossier 0x401000 --depth 2",
            footer,
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        (doc, text)
    }

    fn rodata_tail(lines: usize) -> Vec<String> {
        let mut tail = vec![format!("## rodata ({lines} line(s))")];
        tail.extend(filler(
            "// rodata 0x402000 (16B): 00112233445566778899aabbccddeeff",
            lines,
            64,
        ));
        tail.push("// bind: --data 0x402020:256:u8 # 0x402020=sbox-256,bijective".to_string());
        tail
    }

    fn ctx(flags: u32) -> FnContext {
        FnContext {
            va: 0x401000,
            size: 64,
            n_blocks: None,
            lib: false,
            name: None,
            sym: None,
            fn_hash_short: None,
            callers: Vec::new(),
            callers_total: 0,
            callees: Vec::new(),
            callees_total: 0,
            strs: Vec::new(),
            strs_total: 0,
            flags,
            data_refs: Vec::new(),
        }
    }

    fn sem(algos: Vec<semantics::AlgoTag>) -> FnSemantics {
        FnSemantics {
            va: 0x401000,
            algos,
            audits: Vec::new(),
            apis: Vec::new(),
            guard_count: 0,
        }
    }

    #[test]
    fn solve_hint_needs_a_crypto_table_or_transform_indicator() {
        let plain = ctx(0);
        let none = sem(Vec::new());
        let hint = |c: &FnContext, s: &FnSemantics, idx: bool, tail: &[&str]| {
            let tail: Vec<String> = tail.iter().map(|l| (*l).to_string()).collect();
            solve_hint_line(0x401000, c, s, idx, &tail)
        };
        // Nothing crypto-like: no line.
        assert_eq!(hint(&plain, &none, false, &[]), None);
        assert_eq!(
            hint(&plain, &none, false, &["// bind: --data 0x402000:8:u64"]),
            None,
            "an 8-byte constant alone is not a table"
        );
        assert_eq!(
            hint(
                &plain,
                &sem(vec![semantics::AlgoTag::JumpTable]),
                false,
                &[]
            ),
            None,
            "generic algo tags do not count"
        );
        let want16 = Some(
            "// solve: lyse solve 0x401000 --summary | lyse solve 0x401000 --in buf0:16 --ascii"
                .to_string(),
        );
        // A tagged table: buffer size defaults to 16.
        assert_eq!(
            hint(
                &plain,
                &none,
                false,
                &["// bind: --data 0x402020:256:u8 # 0x402020=sbox-256,bijective"]
            ),
            want16
        );
        // A 32-byte compare target sizes the buffer.
        assert_eq!(
            hint(
                &plain,
                &none,
                false,
                &["// bind: --data 0x402020:256:u8 --data 0x402000:32:u8 # 0x402000=hex:00"]
            ),
            Some(
                "// solve: lyse solve 0x401000 --summary | lyse solve 0x401000 --in buf0:32 --ascii"
                    .to_string()
            )
        );
        // Flags, specific algo tags, and indexed `fn_algo` hits each suffice.
        assert_eq!(
            hint(&ctx(lyse_proto::FN_FLAG_BITMIX), &none, false, &[]),
            want16
        );
        assert_eq!(
            hint(&plain, &sem(vec![semantics::AlgoTag::Tea]), false, &[]),
            want16
        );
        assert_eq!(hint(&plain, &none, true, &[]), want16);
    }

    #[test]
    fn solve_hint_stays_inside_the_dossier_cap() {
        let root = filler("    root", MAX_ROOT_C_WITH_CLOSURE + 1, 60);
        let sections: Vec<CalleeSection> = (0..8u64)
            .map(|i| callee(0x401100 + i * 0x100, 100))
            .collect();
        let mut tail = rodata_tail(DOSSIER_RODATA_RESERVE.lines - 2);
        let line = solve_hint_line(0x401000, &ctx(0), &sem(Vec::new()), false, &tail).unwrap();
        tail.push(line.clone());
        let (_, text) = render_fn_dossier(&root, &sections, &tail);
        assert!(
            text.lines().count() <= DOSSIER_FN_CAP.lines,
            "{}",
            text.lines().count()
        );
        assert!(text.len() <= DOSSIER_FN_CAP.bytes, "{}", text.len());
        assert!(text.contains(&line), "{text}");
        assert!(text.contains("// bind: --data 0x402020:256:u8"), "{text}");
    }

    #[test]
    fn single_short_callee_prints_whole_within_the_cap() {
        let root = filler("    root", 40, 40);
        let sections = vec![callee(0x401100, 60)];
        let tail = rodata_tail(6);
        let (_, text) = render_fn_dossier(&root, &sections, &tail);
        let lines: Vec<&str> = text.lines().collect();
        // The 60-line callee prints whole: no `// ... more lines` note, no truncation.
        assert!(!text.contains("more lines (lyse view"), "{text}");
        assert!(!text.contains("# truncated"), "{text}");
        assert!(text.contains("    v_401100 line 59;"), "{text}");
        assert!(text.contains("// bind: --data 0x402020:256:u8"), "{text}");
        assert!(lines.len() <= DOSSIER_FN_CAP.lines, "{}", lines.len());
        assert!(text.len() <= DOSSIER_FN_CAP.bytes, "{}", text.len());

        // A callee longer than the per-callee maximum stops there with a note.
        let (_, text) = render_fn_dossier(&root, &[callee(0x401100, 90)], &tail);
        assert!(text.contains(&format!("    v_401100 line {};", MAX_CALLEE_BODY_LINES - 1)));
        assert!(text.contains(&format!(
            "// ... {} more lines (lyse view 0x401100 --c)",
            90 - MAX_CALLEE_BODY_LINES
        )));
    }

    #[test]
    fn large_closures_share_the_cap_fairly_and_keep_the_trailer() {
        let root = filler("    root", MAX_ROOT_C_WITH_CLOSURE + 1, 60);
        let sections: Vec<CalleeSection> = (0..8u64)
            .map(|i| callee(0x401100 + i * 0x100, 100))
            .collect();
        let tail = rodata_tail(30);
        let (_, text) = render_fn_dossier(&root, &sections, &tail);
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines.len() <= DOSSIER_FN_CAP.lines, "{}", lines.len());
        assert!(text.len() <= DOSSIER_FN_CAP.bytes, "{}", text.len());
        // Callees fit the body room, so nothing is cut and the trailer stays whole.
        assert!(!text.contains("# truncated"), "{text}");
        for s in &sections {
            assert!(text.contains(&s.header), "{text}");
        }
        for l in &tail {
            assert!(text.contains(l.as_str()), "{l}");
        }
        assert!(lines.last().unwrap().starts_with("# lyse gen=2 "));

        // Equal bodies get equal shares (within one line).
        let (body_budget, keep_tail) = body_capacity(DOSSIER_FN_CAP, "# footer", &tail);
        assert!(keep_tail);
        let room = body_lines_room(body_budget).saturating_sub(Budget {
            lines: 80,
            bytes: 80 * 61,
        });
        let allot = plan_callee_lines(&sections, room);
        let (lo, hi) = (allot.iter().min().unwrap(), allot.iter().max().unwrap());
        assert!(hi - lo <= 1, "{allot:?}");
        let used: Budget = sections
            .iter()
            .zip(&allot)
            .map(|(s, &k)| Budget::of_lines(&s.lines(k)))
            .fold(Budget { lines: 0, bytes: 0 }, |a, b| Budget {
                lines: a.lines + b.lines,
                bytes: a.bytes + b.bytes,
            });
        assert!(
            used.lines <= room.lines && used.bytes <= room.bytes,
            "{used:?} {room:?}"
        );
    }

    #[test]
    fn short_callees_pass_unused_lines_to_longer_ones() {
        let sections = vec![
            callee(0x401100, 100),
            callee(0x401200, 5),
            callee(0x401300, 100),
        ];
        let room = Budget {
            lines: 90,
            bytes: 64 * 1024,
        };
        let allot = plan_callee_lines(&sections, room);
        // The short callee prints whole (header + 5 lines); the long ones split the rest
        // (each with header and note): (90 - 6) / 2 = 42 lines, 40 of them body.
        assert_eq!(allot, vec![40, 5, 40]);
        // Byte room binds too: header, 12 body lines, and the note fill it exactly.
        let s = &sections[0];
        let exact = Budget::of_lines(&s.lines(12));
        let tight = Budget {
            lines: 200,
            bytes: exact.bytes,
        };
        assert_eq!(plan_callee_lines(&sections[..1], tight), vec![12]);
        // No room at all: headers and notes only.
        assert_eq!(
            plan_callee_lines(&sections, Budget { lines: 0, bytes: 0 }),
            vec![0, 0, 0]
        );
    }

    /// Workspace with app functions 0x401000 (`c_need_gen=2`, `asm_need_gen=0`) and
    /// 0x402000 (both 0), plus a state dir without a `lysed` socket.
    fn fresh_workspace(tag: &str) -> (std::path::PathBuf, WorkspaceSnapshot, LyseEnv) {
        let dir = std::env::temp_dir().join(format!("lyse-dossier-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws_dir = dir.join("ws");
        std::fs::create_dir_all(ws_dir.join("fn")).unwrap();
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE fn(entry_va INTEGER PRIMARY KEY, c_need_gen INTEGER, asm_need_gen INTEGER,
                             fn_hash_alg TEXT, fn_content_hash TEXT);
             INSERT INTO fn VALUES (4198400, 2, 0, NULL, NULL), (4202496, 0, 0, NULL, NULL);",
        )
        .unwrap();
        let slice = lyse_proto::id::SliceSha256::digest(tag.as_bytes());
        let snap = WorkspaceSnapshot {
            slice_sha256: slice,
            ws_dir,
            manifest: lyse_proto::manifest::Manifest {
                manifest_version: lyse_proto::manifest::MANIFEST_VERSION,
                slice_sha256: slice,
                generation: 2,
                claims_seq: 0,
                tier: lyse_proto::attest::IsolationTier::MicrovmStrict,
                app_fns: 2,
                lib_fns: 0,
                pseudocode_fns: 0,
                asm_fns: 0,
                idx_files: std::collections::BTreeMap::new(),
            },
            facts: conn,
        };
        let env = LyseEnv {
            state_dir: dir.clone(),
            trust_pub_path: dir.join("trust.pub"),
            ws_override: None,
        };
        (dir, snap, env)
    }

    fn write_fn(snap: &WorkspaceSnapshot, va: u64, kind: &str, generation: u64) {
        let engine = if kind == "c" { "kuna" } else { "lyse-disasm" };
        std::fs::write(
            snap.ws_dir.join("fn").join(format!("0x{va:x}.{kind}")),
            format!("// lyse gen={generation} fn=0x{va:x} kind={kind} engine={engine}\nbody();\n"),
        )
        .unwrap();
    }

    #[test]
    fn stale_renders_read_as_missing() {
        let (dir, snap, _env) = fresh_workspace("fresh");
        // `fn.c_need_gen = 2`: a gen-0 C render is stale, while gen-0 asm is fresh.
        write_fn(&snap, 0x401000, "c", 0);
        write_fn(&snap, 0x401000, "asm", 0);
        assert_eq!(fresh_body(&snap, 0x401000, FnRenderKind::C), None);
        assert!(fresh_body(&snap, 0x401000, FnRenderKind::Asm).is_some());
        assert_eq!(
            missing_renders(&snap, 0x401000, &[0x402000]),
            vec![
                (0x401000, FnRenderKind::C),
                (0x402000, FnRenderKind::C),
                (0x402000, FnRenderKind::Asm),
            ]
        );

        // A render at the required generation is fresh; a callee with C needs no asm.
        write_fn(&snap, 0x401000, "c", 2);
        write_fn(&snap, 0x402000, "c", 0);
        assert!(
            fresh_body(&snap, 0x401000, FnRenderKind::C)
                .is_some_and(|b| b.starts_with("// lyse gen=2 "))
        );
        assert!(missing_renders(&snap, 0x401000, &[0x402000]).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_renders_degrade_offline_without_lysed() {
        let (dir, snap, env) = fresh_workspace("offline");
        assert!(!missing_renders(&snap, 0x401000, &[0x402000]).is_empty());
        // No socket: nothing is dispatched and the cached files stay in use.
        assert!(!env.daemon_sock().exists());
        assert!(materialize_missing(&env, &snap, 0x401000, &[0x402000], 1).is_none());

        // A stale socket path nobody listens on: the request fails and the dossier
        // degrades instead of failing.
        std::fs::create_dir_all(env.daemon_sock().parent().unwrap()).unwrap();
        std::fs::write(env.daemon_sock(), b"").unwrap();
        let err = materialize_fn_renders(&env, &snap, &[(0x401000, FnRenderKind::C)], 1)
            .err()
            .unwrap();
        assert_eq!(err.code, ExitCode::DaemonUnavailable);
        assert!(materialize_missing(&env, &snap, 0x401000, &[0x402000], 1).is_none());

        // Nothing missing: no request even with a socket present.
        write_fn(&snap, 0x401000, "c", 2);
        write_fn(&snap, 0x401000, "asm", 0);
        write_fn(&snap, 0x402000, "c", 0);
        assert!(missing_renders(&snap, 0x401000, &[0x402000]).is_empty());
        assert!(materialize_missing(&env, &snap, 0x401000, &[0x402000], 1).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
