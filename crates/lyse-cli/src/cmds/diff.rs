#![forbid(unsafe_code)]

//! `lyse diff [<ws_old> [ws_new]] [--fn 0xVA] [--c|--asm]`: what changed between two
//! published workspaces (for example `v1` and `v2` of a binary), in one call. With no
//! `<ws_old>`, the sole sibling workspace of the current one is used.
//!
//! Functions are matched by symbol identity (`fn.sym` hash), then a unique
//! `fn_content_hash`, then call-graph position (equal-length lists of unmatched callees
//! of a matched pair), then entry VA. A matched pair is *modified* when its content
//! hash, its callee set (imports by name, functions through the matching), or its
//! string references differ; unchanged callers of a modified function are listed too.
//! Changed strings, changed read-only tables of modified functions, and a compact
//! unified diff of the cached `fn/` renders of the top changed functions follow.
//!
//! Output holds VAs, numbers, closed labels, hash prefixes, safe tokens, canonical
//! handles, and lines of host-rendered `fn/` files, which `lyse view` prints anyway
//! (INV-RED-1..7), within INV-OUT-1.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use lexopt::prelude::*;
use lyse_frame::sha256;
use lyse_proto::exit_code::ExitCode;
use lyse_proto::hash::hex_encode;
use lyse_proto::id::SliceSha256;
use lyse_proto::manifest::FnRenderKind;
use lyse_proto::token::is_safe_token;

use crate::cmds::semantics::is_cond_branch_mnemonic;
use crate::cmds::view::{filter_nul_terminated_data_refs, read_exact_at, read_fresh_fn_file};
use crate::cmds::{flag_value, parse_hex_va, print_verb_help, rodata};
use crate::db::{FactsSchema, WorkspaceSnapshot, has, is_canonical_handle, pick};
use crate::env::LyseEnv;
use crate::error::CliError;
use crate::graph::{DiffFacts, DiffFn, SegInfo};
use crate::output::Budget;

const USAGE: &str = "\
usage: lyse diff [<ws_old> [ws_new]] [--fn 0xVA] [--c | --asm]
  ws_new defaults to the current workspace (--ws, LYSE_WS, or cwd); prefixes as for --ws.
  with no ws_old, the sole sibling workspace (lyse status sibling_ws) is used.
  shows matched/added/removed/modified functions (content hash, callees, strings), callers
  of modified helpers, changed strings and .rodata tables, and unified diffs of cached renders.
  --fn 0xVA: one function (new VA, or old VA if removed) with its full render diff.";

const FLAGS_HINT: &str = "[<ws_old> [ws_new]] [--fn 0xVA] [--c|--asm]";

/// Hex digits of a sibling workspace prefix (as `lyse status` lists them).
const SIBLING_PREFIX_LEN: usize = 16;
/// Most sibling prefixes listed when `<ws_old>` is ambiguous.
const MAX_SIBLINGS_LISTED: usize = 5;

/// Most functions listed per section.
const MAX_MODIFIED: usize = 24;
const MAX_ADDED: usize = 16;
const MAX_REMOVED: usize = 16;
const MAX_STRINGS: usize = 5;
const MAX_TABLE_FNS: usize = 8;
/// Functions whose renders are diffed in the overview.
const MAX_CODE_DIFFS: usize = 3;
/// Unified diff context lines.
const CONTEXT: usize = 2;
/// Largest LCS table (old lines x new lines) after trimming common ends.
const MAX_LCS_CELLS: usize = 4_000_000;
/// Longest unmatched callee lists paired positionally.
const MAX_CG_PAIR: usize = 8;
/// Largest segment hashed for the `.rodata` comparison.
const MAX_SEG_HASH_BYTES: u64 = 64 * 1024 * 1024;
/// Longest printed line.
const MAX_LINE: usize = 240;

pub fn execute(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<ExitCode, CliError> {
    let mut positional: Vec<String> = Vec::new();
    let mut focus: Option<u64> = None;
    let mut prefer: Option<FnRenderKind> = None;
    while let Some(arg) = parser
        .next()
        .map_err(|e| crate::cmds::parse_err("diff", e, FLAGS_HINT))?
    {
        match arg {
            Short('h') | Long("help") => return print_verb_help(USAGE),
            Long("ws") => *ws_flag = Some(flag_value(parser)?),
            Long("fn") => focus = Some(parse_hex_va(&flag_value(parser)?)?),
            Long("c") => prefer = Some(FnRenderKind::C),
            Long("asm") => prefer = Some(FnRenderKind::Asm),
            Value(val) if positional.len() < 2 => {
                positional.push(val.into_string().map_err(|_| {
                    CliError::usage("E_INVALID_REQUEST: non-UTF-8 workspace prefix")
                })?);
            }
            _ => return Err(crate::cmds::unexpected_arg("diff", arg, FLAGS_HINT)),
        }
    }
    for p in &positional {
        check_hex_prefix(p)?;
    }
    let env = LyseEnv::from_process(ws_flag.clone());
    let with_ws = |p: &str| LyseEnv {
        ws_override: Some(p.to_string()),
        ..env.clone()
    };
    let (new_slice, new_dir) = match positional.get(1) {
        Some(p) => with_ws(p).resolve_workspace()?,
        None => env.resolve_workspace()?,
    };
    let (old_prefix, note) = match positional.first() {
        Some(p) => (p.clone(), None),
        None => {
            let name = sole_sibling(&env.ws_root(), &new_slice.to_string())?;
            let note = auto_selected_note(&name, &new_slice.to_string());
            (name, Some(note))
        }
    };
    let (old_slice, old_dir) = with_ws(&old_prefix).resolve_workspace()?;
    if old_slice == new_slice {
        return Err(same_workspace_error(&env, &new_slice));
    }
    let old = Side::open(old_slice, old_dir)?;
    let new = Side::open(new_slice, new_dir)?;
    let mut report = Comparison::build(&old, &new);
    report.note = note;
    let mut out = io::stdout().lock();
    match focus {
        Some(va) => report.write_focus(&env, &old, &new, va, prefer, &mut out)?,
        None => report.write_overview(&env, &old, &new, prefer, &mut out)?,
    }
    Ok(ExitCode::Success)
}

/// Note printed before the summary when `ws_old` was auto-selected: names both sides
/// (16-hex prefixes) and the command for the reverse direction.
fn auto_selected_note(old_full: &str, new_full: &str) -> String {
    let old16 = &old_full[..SIBLING_PREFIX_LEN];
    let new16 = &new_full[..SIBLING_PREFIX_LEN];
    format!(
        "# auto-selected sole sibling workspace {old16} as ws_old -> ws_new={new16}; reverse: lyse diff {new16} {old16}"
    )
}

/// Both sides resolved to one workspace: a usage error whose `# hint:` line names the
/// newest sibling to compare against, when there is one.
fn same_workspace_error(env: &LyseEnv, slice: &SliceSha256) -> CliError {
    let full = slice.to_string();
    let new16 = &full[..SIBLING_PREFIX_LEN];
    let (siblings, _) = crate::cmds::status::sibling_workspaces(&env.ws_root(), &full);
    let hint = match siblings.first() {
        Some(sib16) => format!("# hint: lyse diff {sib16} {new16}"),
        None => "# hint: open the other build first: lyse open <path> --wait; then lyse diff"
            .to_string(),
    };
    CliError::usage(format!(
        "E_INVALID_REQUEST: both sides name the same workspace {new16}; pass two different ones (lyse status lists sibling_ws)\n{hint}"
    ))
}

/// Rejects a workspace prefix with a non-hex byte (a file path, say) before resolution,
/// pointing at the forms `lyse diff` accepts. Length is checked by the resolver. The
/// argument itself is never echoed (it may be a target path, INV-RED-6).
fn check_hex_prefix(p: &str) -> Result<(), CliError> {
    if p.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(());
    }
    Err(CliError::usage(
        "E_INVALID_REQUEST: workspace prefix must contain only hex digits (pass a sibling prefix from `lyse status`, or run `lyse diff` with no args when one sibling exists)\n# hint: files are not diffed directly: lyse open <path> --wait prints workspace=<ws>; then lyse diff <ws_old> [ws_new]",
    ))
}

/// The 64-hex name of the only other workspace under `ws_root` that has a
/// `facts.db`, or a usage error naming the candidates (newest `facts.db` first) when
/// there are none or several (as 16-hex prefixes). Names are 64-hex slice digests only.
fn sole_sibling(ws_root: &Path, current: &str) -> Result<String, CliError> {
    let mut found: Vec<(std::time::SystemTime, String)> = Vec::new();
    for e in std::fs::read_dir(ws_root).into_iter().flatten().flatten() {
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
        if !e.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let Ok(meta) = std::fs::metadata(e.path().join("facts.db")) else {
            continue;
        };
        if !meta.is_file() || !e.path().join("MANIFEST").is_file() {
            continue;
        }
        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        found.push((mtime, name.to_string()));
    }
    found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    match found.len() {
        0 => Err(CliError::usage(
            "E_INVALID_REQUEST: missing <ws_old> and no sibling workspace exists; open the other binary with `lyse open <path> --wait` first",
        )),
        1 => Ok(found.remove(0).1),
        n => {
            let list: Vec<&str> = found
                .iter()
                .take(MAX_SIBLINGS_LISTED)
                .map(|(_, p)| &p[..SIBLING_PREFIX_LEN])
                .collect();
            let more = if n > MAX_SIBLINGS_LISTED {
                format!(", +{} more", n - MAX_SIBLINGS_LISTED)
            } else {
                String::new()
            };
            Err(CliError::usage(format!(
                "E_INVALID_REQUEST: multiple sibling workspaces exist ({}{more}); pass <ws_old>\n# hint: lyse diff {}",
                list.join(", "),
                list[0]
            )))
        }
    }
}

/// One workspace: snapshot plus every compared fact.
struct Side {
    snap: WorkspaceSnapshot,
    facts: DiffFacts,
    by_va: HashMap<u64, usize>,
    /// Callee VAs per caller, in call-site order, deduplicated.
    callees: HashMap<u64, Vec<u64>>,
    /// Import VA (slot or stub) to its `(key, label)`.
    imports: HashMap<u64, (String, String)>,
    /// Sorted, disjoint `[lo, hi)` VA ranges of the mapped segments.
    segs: Vec<(u64, u64)>,
}

impl Side {
    fn open(slice: SliceSha256, dir: PathBuf) -> Result<Self, CliError> {
        let snap = WorkspaceSnapshot::open_dir(slice, dir)?;
        let facts = snap.load_diff_facts()?;
        let by_va = facts
            .fns
            .iter()
            .enumerate()
            .map(|(i, f)| (f.va, i))
            .collect();
        let mut callees: HashMap<u64, Vec<u64>> = HashMap::new();
        for &(caller, callee) in &facts.calls {
            let list = callees.entry(caller).or_default();
            if !list.contains(&callee) {
                list.push(callee);
            }
        }
        let mut imports = HashMap::new();
        for imp in &facts.imports {
            let (Some(key), Some(label)) = (imp.key(), imp.label()) else {
                continue;
            };
            for va in [Some(imp.slot_va), imp.stub_va]
                .into_iter()
                .flatten()
                .filter(|&va| va != 0)
            {
                imports.insert(va, (key.clone(), label.to_string()));
            }
        }
        let segs = mapped_ranges(&snap);
        Ok(Self {
            snap,
            facts,
            by_va,
            callees,
            imports,
            segs,
        })
    }

    fn func(&self, va: u64) -> Option<&DiffFn> {
        self.by_va.get(&va).map(|&i| &self.facts.fns[i])
    }

    fn id(&self) -> String {
        self.snap.slice_sha256.to_string()[..16].to_string()
    }

    /// Unmatched application-or-library function callees of `va`, in call order.
    fn fn_callees(&self, va: u64) -> impl Iterator<Item = u64> + '_ {
        self.callees
            .get(&va)
            .into_iter()
            .flatten()
            .copied()
            .filter(|c| self.by_va.contains_key(c) && !self.imports.contains_key(c))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum How {
    Sym,
    Hash,
    CallGraph,
    Va,
    Fingerprint,
}

impl How {
    fn as_str(self) -> &'static str {
        match self {
            Self::Sym => "sym",
            Self::Hash => "hash",
            Self::CallGraph => "cg",
            Self::Va => "va",
            Self::Fingerprint => "fp",
        }
    }
}

/// Matching between the two sides.
#[derive(Default)]
struct Matching {
    old_to_new: HashMap<u64, u64>,
    new_to_old: HashMap<u64, u64>,
    how: HashMap<u64, How>,
}

impl Matching {
    fn pair(&mut self, o: u64, n: u64, how: How) -> bool {
        if self.old_to_new.contains_key(&o) || self.new_to_old.contains_key(&n) {
            return false;
        }
        self.old_to_new.insert(o, n);
        self.new_to_old.insert(n, o);
        self.how.insert(n, how);
        true
    }

    fn build(old: &Side, new: &Side) -> Self {
        let mut m = Self::default();
        // 1 + 2: identities unique on both sides.
        let unique = |side: &Side, key: &dyn Fn(&DiffFn) -> Option<String>| {
            let mut seen: HashMap<String, Option<u64>> = HashMap::new();
            for f in &side.facts.fns {
                if let Some(k) = key(f) {
                    seen.entry(k)
                        .and_modify(|v| *v = None)
                        .or_insert(Some(f.va));
                }
            }
            seen.into_iter()
                .filter_map(|(k, v)| v.map(|v| (k, v)))
                .collect::<HashMap<_, _>>()
        };
        let sym_key = |f: &DiffFn| f.sym_key().map(str::to_string);
        let (os, ns) = (unique(old, &sym_key), unique(new, &sym_key));
        let mut keys: Vec<&String> = os.keys().collect();
        keys.sort();
        for k in keys {
            if let Some(&n) = ns.get(k) {
                m.pair(os[k], n, How::Sym);
            }
        }
        let hash_key = |f: &DiffFn| f.hash.clone();
        let (oh, nh) = (unique(old, &hash_key), unique(new, &hash_key));
        let mut keys: Vec<&String> = oh.keys().collect();
        keys.sort();
        for k in keys {
            if let Some(&n) = nh.get(k) {
                m.pair(oh[k], n, How::Hash);
            }
        }
        // 3: call-graph propagation from matched pairs.
        let mut work: Vec<(u64, u64)> = m.old_to_new.iter().map(|(&o, &n)| (o, n)).collect();
        work.sort_unstable();
        while let Some((o, n)) = work.pop() {
            let uo: Vec<u64> = old
                .fn_callees(o)
                .filter(|c| !m.old_to_new.contains_key(c))
                .collect();
            let un: Vec<u64> = new
                .fn_callees(n)
                .filter(|c| !m.new_to_old.contains_key(c))
                .collect();
            if uo.is_empty() || uo.len() != un.len() || uo.len() > MAX_CG_PAIR {
                continue;
            }
            for (a, b) in uo.into_iter().zip(un) {
                if m.pair(a, b, How::CallGraph) {
                    work.push((a, b));
                }
            }
        }
        // 4: the same entry VA.
        for f in &old.facts.fns {
            if !m.old_to_new.contains_key(&f.va) && new.by_va.contains_key(&f.va) {
                m.pair(f.va, f.va, How::Va);
            }
        }
        // 5: cross-build fallback by normalized opcode + constant + import fingerprint
        // for relocated/modified functions without matching symbol or VA.
        match_by_fingerprint(&mut m, old, new);
        m
    }
}

/// Cap per-side unmatched functions considered for O(n*m) fingerprint fallback.
const MAX_FP_UNMATCHED: usize = 256;
/// Minimum normalized similarity (0..=1000) to pair relocated functions.
const MIN_FP_SIMILARITY_MILLI: u32 = 550;

#[derive(Default)]
struct FnFingerprint {
    va: u64,
    lib: bool,
    opcodes: HashMap<String, u32>,
    opcode_total: u32,
    consts: BTreeSet<u64>,
    imports: BTreeSet<String>,
}

impl FnFingerprint {
    fn build(side: &Side, f: &DiffFn) -> Option<Self> {
        let mut fp = Self {
            va: f.va,
            lib: f.lib,
            ..Self::default()
        };
        for &c in side.callees.get(&f.va).into_iter().flatten() {
            if let Some((key, _)) = side.imports.get(&c) {
                fp.imports.insert(key.clone());
            }
        }
        if let Some((_, asm)) = read_fresh_fn_file(&side.snap.ws_dir, f.va, FnRenderKind::Asm, 0) {
            for line in asm.lines().skip(1) {
                let body = strip_asm_prefix(line.trim());
                if body.is_empty()
                    || body.starts_with("//")
                    || body.starts_with(';')
                    || body.ends_with(':')
                {
                    continue;
                }
                if let Some(mnem) = body.split_whitespace().next() {
                    let m = mnem.to_ascii_lowercase();
                    if m.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.') {
                        *fp.opcodes.entry(m).or_default() += 1;
                        fp.opcode_total += 1;
                    }
                }
                for Imm { mag: c, .. } in extract_non_addr_consts(body, FnRenderKind::Asm) {
                    if c >= 16 && !is_mapped_addr(c, &side.segs) {
                        fp.consts.insert(c);
                    }
                }
            }
        } else if let Some((_, c_text)) =
            read_fresh_fn_file(&side.snap.ws_dir, f.va, FnRenderKind::C, 0)
        {
            for line in c_text.lines().skip(1) {
                let t = line.trim();
                if t.is_empty() || t.starts_with("//") {
                    continue;
                }
                for tok in extract_c_structural_tokens(t) {
                    *fp.opcodes.entry(tok.to_string()).or_default() += 1;
                    fp.opcode_total += 1;
                }
                for Imm { mag: c, .. } in extract_non_addr_consts(t, FnRenderKind::C) {
                    if c >= 16 && !is_mapped_addr(c, &side.segs) {
                        fp.consts.insert(c);
                    }
                }
            }
        }
        let features = fp.opcode_total as usize + fp.consts.len() + fp.imports.len();
        (features >= 3 && fp.opcode_total >= 2).then_some(fp)
    }

    fn similarity_milli(&self, other: &Self) -> u32 {
        if self.lib != other.lib {
            return 0;
        }
        let mut weighted_num = 0.0f64;
        let mut weight_sum = 0.0f64;
        if self.opcode_total > 0 && other.opcode_total > 0 {
            let mut inter = 0u32;
            for (k, &v1) in &self.opcodes {
                if let Some(&v2) = other.opcodes.get(k) {
                    inter += v1.min(v2);
                }
            }
            let dice = (2.0 * f64::from(inter)) / f64::from(self.opcode_total + other.opcode_total);
            weighted_num += 0.60 * dice;
            weight_sum += 0.60;
        }
        if !self.consts.is_empty() || !other.consts.is_empty() {
            let inter = self.consts.intersection(&other.consts).count();
            let union = self.consts.union(&other.consts).count().max(1);
            weighted_num += 0.25 * (inter as f64 / union as f64);
            weight_sum += 0.25;
        }
        if !self.imports.is_empty() || !other.imports.is_empty() {
            let inter = self.imports.intersection(&other.imports).count();
            let union = self.imports.union(&other.imports).count().max(1);
            weighted_num += 0.15 * (inter as f64 / union as f64);
            weight_sum += 0.15;
        }
        if weight_sum == 0.0 {
            0
        } else {
            ((weighted_num / weight_sum) * 1000.0).round() as u32
        }
    }
}

fn match_by_fingerprint(m: &mut Matching, old: &Side, new: &Side) {
    let old_fps: Vec<FnFingerprint> = old
        .facts
        .fns
        .iter()
        .filter(|f| !m.old_to_new.contains_key(&f.va))
        .take(MAX_FP_UNMATCHED)
        .filter_map(|f| FnFingerprint::build(old, f))
        .collect();
    let new_fps: Vec<FnFingerprint> = new
        .facts
        .fns
        .iter()
        .filter(|f| !m.new_to_old.contains_key(&f.va))
        .take(MAX_FP_UNMATCHED)
        .filter_map(|f| FnFingerprint::build(new, f))
        .collect();
    if old_fps.is_empty() || new_fps.is_empty() {
        return;
    }
    let mut pairs: Vec<(u32, u64, u64)> = Vec::new();
    for a in &old_fps {
        for b in &new_fps {
            let sim = a.similarity_milli(b);
            if sim >= MIN_FP_SIMILARITY_MILLI {
                pairs.push((sim, a.va, b.va));
            }
        }
    }
    pairs.sort_by_key(|&(sim, ova, nva)| (std::cmp::Reverse(sim), ova, nva));
    for (_, ova, nva) in pairs {
        m.pair(ova, nva, How::Fingerprint);
    }
}

fn extract_c_structural_tokens(line: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    for tok in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        let kw = match tok {
            "if" => "if",
            "else" => "else",
            "for" => "for",
            "while" => "while",
            "switch" => "switch",
            "case" => "case",
            "return" => "return",
            "break" => "break",
            "continue" => "continue",
            "goto" => "goto",
            _ => continue,
        };
        out.push(kw);
    }
    for (op, label) in [
        ("<<", "shl"),
        (">>", "shr"),
        ("^", "xor"),
        ("<=", "le"),
        (">=", "ge"),
        ("==", "eq"),
        ("!=", "ne"),
        ("+=", "addeq"),
        ("-=", "subeq"),
    ] {
        if line.contains(op) {
            out.push(label);
        }
    }
    out
}

/// How one matched pair changed.
#[derive(Debug, Clone, Default)]
struct Delta {
    old_va: u64,
    new_va: u64,
    hash_changed: bool,
    callees_added: Vec<String>,
    callees_removed: Vec<String>,
    strs_added: usize,
    strs_removed: usize,
    score: u64,
}

impl Delta {
    fn modified(&self) -> bool {
        self.hash_changed
            || !self.callees_added.is_empty()
            || !self.callees_removed.is_empty()
            || self.strs_added + self.strs_removed > 0
    }
}

struct Comparison {
    matching: Matching,
    /// Modified pairs, highest score first.
    modified: Vec<Delta>,
    /// Unchanged new-side functions calling a modified function, with those callees.
    calls_modified: Vec<(u64, Vec<u64>)>,
    added: Vec<u64>,
    removed: Vec<u64>,
    strs_added: Vec<String>,
    strs_removed: Vec<String>,
    /// Header line printed before the summary (the auto-selected `ws_old`).
    note: Option<String>,
}

/// Callee identity set of `va` on one side: imports by name, functions by their
/// new-side VA when matched, else a side-local tag.
fn callee_keys(side: &Side, va: u64, map: &dyn Fn(u64) -> Option<u64>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for &c in side.callees.get(&va).into_iter().flatten() {
        if let Some((key, label)) = side.imports.get(&c) {
            out.insert(key.clone(), label.clone());
        } else if side.by_va.contains_key(&c) {
            match map(c) {
                Some(n) => out.insert(format!("fn:{n:x}"), format!("0x{n:x}")),
                None => out.insert(format!("only:{c:x}"), format!("0x{c:x}")),
            };
        }
    }
    out
}

impl Comparison {
    fn build(old: &Side, new: &Side) -> Self {
        let matching = Matching::build(old, new);
        let mut pairs: Vec<(u64, u64)> =
            matching.old_to_new.iter().map(|(&o, &n)| (o, n)).collect();
        pairs.sort_by_key(|p| p.1);
        let empty: Vec<String> = Vec::new();
        let mut deltas: Vec<Delta> = Vec::new();
        for (o, n) in pairs {
            let (Some(fo), Some(fnew)) = (old.func(o), new.func(n)) else {
                continue;
            };
            let ko = callee_keys(old, o, &|c| matching.old_to_new.get(&c).copied());
            let kn = callee_keys(new, n, &|c| {
                Some(c).filter(|c| matching.new_to_old.contains_key(c))
            });
            let mut added: Vec<String> = kn
                .iter()
                .filter(|(k, _)| !ko.contains_key(*k))
                .map(|(_, l)| l.clone())
                .collect();
            let mut removed: Vec<String> = ko
                .iter()
                .filter(|(k, _)| !kn.contains_key(*k))
                .map(|(_, l)| l.clone())
                .collect();
            added.sort();
            removed.sort();
            let so: HashSet<&String> = old.facts.fn_strs.get(&o).unwrap_or(&empty).iter().collect();
            let sn: HashSet<&String> = new.facts.fn_strs.get(&n).unwrap_or(&empty).iter().collect();
            let hash_changed = match (&fo.hash, &fnew.hash) {
                (Some(a), Some(b)) => a != b,
                _ => fo.size != fnew.size,
            };
            let mut d = Delta {
                old_va: o,
                new_va: n,
                hash_changed,
                strs_added: sn.difference(&so).count(),
                strs_removed: so.difference(&sn).count(),
                callees_added: added,
                callees_removed: removed,
                score: 0,
            };
            d.score = u64::from(!fnew.lib) * 1000
                + u64::from(d.hash_changed) * 16
                + (fnew.size.abs_diff(fo.size) / 16).min(64)
                + 4 * (d.callees_added.len() + d.callees_removed.len()) as u64
                + 2 * (d.strs_added + d.strs_removed) as u64;
            deltas.push(d);
        }
        let mut modified: Vec<Delta> = deltas.iter().filter(|d| d.modified()).cloned().collect();
        modified.sort_by_key(|d| (std::cmp::Reverse(d.score), d.new_va));
        let modified_new: HashSet<u64> = modified.iter().map(|d| d.new_va).collect();
        let mut calls_modified: Vec<(u64, Vec<u64>)> = deltas
            .iter()
            .filter(|d| !d.modified())
            .filter_map(|d| {
                let hit: Vec<u64> = new
                    .fn_callees(d.new_va)
                    .filter(|c| modified_new.contains(c))
                    .collect();
                (!hit.is_empty()).then_some((d.new_va, hit))
            })
            .collect();
        calls_modified.sort_by_key(|(va, _)| *va);

        let added: Vec<u64> = new
            .facts
            .fns
            .iter()
            .filter(|f| !matching.new_to_old.contains_key(&f.va))
            .map(|f| f.va)
            .collect();
        let removed: Vec<u64> = old
            .facts
            .fns
            .iter()
            .filter(|f| !matching.old_to_new.contains_key(&f.va))
            .map(|f| f.va)
            .collect();

        let ostr: HashSet<&str> = old.facts.strs.iter().map(|(k, _)| k.as_str()).collect();
        let nstr: HashSet<&str> = new.facts.strs.iter().map(|(k, _)| k.as_str()).collect();
        let strs_added = new
            .facts
            .strs
            .iter()
            .filter(|(k, _)| !ostr.contains(k.as_str()))
            .map(|(_, h)| h.clone())
            .collect();
        let strs_removed = old
            .facts
            .strs
            .iter()
            .filter(|(k, _)| !nstr.contains(k.as_str()))
            .map(|(_, h)| h.clone())
            .collect();
        Self {
            matching,
            modified,
            calls_modified,
            added,
            removed,
            strs_added,
            strs_removed,
            note: None,
        }
    }

    fn summary(&self, old: &Side, new: &Side) -> String {
        let mut by_how: HashMap<How, usize> = HashMap::new();
        for h in self.matching.how.values() {
            *by_how.entry(*h).or_default() += 1;
        }
        let hows: Vec<String> = [
            How::Sym,
            How::Hash,
            How::CallGraph,
            How::Va,
            How::Fingerprint,
        ]
        .iter()
        .map(|h| format!("{}={}", h.as_str(), by_how.get(h).copied().unwrap_or(0)))
        .collect();
        format!(
            "# diff old={} new={}: fns old={} new={}; matched={} ({}); modified={} (+{} unchanged calling modified); added={} removed={}; strings +{} -{}",
            old.id(),
            new.id(),
            old.facts.fns.len(),
            new.facts.fns.len(),
            self.matching.old_to_new.len(),
            hows.join(" "),
            self.modified.len(),
            self.calls_modified.len(),
            self.added.len(),
            self.removed.len(),
            self.strs_added.len(),
            self.strs_removed.len(),
        )
    }

    fn delta_line(&self, d: &Delta, old: &Side, new: &Side) -> String {
        let (fo, fnew) = (old.func(d.old_va), new.func(d.new_va));
        let size = |f: Option<&DiffFn>| f.map_or(0, |f| f.size);
        let short = |f: Option<&DiffFn>| {
            f.and_then(|f| f.hash.as_deref())
                .map(|h| {
                    h.rsplit(':')
                        .next()
                        .unwrap_or(h)
                        .chars()
                        .take(12)
                        .collect::<String>()
                })
                .unwrap_or_else(|| "-".to_string())
        };
        let mut line = format!(
            "~ 0x{:x}<-0x{:x} {} sz={}->{}",
            d.new_va,
            d.old_va,
            if fnew.is_some_and(|f| f.lib) {
                "lib"
            } else {
                "app"
            },
            size(fo),
            size(fnew)
        );
        if d.hash_changed {
            line.push_str(&format!(" hash={}->{}", short(fo), short(fnew)));
        }
        if let Some(t) = fnew.and_then(DiffFn::token) {
            line.push_str(&format!(" name={t}"));
        }
        if !d.callees_added.is_empty() {
            line.push_str(&format!(" +calls={}", d.callees_added.join(",")));
        }
        if !d.callees_removed.is_empty() {
            line.push_str(&format!(" -calls={}", d.callees_removed.join(",")));
        }
        if d.strs_added + d.strs_removed > 0 {
            line.push_str(&format!(" strs=+{}-{}", d.strs_added, d.strs_removed));
        }
        if let Some(h) = self.matching.how.get(&d.new_va) {
            line.push_str(&format!(" [{}]", h.as_str()));
        }
        clip_line(line)
    }

    fn fn_line(prefix: char, f: &DiffFn) -> String {
        let mut line = format!(
            "{prefix} 0x{:x} {} sz={}",
            f.va,
            if f.lib { "lib" } else { "app" },
            f.size
        );
        if let Some(b) = f.blocks {
            line.push_str(&format!(" blk={b}"));
        }
        let tags = lyse_proto::format_fn_flags(f.flags);
        if f.flags != 0 && tags != "-" {
            line.push_str(&format!(" tags={tags}"));
        }
        if let Some(t) = f.token() {
            line.push_str(&format!(" name={t}"));
        }
        if let Some(s) = f.sym.as_deref() {
            line.push_str(&format!(" sym={s}"));
        }
        line
    }

    fn write_overview<W: Write>(
        &self,
        env: &LyseEnv,
        old: &Side,
        new: &Side,
        prefer: Option<FnRenderKind>,
        out: &mut W,
    ) -> Result<(), CliError> {
        let mut w = Bounded::new();
        if let Some(n) = &self.note {
            w.line(n.clone());
        }
        w.line(self.summary(old, new));

        // Application functions first; library churn is rarely the point.
        let app_first = |vas: &[u64], side: &Side| -> Vec<u64> {
            let mut v = vas.to_vec();
            v.sort_by_key(|va| (side.func(*va).is_some_and(|f| f.lib), *va));
            v
        };
        if !self.modified.is_empty() {
            w.line(format!("## modified ({}): new<-old", self.modified.len()));
            for d in self.modified.iter().take(MAX_MODIFIED) {
                w.line(self.delta_line(d, old, new));
            }
            w.more(self.modified.len(), MAX_MODIFIED);
        }
        if !self.calls_modified.is_empty() {
            let items: Vec<String> = self
                .calls_modified
                .iter()
                .take(24)
                .map(|(va, hit)| {
                    let h: Vec<String> = hit.iter().map(|c| format!("0x{c:x}")).collect();
                    format!("0x{va:x}({})", h.join(","))
                })
                .collect();
            w.line(clip_line(format!(
                "## unchanged but calling modified ({}): {}",
                self.calls_modified.len(),
                items.join(" ")
            )));
        }
        if !self.added.is_empty() {
            w.line(format!("## added ({})", self.added.len()));
            for va in app_first(&self.added, new).iter().take(MAX_ADDED) {
                if let Some(f) = new.func(*va) {
                    w.line(Self::fn_line('+', f));
                }
            }
            w.more(self.added.len(), MAX_ADDED);
        }
        if !self.removed.is_empty() {
            w.line(format!("## removed ({})", self.removed.len()));
            for va in app_first(&self.removed, old).iter().take(MAX_REMOVED) {
                if let Some(f) = old.func(*va) {
                    w.line(Self::fn_line('-', f));
                }
            }
            w.more(self.removed.len(), MAX_REMOVED);
        }
        if !self.strs_added.is_empty() || !self.strs_removed.is_empty() {
            w.line(format!(
                "## strings +{} -{} (read: lyse view <str@...>; old side: lyse --ws {} view <str@...>)",
                self.strs_added.len(),
                self.strs_removed.len(),
                old.id()
            ));
            for (sign, list) in [('+', &self.strs_added), ('-', &self.strs_removed)] {
                if !list.is_empty() {
                    let shown: Vec<&str> =
                        list.iter().take(MAX_STRINGS).map(String::as_str).collect();
                    let more = list.len().saturating_sub(MAX_STRINGS);
                    let tail = if more > 0 {
                        format!(" +{more} more")
                    } else {
                        String::new()
                    };
                    w.line(format!("{sign}str {}{tail}", shown.join(" ")));
                }
            }
        }
        let tables = self.table_lines(env, old, new);
        if !tables.is_empty() {
            w.line("## rodata".to_string());
            for l in tables {
                w.line(l);
            }
        }

        // Unified diffs of the top changed functions with cached renders on both sides.
        let mut shown = 0usize;
        let mut missing: Vec<String> = Vec::new();
        for d in &self.modified {
            if shown >= MAX_CODE_DIFFS || w.left().lines < 8 {
                break;
            }
            if !d.hash_changed {
                continue;
            }
            match render_pair(old, new, d.old_va, d.new_va, prefer) {
                Some((kind, a, b)) => {
                    let room = w.left().share(MAX_CODE_DIFFS - shown);
                    let segs = [old.segs.as_slice(), new.segs.as_slice()];
                    let max = room.lines.saturating_sub(1);
                    let lines = diff_lines(d, kind, &a, &b, max, &old.id(), segs);
                    for l in lines {
                        w.line(l);
                    }
                    shown += 1;
                }
                None => missing.push(format!("0x{:x}", d.new_va)),
            }
        }
        if !missing.is_empty() {
            let first = &missing[0];
            w.line(clip_line(format!(
                "# no cached renders on both sides for {}; render then rerun: lyse view {first} --c && lyse --ws {} view 0x{:x} --c",
                missing.join(" "),
                old.id(),
                self.modified
                    .iter()
                    .find(|d| format!("0x{:x}", d.new_va) == *first)
                    .map_or(0, |d| d.old_va)
            )));
        }
        if let Some(d) = self.modified.first() {
            w.line(format!(
                "next: lyse diff {} --fn 0x{:x} | lyse view 0x{:x} --c",
                old.id(),
                d.new_va,
                d.new_va
            ));
        }
        w.line(new.snap.manifest.format_footer());
        w.flush(out)
    }

    /// Changed read-only tables: segment digests, then the data references of the top
    /// modified functions.
    fn table_lines(&self, env: &LyseEnv, old: &Side, new: &Side) -> Vec<String> {
        let mut out = Vec::new();
        let ro = |s: &Side| -> Vec<SegInfo> {
            s.facts
                .segs
                .iter()
                .filter(|g| g.is_rodata())
                .cloned()
                .collect()
        };
        let (so, sn) = (ro(old), ro(new));
        for (i, (a, b)) in so.iter().zip(sn.iter()).enumerate() {
            let (ha, hb) = (seg_digest(env, &old.snap, a), seg_digest(env, &new.snap, b));
            if ha != hb || a.file_size != b.file_size {
                out.push(format!(
                    "seg {}#{i} 0x{:x}({}B {})->0x{:x}({}B {}) changed",
                    a.kind,
                    a.va,
                    a.file_size,
                    ha.as_deref().unwrap_or("-"),
                    b.va,
                    b.file_size,
                    hb.as_deref().unwrap_or("-")
                ));
            }
        }
        if so.len() != sn.len() {
            out.push(format!("seg rodata count {}->{}", so.len(), sn.len()));
        }
        for d in self.modified.iter().take(MAX_TABLE_FNS) {
            let (ta, tb) = (fn_tables(env, old, d.old_va), fn_tables(env, new, d.new_va));
            let key = |t: &rodata::TableDigest| t.sha12.clone();
            let ka: HashSet<Option<String>> = ta.iter().map(key).collect();
            let kb: HashSet<Option<String>> = tb.iter().map(key).collect();
            if ka == kb {
                continue;
            }
            let minus: Vec<String> = ta
                .iter()
                .filter(|t| !kb.contains(&t.sha12))
                .map(rodata::TableDigest::label)
                .collect();
            let plus: Vec<String> = tb
                .iter()
                .filter(|t| !ka.contains(&t.sha12))
                .map(rodata::TableDigest::label)
                .collect();
            out.push(clip_line(format!(
                "tables 0x{:x}<-0x{:x}: -{} +{}",
                d.new_va,
                d.old_va,
                if minus.is_empty() {
                    "none".to_string()
                } else {
                    minus.join(" ")
                },
                if plus.is_empty() {
                    "none".to_string()
                } else {
                    plus.join(" ")
                }
            )));
        }
        out
    }

    fn write_focus<W: Write>(
        &self,
        env: &LyseEnv,
        old: &Side,
        new: &Side,
        va: u64,
        prefer: Option<FnRenderKind>,
        out: &mut W,
    ) -> Result<(), CliError> {
        let mut w = Bounded::new();
        if let Some(n) = &self.note {
            w.line(n.clone());
        }
        w.line(self.summary(old, new));
        let pair = if new.by_va.contains_key(&va) {
            (self.matching.new_to_old.get(&va).copied(), Some(va))
        } else if old.by_va.contains_key(&va) {
            (Some(va), self.matching.old_to_new.get(&va).copied())
        } else {
            return Err(CliError::not_found(format!(
                "E_NOT_FOUND: function 0x{va:x} is in neither workspace"
            )));
        };
        match pair {
            (Some(o), Some(n)) => {
                let d = self
                    .modified
                    .iter()
                    .find(|d| d.new_va == n)
                    .cloned()
                    .unwrap_or(Delta {
                        old_va: o,
                        new_va: n,
                        ..Delta::default()
                    });
                w.line(self.delta_line(&d, old, new));
                if !d.modified() {
                    w.line("# unchanged (same content hash, callees, and strings)".to_string());
                }
                let (ta, tb) = (fn_tables(env, old, o), fn_tables(env, new, n));
                if ta != tb && (!ta.is_empty() || !tb.is_empty()) {
                    let l = |v: &[rodata::TableDigest]| {
                        v.iter()
                            .map(rodata::TableDigest::label)
                            .collect::<Vec<_>>()
                            .join(" ")
                    };
                    w.line(clip_line(format!("tables old: {}", l(&ta))));
                    w.line(clip_line(format!("tables new: {}", l(&tb))));
                }
                match render_pair(old, new, o, n, prefer) {
                    Some((kind, a, b)) => {
                        let room = w.left().lines.saturating_sub(2);
                        for l in diff_lines(&d, kind, &a, &b, room, &old.id(), [&old.segs, &new.segs]) {
                            w.line(l);
                        }
                    }
                    None => w.line(format!(
                        "# no cached renders on both sides; render then rerun: lyse view 0x{n:x} --c && lyse --ws {} view 0x{o:x} --c",
                        old.id()
                    )),
                }
            }
            (None, Some(n)) => {
                if let Some(f) = new.func(n) {
                    w.line(Self::fn_line('+', f));
                }
                w.line(format!("# added in new; view: lyse view 0x{n:x} --c"));
            }
            (Some(o), None) => {
                if let Some(f) = old.func(o) {
                    w.line(Self::fn_line('-', f));
                }
                w.line(format!(
                    "# removed in new; view: lyse --ws {} view 0x{o:x} --c",
                    old.id()
                ));
            }
            (None, None) => {}
        }
        w.line(new.snap.manifest.format_footer());
        w.flush(out)
    }
}

/// Read-only table digests of one function.
fn fn_tables(env: &LyseEnv, side: &Side, va: u64) -> Vec<rodata::TableDigest> {
    let Ok(Some(mut ctx)) = side.snap.load_fn_context(va) else {
        return Vec::new();
    };
    filter_nul_terminated_data_refs(env, &side.snap, &mut ctx.data_refs);
    rodata::table_digests(env, &side.snap, &ctx.data_refs)
}

/// SHA-256 prefix of a segment's file-backed bytes.
fn seg_digest(env: &LyseEnv, snap: &WorkspaceSnapshot, seg: &SegInfo) -> Option<String> {
    if seg.file_size == 0 || seg.file_size > MAX_SEG_HASH_BYTES {
        return None;
    }
    let f = File::open(env.sample_path(&snap.slice_sha256)).ok()?;
    let mut buf = vec![0u8; seg.file_size as usize];
    read_exact_at(&f, &mut buf, seg.file_off).ok()?;
    Some(hex_encode(&sha256(&buf)[..6]))
}

/// Cached renders of a pair: the preferred kind when both sides have it, else C, else asm.
fn render_pair(
    old: &Side,
    new: &Side,
    o: u64,
    n: u64,
    prefer: Option<FnRenderKind>,
) -> Option<(FnRenderKind, String, String)> {
    let order: &[FnRenderKind] = match prefer {
        Some(FnRenderKind::Asm) => &[FnRenderKind::Asm],
        Some(FnRenderKind::C) => &[FnRenderKind::C],
        None => &[FnRenderKind::C, FnRenderKind::Asm],
    };
    let read = |dir: &Path, va: u64, kind| read_fresh_fn_file(dir, va, kind, 0).map(|(_, c)| c);
    order.iter().find_map(|&kind| {
        Some((
            kind,
            read(&old.snap.ws_dir, o, kind)?,
            read(&new.snap.ws_dir, n, kind)?,
        ))
    })
}

/// Sorted, disjoint `[lo, hi)` VA ranges of the mapped segments of `snap`. A segment
/// spans the larger of its memory size (`seg.size`, so `.bss` counts) and file size;
/// segments with a known permission label granting nothing (`---`, an unmapped guard
/// such as Mach-O `__PAGEZERO`) are skipped. Empty when the facts carry no segments.
fn mapped_ranges(snap: &WorkspaceSnapshot) -> Vec<(u64, u64)> {
    let schema = FactsSchema::load(&snap.facts);
    let seg = &schema.seg_cols;
    if !has(seg, "va") {
        return Vec::new();
    }
    let sql = format!(
        "SELECT s.va, {size}, {file_size}, {perm} FROM seg s",
        size = pick(seg, "s", &["size"], "0"),
        file_size = pick(seg, "s", &["file_size"], "0"),
        perm = pick(seg, "s", &["perm", "perms"], "NULL"),
    );
    let Ok(mut stmt) = snap.facts.prepare(&sql) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |r| {
        let va = r.get::<_, Option<i64>>(0).ok().flatten().unwrap_or(0) as u64;
        let sz = crate::db::sql_u64(r.get::<_, Option<i64>>(1).ok().flatten());
        let fsz = crate::db::sql_u64(r.get::<_, Option<i64>>(2).ok().flatten());
        let perm = r.get::<_, Option<String>>(3).ok().flatten();
        Ok((va, sz.max(fsz), perm))
    }) else {
        return Vec::new();
    };
    let mut ranges: Vec<(u64, u64)> = rows
        .filter_map(Result::ok)
        .filter(|(_, _, perm)| {
            perm.as_deref()
                .is_none_or(|p| p.is_empty() || p.contains(['r', 'w', 'x']))
        })
        .map(|(va, size, _)| (va, va.saturating_add(size)))
        .filter(|&(lo, hi)| lo < hi)
        .collect();
    merge_ranges(&mut ranges);
    ranges
}

/// Sort `ranges` and merge overlapping or touching ones, for [`is_mapped`].
fn merge_ranges(ranges: &mut Vec<(u64, u64)>) {
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for &(lo, hi) in ranges.iter() {
        match merged.last_mut() {
            Some(last) if lo <= last.1 => last.1 = last.1.max(hi),
            _ => merged.push((lo, hi)),
        }
    }
    *ranges = merged;
}

/// Minimum value treated as a mapped address when filtering small immediates on PIE
/// ELF targets (`PT_LOAD[0]` starts at `va = 0`), matching the 4-hex-digit threshold.
const MIN_MAPPED_ADDR: u64 = 0x1000;

/// Whether `v` lies in one of the sorted, disjoint `[lo, hi)` ranges of `segs`.
fn is_mapped(v: u64, segs: &[(u64, u64)]) -> bool {
    let i = segs.partition_point(|&(lo, _)| lo <= v);
    i > 0 && v < segs[i - 1].1
}

/// Whether `v` should be excluded as a mapped address (ignoring small immediates `< 0x1000`
/// even when a PIE ELF maps its first `PT_LOAD` segment at `va = 0`).
fn is_mapped_addr(v: u64, segs: &[(u64, u64)]) -> bool {
    v >= MIN_MAPPED_ADDR && is_mapped(v, segs)
}

/// Labels whose hex suffix is always an address (`sub_401a00`, `DAT_00404040`, `dat_402000`).
const ADDR_LABELS: &[&str] = &["sub", "DAT", "dat", "loc", "lbl", "FUN", "LAB", "PTR"];
/// Handle prefixes whose hex digits are always a VA or a file offset.
const ADDR_HANDLES: &[&str] = &["sym@0x", "str@0x", "sym@fo:0x", "str@fo:0x"];

/// End of the hex digit run of `b` starting at `start`.
fn hex_end(b: &[u8], start: usize) -> usize {
    start
        + b[start.min(b.len())..]
            .iter()
            .take_while(|c| c.is_ascii_hexdigit())
            .count()
}

/// Address-insensitive form of a render line for comparison, so a relocated but identical
/// function diffs clean while changed immediates stay visible. Masked to `#`:
/// - a leading asm instruction address (`  0x401300:` becomes `  0x#:`);
/// - the hex of address labels (`sub_401a00`, `DAT_00404040`, `thunk_FUN_00401000`) and of
///   `sym@0x`/`str@0x`/`sym@fo:0x`/`str@fo:0x` handles (their `#hash12` is kept);
/// - rip-relative displacements (`[rip + 0x2e8f]`);
/// - any other `0x` run of 4+ hex digits, or 4+ hex digits after `_`, whose value lies
///   inside a mapped segment of `segs`. Everything else (`0xe7037ed1a0b428db`,
///   `0x1b873593ULL`, `local_1018`) is kept verbatim. With no `segs` every such run is
///   masked, the address-blind fallback.
fn normalize_with_segs(line: &str, segs: &[(u64, u64)]) -> String {
    let b = line.as_bytes();
    let mapped = |hex: &str| {
        segs.is_empty() || u64::from_str_radix(hex, 16).is_ok_and(|v| is_mapped_addr(v, segs))
    };
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let lead = b.iter().take_while(|&&c| c == b' ').count();
    if b.get(lead) == Some(&b'0') && matches!(b.get(lead + 1), Some(b'x' | b'X')) {
        let j = hex_end(b, lead + 2);
        if j > lead + 2 && b.get(j) == Some(&b':') {
            out.push_str(&line[..lead + 2]);
            out.push_str("#:");
            i = j + 1;
        }
    }
    while i < b.len() {
        let c = b[i];
        let prev_alnum = i > 0 && b[i - 1].is_ascii_alphanumeric();
        let prev_ident = prev_alnum || (i > 0 && b[i - 1] == b'_');
        if c == b's'
            && !prev_ident
            && let Some(h) = ADDR_HANDLES
                .iter()
                .find(|h| b[i..].starts_with(h.as_bytes()))
        {
            let s = i + h.len();
            let j = hex_end(b, s);
            if j > s {
                out.push_str(&line[i..s]);
                out.push('#');
                i = j;
                continue;
            }
        }
        if c == b'_' {
            let s = i + 1;
            let j = hex_end(b, s);
            if j - s >= 4 && !b.get(j).is_some_and(u8::is_ascii_alphanumeric) {
                let label_start = b[..i]
                    .iter()
                    .rposition(|ch| !ch.is_ascii_alphanumeric())
                    .map_or(0, |k| k + 1);
                if ADDR_LABELS.contains(&&line[label_start..i]) || mapped(&line[s..j]) {
                    out.push_str("_#");
                    i = j;
                    continue;
                }
            }
        }
        if c == b'0' && matches!(b.get(i + 1), Some(b'x' | b'X')) && !prev_ident {
            let s = i + 2;
            let j = hex_end(b, s);
            let rip_rel = out.trim_end().strip_suffix(['+', '-']).is_some_and(|p| {
                let t = p.trim_end();
                t.ends_with("rip")
                    && !t.as_bytes()[..t.len() - 3]
                        .last()
                        .is_some_and(|&ch| ch.is_ascii_alphanumeric() || ch == b'_')
            });
            out.push_str(&line[i..s]);
            if j > s && (rip_rel || (j - s >= 4 && mapped(&line[s..j]))) {
                out.push('#');
            } else {
                out.push_str(&line[s..j]);
            }
            i = j;
            continue;
        }
        let ch = line[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Keep(usize, usize),
    Del(usize),
    Add(usize),
}

/// Line edit script from `a` to `b` (0-based indexes), or `None` when too large.
fn edit_script(a: &[String], b: &[String]) -> Option<Vec<Op>> {
    let mut pre = 0usize;
    while pre < a.len() && pre < b.len() && a[pre] == b[pre] {
        pre += 1;
    }
    let mut suf = 0usize;
    while suf < a.len() - pre && suf < b.len() - pre && a[a.len() - 1 - suf] == b[b.len() - 1 - suf]
    {
        suf += 1;
    }
    let (ma, mb) = (&a[pre..a.len() - suf], &b[pre..b.len() - suf]);
    let (n, m) = (ma.len(), mb.len());
    if n.saturating_mul(m) > MAX_LCS_CELLS {
        return None;
    }
    // LCS lengths of suffixes: lcs[i][j] for ma[i..], mb[j..].
    let w = m + 1;
    let mut lcs = vec![0u32; (n + 1) * w];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i * w + j] = if ma[i] == mb[j] {
                lcs[(i + 1) * w + j + 1] + 1
            } else {
                lcs[(i + 1) * w + j].max(lcs[i * w + j + 1])
            };
        }
    }
    let mut ops: Vec<Op> = (0..pre).map(|k| Op::Keep(k, k)).collect();
    let (mut i, mut j) = (0usize, 0usize);
    while i < n || j < m {
        if i < n && j < m && ma[i] == mb[j] {
            ops.push(Op::Keep(pre + i, pre + j));
            i += 1;
            j += 1;
        } else if i < n && (j == m || lcs[(i + 1) * w + j] >= lcs[i * w + j + 1]) {
            // Deletions first on ties, as unified diffs print them.
            ops.push(Op::Del(pre + i));
            i += 1;
        } else {
            ops.push(Op::Add(pre + j));
            j += 1;
        }
    }
    for k in 0..suf {
        ops.push(Op::Keep(a.len() - suf + k, b.len() - suf + k));
    }
    Some(ops)
}

/// A compact unified diff of two renders (line 1, the `// lyse gen=` header, skipped),
/// at most `max_lines` lines including its heading. `old_id` names the old workspace in
/// the truncation hint; `[old_segs, new_segs]` are each side's mapped ranges.
fn diff_lines(
    d: &Delta,
    kind: FnRenderKind,
    a: &str,
    b: &str,
    max_lines: usize,
    old_id: &str,
    [old_segs, new_segs]: [&[(u64, u64)]; 2],
) -> Vec<String> {
    let flag = match kind {
        FnRenderKind::C => "--c",
        FnRenderKind::Asm => "--asm",
    };
    let la: Vec<&str> = a.lines().skip(1).collect();
    let lb: Vec<&str> = b.lines().skip(1).collect();
    let na: Vec<String> = la
        .iter()
        .map(|l| normalize_with_segs(l, old_segs))
        .collect();
    let nb: Vec<String> = lb
        .iter()
        .map(|l| normalize_with_segs(l, new_segs))
        .collect();
    let mut out = Vec::new();
    let Some(ops) = edit_script(&na, &nb) else {
        out.push(format!(
            "## diff 0x{:x}<-0x{:x} {flag}: too large to diff inline ({} vs {} lines); compare: lyse view 0x{:x} {flag} --outline",
            d.new_va,
            d.old_va,
            la.len(),
            lb.len(),
            d.new_va
        ));
        return out;
    };
    let dels = ops.iter().filter(|o| matches!(o, Op::Del(_))).count();
    let adds = ops.iter().filter(|o| matches!(o, Op::Add(_))).count();
    out.push(format!(
        "## diff 0x{:x}<-0x{:x} {flag}: -{dels} +{adds} lines (addresses normalized; @@ lines = view --lines numbers)",
        d.new_va, d.old_va
    ));
    if dels + adds == 0 {
        out.push("# renders identical after address normalization".to_string());
        return out;
    }
    out.push(clip_line(semantic_summary(
        d, kind, &la, &lb, &ops, old_segs, new_segs,
    )));
    // Hunks: changed ops plus CONTEXT kept lines around them.
    let changed: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter(|(_, o)| !matches!(o, Op::Keep(..)))
        .map(|(i, _)| i)
        .collect();
    let mut keep = vec![false; ops.len()];
    for &c in &changed {
        let hi = (c + CONTEXT).min(ops.len() - 1);
        keep[c.saturating_sub(CONTEXT)..=hi].fill(true);
    }
    let mut body: Vec<String> = Vec::new();
    let mut k = 0usize;
    while k < ops.len() {
        if !keep[k] {
            k += 1;
            continue;
        }
        let start = k;
        while k < ops.len() && keep[k] {
            k += 1;
        }
        let hunk = &ops[start..k];
        let first_old = hunk.iter().find_map(|o| match o {
            Op::Keep(a, _) | Op::Del(a) => Some(*a),
            Op::Add(_) => None,
        });
        let first_new = hunk.iter().find_map(|o| match o {
            Op::Keep(_, b) | Op::Add(b) => Some(*b),
            Op::Del(_) => None,
        });
        let n_old = hunk.iter().filter(|o| !matches!(o, Op::Add(_))).count();
        let n_new = hunk.iter().filter(|o| !matches!(o, Op::Del(_))).count();
        // File line numbers (as `view --lines`): +2 for the skipped header and 1-based
        // counting; an empty side names the line before it, as unified diffs do.
        let at = |first: Option<usize>, before: usize| first.map_or(before + 1, |v| v + 2);
        let before_old = hunk_prefix_len(&ops[..start], true);
        let before_new = hunk_prefix_len(&ops[..start], false);
        body.push(format!(
            "@@ -{},{n_old} +{},{n_new} @@",
            at(first_old, before_old),
            at(first_new, before_new)
        ));
        for o in &ops[start..k] {
            body.push(clip_line(match *o {
                Op::Keep(_, j) => format!(" {}", lb[j]),
                Op::Del(i) => format!("-{}", la[i]),
                Op::Add(j) => format!("+{}", lb[j]),
            }));
        }
    }
    let room = max_lines.saturating_sub(2);
    if body.len() > room {
        let cut = room.saturating_sub(1);
        let rest = body.len() - cut;
        body.truncate(cut);
        body.push(format!(
            "# {rest} more diff line(s); full: lyse diff {old_id} --fn 0x{:x} {flag}",
            d.new_va
        ));
    }
    out.extend(body);
    out
}

// ---------------------------------------------------------------------------
// Semantic guard / call / constant diff summary (INV-RED-7 closed tokens only)
// ---------------------------------------------------------------------------

/// Build a concise 1-line `# semantic:` summary from diff operations and `Delta` facts.
///
/// Emits ONLY closed keywords (`+guard`, `-guard`, `~guard`, `+call:`, `-call:`, `const:`),
/// allowlisted safe tokens, canonical handles, and hex numbers (`0x...`) — never raw symbols.
/// Constants inside a side's mapped segments (`old_segs`, `new_segs`) are addresses, not
/// immediates, and are left out of the `const:` deltas.
fn semantic_summary(
    d: &Delta,
    kind: FnRenderKind,
    la: &[&str],
    lb: &[&str],
    ops: &[Op],
    old_segs: &[(u64, u64)],
    new_segs: &[(u64, u64)],
) -> String {
    let mut del_guards = 0usize;
    let mut add_guards = 0usize;
    let mut del_calls: BTreeSet<String> = BTreeSet::new();
    let mut add_calls: BTreeSet<String> = BTreeSet::new();
    let mut del_consts: Vec<Imm> = Vec::new();
    let mut add_consts: Vec<Imm> = Vec::new();
    let mut del_const_set: HashSet<Imm> = HashSet::new();
    let mut add_const_set: HashSet<Imm> = HashSet::new();

    for op in ops {
        match *op {
            Op::Del(i) => {
                let line = la[i];
                if is_guard_line(line, kind) {
                    del_guards += 1;
                }
                for c in extract_safe_calls(line, kind) {
                    del_calls.insert(c);
                }
                for v in extract_non_addr_consts(line, kind) {
                    if !v.is_mapped_addr(old_segs) && del_const_set.insert(v) {
                        del_consts.push(v);
                    }
                }
            }
            Op::Add(j) => {
                let line = lb[j];
                if is_guard_line(line, kind) {
                    add_guards += 1;
                }
                for c in extract_safe_calls(line, kind) {
                    add_calls.insert(c);
                }
                for v in extract_non_addr_consts(line, kind) {
                    if !v.is_mapped_addr(new_segs) && add_const_set.insert(v) {
                        add_consts.push(v);
                    }
                }
            }
            Op::Keep(_, _) => {}
        }
    }

    let mut parts: Vec<String> = Vec::new();

    // 1. Bounds checks / conditional branches.
    if add_guards > del_guards {
        let diff = add_guards - del_guards;
        if diff == 1 {
            parts.push("+guard".to_string());
        } else {
            parts.push(format!("+guard({diff})"));
        }
    } else if del_guards > add_guards {
        let diff = del_guards - add_guards;
        if diff == 1 {
            parts.push("-guard".to_string());
        } else {
            parts.push(format!("-guard({diff})"));
        }
    } else if add_guards > 0 {
        parts.push("~guard".to_string());
    }

    // 2. Added / removed calls (facts.db delta + safe calls from diff lines).
    let mut calls_added: BTreeSet<String> = d
        .callees_added
        .iter()
        .filter(|c| is_safe_call_label(c))
        .cloned()
        .collect();
    let mut calls_removed: BTreeSet<String> = d
        .callees_removed
        .iter()
        .filter(|c| is_safe_call_label(c))
        .cloned()
        .collect();
    for c in add_calls.difference(&del_calls) {
        calls_added.insert(c.clone());
    }
    for c in del_calls.difference(&add_calls) {
        calls_removed.insert(c.clone());
    }
    if !calls_added.is_empty() {
        let shown: Vec<&str> = calls_added.iter().take(4).map(String::as_str).collect();
        parts.push(format!("+call: {}", shown.join(",")));
    }
    if !calls_removed.is_empty() {
        let shown: Vec<&str> = calls_removed.iter().take(4).map(String::as_str).collect();
        parts.push(format!("-call: {}", shown.join(",")));
    }

    // 3. Changed immediate constants.
    let old_only: Vec<Imm> = del_consts
        .into_iter()
        .filter(|v| !add_const_set.contains(v))
        .collect();
    let new_only: Vec<Imm> = add_consts
        .into_iter()
        .filter(|v| !del_const_set.contains(v))
        .collect();
    let paired = old_only.len().min(new_only.len()).min(3);
    for idx in 0..paired {
        parts.push(format!("const: {} -> {}", old_only[idx], new_only[idx]));
    }
    for &v in new_only.iter().skip(paired).take(2) {
        parts.push(format!("+const: {v}"));
    }
    for &v in old_only.iter().skip(paired).take(2) {
        parts.push(format!("-const: {v}"));
    }

    if parts.is_empty() {
        "# semantic: body-delta".to_string()
    } else {
        format!("# semantic: {}", parts.join("; "))
    }
}

fn is_safe_call_label(s: &str) -> bool {
    is_safe_token(s)
        || is_canonical_handle(s)
        || s.strip_prefix("0x").is_some_and(|h| {
            !h.is_empty() && h.len() <= 16 && h.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

fn is_guard_line(line: &str, kind: FnRenderKind) -> bool {
    let t = line.trim();
    if t.is_empty() || t.starts_with("//") || t.starts_with(';') {
        return false;
    }
    match kind {
        FnRenderKind::C => {
            t.starts_with("if (")
                || t.starts_with("if(")
                || t.starts_with("else if")
                || t.contains(" if (")
                || t.contains(" if(")
                || t.starts_with("while (")
                || t.starts_with("while(")
                || t.starts_with("for (")
                || t.starts_with("for(")
                || (t.contains('?')
                    && (t.contains('<') || t.contains('>') || t.contains("==") || t.contains("!=")))
        }
        FnRenderKind::Asm => {
            let body = strip_asm_prefix(t);
            let Some(mnem) = body.split_whitespace().next() else {
                return false;
            };
            is_cond_branch_mnemonic(&mnem.to_ascii_lowercase())
        }
    }
}

fn extract_safe_calls(line: &str, kind: FnRenderKind) -> Vec<String> {
    let mut out = Vec::new();
    match kind {
        FnRenderKind::C => {
            let b = line.as_bytes();
            for i in 0..b.len() {
                if b[i] == b'(' {
                    let mut end = i;
                    while end > 0 && b[end - 1].is_ascii_whitespace() {
                        end -= 1;
                    }
                    let mut start = end;
                    while start > 0
                        && (b[start - 1].is_ascii_alphanumeric() || b[start - 1] == b'_')
                    {
                        start -= 1;
                    }
                    if start < end {
                        let name = &line[start..end];
                        if is_safe_token(name) {
                            out.push(name.to_string());
                        } else if let Some(hex) = name.strip_prefix("sub_")
                            && !hex.is_empty()
                            && hex.len() <= 16
                            && hex.bytes().all(|c| c.is_ascii_hexdigit())
                        {
                            out.push(format!("0x{}", hex.to_ascii_lowercase()));
                        }
                    }
                }
            }
        }
        FnRenderKind::Asm => {
            let body = strip_asm_prefix(line.trim());
            let mut parts = body.split_whitespace();
            let Some(mnem) = parts.next() else {
                return out;
            };
            if !matches!(mnem.to_ascii_lowercase().as_str(), "call" | "bl" | "blr") {
                return out;
            }
            let ops = body[mnem.len()..].trim();
            for tok in ops.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                if tok.is_empty() {
                    continue;
                }
                if is_safe_token(tok) {
                    out.push(tok.to_string());
                } else if let Some(hex) = tok.strip_prefix("sub_")
                    && !hex.is_empty()
                    && hex.len() <= 16
                    && hex.bytes().all(|c| c.is_ascii_hexdigit())
                {
                    out.push(format!("0x{}", hex.to_ascii_lowercase()));
                } else if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X"))
                    && !hex.is_empty()
                    && hex.len() <= 16
                    && hex.bytes().all(|c| c.is_ascii_hexdigit())
                {
                    out.push(format!("0x{}", hex.to_ascii_lowercase()));
                }
            }
        }
    }
    out
}

fn strip_asm_prefix(line: &str) -> &str {
    let Some((prefix, rest)) = line.split_once(':') else {
        return line;
    };
    let p = prefix.trim();
    let hex = p
        .strip_prefix("0x")
        .or_else(|| p.strip_prefix("0X"))
        .unwrap_or(p);
    if !hex.is_empty() && hex.len() <= 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        rest.trim()
    } else {
        line
    }
}

/// An immediate constant of a render line: its magnitude and whether a unary minus
/// negates it (`-0x61c88647`, `x = -100`), so a sign flip is a constant change and the
/// `# semantic:` summary prints the value as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Imm {
    neg: bool,
    mag: u64,
}

impl Imm {
    fn new(neg: bool, mag: u64) -> Self {
        Self {
            neg: neg && mag != 0,
            mag,
        }
    }

    /// A negated immediate is never an address.
    fn is_mapped_addr(self, segs: &[(u64, u64)]) -> bool {
        !self.neg && is_mapped_addr(self.mag, segs)
    }
}

impl std::fmt::Display for Imm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sign = if self.neg { "-" } else { "" };
        write!(f, "{sign}0x{:x}", self.mag)
    }
}

/// Whether the `-` directly before byte `i` is a unary minus: the previous non-blank
/// token does not end an operand (identifier, number, `)`, `]`, postfix `++`/`--`), or
/// is a C prefix keyword (`return`, `case`, `else`, `sizeof`) or leading asm mnemonic
/// (`push -0x10`), so `x - 0x41` and `[rbp-0x10]` stay subtractions while `= -0x41`,
/// `return -0x61c88647`, `case -0x10`, `(-0x41`, `, -0x8`, and `a - -0x41` negate.
fn unary_minus_before(b: &[u8], i: usize, kind: FnRenderKind) -> bool {
    if i == 0 || b[i - 1] != b'-' {
        return false;
    }
    let Some(p) = b[..i - 1].iter().rposition(|c| !c.is_ascii_whitespace()) else {
        return true;
    };
    let c = b[p];
    if c.is_ascii_alphanumeric() || c == b'_' {
        let word_start = b[..=p]
            .iter()
            .rposition(|ch| !(ch.is_ascii_alphanumeric() || *ch == b'_'))
            .map_or(0, |k| k + 1);
        let word = &b[word_start..=p];
        return match kind {
            FnRenderKind::C => matches!(word, b"return" | b"case" | b"else" | b"sizeof"),
            FnRenderKind::Asm => b[..word_start].iter().all(u8::is_ascii_whitespace),
        };
    }
    let postfix = matches!(c, b'+' | b'-') && p > 0 && b[p - 1] == c;
    !(postfix || matches!(c, b')' | b']'))
}

/// Extract numeric immediate constants from a render line, skipping instruction addresses,
/// `sub_`/`dat_`/`loc_` labels, and branch/call target addresses. A unary minus directly
/// before a literal is kept as its sign.
fn extract_non_addr_consts(line: &str, kind: FnRenderKind) -> Vec<Imm> {
    let mut out = Vec::new();
    let body = match kind {
        FnRenderKind::Asm => {
            let b = strip_asm_prefix(line.trim());
            let mnem = b
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(mnem.as_str(), "call" | "jmp" | "bl" | "b")
                || is_cond_branch_mnemonic(&mnem)
            {
                return out;
            }
            b
        }
        FnRenderKind::C => line.split("//").next().unwrap_or(line),
    };
    let b = body.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'0' && matches!(b.get(i + 1), Some(b'x' | b'X')) {
            let prev_ok = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
            if prev_ok {
                let start = i + 2;
                let mut j = start;
                while j < b.len() && b[j].is_ascii_hexdigit() {
                    j += 1;
                }
                let mut k = j;
                while k < b.len() && matches!(b[k], b'u' | b'U' | b'l' | b'L') {
                    k += 1;
                }
                let end_ok = k == b.len() || !(b[k].is_ascii_alphanumeric() || b[k] == b'_');
                if end_ok
                    && (1..=16).contains(&(j - start))
                    && let Ok(v) = u64::from_str_radix(&body[start..j], 16)
                {
                    out.push(Imm::new(unary_minus_before(b, i, kind), v));
                }
                i = k;
                continue;
            }
        }
        if b[i].is_ascii_digit()
            && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
        {
            let start = i;
            let mut j = start;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            let mut k = j;
            while k < b.len() && matches!(b[k], b'u' | b'U' | b'l' | b'L') {
                k += 1;
            }
            let end_ok = k == b.len() || !(b[k].is_ascii_alphanumeric() || b[k] == b'_');
            if end_ok
                && j - start >= 2
                && let Ok(v) = body[start..j].parse::<u64>()
            {
                out.push(Imm::new(unary_minus_before(b, i, kind), v));
            }
            i = k;
            continue;
        }
        i += 1;
    }
    out
}

/// Render a one-call sibling diff packet for `lyse dossier --diff <ws>`, bounded within INV-OUT-1.
pub(crate) fn write_dossier_diff<W: Write>(
    env: &LyseEnv,
    old_prefix: &str,
    out: &mut W,
) -> Result<(), CliError> {
    let with_ws = |p: &str| LyseEnv {
        ws_override: Some(p.to_string()),
        ..env.clone()
    };
    let (old_slice, old_dir) = with_ws(old_prefix).resolve_workspace()?;
    let (new_slice, new_dir) = env.resolve_workspace()?;
    if old_slice == new_slice {
        return Err(same_workspace_error(env, &new_slice));
    }
    let old = Side::open(old_slice, old_dir)?;
    let new = Side::open(new_slice, new_dir)?;
    let report = Comparison::build(&old, &new);

    let mut w = Bounded::new();
    w.line(format!(
        "# dossier --diff old={} new={}: modified={} added={} removed={} strings=+{}-{}",
        old.id(),
        new.id(),
        report.modified.len(),
        report.added.len(),
        report.removed.len(),
        report.strs_added.len(),
        report.strs_removed.len()
    ));
    w.line(report.summary(&old, &new));

    if !report.modified.is_empty() {
        w.line(format!("## modified ({}): new<-old", report.modified.len()));
        for d in report.modified.iter().take(MAX_MODIFIED) {
            w.line(report.delta_line(d, &old, &new));
            if let Some((kind, a, b)) = render_pair(&old, &new, d.old_va, d.new_va, None) {
                let la: Vec<&str> = a.lines().skip(1).collect();
                let lb: Vec<&str> = b.lines().skip(1).collect();
                let na: Vec<String> = la
                    .iter()
                    .map(|l| normalize_with_segs(l, &old.segs))
                    .collect();
                let nb: Vec<String> = lb
                    .iter()
                    .map(|l| normalize_with_segs(l, &new.segs))
                    .collect();
                if let Some(ops) = edit_script(&na, &nb)
                    && ops.iter().any(|o| !matches!(o, Op::Keep(..)))
                {
                    w.line(clip_line(format!(
                        "  {}",
                        semantic_summary(d, kind, &la, &lb, &ops, &old.segs, &new.segs)
                    )));
                }
            }
        }
        w.more(report.modified.len(), MAX_MODIFIED);
    }

    let app_first = |vas: &[u64], side: &Side| -> Vec<u64> {
        let mut v = vas.to_vec();
        v.sort_by_key(|va| (side.func(*va).is_some_and(|f| f.lib), *va));
        v
    };
    if !report.added.is_empty() {
        w.line(format!("## added ({})", report.added.len()));
        for va in app_first(&report.added, &new).iter().take(MAX_ADDED) {
            if let Some(f) = new.func(*va) {
                w.line(Comparison::fn_line('+', f));
            }
        }
        w.more(report.added.len(), MAX_ADDED);
    }
    if !report.removed.is_empty() {
        w.line(format!("## removed ({})", report.removed.len()));
        for va in app_first(&report.removed, &old).iter().take(MAX_REMOVED) {
            if let Some(f) = old.func(*va) {
                w.line(Comparison::fn_line('-', f));
            }
        }
        w.more(report.removed.len(), MAX_REMOVED);
    }

    // Compact unified hunks for the top modified functions with cached renders.
    let mut shown = 0usize;
    for d in &report.modified {
        if shown >= MAX_CODE_DIFFS || w.left().lines < 8 {
            break;
        }
        if !d.hash_changed {
            continue;
        }
        if let Some((kind, a, b)) = render_pair(&old, &new, d.old_va, d.new_va, None) {
            let room = w.left().share(MAX_CODE_DIFFS - shown);
            let segs = [old.segs.as_slice(), new.segs.as_slice()];
            for l in diff_lines(
                d,
                kind,
                &a,
                &b,
                room.lines.saturating_sub(1),
                &old.id(),
                segs,
            ) {
                w.line(l);
            }
            shown += 1;
        }
    }

    w.line(new.snap.manifest.format_footer());
    w.flush(out)
}

/// Lines of one side (old when `old`) covered by `ops`.
fn hunk_prefix_len(ops: &[Op], old: bool) -> usize {
    ops.iter()
        .filter(|o| match o {
            Op::Keep(..) => true,
            Op::Del(_) => old,
            Op::Add(_) => !old,
        })
        .count()
}

fn clip_line(mut s: String) -> String {
    if s.len() > MAX_LINE {
        let mut end = MAX_LINE - 3;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push_str("...");
    }
    s
}

/// Line collector that never exceeds INV-OUT-1; the footer line is always kept.
struct Bounded {
    lines: Vec<String>,
    used: Budget,
    dropped: usize,
}

impl Bounded {
    fn new() -> Self {
        Self {
            lines: Vec::new(),
            used: Budget { lines: 0, bytes: 0 },
            dropped: 0,
        }
    }

    /// Room left for content, keeping two lines for a truncation note and the footer.
    fn left(&self) -> Budget {
        Budget::FULL
            .saturating_sub(self.used)
            .saturating_sub(Budget {
                lines: 2,
                bytes: 512,
            })
    }

    fn line(&mut self, l: String) {
        let is_footer = l.starts_with("# lyse gen=");
        let cost = Budget::of_lines(std::slice::from_ref(&l));
        let room = if is_footer {
            Budget::FULL.saturating_sub(self.used)
        } else {
            self.left()
        };
        if cost.lines <= room.lines && cost.bytes <= room.bytes {
            if is_footer && self.dropped > 0 {
                let note = format!("# truncated: {} line(s) over the output cap", self.dropped);
                self.used.lines += 1;
                self.used.bytes += note.len() + 1;
                self.lines.push(note);
            }
            self.used.lines += cost.lines;
            self.used.bytes += cost.bytes;
            self.lines.push(l);
        } else {
            self.dropped += 1;
        }
    }

    fn more(&mut self, total: usize, shown: usize) {
        if total > shown {
            self.line(format!("  ... {} more", total - shown));
        }
    }

    fn flush<W: Write>(self, out: &mut W) -> Result<(), CliError> {
        for l in &self.lines {
            writeln!(out, "{l}").map_err(|e| {
                CliError::internal(format!("E_INTERNAL: stdout write failed: {}", e.kind()))
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `.text` 0x401000..0x402000, `.rodata`+`.data`+`.bss` 0x404000..0x406000 (unsorted,
    /// overlapping input, as [`mapped_ranges`] merges it).
    fn segs() -> Vec<(u64, u64)> {
        let mut r = vec![
            (0x405000, 0x406000),
            (0x401000, 0x402000),
            (0x404000, 0x405000),
        ];
        merge_ranges(&mut r);
        r
    }

    fn norm_all(lines: &[&str], segs: &[(u64, u64)]) -> Vec<String> {
        lines.iter().map(|l| normalize_with_segs(l, segs)).collect()
    }

    #[test]
    fn mapped_ranges_merge_and_lookup() {
        let s = segs();
        assert_eq!(s, vec![(0x401000, 0x402000), (0x404000, 0x406000)]);
        for v in [0x401000, 0x401fff, 0x404000, 0x405fff] {
            assert!(is_mapped(v, &s), "{v:#x}");
        }
        for v in [0, 0x400fff, 0x402000, 0x403000, 0x406000, u64::MAX] {
            assert!(!is_mapped(v, &s), "{v:#x}");
        }
        assert!(!is_mapped(0x401000, &[]));
    }

    #[test]
    fn normalize_masks_addresses_only() {
        let s = segs();
        assert_eq!(
            normalize_with_segs("  uVar1 = sub_401a00(DAT_00404040, 0x401000, 0x10);", &s),
            "  uVar1 = sub_#(DAT_#, 0x#, 0x10);"
        );
        assert_eq!(normalize_with_segs("x_y = a_b;", &s), "x_y = a_b;");
        // Asm instruction address prefix, mapped operands, and rip-relative displacements.
        assert_eq!(
            normalize_with_segs("  0x401300: mov edi, 0x404040", &s),
            "  0x#: mov edi, 0x#"
        );
        assert_eq!(
            normalize_with_segs("0x7fff0000: lea rdi, [rip + 0x2e8f]", &s),
            "0x#: lea rdi, [rip + 0x#]"
        );
        assert_eq!(
            normalize_with_segs("    call FUN_00401a00 ; thunk_FUN_00401b00 loc_4011f0", &s),
            "    call FUN_# ; thunk_FUN_# loc_#"
        );
        // Handles: the address or file offset is masked, the content hash kept.
        assert_eq!(
            normalize_with_segs(
                "puts(str@0x403000#ba7816bf8f01); sym@fo:0x1a0#0123456789ab",
                &s
            ),
            "puts(str@0x##ba7816bf8f01); sym@fo:0x##0123456789ab"
        );
        // Other `_hex` suffixes only when mapped: `s_` string labels yes, stack slots no.
        assert_eq!(
            normalize_with_segs("p = s_hello_00404100; local_1018 = caseD_1000;", &s),
            "p = s_hello_#; local_1018 = caseD_1000;"
        );
    }

    #[test]
    fn normalize_keeps_unmapped_immediates_verbatim() {
        let s = segs();
        for line in [
            "    movabs rax, 0xc2b2ae3d27d4eb53",
            "    movabs rax, 0xe7037ed1a0b428db",
            "  h *= 0x9e3779b185ebca87ULL;",
            "  k ^= 0x1b873593ULL;",
            "  return 0xffffffffffffffff;",
            "  x = 0x12345678901234567890;",
        ] {
            assert_eq!(normalize_with_segs(line, &s), line);
        }
        // Without segments the address-blind fallback masks every 4+ digit run.
        assert_eq!(
            normalize_with_segs("    movabs rax, 0xc2b2ae3d27d4eb53", &[]),
            "    movabs rax, 0x#"
        );
        assert_eq!(
            normalize_with_segs("  k ^= 0x1b873593ULL;", &[]),
            "  k ^= 0x#ULL;"
        );
    }

    #[test]
    fn relocated_identical_function_diffs_clean() {
        let old = [
            "sub_401300:",
            "  0x401300: push rbp",
            "  0x401301: lea rdi, [rip + 0x2cf9]",
            "  0x401308: mov esi, 0x404040",
            "  0x40130d: call sub_401a00",
            "  0x401312: movabs rax, 0xc2b2ae3d27d4eb53",
        ];
        let new = [
            "sub_401340:",
            "  0x401340: push rbp",
            "  0x401341: lea rdi, [rip + 0x2cb9]",
            "  0x401348: mov esi, 0x404080",
            "  0x40134d: call sub_401a40",
            "  0x401352: movabs rax, 0xc2b2ae3d27d4eb53",
        ];
        let s = segs();
        let ops = edit_script(&norm_all(&old, &s), &norm_all(&new, &s)).unwrap();
        assert!(ops.iter().all(|o| matches!(o, Op::Keep(..))), "{ops:?}");
        let d = Delta {
            old_va: 0x401300,
            new_va: 0x401340,
            ..Delta::default()
        };
        let text = |v: &[&str]| format!("// lyse gen=1\n{}\n", v.join("\n"));
        let out = diff_lines(
            &d,
            FnRenderKind::Asm,
            &text(&old),
            &text(&new),
            50,
            "0123456789abcdef",
            [&s, &s],
        );
        assert!(out[0].contains(": -0 +0 lines"), "{out:?}");
        assert_eq!(out.len(), 2, "{out:?}");
    }

    #[test]
    fn changed_unmapped_constants_are_real_hunks() {
        let old = [
            "  0x401300: imul rax, rcx",
            "  0x401304: movabs rax, 0xc2b2ae3d27d4eb53",
            "  0x40130e: rol rax, 0x1f",
            "  0x401312: xor eax, 0x1b873593",
            "  0x401317: ret",
        ];
        let new = [
            "  0x401300: imul rax, rcx",
            "  0x401304: movabs rax, 0xe7037ed1a0b428db",
            "  0x40130e: rol rax, 0x1b",
            "  0x401312: xor eax, 0x1b873593",
            "  0x401317: ret",
        ];
        let s = segs();
        let ops = edit_script(&norm_all(&old, &s), &norm_all(&new, &s)).unwrap();
        assert_eq!(
            ops,
            vec![
                Op::Keep(0, 0),
                Op::Del(1),
                Op::Del(2),
                Op::Add(1),
                Op::Add(2),
                Op::Keep(3, 3),
                Op::Keep(4, 4),
            ]
        );
        let d = Delta {
            old_va: 0x401300,
            new_va: 0x401300,
            hash_changed: true,
            ..Delta::default()
        };
        let text = |v: &[&str]| format!("// lyse gen=1\n{}\n", v.join("\n"));
        let out = diff_lines(
            &d,
            FnRenderKind::Asm,
            &text(&old),
            &text(&new),
            50,
            "0123456789abcdef",
            [&s, &s],
        );
        assert!(out[0].contains(": -2 +2 lines"), "{out:?}");
        assert!(
            out[1].contains("const: 0xc2b2ae3d27d4eb53 -> 0xe7037ed1a0b428db"),
            "{out:?}"
        );
        assert!(
            out.iter()
                .any(|l| l == "-  0x401304: movabs rax, 0xc2b2ae3d27d4eb53")
        );
        assert!(
            out.iter()
                .any(|l| l == "+  0x401304: movabs rax, 0xe7037ed1a0b428db")
        );
        // C renders: an unmapped 32-bit constant with a C suffix is a hunk too.
        let (a, b) = (["  k ^= 0x1b873593ULL;"], ["  k ^= 0x1b873595ULL;"]);
        let ops = edit_script(&norm_all(&a, &s), &norm_all(&b, &s)).unwrap();
        assert_eq!(ops, vec![Op::Del(0), Op::Add(0)]);
    }

    #[test]
    fn semantic_summary_skips_mapped_addresses_as_consts() {
        let la = ["  0x401300: mov esi, 0x404040", "  0x401305: ret"];
        let lb = [
            "  0x401300: mov esi, 0x404080",
            "  0x401305: nop",
            "  0x401306: ret",
        ];
        let ops = vec![Op::Del(0), Op::Add(0), Op::Add(1), Op::Keep(1, 2)];
        let d = Delta::default();
        let s = segs();
        let with = semantic_summary(&d, FnRenderKind::Asm, &la, &lb, &ops, &s, &s);
        assert!(!with.contains("const"), "{with}");
        let without = semantic_summary(&d, FnRenderKind::Asm, &la, &lb, &ops, &[], &[]);
        assert!(without.contains("const: 0x404040 -> 0x404080"), "{without}");
    }

    #[test]
    fn edit_script_is_minimal_and_ordered() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let a = s(&["a", "b", "c", "d", "e"]);
        let b = s(&["a", "c", "x", "d", "e", "f"]);
        let ops = edit_script(&a, &b).unwrap();
        assert_eq!(
            ops,
            vec![
                Op::Keep(0, 0),
                Op::Del(1),
                Op::Keep(2, 1),
                Op::Add(2),
                Op::Keep(3, 3),
                Op::Keep(4, 4),
                Op::Add(5),
            ]
        );
        assert_eq!(edit_script(&a, &a).unwrap().len(), 5);
        assert_eq!(edit_script(&[], &s(&["x"])).unwrap(), vec![Op::Add(0)]);
    }

    #[test]
    fn bounded_writer_keeps_the_footer_within_the_cap() {
        let mut w = Bounded::new();
        for i in 0..500 {
            w.line(format!("line {i}"));
        }
        w.line("# lyse gen=1 tier=x coverage: y".to_string());
        assert!(w.lines.len() <= 200);
        assert!(w.lines.last().unwrap().starts_with("# lyse gen=1"));
        assert!(w.lines[w.lines.len() - 2].starts_with("# truncated: "));
    }

    #[test]
    fn semantic_summary_reports_guards_safe_calls_and_const_deltas_only() {
        let la = vec![
            "int f(char *dst, char *src, int n) {",
            "    if (n > 0x40) return -1;",
            "    strcpy(dst, src);",
            "    return 0;",
            "}",
        ];
        let lb = vec![
            "int f(char *dst, char *src, int n) {",
            "    if (n < 0) return -1;",
            "    if (n > 0x80) return -1;",
            "    memcpy(dst, src, n);",
            "    secret_target_helper(dst);",
            "    return 0;",
            "}",
        ];
        let ops = edit_script(&norm_all(&la, &segs()), &norm_all(&lb, &segs())).unwrap();
        let d = Delta {
            old_va: 0x401000,
            new_va: 0x401000,
            hash_changed: true,
            ..Delta::default()
        };
        let s = semantic_summary(&d, FnRenderKind::C, &la, &lb, &ops, &segs(), &segs());
        assert!(s.starts_with("# semantic: "), "{s}");
        assert!(s.contains("+guard"), "{s}");
        assert!(s.contains("+call: memcpy"), "{s}");
        assert!(s.contains("-call: strcpy"), "{s}");
        assert!(s.contains("const: 0x40 -> 0x80"), "{s}");
        // Raw target symbols must NEVER appear in semantic summaries (INV-RED-7).
        assert!(!s.contains("secret_target_helper"), "{s}");
    }

    #[test]
    fn fingerprint_similarity_pairs_relocated_modified_functions() {
        let mut a = FnFingerprint {
            va: 0x401000,
            lib: false,
            ..FnFingerprint::default()
        };
        for m in [
            "push", "mov", "imul", "xor", "shr", "cmp", "jle", "call", "ret",
        ] {
            *a.opcodes.entry(m.to_string()).or_default() += 1;
            a.opcode_total += 1;
        }
        a.consts.insert(0x9e37_79b1);
        a.imports.insert("tok:memcpy".to_string());

        let mut b = FnFingerprint {
            va: 0x401800,
            lib: false,
            ..FnFingerprint::default()
        };
        for m in [
            "push", "mov", "imul", "xor", "shr", "cmp", "jle", "jbe", "call", "ret",
        ] {
            *b.opcodes.entry(m.to_string()).or_default() += 1;
            b.opcode_total += 1;
        }
        b.consts.insert(0x9e37_79b1);
        b.imports.insert("tok:memcpy".to_string());

        let mut unrelated = FnFingerprint {
            va: 0x402000,
            lib: false,
            ..FnFingerprint::default()
        };
        for m in ["nop", "lea", "add", "sub", "ret"] {
            *unrelated.opcodes.entry(m.to_string()).or_default() += 1;
            unrelated.opcode_total += 1;
        }
        unrelated.consts.insert(0x1234_5678);

        assert!(a.similarity_milli(&b) >= MIN_FP_SIMILARITY_MILLI);
        assert!(a.similarity_milli(&unrelated) < MIN_FP_SIMILARITY_MILLI);
    }

    #[test]
    fn pie_va_zero_segment_preserves_small_immediates_and_word_boundaries() {
        let pie_segs = &[(0x0u64, 0x10_000u64)];
        // Small immediates (< 0x1000) in semantic_summary stay visible on PIE ELF (va = 0).
        let old = vec!["if (n > 0x40) return -1;"];
        let new = vec!["if (n > 0x80) return -1;"];
        let ops = vec![Op::Del(0), Op::Add(0)];
        let d = Delta {
            old_va: 0x1000,
            new_va: 0x1000,
            hash_changed: true,
            ..Delta::default()
        };
        let s = semantic_summary(&d, FnRenderKind::C, &old, &new, &ops, pie_segs, pie_segs);
        assert!(s.contains("const: 0x40 -> 0x80"), "{s}");

        // `dat_<va>` is masked; `field_0x1000`, `strip + 0x10`, and zero-padded `< 0x1000`
        // constants stay verbatim; multi-byte UTF-8 before `_<hex>` must not panic.
        assert_eq!(
            normalize_with_segs(
                "x = dat_402000[i] + field_0x1000 + strip + 0x10 + 0x00ff; /* café_1234 «sub_401000» */",
                pie_segs
            ),
            "x = dat_#[i] + field_0x1000 + strip + 0x10 + 0x00ff; /* café_# «sub_#» */"
        );
    }
    #[test]
    fn negated_constants_keep_their_sign() {
        let c = |l: &str| {
            extract_non_addr_consts(l, FnRenderKind::C)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            c("  h = (h ^ -0x61c88647) + x - 0x41 + y-0x10;"),
            ["-0x61c88647", "0x41", "0x10"]
        );
        assert_eq!(
            c("  f(-0x8, a - -0x20, b-- -0x30, -100);"),
            ["-0x8", "-0x20", "0x30", "-0x64"]
        );
        assert_eq!(c("  return -0x0;"), ["0x0"]);
        assert_eq!(c("  x = -0x0;"), ["0x0"]);
        assert_eq!(c("  return -0x61c88647;"), ["-0x61c88647"]);
        assert_eq!(c("  case -0x10:"), ["-0x10"]);
        let a = |l: &str| {
            extract_non_addr_consts(l, FnRenderKind::Asm)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(a("  0x401000: add rsp, -0x18"), ["-0x18"]);
        assert_eq!(a("  0x401000: push -0x10"), ["-0x10"]);
        assert_eq!(
            a("  0x401004: mov dword ptr [rbp-0x14], 0x7f"),
            ["0x14", "0x7f"]
        );

        // A sign flip is a constant change, printed as written; a negated value inside a
        // mapped segment is still an immediate, not an address.
        let s = segs();
        let la = ["  h = h * -0x61c88647;", "  v = v + -0x401000;"];
        let lb = ["  h = h * 0x61c88647;", "  v = v + -0x401000;"];
        let ops = vec![Op::Del(0), Op::Add(0), Op::Keep(1, 1)];
        let d = Delta::default();
        let sum = semantic_summary(&d, FnRenderKind::C, &la, &lb, &ops, &s, &s);
        assert!(sum.contains("const: -0x61c88647 -> 0x61c88647"), "{sum}");
        let la = ["  k = -0x401000;"];
        let lb = ["  k = -0x401010;"];
        let ops = vec![Op::Del(0), Op::Add(0)];
        let sum = semantic_summary(&d, FnRenderKind::C, &la, &lb, &ops, &s, &s);
        assert!(sum.contains("const: -0x401000 -> -0x401010"), "{sum}");
    }

    #[test]
    fn auto_selected_note_names_both_sides_and_the_reverse() {
        let old = "1111222233334444".repeat(4);
        let new = "aaaabbbbccccdddd".repeat(4);
        assert_eq!(
            auto_selected_note(&old, &new),
            "# auto-selected sole sibling workspace 1111222233334444 as ws_old -> ws_new=aaaabbbbccccdddd; reverse: lyse diff aaaabbbbccccdddd 1111222233334444"
        );
    }
}
