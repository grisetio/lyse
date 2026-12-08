#![forbid(unsafe_code)]

//! `lyse diff <ws_old> [ws_new] [--fn 0xVA] [--c|--asm]`: what changed between two
//! published workspaces (for example `v1` and `v2` of a binary), in one call.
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

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use lexopt::prelude::*;
use lyse_frame::sha256;
use lyse_proto::exit_code::ExitCode;
use lyse_proto::hash::hex_encode;
use lyse_proto::id::SliceSha256;
use lyse_proto::manifest::FnRenderKind;

use crate::cmds::view::{filter_nul_terminated_data_refs, read_exact_at, read_fresh_fn_file};
use crate::cmds::{flag_value, parse_hex_va, print_verb_help, rodata};
use crate::db::WorkspaceSnapshot;
use crate::env::LyseEnv;
use crate::error::CliError;
use crate::graph::{DiffFacts, DiffFn, SegInfo};
use crate::output::Budget;

const USAGE: &str = "\
usage: lyse diff <ws_old> [ws_new] [--fn 0xVA] [--c | --asm]
  ws_new defaults to the current workspace (--ws, LYSE_WS, or cwd); prefixes as for --ws.
  shows matched/added/removed/modified functions (content hash, callees, strings), callers
  of modified helpers, changed strings and .rodata tables, and unified diffs of cached renders.
  --fn 0xVA: one function (new VA, or old VA if removed) with its full render diff.";

const FLAGS_HINT: &str = "<ws_old> [ws_new] [--fn 0xVA] [--c|--asm]";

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
    let Some(old_prefix) = positional.first() else {
        return Err(CliError::usage(format!("E_INVALID_REQUEST: {USAGE}")));
    };
    let env = LyseEnv::from_process(ws_flag.clone());
    let with_ws = |p: &str| LyseEnv {
        ws_override: Some(p.to_string()),
        ..env.clone()
    };
    let (old_slice, old_dir) = with_ws(old_prefix).resolve_workspace()?;
    let (new_slice, new_dir) = match positional.get(1) {
        Some(p) => with_ws(p).resolve_workspace()?,
        None => env.resolve_workspace()?,
    };
    if old_slice == new_slice {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: both sides name the same workspace; pass two different ones (lyse status lists sibling_ws)",
        ));
    }
    let old = Side::open(old_slice, old_dir)?;
    let new = Side::open(new_slice, new_dir)?;
    let report = Comparison::build(&old, &new);
    let mut out = io::stdout().lock();
    match focus {
        Some(va) => report.write_focus(&env, &old, &new, va, prefer, &mut out)?,
        None => report.write_overview(&env, &old, &new, prefer, &mut out)?,
    }
    Ok(ExitCode::Success)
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
        Ok(Self {
            snap,
            facts,
            by_va,
            callees,
            imports,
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
}

impl How {
    fn as_str(self) -> &'static str {
        match self {
            Self::Sym => "sym",
            Self::Hash => "hash",
            Self::CallGraph => "cg",
            Self::Va => "va",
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
        m
    }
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
        }
    }

    fn summary(&self, old: &Side, new: &Side) -> String {
        let mut by_how: HashMap<How, usize> = HashMap::new();
        for h in self.matching.how.values() {
            *by_how.entry(*h).or_default() += 1;
        }
        let hows: Vec<String> = [How::Sym, How::Hash, How::CallGraph, How::Va]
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
                    let lines = diff_lines(d, kind, &a, &b, room.lines.saturating_sub(1), old);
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
                        for l in diff_lines(&d, kind, &a, &b, room, old) {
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

/// Address-insensitive form of a render line for comparison: hex runs of 4+ digits
/// after `0x` or `_` (as in `sub_401000`, `DAT_00404040`) become `#`.
fn normalize(line: &str) -> String {
    let b = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    while i < b.len() {
        let prefix = if b[i] == b'0' && matches!(b.get(i + 1), Some(b'x' | b'X')) {
            2
        } else if b[i] == b'_' {
            1
        } else {
            0
        };
        if prefix > 0 {
            let start = i + prefix;
            let mut j = start;
            while j < b.len() && b[j].is_ascii_hexdigit() {
                j += 1;
            }
            if j - start >= 4 {
                out.push_str(&line[i..start]);
                out.push('#');
                i = j;
                continue;
            }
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
/// at most `max_lines` lines including its heading.
fn diff_lines(
    d: &Delta,
    kind: FnRenderKind,
    a: &str,
    b: &str,
    max_lines: usize,
    old: &Side,
) -> Vec<String> {
    let flag = match kind {
        FnRenderKind::C => "--c",
        FnRenderKind::Asm => "--asm",
    };
    let la: Vec<&str> = a.lines().skip(1).collect();
    let lb: Vec<&str> = b.lines().skip(1).collect();
    let na: Vec<String> = la.iter().map(|l| normalize(l)).collect();
    let nb: Vec<String> = lb.iter().map(|l| normalize(l)).collect();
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
    let room = max_lines.saturating_sub(1);
    if body.len() > room {
        let cut = room.saturating_sub(1);
        let rest = body.len() - cut;
        body.truncate(cut);
        body.push(format!(
            "# {rest} more diff line(s); full: lyse diff {} --fn 0x{:x} {flag}",
            old.id(),
            d.new_va
        ));
    }
    out.extend(body);
    out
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

    #[test]
    fn normalize_masks_addresses_only() {
        assert_eq!(
            normalize("  uVar1 = sub_401a00(DAT_00404040, 0x401000, 0x10);"),
            "  uVar1 = sub_#(DAT_#, 0x#, 0x10);"
        );
        assert_eq!(normalize("x_y = a_b;"), "x_y = a_b;");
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
}
