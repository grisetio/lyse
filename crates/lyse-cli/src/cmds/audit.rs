#![forbid(unsafe_code)]

//! Built-in static audit queries: `lyse query paths|consts|suspicious`.
//!
//! - `paths --to <import|sym@...|0xVA> [--max-depth N]`: reverse BFS over `call` from the
//!   target (both import slot and stub VAs) to root functions (no direct callers), then
//!   the shortest call path from each root.
//! - `consts <hex|0xIMM|text>`: byte-pattern search over every file-backed segment of the
//!   sample; code hits map to the containing function, data hits to the functions that
//!   reference the containing object.
//! - `suspicious [--limit N]`: application functions ranked by `fn.flags`, size and
//!   call complexity, and calls to dangerous imports.
//!
//! Output holds only VAs, numbers, closed labels, safe tokens, `sub_<va>` names, and
//! canonical handles. Agent-supplied patterns are echoed as hex only (INV-RED-1..7).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{self, Write};

use lyse_proto::exit_code::ExitCode;
use lyse_proto::hash::hex_encode;

use crate::cmds::{parse_hex_va, semantics, view::read_exact_at};
use crate::db::{FactsSchema, FnSort, WorkspaceSnapshot};
use crate::env::LyseEnv;
use crate::error::CliError;
use crate::graph::{SegInfo, is_printable_name};
use crate::output::Budget;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditKind {
    Paths,
    Consts,
    Suspicious,
}

impl AuditKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "paths" => Some(Self::Paths),
            "consts" => Some(Self::Consts),
            "suspicious" => Some(Self::Suspicious),
            _ => None,
        }
    }
}

/// Flags of the audit queries.
#[derive(Debug, Clone, Default)]
pub struct AuditOpts {
    pub to: Option<String>,
    pub max_depth: Option<usize>,
    pub limit: Option<usize>,
}

const DEFAULT_MAX_DEPTH: usize = 8;
const DEFAULT_PATHS: usize = 20;
const DEFAULT_SUSPICIOUS: usize = 20;
const DEFAULT_CONST_HITS: usize = 40;
/// Most call-graph nodes one `paths` search visits.
const MAX_VISITED: usize = 20_000;
/// Most pattern occurrences `consts` resolves.
const MAX_CONST_HITS: usize = 512;
/// Largest segment `consts` scans.
const MAX_SCAN_SEG_BYTES: u64 = 256 * 1024 * 1024;
/// Window below a data hit searched for the start of its containing object.
const OBJECT_WINDOW: u64 = 4096;

pub fn run(
    env: &LyseEnv,
    kind: AuditKind,
    args: &[String],
    opts: &AuditOpts,
) -> Result<ExitCode, CliError> {
    let snap = WorkspaceSnapshot::open(env)?;
    let report = match kind {
        AuditKind::Paths => {
            let target = match (opts.to.as_deref(), args) {
                (Some(t), []) => t.to_string(),
                (None, [t]) => t.clone(),
                _ => {
                    return Err(CliError::usage(
                        "E_INVALID_REQUEST: usage: lyse query paths --to <import|sym@...|0xVA> [--max-depth 1..16]",
                    ));
                }
            };
            if opts.limit.is_some() {
                reject("--limit", "paths")?;
            }
            paths(&snap, &target, opts.max_depth.unwrap_or(DEFAULT_MAX_DEPTH))?
        }
        AuditKind::Consts => {
            let [pattern] = args else {
                return Err(CliError::usage(
                    "E_INVALID_REQUEST: usage: lyse query consts <hex bytes|0xIMM|str:text> [--limit N]",
                ));
            };
            if opts.to.is_some() || opts.max_depth.is_some() {
                reject("--to/--max-depth", "consts")?;
            }
            consts(
                env,
                &snap,
                pattern,
                opts.limit.unwrap_or(DEFAULT_CONST_HITS),
            )?
        }
        AuditKind::Suspicious => {
            if !args.is_empty() || opts.to.is_some() || opts.max_depth.is_some() {
                return Err(CliError::usage(
                    "E_INVALID_REQUEST: usage: lyse query suspicious [--limit 1..100]",
                ));
            }
            suspicious(&snap, opts.limit.unwrap_or(DEFAULT_SUSPICIOUS))?
        }
    };
    let mut out = io::stdout().lock();
    report.write(&mut out)?;
    writeln!(out, "{}", snap.manifest.format_footer()).map_err(io_err)?;
    Ok(report.exit)
}

fn reject(flag: &str, sub: &str) -> Result<(), CliError> {
    Err(CliError::usage(format!(
        "E_INVALID_REQUEST: {flag} does not apply to `query {sub}`"
    )))
}

/// A bounded report: header lines, atomic groups, then tail lines (INV-OUT-1).
struct Report {
    head: Vec<String>,
    groups: Vec<Vec<String>>,
    tail: Vec<String>,
    exit: ExitCode,
}

impl Report {
    fn write<W: Write>(&self, out: &mut W) -> Result<(), CliError> {
        // One line stays free for the coverage footer.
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
        for g in &self.groups {
            let cost = Budget::of_lines(g);
            if used.lines + cost.lines > room.lines || used.bytes + cost.bytes > room.bytes {
                break;
            }
            used.lines += cost.lines;
            used.bytes += cost.bytes;
            lines.extend(g.iter().map(String::as_str));
            shown += 1;
        }
        let note;
        if shown < self.groups.len() {
            note = format!(
                "# truncated: {} more entries (output cap; narrow with --limit or --max-depth)",
                self.groups.len() - shown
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

/// `0x<va>` plus its printable name when it has one.
fn va_name(snap: &WorkspaceSnapshot, va: u64) -> String {
    match snap.fn_label(va) {
        Some(n) if n != format!("sub_{va:x}") => format!("0x{va:x}={n}"),
        _ => format!("0x{va:x}"),
    }
}

/// Agent text echoed in messages only when it is a plain identifier.
fn echo_safe(s: &str) -> &str {
    let ok = !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b'#' | b':'));
    if ok { s } else { "<target>" }
}

// ---------------------------------------------------------------------------
// paths
// ---------------------------------------------------------------------------

fn paths(snap: &WorkspaceSnapshot, target: &str, max_depth: usize) -> Result<Report, CliError> {
    let schema = FactsSchema::load(&snap.facts);
    if !schema.has_call_graph() {
        return Err(CliError::unsupported(
            "E_UNSUPPORTED: facts.db has no call graph (call table)",
        ));
    }
    let targets: Vec<(u64, String)> = if target.starts_with("0x") || target.starts_with("0X") {
        let va = parse_hex_va(target)?;
        let imp = snap
            .imports(&schema)?
            .into_iter()
            .find(|i| i.slot_va == va || i.stub_va == Some(va));
        let label = imp
            .as_ref()
            .and_then(|i| i.label().map(str::to_string))
            .unwrap_or_else(|| va_name(snap, va));
        let mut t = vec![(va, label.clone())];
        // A VA naming an import resolves to both its slot and its stub.
        if let Some(imp) = imp {
            for v in [Some(imp.slot_va), imp.stub_va].into_iter().flatten() {
                if v != va {
                    t.push((v, label.clone()));
                }
            }
        }
        t
    } else {
        snap.resolve_named_targets(&schema, target)?
    };
    if targets.is_empty() {
        return Err(CliError::not_found(format!(
            "E_NOT_FOUND: no import, symbol, or function named '{}' (names match safe tokens; find others with: lyse view --match <name> or lyse view idx/functions.tsv --match <name>)",
            echo_safe(target)
        )));
    }
    let label = targets[0].1.clone();

    // Reverse BFS: `next[v]` is the callee one hop closer to a target.
    let mut dist: HashMap<u64, usize> = HashMap::new();
    let mut next: HashMap<u64, u64> = HashMap::new();
    let mut queue: VecDeque<u64> = VecDeque::new();
    for (va, _) in &targets {
        dist.insert(*va, 0);
        queue.push_back(*va);
    }
    let mut roots: Vec<u64> = Vec::new();
    let mut frontier: Vec<u64> = Vec::new();
    let mut direct: BTreeSet<u64> = BTreeSet::new();
    let mut capped = false;
    while let Some(v) = queue.pop_front() {
        let d = dist[&v];
        if d >= max_depth {
            frontier.push(v);
            continue;
        }
        let callers = snap.callers_of(v)?;
        if callers.is_empty() && d > 0 {
            roots.push(v);
        }
        for c in callers {
            if d == 0 {
                direct.insert(c);
            }
            if dist.contains_key(&c) {
                continue;
            }
            if dist.len() >= MAX_VISITED {
                capped = true;
                break;
            }
            dist.insert(c, d + 1);
            next.insert(c, v);
            queue.push_back(c);
        }
    }
    let reached = dist.len() - targets.len();
    let mut head = vec![format!(
        "# paths to {label} ({} target VA(s): {}): callers within depth {max_depth}: {reached}; roots: {}{}",
        targets.len(),
        targets
            .iter()
            .map(|(v, _)| format!("0x{v:x}"))
            .collect::<Vec<_>>()
            .join(" "),
        roots.len(),
        if capped { " (search capped)" } else { "" },
    )];
    let direct: Vec<String> = direct.iter().map(|v| va_name(snap, *v)).collect();
    if !direct.is_empty() {
        head.push(format!(
            "# direct callers({}): {}",
            direct.len(),
            direct
                .iter()
                .take(16)
                .cloned()
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    let chain = |start: u64| -> String {
        let mut hops = vec![va_name(snap, start)];
        let mut cur = start;
        while let Some(&n) = next.get(&cur) {
            cur = n;
            if dist.get(&cur) == Some(&0) {
                break;
            }
            hops.push(va_name(snap, cur));
        }
        hops.push(label.clone());
        hops.join(" -> ")
    };
    let mut groups: Vec<Vec<String>> = Vec::new();
    roots.sort_by_key(|v| (dist[v], *v));
    for r in roots.iter().take(DEFAULT_PATHS) {
        groups.push(vec![format!("path d={}: {}", dist[r], chain(*r))]);
    }
    let mut tail = Vec::new();
    if roots.is_empty() {
        // No root within the bound: show where the search stopped.
        frontier.sort_by_key(|v| (std::cmp::Reverse(dist[v]), *v));
        frontier.dedup();
        for f in frontier.iter().filter(|v| dist[v] > 0).take(DEFAULT_PATHS) {
            groups.push(vec![format!("partial d={}: {}", dist[f], chain(*f))]);
        }
        if groups.is_empty() && reached == 0 {
            tail.push(format!(
                "# no direct callers of {label} (it may be reached through indirect calls)"
            ));
        } else {
            tail.push(format!(
                "# no root (function without direct callers) within --max-depth {max_depth}; raise it to search further"
            ));
        }
    } else if roots.len() > DEFAULT_PATHS {
        tail.push(format!(
            "# {} more root(s) not listed",
            roots.len() - DEFAULT_PATHS
        ));
    }
    if let Some(first) = groups.first().and_then(|g| g.first()) {
        let vas: Vec<String> = first
            .split(' ')
            .filter(|t| t.starts_with("0x"))
            .map(|t| t.split('=').next().unwrap_or(t).to_string())
            .take(8)
            .collect();
        if !vas.is_empty() {
            tail.push(format!("next: lyse view {} --c", vas.join(" ")));
        }
    }
    Ok(Report {
        head,
        groups,
        tail,
        exit: ExitCode::Success,
    })
}

// ---------------------------------------------------------------------------
// consts
// ---------------------------------------------------------------------------

/// One search pattern and its description (hex only, never decoded text).
struct Needle {
    bytes: Vec<u8>,
    desc: String,
}

/// Parse `0xIMM` (u32/u64, both byte orders), `hex:`/bare even-length hex bytes, or
/// `str:`/other text (UTF-8 and UTF-16LE).
fn parse_needles(arg: &str) -> Result<(Vec<Needle>, Option<u64>), CliError> {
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
            out.push(Needle {
                bytes: w.to_le_bytes().to_vec(),
                desc: format!("u32le {}", hex_encode(&w.to_le_bytes())),
            });
            if w.swap_bytes() != w {
                out.push(Needle {
                    bytes: w.to_be_bytes().to_vec(),
                    desc: format!("u32be {}", hex_encode(&w.to_be_bytes())),
                });
            }
        } else {
            out.push(Needle {
                bytes: v.to_le_bytes().to_vec(),
                desc: format!("u64le {}", hex_encode(&v.to_le_bytes())),
            });
            out.push(Needle {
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
            vec![Needle {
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
            Needle {
                desc: format!("text utf8 {}B", utf8.len()),
                bytes: utf8,
            },
            Needle {
                desc: format!("text utf16le {}B", utf16.len()),
                bytes: utf16,
            },
        ],
        None,
    ))
}

/// Every offset of `needle` in `hay`, up to `cap`.
fn find_all(hay: &[u8], needle: &[u8], cap: usize) -> Vec<usize> {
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

/// Needle index of hits found by the AArch64 `movz`/`movn`/`movk` decoder.
const MOV_IMM_NEEDLE: usize = usize::MAX;

/// Start VAs of the AArch64 `movz`/`movn` (+ `movk`) sequences in `code` (mapped at
/// `va`) whose final value is exactly `v`, up to `cap`, in address order. A sequence
/// that passes through `v` and then gets another `movk` builds a different constant and
/// does not count; a lone `movz`/`movn` counts when it alone is `v`.
pub(crate) fn mov_imm_sites(code: &[u8], va: u64, v: u64, cap: usize) -> Vec<u64> {
    let skip = va.wrapping_neg() & 3;
    let Some(words) = code.get(skip as usize..) else {
        return Vec::new();
    };
    // Sequence start VA -> whether its latest value is `v`.
    let mut last_is_v: BTreeMap<u64, bool> = BTreeMap::new();
    semantics::scan_aarch64_mov_imms(words, va + skip, true, |m| {
        if m.val == v {
            last_is_v.insert(m.va, true);
        } else if let Some(hit) = last_is_v.get_mut(&m.va) {
            *hit = false;
        }
    });
    last_is_v
        .into_iter()
        .filter_map(|(site, hit)| hit.then_some(site))
        .take(cap)
        .collect()
}

/// Where a pattern occurrence lives.
enum HitSite {
    /// Inside a code segment (with owning function VA when inside a recorded function).
    Code { fn_va: Option<u64> },
    /// In data: the containing object (an `xref` target) and the functions referencing it.
    Data {
        obj: Option<u64>,
        fns: Vec<u64>,
        str_handle: Option<String>,
    },
}

fn consts(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    arg: &str,
    limit: usize,
) -> Result<Report, CliError> {
    let (needles, imm) = parse_needles(arg)?;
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
    let mov_target =
        imm.filter(|_| semantics::is_aarch64_format(semantics::workspace_format(snap).as_deref()));
    // (va, needle index or `MOV_IMM_NEEDLE`, segment index)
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
                truncated |= found.len() >= left;
                hits.extend(found.into_iter().map(|va| (va, MOV_IMM_NEEDLE, si)));
            }
        }
        for (ni, n) in needles.iter().enumerate() {
            let left = MAX_CONST_HITS.saturating_sub(hits.len());
            if left == 0 {
                truncated = true;
                break;
            }
            for off in find_all(&buf, &n.bytes, left) {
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
    let mut lines: Vec<Vec<String>> = Vec::new();
    let (mut n_code, mut n_data) = (0usize, 0usize);
    for &(va, ni, si) in &hits {
        let seg = &segs[si];
        let in_fn = snap.fn_containing(va)?;
        let site = match (seg.is_code(), in_fn) {
            (true, Some((fn_va, _))) => HitSite::Code { fn_va: Some(fn_va) },
            // A decoded `mov` sequence outside every function: code, but no owner.
            (true, None) if ni == MOV_IMM_NEEDLE => HitSite::Code { fn_va: None },
            _ => {
                let obj = snap.object_start(va, OBJECT_WINDOW)?;
                let fns = match obj {
                    Some(o) => snap.fns_referencing(o, 16)?,
                    None => Vec::new(),
                };
                HitSite::Data {
                    obj,
                    fns,
                    str_handle: snap.str_containing(va),
                }
            }
        };
        let label = needles
            .get(ni)
            .map_or("mov-imm", |n| n.desc.split(' ').next().unwrap_or(""));
        let line = match &site {
            HitSite::Code { fn_va: Some(fn_va) } => {
                n_code += 1;
                per_fn.entry(*fn_va).or_default().0 += 1;
                format!(
                    "0x{va:x} {label} code fn={} (+0x{:x})",
                    va_name(snap, *fn_va),
                    va - fn_va
                )
            }
            HitSite::Code { fn_va: None } => {
                n_code += 1;
                format!("0x{va:x} {label} code")
            }
            HitSite::Data {
                obj,
                fns,
                str_handle,
            } => {
                n_data += 1;
                for f in fns {
                    per_fn.entry(*f).or_default().1 += 1;
                }
                let mut l = format!("0x{va:x} {label} {}", seg.kind);
                if let Some(o) = obj {
                    l.push_str(&format!(" obj=0x{o:x}+0x{:x}", va - o));
                }
                if !fns.is_empty() {
                    let f: Vec<String> = fns.iter().map(|v| format!("0x{v:x}")).collect();
                    l.push_str(&format!(" fns={}", f.join(",")));
                }
                if let Some(h) = str_handle {
                    l.push_str(&format!(" str={h}"));
                }
                l
            }
        };
        if lines.len() < limit {
            lines.push(vec![line]);
        }
    }
    // An immediate may also be used as an address.
    let mut addr_fns: Vec<u64> = Vec::new();
    if let Some(v) = imm {
        addr_fns = snap.fns_referencing(v, 16)?;
        for f in &addr_fns {
            per_fn.entry(*f).or_default().1 += 1;
        }
    }

    let mut descs: Vec<&str> = needles.iter().map(|n| n.desc.as_str()).collect();
    if mov_target.is_some() {
        descs.push("mov-imm aarch64");
    }
    let mut head = vec![format!(
        "# consts {}: hits={} (code={n_code} data={n_data}{}) fns={}",
        descs.join(" | "),
        hits.len(),
        if truncated { ", capped" } else { "" },
        per_fn.len()
    )];
    if !addr_fns.is_empty() {
        let f: Vec<String> = addr_fns.iter().map(|v| va_name(snap, *v)).collect();
        head.push(format!("# referenced as an address by: {}", f.join(" ")));
    }
    let mut ranked: Vec<(&u64, &(usize, usize))> = per_fn.iter().collect();
    ranked.sort_by_key(|(va, (c, d))| (std::cmp::Reverse(c + d), **va));
    if !ranked.is_empty() {
        let items: Vec<String> = ranked
            .iter()
            .take(16)
            .map(|(va, (c, d))| format!("{}(code={c},data={d})", va_name(snap, **va)))
            .collect();
        head.push(format!("# fns: {}", items.join(" ")));
    }
    let mut tail = Vec::new();
    if hits.len() > lines.len() {
        tail.push(format!(
            "# {} more hit(s) not listed (--limit up to 100)",
            hits.len() - lines.len()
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
    let exit = if hits.is_empty() && addr_fns.is_empty() {
        ExitCode::NotFound
    } else {
        ExitCode::Success
    };
    Ok(Report {
        head,
        groups: lines,
        tail,
        exit,
    })
}

// ---------------------------------------------------------------------------
// suspicious
// ---------------------------------------------------------------------------

/// Dangerous import classes and their weights. Names are matched after stripping
/// leading underscores, `__isoc99_`, and a `_chk` suffix.
const DANGER: &[(&str, u32, &[&str])] = &[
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

fn danger_of(token: &str) -> Option<(&'static str, u32, String)> {
    let mut n = token.trim_start_matches('_').to_ascii_lowercase();
    if let Some(rest) = n.strip_prefix("isoc99_") {
        n = rest.to_string();
    }
    if let Some(rest) = n.strip_suffix("_chk") {
        n = rest.to_string();
    }
    DANGER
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

fn suspicious(snap: &WorkspaceSnapshot, limit: usize) -> Result<Report, CliError> {
    let schema = FactsSchema::load(&snap.facts);
    let rows = snap.load_functions_for_view(true, FnSort::Va)?;
    let app: HashSet<u64> = rows.iter().map(|r| r.va).collect();

    // Dangerous import calls per application function; a library thunk (PLT stub)
    // passes its import on to its own callers.
    let mut danger: HashMap<u64, BTreeMap<String, u32>> = HashMap::new();
    if schema.has_call_graph() {
        for imp in snap.imports(&schema)? {
            let Some((_, weight, name)) = imp.token.as_deref().and_then(danger_of) else {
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

    let mut scored: Vec<(u32, &crate::db::FnViewRow)> = rows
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
            (flags + complexity + d, r)
        })
        .collect();
    scored.sort_by_key(|(s, r)| (std::cmp::Reverse(*s), std::cmp::Reverse(r.size), r.va));

    let head = vec![format!(
        "# suspicious: top {} of {} app functions (score = fn.flags + blocks/calls/strs + dangerous imports)",
        limit.min(scored.len()),
        scored.len()
    )];
    let mut groups = Vec::new();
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
        if let Some(n) = r.name.as_deref().filter(|n| is_printable_name(n)) {
            line.push_str(&format!(" name={n}"));
        }
        groups.push(vec![line]);
    }
    let mut tail = Vec::new();
    let top: Vec<String> = scored
        .iter()
        .take(3)
        .map(|(_, r)| format!("0x{:x}", r.va))
        .collect();
    if !top.is_empty() {
        tail.push(format!(
            "next: lyse view {} --c --rodata | lyse query paths --to <import>",
            top.join(" ")
        ));
    }
    Ok(Report {
        head,
        groups,
        tail,
        exit: ExitCode::Success,
    })
}

fn io_err(e: io::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: stdout write failed: {}", e.kind()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needles_parse_immediates_hex_and_text() {
        let (n, imm) = parse_needles("0xedb88320").unwrap();
        assert_eq!(imm, Some(0xedb8_8320));
        assert_eq!(n[0].bytes, vec![0x20, 0x83, 0xb8, 0xed]);
        assert_eq!(n[1].bytes, vec![0xed, 0xb8, 0x83, 0x20]);
        assert_eq!(n[0].desc, "u32le 2083b8ed");

        let (n, _) = parse_needles("0x736f6d6570736575").unwrap();
        assert_eq!(n[0].bytes, 0x736f_6d65_7073_6575u64.to_le_bytes().to_vec());

        let (n, imm) = parse_needles("637c777b").unwrap();
        assert_eq!(imm, None);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].bytes, vec![0x63, 0x7c, 0x77, 0x7b]);

        let (n, _) = parse_needles("str:abcd").unwrap();
        assert_eq!(n[0].bytes, b"abcd");
        assert_eq!(n[1].bytes, b"a\0b\0c\0d\0");
        // Text is never echoed, only its size.
        assert_eq!(n[0].desc, "text utf8 4B");

        assert!(parse_needles("ab").is_err());
        assert!(parse_needles("hex:abc").is_err());
    }

    #[test]
    fn mov_imm_sites_match_final_aarch64_values_only() {
        let mw = |op: u32, rd: u32, imm: u32, hw: u32| op | (hw << 21) | (imm << 5) | rd;
        let words = [
            mw(0xd280_0000, 0, 0xca87, 0), // 0x2000 movz x0
            mw(0xf280_0000, 0, 0x85eb, 1), // 0x2004 movk: x0 = 0x85ebca87 for now
            mw(0xf280_0000, 0, 0x79b1, 2), // 0x2008
            mw(0xf280_0000, 0, 0x9e37, 3), // 0x200c: x0 = XXH64 prime 1
            mw(0x5280_0000, 1, 0xca87, 0), // 0x2010 movz w1
            mw(0x7280_0000, 1, 0x85eb, 1), // 0x2014: w1 = 0x85ebca87
            0xd65f_03c0,                   // 0x2018 ret
            mw(0x5280_0000, 2, 0x1234, 1), // 0x201c: w2 = 0x12340000 in one movz
            mw(0x9280_0000, 3, 0, 0),      // 0x2020: x3 = !0 in one movn
        ];
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(mov_imm_sites(&code, 0x2000, 0x85eb_ca87, 8), vec![0x2010]);
        assert_eq!(
            mov_imm_sites(&code, 0x2000, 0x9e37_79b1_85eb_ca87, 8),
            vec![0x2000]
        );
        assert_eq!(mov_imm_sites(&code, 0x2000, 0x1234_0000, 8), vec![0x201c]);
        assert_eq!(mov_imm_sites(&code, 0x2000, u64::MAX, 8), vec![0x2020]);
        assert!(mov_imm_sites(&code, 0x2000, 0x85eb_ca87, 0).is_empty());
        // A code buffer that starts off a 4-byte boundary decodes from the next word.
        let mut padded = vec![0u8; 2];
        padded.extend_from_slice(&code);
        assert_eq!(mov_imm_sites(&padded, 0x1ffe, 0x85eb_ca87, 8), vec![0x2010]);
    }

    #[test]
    fn find_all_reports_every_overlapping_match() {
        assert_eq!(find_all(b"aaaa", b"aa", 10), vec![0, 1, 2]);
        assert_eq!(find_all(b"xxabxab", b"ab", 10), vec![2, 5]);
        assert_eq!(find_all(b"xxabxab", b"ab", 1), vec![2]);
        assert!(find_all(b"a", b"ab", 10).is_empty());
    }

    #[test]
    fn danger_names_normalize() {
        assert_eq!(danger_of("system").map(|d| d.0), Some("exec"));
        assert_eq!(
            danger_of("__strcpy_chk").map(|d| d.2),
            Some("strcpy".into())
        );
        assert_eq!(
            danger_of("__isoc99_sscanf").map(|d| d.0),
            Some("unsafe-copy")
        );
        assert_eq!(danger_of("LoadLibraryA").map(|d| d.0), Some("dynload"));
        assert!(danger_of("printf").is_none());
    }
}
