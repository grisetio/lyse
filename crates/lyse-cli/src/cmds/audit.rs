#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{self, Write};

use lyse_proto::exit_code::ExitCode;

use crate::cmds::{parse_hex_va, semantics};
use crate::db::{FactsSchema, WorkspaceSnapshot};
use crate::env::LyseEnv;
use crate::error::CliError;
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

#[derive(Debug, Clone, Default)]
pub struct AuditOpts {
    pub to: Option<String>,
    pub max_depth: Option<usize>,
    pub limit: Option<usize>,
}

const DEFAULT_MAX_DEPTH: usize = 8;
const DEFAULT_PATHS: usize = 20;
const MAX_VISITED: usize = 20_000;

pub fn run_paths(env: &LyseEnv, args: &[String], opts: &AuditOpts) -> Result<ExitCode, CliError> {
    let snap = WorkspaceSnapshot::open(env)?;
    let target = match (opts.to.as_deref(), args) {
        (Some(t), []) => t,
        (None, [t]) => t.as_str(),
        _ => {
            return Err(CliError::usage(
                "E_INVALID_REQUEST: usage: lyse query paths --to <import|sym@...|0xVA> [--max-depth 1..16]",
            ));
        }
    };
    if opts.limit.is_some() {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: --limit does not apply to `query paths`",
        ));
    }
    let report = paths(&snap, target, opts.max_depth.unwrap_or(DEFAULT_MAX_DEPTH))?;
    let mut out = io::stdout().lock();
    report.write(&mut out)?;
    writeln!(out, "{}", snap.manifest.format_footer()).map_err(io_err)?;
    Ok(report.exit)
}

struct Report {
    head: Vec<String>,
    groups: Vec<Vec<String>>,
    tail: Vec<String>,
    exit: ExitCode,
}

impl Report {
    fn write<W: Write>(&self, out: &mut W) -> Result<(), CliError> {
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

fn va_name(snap: &WorkspaceSnapshot, va: u64) -> String {
    match snap.fn_label(va) {
        Some(n) if n != format!("sub_{va:x}") => format!("0x{va:x}={n}"),
        _ => format!("0x{va:x}"),
    }
}

fn echo_safe(s: &str) -> &str {
    let ok = !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b'#' | b':'));
    if ok { s } else { "<target>" }
}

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

pub(crate) fn mov_imm_sites(code: &[u8], va: u64, v: u64, cap: usize) -> Vec<u64> {
    let skip = va.wrapping_neg() & 3;
    let Some(words) = code.get(skip as usize..) else {
        return Vec::new();
    };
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

fn io_err(e: io::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: stdout write failed: {}", e.kind()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mov_imm_sites_match_final_aarch64_values_only() {
        let mw = |op: u32, rd: u32, imm: u32, hw: u32| op | (hw << 21) | (imm << 5) | rd;
        let words = [
            mw(0xd280_0000, 0, 0xca87, 0),
            mw(0xf280_0000, 0, 0x85eb, 1),
            mw(0xf280_0000, 0, 0x79b1, 2),
            mw(0xf280_0000, 0, 0x9e37, 3),
            mw(0x5280_0000, 1, 0xca87, 0),
            mw(0x7280_0000, 1, 0x85eb, 1),
            0xd65f_03c0,
            mw(0x5280_0000, 2, 0x1234, 1),
            mw(0x9280_0000, 3, 0, 0),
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
        let mut padded = vec![0u8; 2];
        padded.extend_from_slice(&code);
        assert_eq!(mov_imm_sites(&padded, 0x1ffe, 0x85eb_ca87, 8), vec![0x2010]);
    }
}
