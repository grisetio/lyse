#![forbid(unsafe_code)]

//! `lyse view <target>... [--c] [--asm] [--wait|--no-wait] [--timeout <s>] [--verify]
//! [--max-bytes <n>] [--lines S[:E]] [--ctx|--no-ctx] [--deref-strings] [--deref-syms]
//! [--rodata] [--depth N] [--outline] [--t3]`,
//! the target-less `lyse view --match <s>|--all` function selections, and the zero-leak
//! `idx/` search modes (§3.1, §3.2, §3.5, §4.4, §6.5, §7.1, INV-OUT-1, INV-RED-1..7).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::FileExt;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use lexopt::prelude::*;
use lyse_frame::{DEFAULT_MAX_BYTES, FrameKind, frame, sha256};
use lyse_proto::attest::{IsolationTier, Verdict};
use lyse_proto::claim::{ClaimCandidate, ClaimKind, ClaimTier, select_winning_claim};
use lyse_proto::exit_code::ExitCode;
use lyse_proto::handle::{Handle, HandleKind};
use lyse_proto::hash::hex_encode;
use lyse_proto::id::{JobId, JobState};
use lyse_proto::manifest::{FnFileHeader, FnRenderKind, RenderEngine};
use lyse_proto::token::is_safe_token;
use lyse_proto::wire::{DaemonRequest, DaemonResponse, TypedError};

use crate::attest::TrustVerifier;
use crate::cmds::check::decode_fail_args;
use crate::cmds::{
    VIEW_DEFAULT_WAIT_SECS, VIEW_T3_DEFAULT_WAIT_SECS, WaitMode, alg_annotate, flag_value, outline,
    parse_claim_tier, parse_hex_va, parse_isolation_tier, parse_max_bytes, parse_timeout_secs,
    parse_u64_any, print_verb_help, rodata,
};
use crate::daemon::{job_status_once, send_request, wait_for_job};
use crate::db::{
    CheckRow, ClaimRow, FnContext, FnRow, FnSort, WorkspaceSnapshot, format_fn_bounds,
    is_canonical_handle, load_check_by_att_id, load_checks_for_claim, load_claim_by_id,
    load_claim_impl_source, load_claim_input_domain, load_fn_claims, open_immutable_ro,
};
use crate::env::LyseEnv;
use crate::error::CliError;
use crate::output::{
    Budget, LineRange, write_fn_file_bounded, write_groups_bounded, write_idx_file_bounded,
};

/// Hard safety cap when reading raw handle bytes from a sample or blob before hashing/framing.
const MAX_HANDLE_READ_BYTES: u64 = 1024 * 1024;

/// Maximum distinct VA targets in one `lyse view` batch.
const MAX_VIEW_TARGETS: usize = 64;

/// Fewest code lines a function view keeps when trailers compete for the cap.
const MIN_CODE_LINES: usize = 12;

/// Fewest lines each function of a batch page gets; more functions go to a `next:` call.
const MIN_BATCH_FN_LINES: usize = 20;

/// VAs listed in the `next:` command of a truncated batch, and the bytes reserved for it.
const BATCH_NEXT_VAS: usize = 16;
const BATCH_NOTE_BYTES: usize = 384;

/// Deepest `--depth` call-graph slice.
const MAX_SLICE_DEPTH: u8 = 3;

/// Output reserved for `--rodata` tables when one view shows several functions, taken
/// before the function bodies split the rest: a 1 KiB `u32` table (34 lines) plus a
/// 256-byte S-box preview line still print instead of being crowded out by callees.
const RODATA_RESERVE: Budget = Budget {
    lines: 50,
    bytes: 8 * 1024,
};

/// Most functions one `--t3` view may escalate (T3 is expensive).
const MAX_T3_TARGETS: usize = 8;

const USAGE: &str = "\
usage: lyse view <target>... [flags]
       lyse view --match <substr> | --all  [function flags]
  targets: 0xVA|VA (batch: 0xA 0xB ...), idx/NAME, claim@ID, att@ID, str@..., sym@...
  function: [--c] [--asm] [--lines S[:E]] [--no-ctx] [--deref-strings] [--deref-syms]
            [--rodata] [--depth 0..3] [--outline] [--t3] [--verify]
            [--no-wait | --wait] [--timeout <s>]  (blocks up to 15 s by default; --t3 120 s)
  --outline: skeleton of a big function with exact --lines S:E per switch/loop/if block
  --rodata: referenced tables up to 1 KiB as hex / C arrays, tagged (aes-sbox, crc32-table, ...)
  --t3: escalate --c to T3 (w-ghidra) decompilation
  no target: --match <substr> (fn names + verified symbols, framed) | --all (app functions)
  idx/strings.tsv: [--match <substr>] [--referenced] [--deref] [--lines S[:E]]
  idx/functions.tsv: [--match <substr>] [--deref-syms] [--app-only] [--sort centrality|size|va] [--lines S[:E]]
  handles: [--max-bytes <n>]";

/// Parsed `lyse view` flags.
#[derive(Debug, Clone)]
struct ViewOpts {
    want_c: bool,
    want_asm: bool,
    wait: WaitMode,
    timeout_secs: Option<u32>,
    verify: bool,
    max_bytes: usize,
    lines: Option<LineRange>,
    ctx: bool,
    deref_strings: bool,
    deref_syms: bool,
    deref: bool,
    needle: Option<String>,
    referenced: bool,
    sort: Option<FnSort>,
    app_only: bool,
    all: bool,
    rodata: bool,
    depth: u8,
    outline: bool,
    t3: bool,
}

enum Target {
    Va(u64),
    Idx(String),
    Claim(String),
    Att(String),
    Handle,
}

fn classify_target(s: &str) -> Result<Target, CliError> {
    if let Some(name) = s.strip_prefix("idx/") {
        return Ok(Target::Idx(name.to_string()));
    }
    if let Some(id) = s.strip_prefix("claim@") {
        if id.is_empty() {
            return Err(CliError::usage("E_INVALID_REQUEST: empty claim id"));
        }
        return Ok(Target::Claim(id.to_string()));
    }
    if let Some(id) = s.strip_prefix("att@") {
        if id.is_empty() {
            return Err(CliError::usage("E_INVALID_REQUEST: empty attestation id"));
        }
        return Ok(Target::Att(id.to_string()));
    }
    if s.starts_with("str@") || s.starts_with("sym@") {
        return Ok(Target::Handle);
    }
    if s.starts_with("0x") || s.starts_with("0X") {
        return parse_hex_va(s).map(Target::Va);
    }
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        return parse_u64_any(s).map(Target::Va);
    }
    Err(CliError::usage(format!(
        "E_INVALID_REQUEST: unrecognized view target '{s}'"
    )))
}

/// Flag summary printed after a parse error (one line).
const FLAGS_HINT: &str = "<0xVA>... [--c] [--asm] [--depth 0..3] [--rodata] [--deref-syms] [--deref-strings] [--outline] [--t3] [--lines S:E] [--no-ctx] [--no-wait] [--timeout <s>] | --match <s> | --all | idx/NAME | str@/sym@/claim@/att@";

pub fn execute(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<ExitCode, CliError> {
    let mut raw_targets: Vec<String> = Vec::new();
    let mut opts = ViewOpts {
        want_c: false,
        want_asm: false,
        wait: WaitMode::Default,
        timeout_secs: None,
        verify: false,
        max_bytes: DEFAULT_MAX_BYTES,
        lines: None,
        ctx: true,
        deref_strings: false,
        deref_syms: false,
        deref: false,
        needle: None,
        referenced: false,
        sort: None,
        app_only: false,
        all: false,
        rodata: false,
        depth: 0,
        outline: false,
        t3: false,
    };

    while let Some(arg) = parser
        .next()
        .map_err(|e| crate::cmds::parse_err("view", e, FLAGS_HINT))?
    {
        match arg {
            Short('h') | Long("help") => return print_verb_help(USAGE),
            Long("ws") => *ws_flag = Some(flag_value(parser)?),
            Long("c") => opts.want_c = true,
            Long("asm") => opts.want_asm = true,
            Long("wait") => opts.wait.set(true)?,
            Long("no-wait") => opts.wait.set(false)?,
            Long("outline") => opts.outline = true,
            Long("t3") => opts.t3 = true,
            Long("verify") => opts.verify = true,
            Long("ctx") => opts.ctx = true,
            Long("no-ctx") => opts.ctx = false,
            Long("deref-strings") => opts.deref_strings = true,
            Long("deref-syms") => opts.deref_syms = true,
            Long("deref") => opts.deref = true,
            Long("referenced") => opts.referenced = true,
            Long("app-only") => opts.app_only = true,
            Long("all") => opts.all = true,
            Long("rodata") => opts.rodata = true,
            Long("depth") => {
                let v = flag_value(parser)?;
                opts.depth = v
                    .parse::<u8>()
                    .ok()
                    .filter(|d| *d <= MAX_SLICE_DEPTH)
                    .ok_or_else(|| {
                        CliError::usage(format!(
                            "E_INVALID_REQUEST: invalid --depth '{v}' (expected 0..={MAX_SLICE_DEPTH})"
                        ))
                    })?;
            }
            Long("timeout") => opts.timeout_secs = Some(parse_timeout_secs(&flag_value(parser)?)?),
            Long("max-bytes") => opts.max_bytes = parse_max_bytes(&flag_value(parser)?)?,
            Long("lines") => opts.lines = Some(LineRange::parse(&flag_value(parser)?)?),
            Long("match") => {
                let v = flag_value(parser)?;
                if v.is_empty() || v.len() > 256 {
                    return Err(CliError::usage(
                        "E_INVALID_REQUEST: --match needs 1..=256 bytes",
                    ));
                }
                opts.needle = Some(v);
            }
            Long("sort") => {
                let v = flag_value(parser)?;
                opts.sort = Some(FnSort::parse(&v).ok_or_else(|| {
                    CliError::usage(format!(
                        "E_INVALID_REQUEST: invalid --sort '{v}' (expected centrality|size|va)"
                    ))
                })?);
            }
            Value(val) => {
                let s = val
                    .into_string()
                    .map_err(|_| CliError::usage("E_INVALID_REQUEST: non-UTF-8 view target"))?;
                raw_targets.push(s);
            }
            _ => return Err(crate::cmds::unexpected_arg("view", arg, FLAGS_HINT)),
        }
    }

    if opts.t3 && opts.want_asm && !opts.want_c {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: --t3 escalates C decompilation; pass --c (with or without --asm)",
        ));
    }
    if opts.t3 {
        opts.want_c = true;
    }
    if raw_targets.is_empty() {
        if !opts.all && opts.needle.is_none() {
            return Err(CliError::usage(format!("E_INVALID_REQUEST: {USAGE}")));
        }
        if opts.all && opts.needle.is_some() {
            return Err(CliError::usage(
                "E_INVALID_REQUEST: --all and --match select functions differently; pass one",
            ));
        }
        reject_flags(
            &opts,
            &[
                ("--deref", opts.deref),
                ("--referenced", opts.referenced),
                ("--sort", opts.sort.is_some()),
                ("--app-only", opts.app_only),
            ],
            "function views",
        )?;
        let env = LyseEnv::from_process(ws_flag.clone());
        return view_selected_functions(&env, &opts);
    }
    let targets = raw_targets
        .iter()
        .map(|t| classify_target(t))
        .collect::<Result<Vec<_>, _>>()?;

    let env = LyseEnv::from_process(ws_flag.clone());

    if targets.iter().all(|t| matches!(t, Target::Va(_))) {
        reject_flags(
            &opts,
            &[
                ("--match", opts.needle.is_some()),
                ("--all", opts.all),
                ("--deref", opts.deref),
                ("--referenced", opts.referenced),
                ("--sort", opts.sort.is_some()),
                ("--app-only", opts.app_only),
            ],
            "function views",
        )?;
        let mut vas: Vec<u64> = Vec::with_capacity(targets.len());
        for t in &targets {
            if let Target::Va(va) = t
                && !vas.contains(va)
            {
                vas.push(*va);
            }
        }
        if vas.len() > MAX_VIEW_TARGETS {
            return Err(CliError::usage(format!(
                "E_INVALID_REQUEST: at most {MAX_VIEW_TARGETS} VAs per `lyse view`"
            )));
        }
        return view_function_set(&env, &vas, &opts, Vec::new());
    }

    if targets.iter().all(|t| matches!(t, Target::Handle)) {
        reject_flags(&opts, &fn_only_flags(&opts), "handle views")?;
        reject_flags(&opts, &idx_filter_flags(&opts), "handle views")?;
        return view_handles(&env, &raw_targets, opts.lines, opts.max_bytes);
    }

    if targets.len() != 1 {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: a batch `lyse view` takes only VAs or only str@/sym@ handles",
        ));
    }
    match targets.into_iter().next() {
        Some(Target::Idx(name)) => {
            reject_flags(&opts, &fn_only_flags(&opts), "idx views")?;
            view_idx(&env, &name, &opts)
        }
        Some(Target::Claim(id)) => {
            reject_flags(&opts, &fn_only_flags(&opts), "claim views")?;
            reject_flags(&opts, &idx_only_flags(&opts), "claim views")?;
            view_claim(&env, &id, opts.verify, opts.max_bytes)
        }
        Some(Target::Att(id)) => {
            reject_flags(&opts, &fn_only_flags(&opts), "attestation views")?;
            reject_flags(&opts, &idx_only_flags(&opts), "attestation views")?;
            view_attestation(&env, &id)
        }
        _ => Err(CliError::internal("E_INTERNAL: unreachable view target")),
    }
}

fn fn_only_flags(opts: &ViewOpts) -> [(&'static str, bool); 10] {
    [
        ("--c", opts.want_c),
        ("--asm", opts.want_asm),
        ("--wait", opts.wait == WaitMode::Explicit),
        ("--no-wait", opts.wait == WaitMode::NoWait),
        ("--deref-strings", opts.deref_strings),
        ("--all", opts.all),
        ("--rodata", opts.rodata),
        ("--depth", opts.depth > 0),
        ("--outline", opts.outline),
        ("--t3", opts.t3),
    ]
}

fn idx_filter_flags(opts: &ViewOpts) -> [(&'static str, bool); 6] {
    [
        ("--match", opts.needle.is_some()),
        ("--deref", opts.deref),
        ("--deref-syms", opts.deref_syms),
        ("--referenced", opts.referenced),
        ("--sort", opts.sort.is_some()),
        ("--app-only", opts.app_only),
    ]
}

fn idx_only_flags(opts: &ViewOpts) -> [(&'static str, bool); 7] {
    [
        ("--match", opts.needle.is_some()),
        ("--deref", opts.deref),
        ("--deref-syms", opts.deref_syms),
        ("--referenced", opts.referenced),
        ("--sort", opts.sort.is_some()),
        ("--app-only", opts.app_only),
        ("--lines", opts.lines.is_some()),
    ]
}

fn reject_flags(_opts: &ViewOpts, flags: &[(&str, bool)], what: &str) -> Result<(), CliError> {
    if let Some((name, _)) = flags.iter().find(|(_, set)| *set) {
        return Err(CliError::usage(format!(
            "E_INVALID_REQUEST: {name} does not apply to {what}"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Function views (single or batched), with miss dispatch and context trailers.
// ---------------------------------------------------------------------------

fn kind_flag(kind: FnRenderKind) -> &'static str {
    match kind {
        FnRenderKind::C => "--c",
        FnRenderKind::Asm => "--asm",
    }
}

/// INV-GEN-2 minimum generation a published `fn/` file of `kind` must carry for `row`.
pub(crate) fn need_gen(row: &FnRow, kind: FnRenderKind) -> u64 {
    match kind {
        FnRenderKind::C => row.c_need_gen,
        FnRenderKind::Asm => row.asm_need_gen,
    }
}

/// What happened to one `(va, kind)` unit that missed the published `fn/` files.
enum MissState {
    Queued(JobId),
    Failed(JobId, Option<TypedError>),
    NotRendered(JobId),
}

/// `view --match` found nothing for a pattern that looks like an immediate or byte
/// string. Never echoes the pattern.
const ZERO_MATCH_HEX_HINT: &str = "# 0 functions matched (note: --match searches function names; to search immediates or bytes use: lyse query consts <0xIMM|hex>)";

/// `true` for `0x`/`0X` and at least 4 hex digits, or at least 6 bare hex digits.
fn looks_like_hex_needle(pat: &str) -> bool {
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    match pat.strip_prefix("0x").or_else(|| pat.strip_prefix("0X")) {
        Some(digits) => digits.len() >= 4 && hex(digits),
        None => pat.len() >= 6 && hex(pat),
    }
}

/// `lyse view --match <s>` / `lyse view --all`: pick the functions, then render them
/// like a VA batch. `--match` always discloses the verified symbol of each match.
fn view_selected_functions(env: &LyseEnv, opts: &ViewOpts) -> Result<ExitCode, CliError> {
    let snap = WorkspaceSnapshot::open(env)?;
    let mut opts = opts.clone();
    let mut notes: Vec<String> = Vec::new();
    let vas = if let Some(needle) = opts.needle.clone() {
        let (vas, total) = match_functions(env, &snap, &needle)?;
        if vas.is_empty() {
            let line = if looks_like_hex_needle(&needle) {
                ZERO_MATCH_HEX_HINT
            } else {
                "# 0 functions matched"
            };
            writeln!(io::stdout().lock(), "{line}").map_err(io_err)?;
            return Ok(ExitCode::Success);
        }
        opts.deref_syms = true;
        if total > vas.len() {
            notes.push(format!(
                "# match: showing {} of {total} matching functions",
                vas.len()
            ));
        } else {
            notes.push(format!("# match: {total} function(s)"));
        }
        vas
    } else {
        let (vas, total) = snap.load_app_fn_vas(MAX_VIEW_TARGETS)?;
        if vas.is_empty() {
            writeln!(io::stdout().lock(), "# 0 app functions").map_err(io_err)?;
            return Ok(ExitCode::Success);
        }
        notes.push(format!("# all: {} of {total} app function(s)", vas.len()));
        vas
    };
    drop(snap);
    view_function_set(env, &vas, &opts, notes)
}

/// Functions whose safe name or verified symbol text contains `needle`
/// (case-insensitive), application functions first, capped at `MAX_VIEW_TARGETS`.
///
/// Returns the selected VAs and the total number of matches. Symbol bytes are read with
/// `pread` and must match their handle's SHA-256 prefix (INV-RED-6); a mismatch is an
/// integrity failure.
fn match_functions(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    needle: &str,
) -> Result<(Vec<u64>, usize), CliError> {
    let needle = needle.to_lowercase();
    let rows = snap.load_fn_match_rows()?;
    let mut sample: Option<File> = None;
    let mut mismatched = 0usize;
    let mut vas: Vec<u64> = Vec::new();
    let mut total = 0usize;
    for r in &rows {
        let hit_name = r
            .name
            .as_deref()
            .filter(|n| is_safe_token(n) || is_sub_name(n))
            .is_some_and(|n| n.to_lowercase().contains(needle.as_str()));
        let mut hit = hit_name;
        if !hit
            && let (Some(s), Some(off), Some(len)) =
                (r.sym.as_deref(), r.sym_file_off, r.sym_byte_len)
            && is_canonical_handle(s)
            && len > 0
            && len <= MAX_HANDLE_READ_BYTES
            && let Ok(handle) = s.parse::<Handle>()
        {
            if sample.is_none() {
                let path = env.sample_path(&snap.slice_sha256);
                sample = Some(File::open(&path).map_err(|_| {
                    CliError::integrity(format!(
                        "E_INTEGRITY_FAILURE: missing sample file {}",
                        path.display()
                    ))
                })?);
            }
            let mut raw = vec![0u8; len as usize];
            if let Some(f) = sample.as_ref()
                && read_exact_at(f, &mut raw, off).is_ok()
            {
                if sha256(&raw)[..6] == handle.hash6 {
                    hit = match_text(&raw, "utf8").contains(needle.as_str());
                } else {
                    mismatched += 1;
                }
            }
        }
        if hit {
            total += 1;
            if vas.len() < MAX_VIEW_TARGETS {
                vas.push(r.va);
            }
        }
    }
    if mismatched > 0 {
        return Err(CliError::integrity(format!(
            "E_INTEGRITY_FAILURE: {mismatched} symbol handles do not match their backing bytes"
        )));
    }
    Ok((vas, total))
}

/// Expand `seeds` with `--depth` (application callees, BFS) and render the set.
fn view_function_set(
    env: &LyseEnv,
    seeds: &[u64],
    opts: &ViewOpts,
    mut notes: Vec<String>,
) -> Result<ExitCode, CliError> {
    if opts.depth == 0 {
        return view_functions(env, seeds, opts, &notes);
    }
    let snap = WorkspaceSnapshot::open(env)?;
    let vas = snap.expand_app_callees(seeds, opts.depth, MAX_VIEW_TARGETS)?;
    drop(snap);
    let added = vas.iter().filter(|v| !seeds.contains(v)).count();
    if added > 0 {
        notes.push(format!(
            "// slice: depth={} expanded {added} app callee(s)",
            opts.depth
        ));
    }
    view_functions(env, &vas, opts, &notes)
}

fn view_functions(
    env: &LyseEnv,
    vas: &[u64],
    opts: &ViewOpts,
    notes: &[String],
) -> Result<ExitCode, CliError> {
    if opts.t3 && vas.len() > MAX_T3_TARGETS {
        return Err(CliError::usage(format!(
            "E_INVALID_REQUEST: --t3 escalates at most {MAX_T3_TARGETS} functions per call"
        )));
    }
    let kinds: &[FnRenderKind] = match (opts.want_c, opts.want_asm) {
        (true, true) => &[FnRenderKind::C, FnRenderKind::Asm],
        (false, true) => &[FnRenderKind::Asm],
        _ => &[FnRenderKind::C],
    };
    let mut snap = WorkspaceSnapshot::open(env)?;
    let mut rows: Vec<FnRow> = Vec::with_capacity(vas.len());
    for &va in vas {
        rows.push(snap.lookup_fn(va)?.ok_or_else(|| {
            CliError::not_found(format!(
                "E_NOT_FOUND: function 0x{va:x} not found in facts.db"
            ))
        })?);
    }

    // `--t3` wants a T3 (`w-ghidra`) C render. A fresh render from another engine is kept
    // as a fallback to show while the T3 job runs or when it yields nothing.
    let deep = |kind: FnRenderKind| opts.t3 && kind == FnRenderKind::C;
    let is_deep_render = |content: &str| file_engine(content) == Some(RenderEngine::Ghidra);
    let mut files: HashMap<(u64, FnRenderKind), (PathBuf, String)> = HashMap::new();
    let mut fallback: HashMap<(u64, FnRenderKind), (PathBuf, String)> = HashMap::new();
    let mut misses: Vec<(u64, FnRenderKind)> = Vec::new();
    for row in &rows {
        for &kind in kinds {
            match read_fresh_fn_file(&snap.ws_dir, row.entry_va, kind, need_gen(row, kind)) {
                Some(hit) if deep(kind) && !is_deep_render(&hit.1) => {
                    fallback.insert((row.entry_va, kind), hit);
                    misses.push((row.entry_va, kind));
                }
                Some(hit) => {
                    files.insert((row.entry_va, kind), hit);
                }
                None => misses.push((row.entry_va, kind)),
            }
        }
    }

    let single_unit = vas.len() * kinds.len() == 1;
    let mut miss_state: HashMap<(u64, FnRenderKind), MissState> = HashMap::new();
    // First job still running when the implicit wait bound expired, and that bound.
    let mut still_running: Option<(JobId, u32)> = None;
    if !misses.is_empty() {
        // Dispatch every miss before waiting on any: `lysed` coalesces and runs them concurrently.
        let sock = env.daemon_sock();
        let implicit = if opts.t3 {
            VIEW_T3_DEFAULT_WAIT_SECS
        } else {
            VIEW_DEFAULT_WAIT_SECS
        };
        let t_secs = opts.wait.timeout_secs(opts.timeout_secs, implicit);
        let blocks = opts.wait.blocks();
        let mut jobs: Vec<JobId> = Vec::new();
        for &(va, kind) in &misses {
            let job_id = if deep(kind) {
                dispatch_view_deep(&sock, &snap, va)?
            } else {
                dispatch_view_miss(&sock, &snap, va, kind, blocks, t_secs)?
            };
            if !jobs.contains(&job_id) {
                jobs.push(job_id);
            }
            miss_state.insert((va, kind), MissState::Queued(job_id));
        }

        if !blocks {
            let first = jobs[0];
            let _ = writeln!(
                io::stderr(),
                "# miss: queued {first}; drop --no-wait to block and print (view blocks by default)"
            );
            if files.is_empty() && fallback.is_empty() {
                let mut out = io::stdout().lock();
                for j in &jobs {
                    writeln!(out, "{j}").map_err(io_err)?;
                }
                return Ok(ExitCode::Miss);
            }
        } else {
            let deadline = Instant::now() + std::time::Duration::from_secs(u64::from(t_secs));
            let mut outcome: HashMap<JobId, (JobState, Option<TypedError>)> = HashMap::new();
            for &job_id in &jobs {
                if still_running.is_some() {
                    // The implicit bound passed: pick up jobs that already ended, without waiting.
                    if let Ok(Some(t)) = job_status_once(&sock, job_id) {
                        outcome.insert(job_id, (t.state, t.error));
                    }
                    continue;
                }
                let left_ms = deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis();
                let left = u32::try_from(left_ms.div_ceil(1000)).unwrap_or(u32::MAX);
                match wait_for_job(&sock, job_id, left.max(1)) {
                    Ok(terminal) => {
                        outcome.insert(job_id, (terminal.state, terminal.error));
                    }
                    // Only the implicit bound degrades to a miss; `--wait` keeps E_TIMEOUT.
                    Err(e) if e.code == ExitCode::Timeout && opts.wait == WaitMode::Default => {
                        still_running = Some((job_id, t_secs));
                    }
                    Err(e) => return Err(e),
                }
            }
            if single_unit
                && fallback.is_empty()
                && let Some((state, err)) = outcome.get(&jobs[0])
                && matches!(state, JobState::Failed | JobState::Canceled)
            {
                let j = jobs[0];
                return Err(match err {
                    Some(e) => CliError::job_failed(format!("job {j} failed: {e}")),
                    None => CliError::job_failed(format!("job {j} failed")),
                });
            }

            // Reopen the snapshot to read newly published files and fresh need_gen values.
            snap = WorkspaceSnapshot::open(env)?;
            for &(va, kind) in &misses {
                let Some(MissState::Queued(job_id)) = miss_state.remove(&(va, kind)) else {
                    continue;
                };
                let finished = match outcome.get(&job_id) {
                    Some((JobState::Failed | JobState::Canceled, err)) => {
                        miss_state.insert((va, kind), MissState::Failed(job_id, *err));
                        continue;
                    }
                    Some(_) => true,
                    None => false,
                };
                let fresh_need = snap.lookup_fn(va)?.map_or(0, |r| need_gen(&r, kind));
                let state = match read_fresh_fn_file(&snap.ws_dir, va, kind, fresh_need) {
                    Some(hit) if !deep(kind) || is_deep_render(&hit.1) => {
                        fallback.remove(&(va, kind));
                        files.insert((va, kind), hit);
                        continue;
                    }
                    Some(hit) => {
                        fallback.insert((va, kind), hit);
                        if finished {
                            MissState::NotRendered(job_id)
                        } else {
                            MissState::Queued(job_id)
                        }
                    }
                    None if finished => MissState::NotRendered(job_id),
                    None => MissState::Queued(job_id),
                };
                miss_state.insert((va, kind), state);
            }
            if files.is_empty()
                && fallback.is_empty()
                && miss_state
                    .values()
                    .all(|m| matches!(m, MissState::NotRendered(_) | MissState::Queued(_)))
            {
                let mut out = io::stdout().lock();
                for j in &jobs {
                    writeln!(out, "{j}").map_err(io_err)?;
                }
                drop(out);
                still_running_hint(still_running);
                return Ok(ExitCode::Miss);
            }
        }
    }

    // `--t3` units without a T3 render show the freshest other render, labeled.
    let mut unit_notes: HashMap<(u64, FnRenderKind), String> = HashMap::new();
    for (key, hit) in fallback {
        if files.contains_key(&key) {
            continue;
        }
        let engine = file_engine(&hit.1).map_or("unknown", |e| e.as_str());
        let why = match miss_state.get(&key) {
            Some(MissState::Queued(j)) => format!("T3 job {j} queued"),
            Some(MissState::Failed(j, Some(e))) => format!("T3 job {j} failed: {e}"),
            Some(MissState::Failed(j, None)) => format!("T3 job {j} failed"),
            Some(MissState::NotRendered(j)) => {
                format!("T3 job {j} finished without a w-ghidra render")
            }
            None => "no T3 render".to_string(),
        };
        if matches!(miss_state.get(&key), Some(MissState::NotRendered(_))) {
            miss_state.remove(&key);
        }
        unit_notes.insert(
            key,
            format!("// t3 0x{:x}: {why}; showing engine={engine}", key.0),
        );
        files.insert(key, hit);
    }

    // Render every VA under one shared INV-OUT-1 budget, split fairly between targets.
    let mut buf: Vec<u8> = Vec::with_capacity(8 * 1024);
    let mut remaining = Budget::FULL;
    let mut integrity_failed = false;
    let mut saw_sym_handle = false;
    let mut capped: Vec<String> = Vec::new();
    for note in notes {
        if remaining.fits(note, Budget { lines: 0, bytes: 0 }) {
            buf.extend_from_slice(note.as_bytes());
            buf.push(b'\n');
            remaining = remaining.saturating_sub(Budget::of_lines(std::slice::from_ref(note)));
        }
    }
    // Several functions with `--rodata`: render the tables first, within their own
    // reserve, so `--depth` callee bodies cannot starve them. Each table prints once,
    // after the first function that references it.
    let mut reserved_rodata: RodataGroups = HashMap::new();
    if opts.rodata && rows.len() > 1 {
        let (groups, cost) = reserve_rodata(env, &snap, &rows, RODATA_RESERVE)?;
        reserved_rodata = groups;
        remaining = remaining.saturating_sub(cost);
    }
    let mut inline_rodata: Option<rodata::InlineRodataResolver> = None;
    for (gi, row) in rows.iter().enumerate() {
        let left = rows.len() - gi;
        // Reserve 1 line when more functions follow so a batch continuation note fits inside INV-OUT-1.
        let reserve = usize::from(left > 1);
        let usable = Budget {
            lines: remaining.lines.saturating_sub(reserve),
            bytes: remaining.bytes.saturating_sub(reserve * BATCH_NOTE_BYTES),
        };
        // Split the budget over at most as many functions as can each get
        // `MIN_BATCH_FN_LINES`; the rest go to a follow-up call instead of a few useless
        // lines each. Lines a small function leaves unused flow to the next one.
        let fit = (usable.lines / MIN_BATCH_FN_LINES).max(1);
        let share = usable.share(left.min(fit));
        if remaining.lines <= reserve
            || usable.bytes < 64
            || share.lines == 0
            || share.bytes < 64
            || (gi > 0 && share.lines < MIN_BATCH_FN_LINES)
        {
            let rest: Vec<String> = rows[gi..]
                .iter()
                .take(BATCH_NEXT_VAS)
                .map(|r| format!("0x{:x}", r.entry_va))
                .collect();
            let mut flags: Vec<&str> = kinds.iter().map(|&k| kind_flag(k)).collect();
            for (flag, set) in [
                ("--wait", opts.wait == WaitMode::Explicit),
                ("--no-wait", opts.wait == WaitMode::NoWait),
                ("--no-ctx", !opts.ctx),
                ("--deref-syms", opts.deref_syms),
                ("--deref-strings", opts.deref_strings),
                ("--rodata", opts.rodata),
                ("--outline", opts.outline),
                ("--t3", opts.t3),
            ] {
                if set {
                    flags.push(flag);
                }
            }
            let full = format!(
                "# batch truncated: {left} more function(s) omitted (output cap); next: lyse view {} {}",
                rest.join(" "),
                flags.join(" ")
            );
            let short = format!("# batch truncated: {left} more omitted");
            // Tables of omitted functions were already budgeted: print them anyway.
            for r in &rows[gi..] {
                for line in reserved_rodata
                    .remove(&r.entry_va)
                    .into_iter()
                    .flatten()
                    .flatten()
                {
                    buf.extend_from_slice(line.as_bytes());
                    buf.push(b'\n');
                }
            }
            let empty = Budget { lines: 0, bytes: 0 };
            let note = if remaining.fits(&full, empty) {
                Some(full)
            } else if remaining.fits(&short, empty) {
                Some(short)
            } else {
                None
            };
            if let Some(note) = note {
                buf.extend_from_slice(note.as_bytes());
                buf.push(b'\n');
            }
            break;
        }
        // Keep every trailer unit atomic so framed untrusted blocks (`--deref-strings`,
        // `--deref-syms`) are never split mid-frame (INV-RED-6).
        let mut trailer: Vec<Vec<String>> = Vec::new();
        let mut deferred_solve_hint: Option<String> = None;
        if (opts.ctx || opts.deref_strings || opts.deref_syms || opts.rodata || opts.outline)
            && let Some(mut ctx) = snap.load_fn_context(row.entry_va)?
        {
            filter_nul_terminated_data_refs(env, &snap, &mut ctx.data_refs);
            if ctx.sym.is_some() {
                saw_sym_handle = true;
            }
            // Explicit disclosures share half of this function's budget. The symbol group
            // comes first: for `--match` it is the reason the function was selected.
            let mut disclose = share.share(2);
            if opts.deref_syms
                && let Some((group, bad)) = deref_fn_sym(env, &snap, &ctx, opts.max_bytes)
            {
                integrity_failed |= bad;
                let cost = Budget::of_lines(&group);
                if cost.lines <= disclose.lines && cost.bytes <= disclose.bytes {
                    disclose = disclose.saturating_sub(cost);
                    trailer.push(group);
                } else if let Some(h) = ctx.sym.as_deref() {
                    let notice = format!("// sym {h}: not shown (output cap); use lyse view {h}");
                    let cost = Budget::of_lines(std::slice::from_ref(&notice));
                    disclose = disclose.saturating_sub(cost);
                    trailer.push(vec![notice]);
                }
            }
            if opts.ctx || opts.outline {
                trailer.extend(ctx_lines(&ctx).into_iter().map(|l| vec![l]));
                // Indexed stack-bounds fact (`fn_bounds`), one closed-label line.
                if let Some(line) = snap
                    .load_fn_bounds(row.entry_va)
                    .as_ref()
                    .and_then(format_fn_bounds)
                {
                    trailer.push(vec![line]);
                }
            }
            // Without `--rodata`, one `// bind:` line names the `--data` flags for the
            // referenced tables (no bytes), so `calc`/`claim` need no extra lookup. Tables
            // the render names as `dat_<hex>` but `xref` missed are bound too.
            let mut solve_tail: Vec<String> = Vec::new();
            let rendered_vas: Vec<u64> = if opts.ctx && !opts.outline {
                kinds
                    .iter()
                    .filter_map(|&k| files.get(&(row.entry_va, k)))
                    .flat_map(|(_, content)| rodata::dat_vas_in(content))
                    .collect()
            } else {
                Vec::new()
            };
            if opts.ctx
                && !opts.rodata
                && !opts.outline
                && (!ctx.data_refs.is_empty() || !rendered_vas.is_empty())
                && let Some(line) = inline_rodata
                    .get_or_insert_with(|| rodata::InlineRodataResolver::load(env, &snap))
                    .compact_bind_line_for_vas(&snap, &ctx.data_refs, &rendered_vas)
            {
                solve_tail.push(line.clone());
                trailer.push(vec![line]);
            }
            if opts.outline
                && !opts.rodata
                && let Some(line) = rodata::table_summary(env, &snap, &ctx)
            {
                trailer.push(vec![line]);
            }
            if opts.deref_strings {
                let (groups, bad) = deref_fn_strings(env, &snap, &ctx, opts.max_bytes, disclose);
                integrity_failed |= bad;
                for g in &groups {
                    disclose = disclose.saturating_sub(Budget::of_lines(g));
                }
                trailer.extend(groups);
            }
            if opts.rodata && rows.len() == 1 {
                let groups = rodata::previews(env, &snap, &ctx, disclose);
                for g in &groups {
                    solve_tail.extend(g.iter().cloned());
                }
                trailer.extend(groups);
            } else if opts.rodata
                && let Some(groups) = reserved_rodata.get(&row.entry_va)
            {
                for g in groups {
                    solve_tail.extend(g.iter().cloned());
                }
            }
            // In `--rodata` mode, also bind `ctx.data_refs` and the rendered `dat_<hex>` VAs
            // (previews may be trimmed by the disclosure budget), so `solve_hint` sees them too.
            if opts.ctx
                && opts.rodata
                && !opts.outline
                && !rendered_vas.is_empty()
                && let Some(line) = inline_rodata
                    .get_or_insert_with(|| rodata::InlineRodataResolver::load(env, &snap))
                    .compact_bind_line_for_vas(&snap, &ctx.data_refs, &rendered_vas)
            {
                solve_tail.push(line);
            }
            // Optional `// solve:` hint uses indexed `fn_algo` + `fn.flags` + bind/rodata
            // tail (skips live semantics scan to keep `view` latency minimal) and is pushed
            // after claims below so it never crowds out requested disclosures.
            if opts.ctx && !opts.outline {
                let has_algo = crate::cmds::dossier::has_specific_indexed_algo(&snap, row.entry_va);
                deferred_solve_hint = crate::cmds::dossier::solve_hint(
                    row.entry_va,
                    ctx.flags,
                    has_algo,
                    &solve_tail,
                );
            }
        }
        let mut claims_buf: Vec<u8> = Vec::new();
        print_fn_claims_trailer(env, &snap, row, opts.verify, &mut claims_buf)?;
        trailer.extend(
            String::from_utf8_lossy(&claims_buf)
                .lines()
                .map(|l| vec![l.to_string()]),
        );
        if let Some(hint) = deferred_solve_hint {
            trailer.push(vec![hint]);
        }

        // Enforce INV-OUT-1 strictly across code + atomic trailer groups together. Keep
        // room for `MIN_CODE_LINES` of code, or for all of it when the function is shorter.
        let code_need: usize = kinds
            .iter()
            .map(|&k| {
                files
                    .get(&(row.entry_va, k))
                    .map_or(1, |(_, content)| content.lines().count())
            })
            .sum();
        let min_code_lines = MIN_CODE_LINES.min(code_need).min(share.lines);
        let max_trailer_lines = share.lines.saturating_sub(min_code_lines);
        let max_trailer_bytes = share.bytes.saturating_sub(256.min(share.bytes));
        let mut kept_trailer: Vec<Vec<String>> = Vec::new();
        let mut trailer_cost = Budget { lines: 0, bytes: 0 };
        for group in trailer {
            let cost = Budget::of_lines(&group);
            if trailer_cost.lines + cost.lines > max_trailer_lines
                || trailer_cost.bytes + cost.bytes > max_trailer_bytes
            {
                break;
            }
            trailer_cost.lines += cost.lines;
            trailer_cost.bytes += cost.bytes;
            kept_trailer.push(group);
        }

        let code_budget = share.saturating_sub(trailer_cost);
        let mut used = Budget { lines: 0, bytes: 0 };
        for (ki, &kind) in kinds.iter().enumerate() {
            let mut kshare = code_budget.saturating_sub(used).share(kinds.len() - ki);
            if kshare.lines == 0 || kshare.bytes == 0 {
                break;
            }
            let key = (row.entry_va, kind);
            if let Some((path, content)) = files.get(&key) {
                if let Some(note) = unit_notes.get(&key)
                    && kshare.lines > 1
                    && note.len() + 1 < kshare.bytes
                {
                    buf.extend_from_slice(note.as_bytes());
                    buf.push(b'\n');
                    let cost = Budget::of_lines(std::slice::from_ref(note));
                    used.lines += cost.lines;
                    used.bytes += cost.bytes;
                    kshare = kshare.saturating_sub(cost);
                }
                let next_cmd = format!("lyse view 0x{:x} {}", row.entry_va, kind_flag(kind));
                let skeleton = if opts.outline && opts.lines.is_none() {
                    outline::outline_lines(row.entry_va, kind, content)
                } else {
                    None
                };
                let u = match skeleton {
                    Some(lines) => write_lines_bounded(&lines, kshare, &mut buf),
                    None => {
                        let annotated;
                        let mut render_text: &str = if rodata::has_dat_ref(content) {
                            let resolver = inline_rodata.get_or_insert_with(|| {
                                rodata::InlineRodataResolver::load(env, &snap)
                            });
                            annotated = resolver.annotate_content(content);
                            &annotated
                        } else {
                            content
                        };
                        let alg_annotated;
                        if kind == FnRenderKind::C {
                            alg_annotated = alg_annotate::annotate_c_lines(render_text);
                            render_text = &alg_annotated;
                        }
                        let u = write_fn_file_bounded(
                            path,
                            render_text,
                            opts.lines,
                            kshare,
                            &next_cmd,
                            &mut buf,
                        )?;
                        if opts.lines.is_none() && u.lines < render_text.lines().count() {
                            capped.push(format!("0x{:x} {}", row.entry_va, kind_flag(kind)));
                        }
                        u
                    }
                };
                used.lines += u.lines;
                used.bytes += u.bytes;
            } else {
                let note = match miss_state.get(&key) {
                    Some(MissState::Queued(j)) => format!(
                        "# miss 0x{:x} {}: queued {j}",
                        row.entry_va,
                        kind_flag(kind)
                    ),
                    Some(MissState::Failed(j, Some(e))) => format!(
                        "# miss 0x{:x} {}: job {j} failed: {e}",
                        row.entry_va,
                        kind_flag(kind)
                    ),
                    Some(MissState::Failed(j, None)) => format!(
                        "# miss 0x{:x} {}: job {j} failed",
                        row.entry_va,
                        kind_flag(kind)
                    ),
                    Some(MissState::NotRendered(j)) => format!(
                        "# miss 0x{:x} {}: job {j} finished without a fresh fn/ file",
                        row.entry_va,
                        kind_flag(kind)
                    ),
                    None => format!("# miss 0x{:x} {}", row.entry_va, kind_flag(kind)),
                };
                if note.len() < kshare.bytes {
                    buf.extend_from_slice(note.as_bytes());
                    buf.push(b'\n');
                    used.lines += 1;
                    used.bytes += note.len() + 1;
                }
            }
        }
        let avail_trailer = usable.saturating_sub(used);
        let mut t_used = Budget { lines: 0, bytes: 0 };
        for group in &kept_trailer {
            let cost = Budget::of_lines(group);
            if t_used.lines + cost.lines > avail_trailer.lines
                || t_used.bytes + cost.bytes > avail_trailer.bytes
            {
                break;
            }
            for line in group {
                buf.extend_from_slice(line.as_bytes());
                buf.push(b'\n');
            }
            t_used.lines += cost.lines;
            t_used.bytes += cost.bytes;
        }
        used.lines += t_used.lines;
        used.bytes += t_used.bytes;
        remaining = remaining.saturating_sub(used);
        // Reserved `--rodata` tables follow their function; their cost was taken up front.
        for line in reserved_rodata
            .remove(&row.entry_va)
            .into_iter()
            .flatten()
            .flatten()
        {
            buf.extend_from_slice(line.as_bytes());
            buf.push(b'\n');
        }
    }

    let mut out = io::stdout().lock();
    out.write_all(&buf).map_err(io_err)?;
    if saw_sym_handle && !opts.deref_syms {
        let _ = writeln!(
            io::stderr(),
            "# note: this binary has redacted symbol names (sym@...); do not guess which sub_<va> matches a function name — resolve via: lyse view <sym@...> or lyse view idx/functions.tsv --match <name>"
        );
    }
    if let Some(first) = capped.first() {
        let _ = writeln!(
            io::stderr(),
            "# hint: {} function view(s) hit the 200-line cap; skeleton with exact --lines ranges: lyse view {first} --outline",
            capped.len()
        );
    }
    out.flush().map_err(io_err)?;
    drop(out);
    still_running_hint(still_running);

    if integrity_failed {
        return Err(CliError::integrity(
            "E_INTEGRITY_FAILURE: a referenced string handle does not match its backing bytes",
        ));
    }
    if miss_state
        .values()
        .any(|m| matches!(m, MissState::Failed(..)))
    {
        return Ok(ExitCode::JobFailed);
    }
    if !miss_state.is_empty() {
        return Ok(ExitCode::Miss);
    }
    Ok(ExitCode::Success)
}

/// `--rodata` groups keyed by the VA of the function they follow.
type RodataGroups = HashMap<u64, Vec<Vec<String>>>;

/// `--rodata` groups of every function in `rows` (in order) within `budget`, each table
/// once. Returns the groups keyed by function VA and the output they use.
fn reserve_rodata(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    rows: &[FnRow],
    budget: Budget,
) -> Result<(RodataGroups, Budget), CliError> {
    let mut out: RodataGroups = HashMap::new();
    let mut seen: HashSet<u64> = HashSet::new();
    let mut used = Budget { lines: 0, bytes: 0 };
    for row in rows {
        let left = budget.saturating_sub(used);
        if left.lines == 0 {
            break;
        }
        let Some(mut ctx) = snap.load_fn_context(row.entry_va)? else {
            continue;
        };
        filter_nul_terminated_data_refs(env, snap, &mut ctx.data_refs);
        ctx.data_refs.retain(|d| seen.insert(d.va));
        let groups = rodata::previews(env, snap, &ctx, left);
        if groups.is_empty() {
            continue;
        }
        for g in &groups {
            let cost = Budget::of_lines(g);
            used.lines += cost.lines;
            used.bytes += cost.bytes;
        }
        out.insert(row.entry_va, groups);
    }
    Ok((out, used))
}

/// Stderr note for a job still running after the implicit wait bound expired.
fn still_running_hint(still_running: Option<(JobId, u32)>) {
    if let Some((job, secs)) = still_running {
        let _ = writeln!(
            io::stderr(),
            "# miss: {job} still running after {secs}s; rerun the same command to keep waiting (or pass --timeout <s>)"
        );
    }
}

/// Write generated lines within `budget`; the last kept line says how many were dropped.
fn write_lines_bounded(lines: &[String], budget: Budget, buf: &mut Vec<u8>) -> Budget {
    let mut used = Budget { lines: 0, bytes: 0 };
    let inner = Budget {
        lines: budget.lines.saturating_sub(1),
        bytes: budget.bytes.saturating_sub(96),
    };
    for (i, line) in lines.iter().enumerate() {
        if !inner.fits(line, used) {
            let note = format!("// outline truncated: {} more line(s)", lines.len() - i);
            if budget.fits(&note, used) {
                buf.extend_from_slice(note.as_bytes());
                buf.push(b'\n');
                used.lines += 1;
                used.bytes += note.len() + 1;
            }
            break;
        }
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        used.lines += 1;
        used.bytes += line.len() + 1;
    }
    used
}

/// Engine named in a `fn/` file's `// lyse gen=` header.
fn file_engine(content: &str) -> Option<RenderEngine> {
    content
        .lines()
        .next()
        .and_then(|l| FnFileHeader::parse_line(l).ok())
        .map(|h| h.engine)
}

/// Send one `ViewDeep` (T3, `w-ghidra`) request and return the accepted job.
/// Always sends `wait: false` so `lysed` returns `JobAccepted` immediately and the
/// caller waits via `wait_for_job` under its shared deadline.
fn dispatch_view_deep(sock: &Path, snap: &WorkspaceSnapshot, va: u64) -> Result<JobId, CliError> {
    let req = DaemonRequest::ViewDeep {
        slice_sha256: snap.slice_sha256,
        entry_va: va,
        wait: false,
        timeout_secs: 0,
    };
    accepted_job(send_request(sock, &req)?, "ViewDeep")
}

/// The job of a `JobAccepted` answer; every other answer is an error.
fn accepted_job(resp: DaemonResponse, what: &str) -> Result<JobId, CliError> {
    match resp {
        DaemonResponse::JobAccepted { job_id, .. } => Ok(job_id),
        DaemonResponse::Unsupported { reasons } => {
            let rs: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
            Err(CliError::unsupported(format!(
                "E_UNSUPPORTED({})",
                rs.join(",")
            )))
        }
        DaemonResponse::Error(err) => Err(CliError::from_typed_error(err)),
        DaemonResponse::JobStatus { .. } => Err(CliError::internal(format!(
            "E_INTERNAL: unexpected JobStatus response to {what}"
        ))),
        DaemonResponse::SolveTransform(_) | DaemonResponse::EvalFn(_) => Err(CliError::internal(
            format!("E_INTERNAL: unexpected solver response to {what}"),
        )),
    }
}

/// Send one `ViewMiss` and return the accepted job.
fn dispatch_view_miss(
    sock: &Path,
    snap: &WorkspaceSnapshot,
    va: u64,
    kind: FnRenderKind,
    wait: bool,
    timeout_secs: u32,
) -> Result<JobId, CliError> {
    let req = DaemonRequest::ViewMiss {
        slice_sha256: snap.slice_sha256,
        entry_va: va,
        kind,
        wait,
        timeout_secs,
    };
    accepted_job(send_request(sock, &req)?, "ViewMiss")
}

/// Bounded on-demand renders for callers outside `view` (`dossier`): send one `ViewMiss`
/// per `(va, kind)` before waiting on any (`lysed` coalesces and runs them concurrently),
/// wait for every job under one shared `timeout_secs` deadline, then reopen the snapshot
/// so newly published `fn/` files and `need_gen` values are visible. A job still running
/// at the deadline stays queued and a failed job is not an error: callers read whatever
/// fresh files exist. Errors only when no request was accepted (`lysed` unreachable,
/// unsupported target, ...), when `lysed` stops answering, or when the reopen fails.
pub(crate) fn materialize_fn_renders(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    targets: &[(u64, FnRenderKind)],
    timeout_secs: u32,
) -> Result<WorkspaceSnapshot, CliError> {
    let sock = env.daemon_sock();
    let mut jobs: Vec<JobId> = Vec::new();
    let mut first_err: Option<CliError> = None;
    for &(va, kind) in targets {
        match dispatch_view_miss(&sock, snap, va, kind, true, timeout_secs) {
            Ok(job_id) if !jobs.contains(&job_id) => jobs.push(job_id),
            Ok(_) => {}
            // `lysed` is gone: the remaining requests would fail the same way.
            Err(e) if e.code == ExitCode::DaemonUnavailable => {
                first_err.get_or_insert(e);
                break;
            }
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    if jobs.is_empty() {
        return Err(first_err.unwrap_or_else(|| {
            CliError::internal("E_INTERNAL: no render targets to materialize")
        }));
    }
    let deadline = Instant::now() + std::time::Duration::from_secs(u64::from(timeout_secs));
    for &job_id in &jobs {
        let left_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis();
        if left_ms == 0 {
            break;
        }
        let left = u32::try_from(left_ms.div_ceil(1000)).unwrap_or(u32::MAX);
        match wait_for_job(&sock, job_id, left) {
            Ok(_) => {}
            Err(e) if e.code == ExitCode::Timeout => break,
            Err(e) => return Err(e),
        }
    }
    WorkspaceSnapshot::open(env)
}

fn is_hex_text(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `sub_<hex>` names are derived from the entry VA, never from target text.
fn is_sub_name(s: &str) -> bool {
    s.strip_prefix("sub_").is_some_and(is_hex_text)
}

/// Compact context trailer: VAs, numbers, safe tokens, and canonical handles only.
fn ctx_lines(ctx: &FnContext) -> Vec<String> {
    use core::fmt::Write as _;
    let mut head = format!("// ctx: fn=0x{:x} sz={}", ctx.va, ctx.size);
    if let Some(b) = ctx.n_blocks {
        let _ = write!(head, " blk={b}");
    }
    if ctx.lib {
        head.push_str(" lib=1");
    }
    if let Some(n) = ctx.name.as_deref().filter(|n| is_safe_token(n)) {
        let _ = write!(head, " name={n}");
    }
    if let Some(s) = ctx.sym.as_deref().filter(|s| is_canonical_handle(s)) {
        let _ = write!(head, " sym={s}");
    }
    if let Some(h) = ctx.fn_hash_short.as_deref().filter(|h| is_hex_text(h)) {
        let _ = write!(head, " hash={h}");
    }
    let tags = lyse_proto::format_fn_flags(ctx.flags);
    if ctx.flags != 0 && tags != "-" {
        let _ = write!(head, " tags={tags}");
    }
    if !ctx.data_refs.is_empty() {
        let vas: Vec<String> = ctx
            .data_refs
            .iter()
            .map(|d| format!("0x{:x}", d.va))
            .collect();
        let _ = write!(head, " data_refs={}", vas.join(" "));
    }
    let mut lines = vec![head];

    let more = |shown: usize, total: u64| {
        let extra = total.saturating_sub(shown as u64);
        if extra > 0 {
            format!(" +{extra}")
        } else {
            String::new()
        }
    };
    if ctx.callers_total > 0 {
        let vas: Vec<String> = ctx.callers.iter().map(|v| format!("0x{v:x}")).collect();
        lines.push(format!(
            "// callers({}): {}{}",
            ctx.callers_total,
            vas.join(" "),
            more(vas.len(), ctx.callers_total)
        ));
    }
    if ctx.callees_total > 0 {
        let items: Vec<String> = ctx
            .callees
            .iter()
            .map(|(va, name)| match name {
                Some(n) => format!("0x{va:x}={n}"),
                None => format!("0x{va:x}"),
            })
            .collect();
        lines.push(format!(
            "// callees({}): {}{}",
            ctx.callees_total,
            items.join(" "),
            more(items.len(), ctx.callees_total)
        ));
    }
    if ctx.strs_total > 0 && !ctx.strs.is_empty() {
        lines.push(format!(
            "// strs({}): {}{}",
            ctx.strs_total,
            ctx.strs.join(" "),
            more(ctx.strs.len(), ctx.strs_total)
        ));
    }
    lines
}

/// `--deref-strings`: atomic framed blocks for the strings `ctx` references (INV-RED-6).
///
/// Returns atomic line groups (never split mid-frame) and whether any handle failed its hash check.
fn deref_fn_strings(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    ctx: &FnContext,
    max_bytes: usize,
    budget: Budget,
) -> (Vec<Vec<String>>, bool) {
    let mut groups: Vec<Vec<String>> = Vec::new();
    let mut used = Budget { lines: 0, bytes: 0 };
    let mut bad = false;
    for (i, h) in ctx.strs.iter().enumerate() {
        let group = match read_verified_handle(env, snap, h) {
            Ok((handle, raw)) => {
                let framed = frame_handle_bytes(handle.kind, &raw, None, max_bytes);
                let mut g = vec![format!("// deref {h} len={}", raw.len())];
                g.extend(framed.lines().map(str::to_string));
                g
            }
            Err(e) => {
                bad |= e.code == ExitCode::IntegrityFailure;
                vec![format!("// deref {h}: {}", error_tag(&e))]
            }
        };
        let cost = Budget::of_lines(&group);
        if used.lines + cost.lines > budget.lines || used.bytes + cost.bytes > budget.bytes {
            let notice = format!(
                "// deref: {} more not shown (output cap); use lyse view str@...",
                ctx.strs.len() - i
            );
            if budget.fits(&notice, used) {
                groups.push(vec![notice]);
            }
            break;
        }
        used.lines += cost.lines;
        used.bytes += cost.bytes;
        groups.push(group);
    }
    (groups, bad)
}

/// `--deref-syms` on a function view: one atomic group with the function's verified
/// symbol (`fn.sym`, resolved through `sym` then `imp`) framed as `kind=sym` (INV-RED-6).
///
/// Returns `None` when the function has no symbol handle; the flag is `true` when the
/// handle failed its hash check.
fn deref_fn_sym(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    ctx: &FnContext,
    max_bytes: usize,
) -> Option<(Vec<String>, bool)> {
    let h = ctx.sym.as_deref().filter(|s| is_canonical_handle(s))?;
    Some(match read_verified_handle(env, snap, h) {
        Ok((handle, raw)) => {
            let framed = frame_handle_bytes(handle.kind, &raw, None, max_bytes);
            let mut g = vec![format!("// sym {h} len={}", raw.len())];
            g.extend(framed.lines().map(str::to_string));
            (g, false)
        }
        Err(e) => (
            vec![format!("// sym {h}: {}", error_tag(&e))],
            e.code == ExitCode::IntegrityFailure,
        ),
    })
}

/// Drop `data_refs` entries that T0 also recorded as a short `str` run when the byte
/// immediately after the run is NUL (a real C string). Binary tables whose prefix
/// happens to be printable ASCII (such as the AES S-box `63 7c 77 7b f2`, `"c|w{"`)
/// have a non-NUL byte after the run and stay visible to `data_refs=` and `--rodata`.
pub(crate) fn filter_nul_terminated_data_refs(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    refs: &mut Vec<crate::db::DataRef>,
) {
    if !refs.iter().any(|d| d.str_byte_len.is_some()) {
        return;
    }
    let sample = File::open(env.sample_path(&snap.slice_sha256)).ok();
    refs.retain(|d| {
        let Some(slen) = d.str_byte_len else {
            return true;
        };
        if d.max_avail <= slen {
            return false;
        }
        let Some(f) = sample.as_ref() else {
            return false;
        };
        let mut next_byte = [0u8; 1];
        read_exact_at(f, &mut next_byte, d.file_off + slen).is_ok() && next_byte[0] != 0
    });
}

/// First token of a CLI error message (`E_...`), never any target text.
fn error_tag(e: &CliError) -> &str {
    e.message.split([':', ' ']).next().unwrap_or("E_INTERNAL")
}

/// Frame raw handle bytes; UTF-16 strings are decoded first so the frame is readable.
fn frame_handle_bytes(kind: HandleKind, raw: &[u8], enc: Option<&str>, max_bytes: usize) -> String {
    let frame_kind = match kind {
        HandleKind::Str => FrameKind::Str,
        HandleKind::Sym => FrameKind::Sym,
    };
    let decoded = enc
        .and_then(|e| decode_utf16(raw, e))
        .map(String::into_bytes);
    let bytes = decoded.as_deref().unwrap_or(raw);
    // `max_bytes` was validated against HARD_MAX_BYTES, so framing cannot fail.
    frame(frame_kind, bytes, max_bytes)
        .map(|f| f.rendered)
        .unwrap_or_default()
}

fn decode_utf16(raw: &[u8], enc: &str) -> Option<String> {
    let be = match enc {
        "utf16le" | "utf-16le" => false,
        "utf16be" | "utf-16be" => true,
        _ => return None,
    };
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| {
            if be {
                u16::from_be_bytes([c[0], c[1]])
            } else {
                u16::from_le_bytes([c[0], c[1]])
            }
        })
        .collect();
    Some(String::from_utf16_lossy(&units))
}

/// Lowercased text of raw string bytes for case-insensitive matching.
fn match_text(raw: &[u8], enc: &str) -> String {
    match decode_utf16(raw, enc) {
        Some(s) => s.to_lowercase(),
        None => String::from_utf8_lossy(raw).to_lowercase(),
    }
}

/// Resolve a canonical handle, read its bytes with `pread`, and verify the SHA-256 prefix.
fn read_verified_handle(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    raw_handle: &str,
) -> Result<(Handle, Vec<u8>), CliError> {
    let handle: Handle = raw_handle
        .parse()
        .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: invalid handle: {e}")))?;
    if handle.to_string() != raw_handle {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: handle must be in canonical form",
        ));
    }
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
    if sha256(&raw)[..6] != handle.hash6 {
        return Err(CliError::integrity(format!(
            "E_INTEGRITY_FAILURE: handle {raw_handle} hash mismatch against backing bytes"
        )));
    }
    Ok((handle, raw))
}

/// Read `fn/<addr>.{c,asm}` and verify INV-GEN-2 freshness (`header.gen >= need_gen`).
pub(crate) fn read_fresh_fn_file(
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
                    if let Some(args) = ck.fail_input_hex.as_deref().and_then(|inp| {
                        load_claim_input_domain(&claims_conn, &cl.claim_id)
                            .and_then(|d| decode_fail_args(&d, inp))
                    }) {
                        writeln!(out, "//   fail_args: {args}").map_err(io_err)?;
                    }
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

// ---------------------------------------------------------------------------
// idx/ views: plain files (handle-only) and explicit zero-leak search modes.
// ---------------------------------------------------------------------------

fn view_idx(env: &LyseEnv, idx_name: &str, opts: &ViewOpts) -> Result<ExitCode, CliError> {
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

    let is_strings = idx_name == "strings.tsv";
    let is_functions = idx_name == "functions.tsv";
    if !is_strings {
        reject_flags(
            opts,
            &[("--deref", opts.deref), ("--referenced", opts.referenced)],
            "this idx file (only idx/strings.tsv)",
        )?;
    }
    if !is_functions {
        reject_flags(
            opts,
            &[
                ("--deref-syms", opts.deref_syms),
                ("--sort", opts.sort.is_some()),
                ("--app-only", opts.app_only),
            ],
            "this idx file (only idx/functions.tsv)",
        )?;
    }
    if !is_strings && !is_functions && opts.needle.is_some() {
        return Err(CliError::usage(
            "E_INVALID_REQUEST: --match applies only to idx/strings.tsv and idx/functions.tsv",
        ));
    }

    let snap = WorkspaceSnapshot::open(env)?;
    if is_strings && (opts.needle.is_some() || opts.deref || opts.referenced) {
        return search_strings(env, &snap, opts);
    }
    if is_functions
        && (opts.needle.is_some() || opts.deref_syms || opts.sort.is_some() || opts.app_only)
    {
        return list_functions(env, &snap, opts);
    }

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
    write_idx_file_bounded(&path, &content, opts.lines, &mut out)?;
    if is_functions && content.contains("sym@") {
        let _ = writeln!(
            io::stderr(),
            "# note: this binary is NOT stripped — sym@ handles hold redacted symbol names; do not guess which sub_<va> matches a name; run: lyse view idx/functions.tsv --match <name> (or --deref-syms) | multi-view: lyse view 0xA 0xB --c --wait"
        );
    } else if is_strings && content.contains("str@") {
        let _ = writeln!(
            io::stderr(),
            "# tip: str@ handles hold redacted strings; search with: lyse view idx/strings.tsv --match <text> (or --deref)"
        );
    }
    Ok(ExitCode::Success)
}

fn fmt_fns(fns: &[u64]) -> String {
    const SHOWN: usize = 8;
    if fns.is_empty() {
        return "-".to_string();
    }
    let mut s = fns
        .iter()
        .take(SHOWN)
        .map(|v| format!("0x{v:x}"))
        .collect::<Vec<_>>()
        .join(",");
    if fns.len() > SHOWN {
        s.push_str(&format!(",+{}", fns.len() - SHOWN));
    }
    s
}

/// Largest gap between two sample-backed strings still read with one `pread`.
const COALESCE_GAP: u64 = 64 * 1024;
/// Largest single coalesced `pread`.
const COALESCE_SPAN: u64 = 1024 * 1024;

/// Read the raw bytes of every row with as few `pread` calls as possible.
///
/// Sample-backed rows are sorted by file offset and read in coalesced spans; blob-backed
/// rows are read one by one. `None` marks a row whose bytes could not be read.
fn read_string_bytes(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    rows: &[crate::db::StrXrefRow],
) -> Result<Vec<Option<Vec<u8>>>, CliError> {
    let mut out: Vec<Option<Vec<u8>>> = vec![None; rows.len()];
    let mut sample_idx: Vec<usize> = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        if r.byte_len > MAX_HANDLE_READ_BYTES {
            continue;
        }
        match r.blob_rel.as_deref().filter(|b| !b.is_empty()) {
            Some(rel) => {
                let Ok(path) = resolve_safe_blob_path(&snap.ws_dir, rel) else {
                    continue;
                };
                let Ok(f) = File::open(&path) else { continue };
                let mut buf = vec![0u8; r.byte_len as usize];
                if read_exact_at(&f, &mut buf, r.file_off).is_ok() {
                    out[i] = Some(buf);
                }
            }
            None => sample_idx.push(i),
        }
    }
    if sample_idx.is_empty() {
        return Ok(out);
    }
    let sample_path = env.sample_path(&snap.slice_sha256);
    let file = File::open(&sample_path).map_err(|_| {
        CliError::integrity(format!(
            "E_INTEGRITY_FAILURE: missing sample file {}",
            sample_path.display()
        ))
    })?;
    sample_idx.sort_by_key(|&i| rows[i].file_off);
    let mut k = 0usize;
    while k < sample_idx.len() {
        let span_start = rows[sample_idx[k]].file_off;
        let mut span_end = span_start + rows[sample_idx[k]].byte_len;
        let mut j = k + 1;
        while j < sample_idx.len() {
            let r = &rows[sample_idx[j]];
            let end = r.file_off + r.byte_len;
            if r.file_off > span_end + COALESCE_GAP
                || end.max(span_end) - span_start > COALESCE_SPAN
            {
                break;
            }
            span_end = span_end.max(end);
            j += 1;
        }
        let mut span = vec![0u8; (span_end - span_start) as usize];
        if read_exact_at(&file, &mut span, span_start).is_ok() {
            for &i in &sample_idx[k..j] {
                let a = (rows[i].file_off - span_start) as usize;
                let b = a + rows[i].byte_len as usize;
                out[i] = Some(span[a..b].to_vec());
            }
        } else {
            // Span crosses EOF: fall back to per-row reads so valid rows still resolve.
            for &i in &sample_idx[k..j] {
                let mut buf = vec![0u8; rows[i].byte_len as usize];
                if read_exact_at(&file, &mut buf, rows[i].file_off).is_ok() {
                    out[i] = Some(buf);
                }
            }
        }
        k = j;
    }
    Ok(out)
}

/// `lyse view idx/strings.tsv [--match S] [--referenced] [--deref] [--lines A:B]`.
///
/// Without `--match`/`--deref` the output is handle-only. With them, every shown string
/// is read via `pread`, verified against its handle's SHA-256 prefix, and printed only
/// inside a `lyse-frame` block (INV-RED-6, INV-OPEN-3).
fn search_strings(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    opts: &ViewOpts,
) -> Result<ExitCode, CliError> {
    let rows = snap.load_strings_with_xrefs(opts.referenced)?;
    let mut out = io::stdout().lock();

    if opts.needle.is_none() && !opts.deref {
        let groups: Vec<Vec<String>> = rows
            .iter()
            .filter(|r| is_canonical_handle(&r.handle))
            .map(|r| {
                vec![format!(
                    "{}\t{}\t{}\t{}\t{}",
                    r.handle,
                    r.va.map_or_else(|| "-".to_string(), |v| format!("0x{v:x}")),
                    r.byte_len,
                    safe_enc(&r.enc),
                    fmt_fns(&r.fn_vas)
                )]
            })
            .collect();
        write_groups_bounded(
            Some("# handle\tva\tbyte_len\tenc\tfns"),
            &groups,
            opts.lines,
            Budget::FULL,
            &mut out,
        )?;
        return Ok(ExitCode::Success);
    }

    let needle = opts.needle.as_deref().map(str::to_lowercase);
    let bytes = read_string_bytes(env, snap, &rows)?;
    let mut groups: Vec<Vec<String>> = Vec::new();
    let mut mismatched = 0usize;
    let mut unreadable = 0usize;
    for (row, raw) in rows.iter().zip(bytes) {
        let Ok(handle) = row.handle.parse::<Handle>() else {
            unreadable += 1;
            continue;
        };
        if handle.to_string() != row.handle {
            unreadable += 1;
            continue;
        }
        let Some(raw) = raw else {
            unreadable += 1;
            continue;
        };
        if sha256(&raw)[..6] != handle.hash6 {
            mismatched += 1;
            continue;
        }
        if let Some(ref n) = needle
            && !match_text(&raw, &row.enc).contains(n.as_str())
        {
            continue;
        }
        let mut g = vec![format!(
            "# {} va={} len={} enc={} fns={}",
            row.handle,
            row.va
                .map_or_else(|| "-".to_string(), |v| format!("0x{v:x}")),
            raw.len(),
            safe_enc(&row.enc),
            fmt_fns(&row.fn_vas)
        )];
        let framed = frame_handle_bytes(HandleKind::Str, &raw, Some(&row.enc), opts.max_bytes);
        g.extend(framed.lines().map(str::to_string));
        groups.push(g);
    }
    let header = format!("# {} of {} strings", groups.len(), rows.len());
    write_groups_bounded(Some(&header), &groups, opts.lines, Budget::FULL, &mut out)?;
    if unreadable > 0 {
        let _ = writeln!(
            io::stderr(),
            "# skipped {unreadable} strings with unreadable backing bytes"
        );
    }
    if mismatched > 0 {
        return Err(CliError::integrity(format!(
            "E_INTEGRITY_FAILURE: {mismatched} string handles do not match their backing bytes"
        )));
    }
    Ok(ExitCode::Success)
}

/// Closed set of encoding labels; anything else prints as `-`.
fn safe_enc(enc: &str) -> &str {
    match enc {
        "ascii" | "utf8" | "utf16le" | "utf16be" => enc,
        _ => "-",
    }
}

/// `lyse view idx/functions.tsv [--match S] [--deref-syms] [--app-only] [--sort K] [--lines A:B]`.
///
/// Rows hold only VAs, numbers, safe-token or `sub_<va>` names, and handles. Symbol
/// bytes are read only for `--match`/`--deref-syms`, verified against the handle's
/// SHA-256 prefix, and shown only inside `lyse-frame` `kind=sym` blocks (INV-RED-6).
fn list_functions(
    env: &LyseEnv,
    snap: &WorkspaceSnapshot,
    opts: &ViewOpts,
) -> Result<ExitCode, CliError> {
    let rows = snap.load_functions_for_view(opts.app_only, opts.sort.unwrap_or(FnSort::Va))?;
    let disclose = opts.needle.is_some() || opts.deref_syms;
    let needle = opts.needle.as_deref().map(str::to_lowercase);
    let mut sample: Option<File> = None;
    let mut mismatched = 0usize;
    let mut groups: Vec<Vec<String>> = Vec::with_capacity(rows.len());

    for r in &rows {
        let name = r
            .name
            .as_deref()
            .filter(|n| is_safe_token(n) || is_sub_name(n))
            .unwrap_or("-");
        let sym = r.sym.as_deref().filter(|s| is_canonical_handle(s));
        let line = format!(
            "0x{:x}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            r.va,
            r.size,
            if r.lib { "lib" } else { "app" },
            r.blocks.map_or_else(|| "-".to_string(), |b| b.to_string()),
            r.in_deg,
            r.out_deg,
            r.strs,
            name,
            sym.unwrap_or("-"),
            r.hash12
                .as_deref()
                .filter(|h| is_hex_text(h))
                .unwrap_or("-"),
            lyse_proto::format_fn_flags(r.flags),
        );
        if !disclose {
            groups.push(vec![line]);
            continue;
        }

        let mut sym_raw: Option<Vec<u8>> = None;
        if let (Some(s), Some(off), Some(len)) = (sym, r.sym_file_off, r.sym_byte_len)
            && len > 0
            && len <= MAX_HANDLE_READ_BYTES
            && let Ok(handle) = s.parse::<Handle>()
        {
            if sample.is_none() {
                let path = env.sample_path(&snap.slice_sha256);
                sample = Some(File::open(&path).map_err(|_| {
                    CliError::integrity(format!(
                        "E_INTEGRITY_FAILURE: missing sample file {}",
                        path.display()
                    ))
                })?);
            }
            let mut raw = vec![0u8; len as usize];
            if let Some(f) = sample.as_ref()
                && read_exact_at(f, &mut raw, off).is_ok()
            {
                if sha256(&raw)[..6] == handle.hash6 {
                    sym_raw = Some(raw);
                } else {
                    mismatched += 1;
                }
            }
        }

        if let Some(ref n) = needle {
            let hit_name = name != "-" && name.to_lowercase().contains(n.as_str());
            let hit_sym = sym_raw
                .as_deref()
                .is_some_and(|raw| match_text(raw, "utf8").contains(n.as_str()));
            if !hit_name && !hit_sym {
                continue;
            }
        }
        let mut g = vec![line];
        if let Some(raw) = sym_raw {
            let framed = frame_handle_bytes(HandleKind::Sym, &raw, None, opts.max_bytes);
            g.extend(framed.lines().map(str::to_string));
        }
        groups.push(g);
    }

    let mut out = io::stdout().lock();
    write_groups_bounded(
        Some("# entry_va\tsize\torigin\tblocks\tin\tout\tstrs\tname\tsym\thash12\ttags"),
        &groups,
        opts.lines,
        Budget::FULL,
        &mut out,
    )?;
    if mismatched > 0 {
        return Err(CliError::integrity(format!(
            "E_INTEGRITY_FAILURE: {mismatched} symbol handles do not match their backing bytes"
        )));
    }
    Ok(ExitCode::Success)
}

// ---------------------------------------------------------------------------
// Handle views (`str@...`, `sym@...`), single or batched.
// ---------------------------------------------------------------------------

fn view_handles(
    env: &LyseEnv,
    raw: &[String],
    lines: Option<LineRange>,
    max_bytes: usize,
) -> Result<ExitCode, CliError> {
    let snap = WorkspaceSnapshot::open(env)?;
    if raw.len() == 1 && lines.is_none() {
        let (handle, bytes) = read_verified_handle(env, &snap, &raw[0])?;
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "{}",
            frame_handle_bytes(handle.kind, &bytes, None, max_bytes)
        )
        .map_err(io_err)?;
        return Ok(ExitCode::Success);
    }

    let mut groups: Vec<Vec<String>> = Vec::with_capacity(raw.len());
    let mut worst = ExitCode::Success;
    for h in raw {
        match read_verified_handle(env, &snap, h) {
            Ok((handle, bytes)) => {
                let mut g = vec![format!("# {h} len={}", bytes.len())];
                g.extend(
                    frame_handle_bytes(handle.kind, &bytes, None, max_bytes)
                        .lines()
                        .map(str::to_string),
                );
                groups.push(g);
            }
            Err(e) => {
                if worst == ExitCode::Success || e.code == ExitCode::IntegrityFailure {
                    worst = e.code;
                }
                // Only the error code and the agent-supplied handle are echoed.
                let tag = error_tag(&e).to_string();
                if is_canonical_handle(h) {
                    groups.push(vec![format!("# {h}: {tag}")]);
                } else {
                    groups.push(vec![format!("# invalid handle: {tag}")]);
                }
            }
        }
    }
    let mut out = io::stdout().lock();
    write_groups_bounded(None, &groups, lines, Budget::FULL, &mut out)?;
    Ok(worst)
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
    if payload.verdict == Verdict::Pass
        && let Some(cases) = ck.checked_items.filter(|&n| n > 0)
    {
        writeln!(out, "checked_cases={cases} (unattested)").map_err(io_err)?;
    }

    if payload.verdict == Verdict::Fail {
        if let Some(ref obs) = ck.fail_observable {
            writeln!(out, "fail_observable={obs}").map_err(io_err)?;
        }
        if let Some(pc) = ck.fail_pc {
            writeln!(out, "fail_pc=0x{pc:x}").map_err(io_err)?;
        }
        if let Some(ref inp) = ck.fail_input_hex {
            writeln!(out, "fail_input_hex={inp}").map_err(io_err)?;
            if let Some(args) =
                load_claim_input_domain(&conn, &ck.claim_id).and_then(|d| decode_fail_args(&d, inp))
            {
                writeln!(out, "fail_args: {args}").map_err(io_err)?;
            }
        }
    }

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
