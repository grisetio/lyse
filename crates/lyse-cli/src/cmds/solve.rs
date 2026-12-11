#![forbid(unsafe_code)]

//! `lyse solve <0xVA> [--summary] [--in SPEC]... [--ret V | --ret-ne V | --out bufN:HEX]
//! [--ascii] [--timeout-ms MS] [--max-steps N]` (§8.1 `solve-transform`, INV-OUT-1,
//! INV-RED-6, INV-RED-7).
//!
//! A pure-static solve: `lysed` lifts the function to SLEIGH p-code inside Zone 2A,
//! decomposes its transform into stages, and with the default `invert` mode inverts them
//! stage by stage (algebraic first, SAT/SMT for the rest) to find an input that reaches
//! the goal. No target code runs, so `solve` needs no `--enable-eval`.
//!
//! Defaults let the first call succeed: `invert` mode, goal `auto` (the function's own
//! final comparison), and one symbolic buffer in argument 0 whose length is the `--out`
//! goal's length, else the first 16-, 32-, or 8-byte non-string `.rodata` object the
//! function references (a compare target or block), else 16.
//!
//! Output is closed: enum labels, numbers, and hex. Solved bytes are hex only; `--ascii`
//! adds each one again inside an untrusted `mem-ascii` frame.

use std::io::{self, Write};

use lexopt::prelude::*;
use lyse_proto::exit_code::ExitCode;
use lyse_proto::hash::hex_encode;
use lyse_proto::manifest::FnRenderKind;
use lyse_proto::wire::{
    DaemonRequest, DaemonResponse, MAX_CALL_ARGS, MAX_SOLVE_BUF_BYTES, MAX_SOLVE_TIMEOUT_MS,
    SolveGoal, SolveInputSpec, SolveMode, SolveStatus, SolveTransformRequest, SolveTransformResult,
    SolveUnknownReason, TransformStage,
};

use crate::cmds::dossier::{fresh_body, printed_bind_ranges};
use crate::cmds::rodata::{self, InlineRodataResolver};
use crate::cmds::view::filter_nul_terminated_data_refs;
use crate::cmds::{
    bounded_groups, flag_value, hex_with_frame, parse_hex_bytes, parse_hex_va, parse_u64_any,
    print_verb_help, send_sleigh_request,
};
use crate::db::WorkspaceSnapshot;
use crate::env::LyseEnv;
use crate::error::CliError;
use crate::output::{DEFAULT_MAX_BYTES, DEFAULT_MAX_LINES};

const USAGE: &str = "\
usage: lyse solve <0xVA> [--summary] [--in buf<N>:<len> | --in arg<N>:u64:<val> | --in arg<N>:hex:<hex>]...
                  [--ret <val> | --ret-ne <val> | --out buf<N>:<hex>] [--ascii] [--timeout-ms <ms>] [--max-steps <n>]
  pure-static SLEIGH solve (no target code runs): lift 0xVA, split its transform into stages,
  and invert them to find the input that reaches the goal.
  --summary   stages only, solve nothing
  --in        buf<N>:<len> symbolic buffer at argument N (default: buf0 sized from the --out
              goal, else from a 16/32/8-byte .rodata object 0xVA references, else 16);
              arg<N>:u64:<val> or arg<N>:hex:<hex> fixes argument N
  --ret/--ret-ne/--out  goal (default: the function's own final comparison)
  --ascii     after each hex solution, also print it as text inside an untrusted frame
  --timeout-ms 1..=60000 solver budget (default 15000); --max-steps lifting budget (default 50000)
  exit: 0 sat or summary, 10 unsat, 11 unknown, 4 unsupported";

const FLAGS_HINT: &str = "<0xVA> [--summary] [--in buf0:16|arg1:u64:V|arg1:hex:HEX]... [--ret V|--ret-ne V|--out buf1:HEX] [--ascii] [--timeout-ms MS] [--max-steps N]";

/// Default solver wall-clock budget.
pub const DEFAULT_TIMEOUT_MS: u32 = 15_000;
/// Default lifting budget in p-code steps.
pub const DEFAULT_MAX_STEPS: u32 = 50_000;
/// Symbolic buffer length when nothing better is known.
pub const DEFAULT_SYM_LEN: u16 = 16;
/// Most stage lines printed; the rest are counted in one line.
const MAX_STAGE_LINES: usize = 32;
/// Most target bytes printed per stage line.
const MAX_STAGE_TARGET_BYTES: usize = 64;
/// `.rodata` object sizes that suggest the length of a symbolic block, most likely first
/// only by reference order: the first referenced object of one of these sizes wins.
const BLOCK_LENS: [u64; 3] = [16, 32, 8];

/// Parsed `lyse solve` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolveArgs {
    pub entry_va: u64,
    pub mode: SolveMode,
    /// As given; [`SolveArgs::request`] adds the default symbolic buffer.
    pub inputs: Vec<SolveInputSpec>,
    pub goal: SolveGoal,
    pub ascii: bool,
    pub timeout_ms: u32,
    pub max_steps: u32,
}

impl SolveArgs {
    /// `true` when no symbolic buffer was given, so [`SolveArgs::request`] attaches one
    /// (in both `invert` and `summary` modes, so pointer-taking functions do not hit a
    /// `NULL` early return on `arg0 == 0`).
    pub fn needs_default_input(&self) -> bool {
        !self
            .inputs
            .iter()
            .any(|i| matches!(i, SolveInputSpec::SymBuf { .. }))
    }

    /// Length of the default symbolic buffer: the `--out` goal's length (same-size
    /// transforms), else `facts_len`, else [`DEFAULT_SYM_LEN`].
    pub fn default_sym_len(&self, facts_len: Option<u16>) -> u16 {
        match &self.goal {
            SolveGoal::OutBufEq { bytes, .. } => {
                u16::try_from(bytes.len()).unwrap_or(DEFAULT_SYM_LEN)
            }
            _ => facts_len.unwrap_or(DEFAULT_SYM_LEN),
        }
    }

    /// The stderr note naming the default symbolic buffer `req` carries, with its argument
    /// index, length, and where the length came from (`facts_va`: the `.rodata` object
    /// that sized it). `None` when the user gave a symbolic buffer.
    pub fn default_input_note(
        &self,
        req: &SolveTransformRequest,
        facts_va: Option<u64>,
    ) -> Option<String> {
        if !self.needs_default_input() {
            return None;
        }
        let (arg_idx, len) = req.inputs.iter().find_map(|i| match *i {
            SolveInputSpec::SymBuf { arg_idx, len } => Some((arg_idx, len)),
            _ => None,
        })?;
        let why = match (&self.goal, facts_va) {
            (SolveGoal::OutBufEq { .. }, _) => "the --out goal".to_string(),
            (_, Some(va)) => format!(".rodata 0x{va:x}"),
            _ => "default".to_string(),
        };
        Some(format!("# solve: --in buf{arg_idx}:{len} ({why})"))
    }

    /// The closed request, with the default symbolic buffer in argument 0 (or the lowest
    /// argument no `--in` names) when `invert` mode has none.
    pub fn request(
        &self,
        slice_sha256: lyse_proto::id::SliceSha256,
        facts_len: Option<u16>,
    ) -> Result<SolveTransformRequest, CliError> {
        let mut inputs = self.inputs.clone();
        if self.needs_default_input() {
            let taken = |i: u8| inputs.iter().any(|s| s.arg_idx() == i);
            let arg_idx = (0..MAX_CALL_ARGS).find(|&i| !taken(i)).ok_or_else(|| {
                CliError::usage("E_INVALID_REQUEST: invert needs one --in buf<N>:<len>")
            })?;
            inputs.push(SolveInputSpec::SymBuf {
                arg_idx,
                len: self.default_sym_len(facts_len),
            });
            inputs.sort_by_key(SolveInputSpec::arg_idx);
        }
        let req = SolveTransformRequest {
            slice_sha256,
            entry_va: self.entry_va,
            mode: self.mode,
            inputs,
            goal: self.goal.clone(),
            max_steps: self.max_steps,
            timeout_ms: self.timeout_ms,
        };
        req.validate().map_err(|_| {
            CliError::usage(format!(
                "E_INVALID_REQUEST: solve request outside caps (<=8 --in with distinct N<8, buffers 1..={MAX_SOLVE_BUF_BYTES} bytes)\n# hint: lyse solve {FLAGS_HINT}"
            ))
        })?;
        Ok(req)
    }
}

pub fn execute(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<ExitCode, CliError> {
    let Some(args) = parse_args(parser, ws_flag)? else {
        return print_verb_help(USAGE);
    };
    let env = LyseEnv::from_process(ws_flag.clone());
    let (slice, _ws_dir) = env.resolve_workspace()?;
    let facts = if args.needs_default_input() && !matches!(args.goal, SolveGoal::OutBufEq { .. }) {
        infer_block_len(&env, args.entry_va)
    } else {
        None
    };
    let req = args.request(slice, facts.map(|(_, len)| len))?;
    if let Some(note) = args.default_input_note(&req, facts.map(|(va, _)| va)) {
        let _ = writeln!(io::stderr(), "{note}");
    }

    match send_sleigh_request(
        &env.daemon_sock(),
        &DaemonRequest::SolveTransform(req.clone()),
    )? {
        DaemonResponse::SolveTransform(res) => {
            if res.validate().is_err() || !res.answers(&req) {
                return Err(CliError::integrity(
                    "E_INTEGRITY_FAILURE: lysed returned a solve result outside the closed schema or for another request",
                ));
            }
            let text = render_result(args.entry_va, &res, args.ascii);
            let mut out = io::stdout().lock();
            out.write_all(text.as_bytes()).map_err(io_err)?;
            out.flush().map_err(io_err)?;
            if let Some(hint) = next_hint(args.entry_va, &req, &res) {
                let _ = writeln!(io::stderr(), "{hint}");
            }
            Ok(exit_for_status(res.status))
        }
        DaemonResponse::Unsupported { reasons } => {
            let rs: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
            Err(CliError::unsupported(format!(
                "{}: solve unavailable for this workspace (no w-sleigh Zone 2A worker for its format)",
                crate::cmds::unsupported_code(&rs)
            )))
        }
        DaemonResponse::Error(err) => Err(CliError::from_typed_error(err)),
        _ => Err(CliError::internal(
            "E_INTERNAL: unexpected lysed response to SolveTransform",
        )),
    }
}

/// Parse flags; `None` for `--help`.
pub fn parse_args(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<Option<SolveArgs>, CliError> {
    let mut entry_va: Option<u64> = None;
    let mut summary = false;
    let mut inputs: Vec<SolveInputSpec> = Vec::new();
    let mut goal: Option<(&'static str, SolveGoal)> = None;
    let mut ascii = false;
    let mut timeout_ms = DEFAULT_TIMEOUT_MS;
    let mut max_steps = DEFAULT_MAX_STEPS;

    while let Some(arg) = parser
        .next()
        .map_err(|e| crate::cmds::parse_err("solve", e, FLAGS_HINT))?
    {
        let mut set_goal = |flag: &'static str, g: SolveGoal| -> Result<(), CliError> {
            if let Some((prev, _)) = goal {
                return Err(CliError::usage(format!(
                    "E_INVALID_REQUEST: {prev} and {flag} are both goals; pass one of --ret, --ret-ne, --out"
                )));
            }
            goal = Some((flag, g));
            Ok(())
        };
        match arg {
            Short('h') | Long("help") => return Ok(None),
            Long("ws") => *ws_flag = Some(flag_value(parser)?),
            Long("summary") => summary = true,
            Long("ascii") => ascii = true,
            Long("in") => inputs.push(parse_input_spec(&flag_value(parser)?)?),
            Long("ret") => set_goal(
                "--ret",
                SolveGoal::RetEq(parse_u64_any(&flag_value(parser)?)?),
            )?,
            Long("ret-ne") => set_goal(
                "--ret-ne",
                SolveGoal::RetNe(parse_u64_any(&flag_value(parser)?)?),
            )?,
            Long("out") => set_goal("--out", parse_out_goal(&flag_value(parser)?)?)?,
            Long("timeout-ms") => {
                let v = parse_u64_any(&flag_value(parser)?)?;
                timeout_ms = v.clamp(1, u64::from(MAX_SOLVE_TIMEOUT_MS)) as u32;
            }
            Long("max-steps") => {
                let v = parse_u64_any(&flag_value(parser)?)?;
                max_steps = u32::try_from(v).map_err(|_| {
                    CliError::usage("E_INVALID_REQUEST: --max-steps out of range (u32)")
                })?;
            }
            Value(val) if entry_va.is_none() => {
                let s = val
                    .into_string()
                    .map_err(|_| CliError::usage("E_INVALID_REQUEST: non-UTF-8 solve target"))?;
                entry_va = Some(parse_target_va(&s)?);
            }
            _ => return Err(crate::cmds::unexpected_arg("solve", arg, FLAGS_HINT)),
        }
    }
    let entry_va = entry_va.ok_or_else(|| {
        CliError::usage(format!(
            "E_INVALID_REQUEST: missing function VA\n# hint: lyse solve {FLAGS_HINT}"
        ))
    })?;
    if summary && let Some((flag, _)) = goal {
        return Err(CliError::usage(format!(
            "E_INVALID_REQUEST: {flag} is a goal for invert mode; drop --summary or the goal"
        )));
    }
    Ok(Some(SolveArgs {
        entry_va,
        mode: if summary {
            SolveMode::Summary
        } else {
            SolveMode::Invert
        },
        inputs,
        goal: goal.map_or(SolveGoal::Auto, |(_, g)| g),
        ascii,
        timeout_ms,
        max_steps,
    }))
}

/// `0x<hex>` or plain decimal function VA.
fn parse_target_va(s: &str) -> Result<u64, CliError> {
    if s.starts_with("0x") || s.starts_with("0X") {
        parse_hex_va(s)
    } else if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        parse_u64_any(s)
    } else {
        Err(CliError::usage(format!(
            "E_INVALID_REQUEST: expected 0x<hex> function VA, got '{s}'"
        )))
    }
}

/// `<prefix><N>` with `N < MAX_CALL_ARGS`.
fn parse_arg_idx(s: &str, prefix: &str, flag: &str) -> Result<u8, CliError> {
    s.strip_prefix(prefix)
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse::<u8>().ok())
        .filter(|&n| n < MAX_CALL_ARGS)
        .ok_or_else(|| {
            CliError::usage(format!(
                "E_INVALID_REQUEST: {flag}: expected {prefix}<0..{}>, got '{s}'",
                MAX_CALL_ARGS - 1
            ))
        })
}

/// `--in buf<N>:<len> | arg<N>:u64:<val> | arg<N>:hex:<hex>`.
pub fn parse_input_spec(s: &str) -> Result<SolveInputSpec, CliError> {
    let bad = || {
        CliError::usage(format!(
            "E_INVALID_REQUEST: --in '{s}': expected buf<N>:<len>, arg<N>:u64:<val>, or arg<N>:hex:<hex>"
        ))
    };
    let mut parts = s.splitn(3, ':');
    let (Some(head), Some(second)) = (parts.next(), parts.next()) else {
        return Err(bad());
    };
    let third = parts.next();
    if head.starts_with("buf") {
        let arg_idx = parse_arg_idx(head, "buf", "--in")?;
        if third.is_some() {
            return Err(bad());
        }
        let len = parse_u64_any(second)?;
        if len == 0 || len > MAX_SOLVE_BUF_BYTES as u64 {
            return Err(CliError::usage(format!(
                "E_INVALID_REQUEST: --in {head}: length must be 1..={MAX_SOLVE_BUF_BYTES}"
            )));
        }
        return Ok(SolveInputSpec::SymBuf {
            arg_idx,
            len: len as u16,
        });
    }
    if head.starts_with("arg") {
        let arg_idx = parse_arg_idx(head, "arg", "--in")?;
        let val = third.ok_or_else(bad)?;
        return match second {
            "u64" => Ok(SolveInputSpec::ConstU64 {
                arg_idx,
                val: parse_u64_any(val)?,
            }),
            "hex" => {
                let bytes = parse_hex_bytes(val, "--in")?;
                if bytes.len() > MAX_SOLVE_BUF_BYTES {
                    return Err(CliError::usage(format!(
                        "E_INVALID_REQUEST: --in {head}: at most {MAX_SOLVE_BUF_BYTES} bytes"
                    )));
                }
                Ok(SolveInputSpec::ConstBuf { arg_idx, bytes })
            }
            _ => Err(bad()),
        };
    }
    Err(bad())
}

/// `--out buf<N>:<hex>`.
pub fn parse_out_goal(s: &str) -> Result<SolveGoal, CliError> {
    let (head, hex) = s.split_once(':').ok_or_else(|| {
        CliError::usage(format!(
            "E_INVALID_REQUEST: --out '{s}': expected buf<N>:<hex>"
        ))
    })?;
    let arg_idx = parse_arg_idx(head, "buf", "--out")?;
    let bytes = parse_hex_bytes(hex, "--out")?;
    if bytes.len() > MAX_SOLVE_BUF_BYTES {
        return Err(CliError::usage(format!(
            "E_INVALID_REQUEST: --out: at most {MAX_SOLVE_BUF_BYTES} bytes"
        )));
    }
    Ok(SolveGoal::OutBufEq { arg_idx, bytes })
}

/// The first non-string `.rodata` object `va` references (data references, then
/// `dat_<hex>` VAs of its cached C) whose bound length is 16, 32, or 8 bytes:
/// `(object_va, len)`. `None` when the workspace, function, or such an object is absent.
pub fn infer_block_len(env: &LyseEnv, va: u64) -> Option<(u64, u16)> {
    let snap = WorkspaceSnapshot::open(env).ok()?;
    let mut ctx = snap.load_fn_context(va).ok()??;
    filter_nul_terminated_data_refs(env, &snap, &mut ctx.data_refs);
    let vas = fresh_body(&snap, va, FnRenderKind::C)
        .map(|body| rodata::dat_vas_in(&body))
        .unwrap_or_default();
    let resolver = InlineRodataResolver::load(env, &snap);
    let line = resolver.compact_bind_line_for_vas(&snap, &ctx.data_refs, &vas)?;
    block_object(std::slice::from_ref(&line), &BLOCK_LENS)
}

/// The first `--data 0xVA:LEN` spec in `lines` whose `LEN` is one of `lens`.
pub fn block_object(lines: &[String], lens: &[u64]) -> Option<(u64, u16)> {
    printed_bind_ranges(lines)
        .into_iter()
        .map(|(lo, hi)| (lo, hi - lo))
        .find(|(_, len)| lens.contains(len))
        .map(|(va, len)| (va, len as u16))
}

/// §3.8 exit code of a solve outcome, in `check --wait` verdict terms.
pub fn exit_for_status(status: SolveStatus) -> ExitCode {
    match status {
        SolveStatus::Sat | SolveStatus::SummaryOnly => ExitCode::Success,
        SolveStatus::Unsat => ExitCode::CheckFail,
        SolveStatus::Unknown => ExitCode::CheckInconclusive,
        SolveStatus::Unsupported => ExitCode::Unsupported,
    }
}

/// The header line.
pub fn header_line(va: u64, res: &SolveTransformResult) -> String {
    let reason = if res.unknown_reason == SolveUnknownReason::None {
        String::new()
    } else {
        format!(" reason={}", res.unknown_reason)
    };
    format!(
        "solve 0x{va:x}: status={}{reason} verified={} stages={} inverted={} insns={} ({}ms)",
        res.status,
        res.verified_forward,
        res.stages.len(),
        res.stages_inverted,
        res.insns_lifted,
        res.elapsed_ms
    )
}

/// One compact line per stage: closed labels, numbers, and hex only.
pub fn stage_line(i: usize, s: &TransformStage) -> String {
    let mut l = format!(
        "  stage[{i}] 0x{:x} {} {}b->{}b",
        s.callee_va, s.kind, s.in_bits, s.out_bits
    );
    if let Some(r) = s.rank {
        l.push_str(&format!(" rank={r}"));
    }
    l.push_str(if s.invertible {
        " invertible"
    } else {
        " lossy"
    });
    if s.rounds > 1 {
        l.push_str(&format!(" rounds={}", s.rounds));
    }
    if let Some(t) = s.table_va {
        let mut detail = Vec::new();
        if let Some(n) = s.table_len {
            detail.push(format!("{n}B"));
        }
        match s.table_bijective {
            Some(true) => detail.push("bijective".to_string()),
            Some(false) => detail.push("non-bijective".to_string()),
            None => {}
        }
        l.push_str(&format!(" table=0x{t:x}({})", detail.join(",")));
    }
    if s.target_va.is_some() || !s.target_bytes.is_empty() {
        let at = s
            .target_va
            .map_or_else(|| "const".to_string(), |v| format!("0x{v:x}"));
        let shown = &s.target_bytes[..s.target_bytes.len().min(MAX_STAGE_TARGET_BYTES)];
        l.push_str(&format!(" target={at}"));
        if !shown.is_empty() {
            l.push_str(&format!(":{}", hex_encode(shown)));
        }
        if shown.len() < s.target_bytes.len() {
            l.push_str(&format!("..(+{}B)", s.target_bytes.len() - shown.len()));
        }
    }
    l
}

/// The whole stdout of a result within `INV-OUT-1`: the header and stage lines, then one
/// `solution` group per solved argument (hex, plus a `mem-ascii` frame with `ascii`).
pub fn render_result(va: u64, res: &SolveTransformResult, ascii: bool) -> String {
    let mut groups: Vec<Vec<String>> = Vec::with_capacity(2 + res.solutions.len());
    let mut head = vec![header_line(va, res)];
    head.extend(
        res.stages
            .iter()
            .take(MAX_STAGE_LINES)
            .enumerate()
            .map(|(i, s)| stage_line(i, s)),
    );
    if res.stages.len() > MAX_STAGE_LINES {
        head.push(format!(
            "  ... {} more stage(s)",
            res.stages.len() - MAX_STAGE_LINES
        ));
    }
    groups.push(head);
    for arg in &res.solutions {
        groups.push(hex_with_frame(
            format!(
                "solution arg{} ({}B): {}",
                arg.arg_idx,
                arg.bytes.len(),
                hex_encode(&arg.bytes)
            ),
            &arg.bytes,
            ascii,
        ));
    }
    bounded_groups(&groups, DEFAULT_MAX_LINES, DEFAULT_MAX_BYTES)
}

/// One `# next:` line for outcomes that leave the agent a concrete follow-up.
fn next_hint(va: u64, req: &SolveTransformRequest, res: &SolveTransformResult) -> Option<String> {
    match (res.status, res.unknown_reason) {
        (SolveStatus::Sat, _) if !res.verified_forward => Some(format!(
            "# next: solution not replayed forward; check it: lyse eval 0x{va:x} --in buf:<hex> (lysed --enable-eval)"
        )),
        (SolveStatus::Unknown, SolveUnknownReason::Timeout | SolveUnknownReason::ConflictLimit) => {
            Some(format!(
                "# next: lyse solve 0x{va:x} --timeout-ms {}",
                MAX_SOLVE_TIMEOUT_MS
            ))
        }
        (SolveStatus::Unknown, SolveUnknownReason::InsnLimit) => Some(format!(
            "# next: lyse solve 0x{va:x} --max-steps {}",
            req.max_steps.saturating_mul(4)
        )),
        (SolveStatus::Unknown, SolveUnknownReason::NoGoalFound) => Some(format!(
            "# next: name the goal: lyse solve 0x{va:x} --ret 1 | --out buf1:<hex>"
        )),
        _ => None,
    }
}

fn io_err(e: io::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: stdout write failed: {}", e.kind()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::Budget;
    use lyse_proto::id::SliceSha256;
    use lyse_proto::wire::{SolvedArg, StageKind};

    fn parse(args: &[&str]) -> Result<Option<SolveArgs>, CliError> {
        let mut p = lexopt::Parser::from_args(args.iter().copied());
        let mut ws = None;
        parse_args(&mut p, &mut ws)
    }

    fn parsed(args: &[&str]) -> SolveArgs {
        parse(args).unwrap().unwrap()
    }

    fn slice() -> SliceSha256 {
        SliceSha256::digest(b"solve")
    }

    #[test]
    fn defaults_are_invert_auto_and_one_symbolic_buffer() {
        let a = parsed(&["0x401000"]);
        assert_eq!(a.entry_va, 0x401000);
        assert_eq!(a.mode, SolveMode::Invert);
        assert_eq!(a.goal, SolveGoal::Auto);
        assert_eq!((a.timeout_ms, a.max_steps), (15_000, 50_000));
        assert!(!a.ascii && a.inputs.is_empty() && a.needs_default_input());

        let req = a.request(slice(), None).unwrap();
        assert_eq!(
            req.inputs,
            vec![SolveInputSpec::SymBuf {
                arg_idx: 0,
                len: 16
            }]
        );
        assert!(req.validate().is_ok());
        // A 32-byte referenced object sizes the default buffer.
        let req = a.request(slice(), Some(32)).unwrap();
        assert_eq!(req.sym_buf_len(0), Some(32));

        // `--summary` also attaches the default symbolic buffer so pointer-taking
        // functions do not exit early on `arg0 == NULL`.
        let s = parsed(&["--summary", "0x401000"]);
        assert_eq!(s.mode, SolveMode::Summary);
        assert!(s.needs_default_input());
        assert_eq!(s.request(slice(), None).unwrap().sym_buf_len(0), Some(16));
        assert_eq!(
            s.request(slice(), Some(32)).unwrap().sym_buf_len(0),
            Some(32)
        );
    }

    #[test]
    fn parses_inputs_goals_and_budgets() {
        let a = parsed(&[
            "0x401000",
            "--in",
            "buf1:32",
            "--in",
            "arg0:u64:0x10",
            "--in",
            "arg2:hex:00ff",
            "--out",
            "buf1:DEADbeef",
            "--ascii",
            "--timeout-ms",
            "999999",
            "--max-steps",
            "7",
        ]);
        assert_eq!(
            a.inputs,
            vec![
                SolveInputSpec::SymBuf {
                    arg_idx: 1,
                    len: 32
                },
                SolveInputSpec::ConstU64 {
                    arg_idx: 0,
                    val: 16
                },
                SolveInputSpec::ConstBuf {
                    arg_idx: 2,
                    bytes: vec![0, 0xff]
                },
            ]
        );
        assert_eq!(
            a.goal,
            SolveGoal::OutBufEq {
                arg_idx: 1,
                bytes: vec![0xde, 0xad, 0xbe, 0xef]
            }
        );
        assert!(a.ascii);
        assert_eq!(a.timeout_ms, MAX_SOLVE_TIMEOUT_MS, "clamped to the cap");
        assert_eq!(a.max_steps, 7);
        assert!(!a.needs_default_input());
        assert!(a.request(slice(), None).is_ok());

        assert_eq!(parsed(&["0x1", "--ret", "1"]).goal, SolveGoal::RetEq(1));
        assert_eq!(
            parsed(&["0x1", "--ret-ne", "0x0"]).goal,
            SolveGoal::RetNe(0)
        );
        assert_eq!(parsed(&["0x1", "--timeout-ms", "0"]).timeout_ms, 1);
        assert_eq!(parsed(&["4198400"]).entry_va, 0x401000);
        assert!(parse(&["--help"]).unwrap().is_none());
    }

    #[test]
    fn out_goal_sizes_the_default_buffer_in_a_free_argument() {
        let a = parsed(&[
            "0x1",
            "--out",
            "buf0:00112233445566778899aabbccddeeff00",
            "--in",
            "arg0:u64:3",
        ]);
        assert!(a.needs_default_input());
        assert_eq!(a.default_sym_len(Some(32)), 17, "the goal's length wins");
        let req = a.request(slice(), Some(32)).unwrap();
        // Argument 0 is fixed, so the symbolic buffer takes argument 1.
        assert_eq!(
            req.inputs,
            vec![
                SolveInputSpec::ConstU64 { arg_idx: 0, val: 3 },
                SolveInputSpec::SymBuf {
                    arg_idx: 1,
                    len: 17
                },
            ]
        );
    }

    #[test]
    fn default_input_note_names_the_chosen_argument() {
        let a = parsed(&["0x1", "--in", "arg0:u64:7", "--out", "buf1:00112233"]);
        let req = a.request(slice(), None).unwrap();
        assert_eq!(
            a.default_input_note(&req, None).as_deref(),
            Some("# solve: --in buf1:4 (the --out goal)")
        );
        let a = parsed(&["0x1"]);
        let req = a.request(slice(), Some(32)).unwrap();
        assert_eq!(
            a.default_input_note(&req, Some(0x40_2000)).as_deref(),
            Some("# solve: --in buf0:32 (.rodata 0x402000)")
        );
        let req = a.request(slice(), None).unwrap();
        assert_eq!(
            a.default_input_note(&req, None),
            Some(format!("# solve: --in buf0:{DEFAULT_SYM_LEN} (default)"))
        );
        // A user-given symbolic buffer needs no note.
        let a = parsed(&["0x1", "--in", "buf2:8"]);
        let req = a.request(slice(), None).unwrap();
        assert_eq!(a.default_input_note(&req, None), None);
    }

    #[test]
    fn rejects_bad_arguments_as_usage_errors() {
        for args in [
            &[][..],
            &["main"],
            &["0x1", "0x2"],
            &["0x1", "--in", "buf8:16"],
            &["0x1", "--in", "buf0:0"],
            &["0x1", "--in", "buf0:513"],
            &["0x1", "--in", "buf0:16:x"],
            &["0x1", "--in", "arg0:u32:1"],
            &["0x1", "--in", "arg0:hex:abc"],
            &["0x1", "--in", "arg0:hex:zz"],
            &["0x1", "--in", "buf+1:16"],
            &["0x1", "--in", "x0:1"],
            &["0x1", "--out", "buf0"],
            &["0x1", "--out", "buf0:"],
            &["0x1", "--ret", "1", "--out", "buf0:00"],
            &["0x1", "--summary", "--ret", "1"],
            &["0x1", "--max-steps", "99999999999"],
            &["0x1", "--bogus"],
        ] {
            let e = parse(args).unwrap_err();
            assert_eq!(e.code, ExitCode::UsageError, "{args:?}");
        }
        // Duplicate argument indexes fail the closed-schema check before any request.
        let a = parsed(&["0x1", "--in", "buf0:16", "--in", "arg0:u64:1"]);
        assert_eq!(
            a.request(slice(), None).unwrap_err().code,
            ExitCode::UsageError
        );
    }

    #[test]
    fn block_object_takes_the_first_block_sized_spec() {
        let lines = vec![
            "// bind: --data 0x402020:256:u8 --data 0x402000:32:u8 --data 0x402010:16:u8 # 0x402020=sbox-256,bijective"
                .to_string(),
        ];
        assert_eq!(block_object(&lines, &BLOCK_LENS), Some((0x402000, 32)));
        assert_eq!(block_object(&lines, &[16]), Some((0x402010, 16)));
        assert_eq!(block_object(&lines, &[8]), None);
    }

    fn stage(kind: StageKind) -> TransformStage {
        TransformStage {
            callee_va: 0x401100,
            kind,
            in_bits: 128,
            out_bits: 128,
            rank: None,
            invertible: true,
            table_va: None,
            table_len: None,
            table_bijective: None,
            target_va: None,
            target_bytes: Vec::new(),
            rounds: 1,
            detail_code: 0,
        }
    }

    fn sat(bytes: &[u8]) -> SolveTransformResult {
        SolveTransformResult {
            status: SolveStatus::Sat,
            unknown_reason: SolveUnknownReason::None,
            stages: vec![
                TransformStage {
                    table_va: Some(0x404000),
                    table_len: Some(256),
                    table_bijective: Some(true),
                    ..stage(StageKind::SubBytes)
                },
                TransformStage {
                    rank: Some(128),
                    ..stage(StageKind::Gf2Linear)
                },
                TransformStage {
                    target_va: Some(0x405000),
                    target_bytes: vec![0xaa; 16],
                    invertible: false,
                    ..stage(StageKind::FinalCompare)
                },
            ],
            solutions: vec![SolvedArg {
                arg_idx: 0,
                bytes: bytes.to_vec(),
            }],
            verified_forward: true,
            insns_lifted: 321,
            stages_inverted: 3,
            elapsed_ms: 42,
        }
    }

    #[test]
    fn default_output_is_hex_only_and_ascii_adds_a_frame() {
        let res = sat(b"flag{<x>}\n\x01AB");
        assert!(res.validate().is_ok());
        let text = render_result(0x401000, &res, false);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[0],
            "solve 0x401000: status=sat verified=true stages=3 inverted=3 insns=321 (42ms)"
        );
        assert_eq!(
            lines[1],
            "  stage[0] 0x401100 sub-bytes 128b->128b invertible table=0x404000(256B,bijective)"
        );
        assert_eq!(
            lines[2],
            "  stage[1] 0x401100 gf2-linear 128b->128b rank=128 invertible"
        );
        assert_eq!(
            lines[3],
            format!(
                "  stage[2] 0x401100 final-compare 128b->128b lossy target=0x405000:{}",
                "aa".repeat(16)
            )
        );
        assert_eq!(lines[4], "solution arg0 (13B): 666c61677b3c783e7d0a014142");
        assert_eq!(lines.len(), 5);
        // Hex only by default: no target text.
        assert!(
            !text.contains("flag") && !text.contains("lyse:untrusted"),
            "{text}"
        );

        let framed = render_result(0x401000, &res, true);
        let lines: Vec<&str> = framed.lines().collect();
        assert_eq!(lines.len(), 8, "{framed}");
        assert!(lines[5].starts_with("<<lyse:untrusted kind=mem-ascii len=13 sha="));
        // `<`, `>`, newline, and control bytes are escaped, so the frame cannot be forged.
        assert_eq!(lines[6], "flag{\\x3cx\\x3e}\\x0a\\x01AB");
        assert!(lines[7].starts_with("<<lyse:end "));
    }

    #[test]
    fn unknown_reason_and_stage_overflow_render_compactly() {
        let mut res = SolveTransformResult {
            status: SolveStatus::Unknown,
            unknown_reason: SolveUnknownReason::SymbolicBranch,
            stages: (0..40).map(|_| stage(StageKind::Arx)).collect(),
            solutions: Vec::new(),
            verified_forward: false,
            insns_lifted: 9,
            stages_inverted: 0,
            elapsed_ms: 1,
        };
        res.stages[0].target_bytes = vec![0x11; 100];
        assert!(res.validate().is_ok());
        let text = render_result(0x10, &res, true);
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines[0].contains("status=unknown reason=symbolic-branch verified=false stages=40")
        );
        assert!(lines[1].ends_with(&format!("target=const:{}..(+36B)", "11".repeat(64))));
        assert_eq!(lines.len(), 1 + MAX_STAGE_LINES + 1);
        assert_eq!(lines.last().unwrap(), &"  ... 8 more stage(s)");
        assert_eq!(exit_for_status(res.status), ExitCode::CheckInconclusive);
        assert_eq!(exit_for_status(SolveStatus::Sat), ExitCode::Success);
        assert_eq!(exit_for_status(SolveStatus::SummaryOnly), ExitCode::Success);
        assert_eq!(exit_for_status(SolveStatus::Unsat), ExitCode::CheckFail);
        assert_eq!(
            exit_for_status(SolveStatus::Unsupported),
            ExitCode::Unsupported
        );
    }

    /// `INV-OUT-1`: the largest possible result (64 stages, 8 framed 512-byte solutions
    /// that escape to 4 bytes each) stays within 200 lines and 32 KiB whole.
    #[test]
    fn largest_framed_result_fits_inv_out_1() {
        let mut res = sat(&[b'<'; MAX_SOLVE_BUF_BYTES]);
        res.stages = (0..64)
            .map(|_| TransformStage {
                target_va: Some(0x405000),
                target_bytes: vec![0xaa; MAX_SOLVE_BUF_BYTES],
                ..stage(StageKind::FinalCompare)
            })
            .collect();
        res.solutions = (0..8u8)
            .map(|i| SolvedArg {
                arg_idx: i,
                bytes: vec![b'<'; MAX_SOLVE_BUF_BYTES],
            })
            .collect();
        assert!(res.validate().is_ok());
        let text = render_result(0x401000, &res, true);
        assert!(
            text.lines().count() <= DEFAULT_MAX_LINES,
            "{}",
            text.lines().count()
        );
        assert!(text.len() <= DEFAULT_MAX_BYTES, "{}", text.len());
        assert!(!text.contains("omitted"), "{text}");
        assert_eq!(text.matches("<<lyse:untrusted ").count(), 8);
        assert_eq!(text.matches("<<lyse:end ").count(), 8);
    }

    /// A capped group is dropped whole, never split inside its frame, and one note says so.
    #[test]
    fn bounded_groups_never_split_a_frame() {
        let groups: Vec<Vec<String>> = (0..10u8)
            .map(|i| hex_with_frame(format!("solution arg{i} (4B): 3c3c3c3c"), b"<<<<", true))
            .collect();
        assert!(groups.iter().all(|g| g.len() == 4));
        let text = bounded_groups(&groups, 10, 32 * 1024);
        let lines: Vec<&str> = text.lines().collect();
        // Two whole groups (8 lines), then the note; a third group would need 12 + 1.
        assert_eq!(lines.len(), 9, "{text}");
        assert_eq!(
            lines[8],
            "# output capped (INV-OUT-1): 8 more line group(s) omitted"
        );
        assert_eq!(
            text.matches("<<lyse:untrusted ").count(),
            text.matches("<<lyse:end ").count()
        );
        // The byte cap binds the same way.
        let one = Budget::of_lines(&groups[0]).bytes;
        let text = bounded_groups(&groups, 200, one * 3);
        assert_eq!(text.matches("<<lyse:end ").count(), 2, "{text}");
        assert!(text.len() <= one * 3);
        // Everything fits: no note, and the last group may use the note's reserve.
        assert_eq!(
            bounded_groups(&groups[..2], 8, 32 * 1024).lines().count(),
            8
        );
    }
}
