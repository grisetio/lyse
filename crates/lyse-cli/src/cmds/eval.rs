#![forbid(unsafe_code)]

//! `lyse eval <0xVA> [--in buf:<hex> | --in buf:zero:<len> | --in u64:<val>]... [--probe]
//! [--tap 0xVA:<arg>:<len>]... [--capture 0xVA:<len>]... [--max-insns <n>] [--ascii]`
//! (§8.1 `eval-fn`, INV-OUT-1, INV-RED-6, INV-RED-7).
//!
//! Concrete micro-emulation of one function on SLEIGH p-code inside Zone 2A. `lysed`
//! answers it only when started with `--enable-eval`; otherwise the capability matrix says
//! `unsupported` and this verb exits 4 with a pointer to the pure-static `lyse solve`.
//!
//! `--in` entries are the call's arguments in order. `--probe` runs the gray-box
//! diffusion and keystream probe over the first non-empty buffer argument after the call.
//! `--capture` reads a range back after the call and reports its mapped bytes, changed or
//! not.
//!
//! Output is closed: enum labels, numbers, and hex. Buffers are hex only; `--ascii` adds
//! each one again inside an untrusted `mem-ascii` frame.

use std::io::{self, Write};

use lexopt::prelude::*;
use lyse_proto::exit_code::ExitCode;
use lyse_proto::hash::hex_encode;
use lyse_proto::wire::{
    DaemonRequest, DaemonResponse, EvalArg, EvalCaptureRange, EvalFnRequest, EvalFnResult,
    EvalMode, EvalStatus, EvalTap, MAX_CALL_ARGS, MAX_EVAL_BUF_BYTES, MAX_EVAL_CAPTURE_BYTES,
    MAX_EVAL_INSNS, MAX_EVAL_TAP_BYTES,
};

use crate::cmds::{
    bounded_groups, flag_value, hex_with_frame, parse_hex_bytes, parse_hex_va, parse_u64_any,
    print_verb_help, send_sleigh_request,
};
use crate::env::LyseEnv;
use crate::error::CliError;
use crate::output::{DEFAULT_MAX_BYTES, DEFAULT_MAX_LINES};

const USAGE: &str = "\
usage: lyse eval <0xVA> [--in buf:<hex> | --in buf:zero:<len> | --in u64:<val>]... [--probe]
                 [--tap 0xVA:<arg>:<len>]... [--capture 0xVA:<len>]... [--max-insns <n>] [--ascii]
  emulate 0xVA on SLEIGH p-code in Zone 2A (needs lysed --enable-eval; else use lyse solve 0xVA)
  --in        the call's arguments in order: a buffer by pointer (hex, or <len> zero bytes) or an integer
  --probe     keystream/diffusion probe over the first non-empty buffer (default --in buf:zero:16)
  --tap       read <len> bytes behind argument <arg> each time 0xVA is reached
  --capture   after the call, report the mapped bytes of [0xVA, 0xVA+len), changed or not
  --max-insns 1..=100000000 instruction budget (default 1000000)
  --ascii     after each hex buffer, also print it as text inside an untrusted frame
  exit: 0 ok, 8 budget exceeded, 7 fault or unstubbed call, 4 unsupported";

const FLAGS_HINT: &str = "<0xVA> [--in buf:HEX|buf:zero:LEN|u64:V]... [--probe] [--tap 0xVA:ARG:LEN]... [--capture 0xVA:LEN]... [--max-insns N] [--ascii]";

/// Default instruction budget.
pub const DEFAULT_MAX_INSNS: u64 = 1_000_000;
/// Zero buffer `--probe` uses when no `--in` is given.
pub const DEFAULT_PROBE_LEN: usize = 16;

/// Parsed `lyse eval` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalArgs {
    pub entry_va: u64,
    pub mode: EvalMode,
    pub args: Vec<EvalArg>,
    pub taps: Vec<EvalTap>,
    pub captures: Vec<EvalCaptureRange>,
    pub max_insns: u64,
    pub ascii: bool,
}

impl EvalArgs {
    /// The closed request, checked against the protocol caps.
    pub fn request(
        &self,
        slice_sha256: lyse_proto::id::SliceSha256,
    ) -> Result<EvalFnRequest, CliError> {
        let req = EvalFnRequest {
            slice_sha256,
            entry_va: self.entry_va,
            mode: self.mode,
            args: self.args.clone(),
            taps: self.taps.clone(),
            captures: self.captures.clone(),
            max_insns: self.max_insns,
        };
        req.validate().map_err(|_| {
            CliError::usage(format!(
                "E_INVALID_REQUEST: eval request outside caps (<=8 --in, buffers <={MAX_EVAL_BUF_BYTES} bytes, <=8 --tap of 1..={MAX_EVAL_TAP_BYTES} bytes, <=8 --capture of 1..={MAX_EVAL_CAPTURE_BYTES} bytes)\n# hint: lyse eval {FLAGS_HINT}"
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
    let req = args.request(slice)?;
    match send_sleigh_request(&env.daemon_sock(), &DaemonRequest::EvalFn(req.clone()))? {
        DaemonResponse::EvalFn(res) => {
            if res.validate().is_err() || !res.answers(&req) {
                return Err(CliError::integrity(
                    "E_INTEGRITY_FAILURE: lysed returned an eval result outside the closed schema or for another request",
                ));
            }
            let text = render_result(args.entry_va, &res, args.ascii);
            let mut out = io::stdout().lock();
            out.write_all(text.as_bytes()).map_err(io_err)?;
            out.flush().map_err(io_err)?;
            if res.status == EvalStatus::Unsupported {
                let _ = writeln!(
                    io::stderr(),
                    "# next: pure-static lyse solve 0x{:x}",
                    args.entry_va
                );
            }
            Ok(exit_for_status(res.status))
        }
        DaemonResponse::Unsupported { reasons } => {
            let rs: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
            Err(unavailable(args.entry_va, &rs))
        }
        DaemonResponse::Error(err) => Err(CliError::from_typed_error(err)),
        _ => Err(CliError::internal(
            "E_INTERNAL: unexpected lysed response to EvalFn",
        )),
    }
}

/// The one-line answer when `lysed` refuses `eval-fn` (static-only mode, exit 4).
pub fn unavailable(va: u64, reasons: &[&str]) -> CliError {
    CliError::unsupported(format!(
        "{}: eval unavailable (static-only mode; enable with lysed --enable-eval or use pure-static `lyse solve 0x{va:x}`)",
        crate::cmds::unsupported_code(reasons)
    ))
}

/// Parse flags; `None` for `--help`.
pub fn parse_args(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<Option<EvalArgs>, CliError> {
    let mut entry_va: Option<u64> = None;
    let mut probe = false;
    let mut args: Vec<EvalArg> = Vec::new();
    let mut taps: Vec<EvalTap> = Vec::new();
    let mut captures: Vec<EvalCaptureRange> = Vec::new();
    let mut max_insns = DEFAULT_MAX_INSNS;
    let mut ascii = false;

    while let Some(arg) = parser
        .next()
        .map_err(|e| crate::cmds::parse_err("eval", e, FLAGS_HINT))?
    {
        match arg {
            Short('h') | Long("help") => return Ok(None),
            Long("ws") => *ws_flag = Some(flag_value(parser)?),
            Long("probe") => probe = true,
            Long("ascii") => ascii = true,
            Long("in") => args.push(parse_eval_arg(&flag_value(parser)?)?),
            Long("tap") => taps.push(parse_tap(&flag_value(parser)?)?),
            Long("capture") => captures.push(parse_capture(&flag_value(parser)?)?),
            Long("max-insns") => {
                max_insns = parse_u64_any(&flag_value(parser)?)?.clamp(1, MAX_EVAL_INSNS);
            }
            Value(val) if entry_va.is_none() => {
                let s = val
                    .into_string()
                    .map_err(|_| CliError::usage("E_INVALID_REQUEST: non-UTF-8 eval target"))?;
                entry_va = Some(if s.starts_with("0x") || s.starts_with("0X") {
                    parse_hex_va(&s)?
                } else if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                    parse_u64_any(&s)?
                } else {
                    return Err(CliError::usage(format!(
                        "E_INVALID_REQUEST: expected 0x<hex> function VA, got '{s}'"
                    )));
                });
            }
            _ => return Err(crate::cmds::unexpected_arg("eval", arg, FLAGS_HINT)),
        }
    }
    let entry_va = entry_va.ok_or_else(|| {
        CliError::usage(format!(
            "E_INVALID_REQUEST: missing function VA\n# hint: lyse eval {FLAGS_HINT}"
        ))
    })?;
    if probe {
        if args.is_empty() {
            args.push(EvalArg::Buf(vec![0u8; DEFAULT_PROBE_LEN]));
        } else if !args
            .iter()
            .any(|a| matches!(a, EvalArg::Buf(b) if !b.is_empty()))
        {
            return Err(CliError::usage(
                "E_INVALID_REQUEST: --probe needs a non-empty buffer argument (--in buf:<hex> or --in buf:zero:<len>)",
            ));
        }
    }
    Ok(Some(EvalArgs {
        entry_va,
        mode: if probe {
            EvalMode::Probe
        } else {
            EvalMode::Call
        },
        args,
        taps,
        captures,
        max_insns,
        ascii,
    }))
}

/// `--in buf:<hex> | buf:zero:<len> | u64:<val>`.
pub fn parse_eval_arg(s: &str) -> Result<EvalArg, CliError> {
    if let Some(len) = s.strip_prefix("buf:zero:") {
        let n = parse_u64_any(len)?;
        if n > MAX_EVAL_BUF_BYTES as u64 {
            return Err(CliError::usage(format!(
                "E_INVALID_REQUEST: --in buf:zero: at most {MAX_EVAL_BUF_BYTES} bytes"
            )));
        }
        return Ok(EvalArg::Buf(vec![0u8; n as usize]));
    }
    if let Some(hex) = s.strip_prefix("buf:") {
        let bytes = parse_hex_bytes(hex, "--in buf")?;
        if bytes.len() > MAX_EVAL_BUF_BYTES {
            return Err(CliError::usage(format!(
                "E_INVALID_REQUEST: --in buf: at most {MAX_EVAL_BUF_BYTES} bytes"
            )));
        }
        return Ok(EvalArg::Buf(bytes));
    }
    if let Some(v) = s.strip_prefix("u64:") {
        return Ok(EvalArg::U64(parse_u64_any(v)?));
    }
    Err(CliError::usage(format!(
        "E_INVALID_REQUEST: --in '{s}': expected buf:<hex>, buf:zero:<len>, or u64:<val>"
    )))
}

/// `--tap 0xVA:<arg>:<len>`.
pub fn parse_tap(s: &str) -> Result<EvalTap, CliError> {
    let bad = || {
        CliError::usage(format!(
            "E_INVALID_REQUEST: --tap '{s}': expected 0xVA:<arg 0..{}>:<len 1..={MAX_EVAL_TAP_BYTES}>",
            MAX_CALL_ARGS - 1
        ))
    };
    let mut parts = s.split(':');
    let (Some(va), Some(arg), Some(len), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad());
    };
    let va = parse_hex_va(va)?;
    let arg_idx = arg
        .parse::<u8>()
        .ok()
        .filter(|&a| a < MAX_CALL_ARGS && arg.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(bad)?;
    let len = parse_u64_any(len)
        .ok()
        .filter(|&l| (1..=u64::from(MAX_EVAL_TAP_BYTES)).contains(&l))
        .ok_or_else(bad)?;
    Ok(EvalTap {
        va,
        arg_idx,
        len: len as u16,
    })
}

/// `--capture 0xVA:<len>`.
pub fn parse_capture(s: &str) -> Result<EvalCaptureRange, CliError> {
    let bad = || {
        CliError::usage(format!(
            "E_INVALID_REQUEST: --capture '{s}': expected 0xVA:<len 1..={MAX_EVAL_CAPTURE_BYTES}>"
        ))
    };
    let (va, len) = s.split_once(':').ok_or_else(bad)?;
    let va = parse_hex_va(va)?;
    let len = parse_u64_any(len)
        .ok()
        .filter(|&l| (1..=u64::from(MAX_EVAL_CAPTURE_BYTES)).contains(&l))
        .ok_or_else(bad)?;
    if va.checked_add(len).is_none() {
        return Err(bad());
    }
    Ok(EvalCaptureRange {
        va,
        len: len as u32,
    })
}

/// §3.8 exit code of an emulation outcome.
pub fn exit_for_status(status: EvalStatus) -> ExitCode {
    match status {
        EvalStatus::Ok => ExitCode::Success,
        EvalStatus::BudgetExceeded => ExitCode::Timeout,
        EvalStatus::Fault | EvalStatus::UnstubbedCall => ExitCode::JobFailed,
        EvalStatus::Unsupported => ExitCode::Unsupported,
    }
}

/// The whole stdout of a result within `INV-OUT-1`: a header, then one group per output
/// buffer, tap hit, and memory diff (hex, plus a `mem-ascii` frame with `ascii`), then the
/// probe summary.
pub fn render_result(va: u64, res: &EvalFnResult, ascii: bool) -> String {
    let mut head = format!(
        "eval 0x{va:x}: status={} ret=0x{:x} insns={}",
        res.status, res.ret, res.insns
    );
    if matches!(res.status, EvalStatus::Fault | EvalStatus::UnstubbedCall) {
        head.push_str(&format!(" at=0x{:x}", res.detail_va));
    }
    let mut groups: Vec<Vec<String>> = vec![vec![head]];
    if let Some(p) = &res.probe {
        groups.push(vec![if p.is_affine_xor {
            format!(
                "probe affine_xor=true keystream={}",
                hex_encode(&p.keystream)
            )
        } else {
            let counts: Vec<String> = p.byte_influence_counts.iter().map(u8::to_string).collect();
            format!(
                "probe affine_xor=false byte_influence=[{}]",
                counts.join(",")
            )
        }]);
    }
    for (i, bytes) in &res.out_bufs {
        groups.push(hex_with_frame(
            format!("out arg{i} ({}B): {}", bytes.len(), hex_encode(bytes)),
            bytes,
            ascii,
        ));
    }
    for h in &res.tap_hits {
        groups.push(hex_with_frame(
            format!(
                "tap 0x{:x} arg{} ({}B): {}",
                h.va,
                h.arg_idx,
                h.bytes.len(),
                hex_encode(&h.bytes)
            ),
            &h.bytes,
            ascii,
        ));
    }
    for d in &res.mem_diffs {
        groups.push(hex_with_frame(
            format!(
                "memdiff 0x{:x} ({}B): {} (static bytes: --data 0x{:x}:{})",
                d.va,
                d.bytes.len(),
                hex_encode(&d.bytes),
                d.va,
                d.bytes.len()
            ),
            &d.bytes,
            ascii,
        ));
    }
    bounded_groups(&groups, DEFAULT_MAX_LINES, DEFAULT_MAX_BYTES)
}

fn io_err(e: io::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: stdout write failed: {}", e.kind()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_proto::id::SliceSha256;
    use lyse_proto::wire::{
        EvalMemDiff, EvalProbeSummary, EvalTapHit, MAX_EVAL_MEM_DIFFS, MAX_EVAL_OUT_BUFS,
        MAX_EVAL_TAP_HITS,
    };

    fn parse(args: &[&str]) -> Result<Option<EvalArgs>, CliError> {
        let mut p = lexopt::Parser::from_args(args.iter().copied());
        let mut ws = None;
        parse_args(&mut p, &mut ws)
    }

    fn parsed(args: &[&str]) -> EvalArgs {
        parse(args).unwrap().unwrap()
    }

    fn slice() -> SliceSha256 {
        SliceSha256::digest(b"eval")
    }

    #[test]
    fn defaults_are_one_call_with_a_bounded_budget() {
        let a = parsed(&["0x401000"]);
        assert_eq!(a.mode, EvalMode::Call);
        assert!(a.args.is_empty() && a.taps.is_empty() && a.captures.is_empty());
        assert_eq!(a.max_insns, DEFAULT_MAX_INSNS);
        assert!(!a.ascii);
        assert!(a.request(slice()).is_ok());
        assert!(parse(&["-h"]).unwrap().is_none());
    }

    #[test]
    fn probe_defaults_to_a_zero_block() {
        let a = parsed(&["0x401000", "--probe"]);
        assert_eq!(a.mode, EvalMode::Probe);
        assert_eq!(a.args, vec![EvalArg::Buf(vec![0u8; 16])]);
        assert!(a.request(slice()).unwrap().validate().is_ok());
        // Given buffers are kept as is.
        let a = parsed(&[
            "0x401000",
            "--probe",
            "--in",
            "buf:zero:32",
            "--in",
            "u64:32",
        ]);
        assert_eq!(a.args, vec![EvalArg::Buf(vec![0; 32]), EvalArg::U64(32)]);
        // Integer-only arguments and empty buffers cannot be probed.
        for args in [
            &["0x1", "--probe", "--in", "u64:1"][..],
            &["0x1", "--probe", "--in", "buf:zero:0", "--in", "u64:0"],
        ] {
            assert_eq!(parse(args).unwrap_err().code, ExitCode::UsageError);
        }
    }

    #[test]
    fn parses_args_taps_captures_and_budget() {
        let a = parsed(&[
            "0x401000",
            "--in",
            "buf:00FF10",
            "--in",
            "buf:zero:4",
            "--in",
            "u64:0x2a",
            "--tap",
            "0x401020:1:16",
            "--capture",
            "0x404000:64",
            "--max-insns",
            "999999999999",
            "--ascii",
        ]);
        assert_eq!(
            a.args,
            vec![
                EvalArg::Buf(vec![0, 0xff, 0x10]),
                EvalArg::Buf(vec![0; 4]),
                EvalArg::U64(42)
            ]
        );
        assert_eq!(
            a.taps,
            vec![EvalTap {
                va: 0x401020,
                arg_idx: 1,
                len: 16
            }]
        );
        assert_eq!(
            a.captures,
            vec![EvalCaptureRange {
                va: 0x404000,
                len: 64
            }]
        );
        assert_eq!(a.max_insns, MAX_EVAL_INSNS, "clamped to the cap");
        assert!(a.ascii);
        assert!(a.request(slice()).is_ok());
        assert_eq!(parsed(&["0x1", "--max-insns", "0"]).max_insns, 1);
    }

    #[test]
    fn rejects_bad_arguments_as_usage_errors() {
        for args in [
            &[][..],
            &["sub_401000"],
            &["0x1", "--in", "buf:abc"],
            &["0x1", "--in", "buf:zero:4097"],
            &["0x1", "--in", "i32:1"],
            &["0x1", "--tap", "0x10:8:4"],
            &["0x1", "--tap", "0x10:0:0"],
            &["0x1", "--tap", "0x10:0:513"],
            &["0x1", "--tap", "0x10:0"],
            &["0x1", "--tap", "10:0:4"],
            &["0x1", "--capture", "0x10:0"],
            &["0x1", "--capture", "0x10:4097"],
            &["0x1", "--capture", "0xffffffffffffffff:2"],
            &["0x1", "--bogus"],
        ] {
            let e = parse(args).unwrap_err();
            assert_eq!(e.code, ExitCode::UsageError, "{args:?}");
        }
        // Over the argument cap: caught by the closed-schema check before any request.
        let many: Vec<&str> = std::iter::once("0x1")
            .chain(std::iter::repeat_n(["--in", "u64:1"], 9).flatten())
            .collect();
        assert_eq!(
            parsed(&many).request(slice()).unwrap_err().code,
            ExitCode::UsageError
        );
    }

    #[test]
    fn static_only_refusal_is_one_line_and_exit_4() {
        assert!(
            unavailable(0x1, &[])
                .message
                .starts_with("E_UNSUPPORTED: eval unavailable")
        );
        let e = unavailable(0x401000, &["const_only"]);
        assert!(
            e.message.starts_with("E_UNSUPPORTED(const_only): "),
            "{}",
            e.message
        );
        assert_eq!(e.code, ExitCode::Unsupported);
        assert_eq!(e.message.lines().count(), 1);
        assert!(e.message.contains(
            "eval unavailable (static-only mode; enable with lysed --enable-eval or use pure-static `lyse solve 0x401000`)"
        ));
        assert_eq!(exit_for_status(EvalStatus::Ok), ExitCode::Success);
        assert_eq!(
            exit_for_status(EvalStatus::BudgetExceeded),
            ExitCode::Timeout
        );
        assert_eq!(exit_for_status(EvalStatus::Fault), ExitCode::JobFailed);
        assert_eq!(
            exit_for_status(EvalStatus::UnstubbedCall),
            ExitCode::JobFailed
        );
        assert_eq!(
            exit_for_status(EvalStatus::Unsupported),
            ExitCode::Unsupported
        );
    }

    fn ok_result() -> EvalFnResult {
        EvalFnResult {
            status: EvalStatus::Ok,
            detail_va: 0,
            ret: 1,
            insns: 77,
            out_bufs: vec![(0, b"ok<\n".to_vec())],
            mem_diffs: vec![EvalMemDiff {
                va: 0x404000,
                bytes: vec![0xde, 0xad],
            }],
            tap_hits: vec![EvalTapHit {
                va: 0x401020,
                arg_idx: 1,
                bytes: vec![0x41, 0x42],
            }],
            probe: None,
        }
    }

    #[test]
    fn default_output_is_hex_only_and_ascii_adds_frames() {
        let res = ok_result();
        assert!(res.validate().is_ok());
        let text = render_result(0x401000, &res, false);
        assert_eq!(
            text,
            "eval 0x401000: status=ok ret=0x1 insns=77\n\
             out arg0 (4B): 6f6b3c0a\n\
             tap 0x401020 arg1 (2B): 4142\n\
             memdiff 0x404000 (2B): dead (static bytes: --data 0x404000:2)\n"
        );
        let framed = render_result(0x401000, &res, true);
        let lines: Vec<&str> = framed.lines().collect();
        assert_eq!(lines.len(), 1 + 3 * 4, "{framed}");
        assert!(lines[2].starts_with("<<lyse:untrusted kind=mem-ascii len=4 sha="));
        assert_eq!(lines[3], "ok\\x3c\\x0a");
        assert_eq!(framed.matches("<<lyse:end ").count(), 3);
    }

    #[test]
    fn fault_and_probe_summaries_render_compactly() {
        let res = EvalFnResult {
            status: EvalStatus::Fault,
            detail_va: 0x401033,
            ret: 0,
            insns: 5,
            out_bufs: Vec::new(),
            mem_diffs: Vec::new(),
            tap_hits: Vec::new(),
            probe: Some(EvalProbeSummary {
                is_affine_xor: true,
                keystream: vec![0x01, 0x02],
                byte_influence_counts: vec![1, 1],
            }),
        };
        assert!(res.validate().is_ok());
        assert_eq!(
            render_result(0x401000, &res, true),
            "eval 0x401000: status=fault ret=0x0 insns=5 at=0x401033\n\
             probe affine_xor=true keystream=0102\n"
        );
        let mut diffuse = res.clone();
        diffuse.status = EvalStatus::Ok;
        diffuse.probe = Some(EvalProbeSummary {
            is_affine_xor: false,
            keystream: Vec::new(),
            byte_influence_counts: vec![16, 16, 3],
        });
        assert!(
            render_result(0x1, &diffuse, false)
                .ends_with("probe affine_xor=false byte_influence=[16,16,3]\n")
        );
    }

    /// `INV-OUT-1`: the largest result (8 out buffers of 4 KiB, 32 taps, 16 diffs, all
    /// framed) is capped at 200 lines and 32 KiB on whole groups, with one note.
    #[test]
    fn largest_framed_result_is_capped_without_splitting_frames() {
        let res = EvalFnResult {
            status: EvalStatus::Ok,
            detail_va: 0,
            ret: 0,
            insns: 1,
            out_bufs: (0..MAX_EVAL_OUT_BUFS as u8)
                .map(|i| (i, vec![b'>'; MAX_EVAL_BUF_BYTES]))
                .collect(),
            mem_diffs: (0..MAX_EVAL_MEM_DIFFS as u64)
                .map(|i| EvalMemDiff {
                    va: 0x404000 + i * 0x1000,
                    bytes: vec![0; 4096],
                })
                .collect(),
            tap_hits: (0..MAX_EVAL_TAP_HITS as u64)
                .map(|i| EvalTapHit {
                    va: 0x401000 + i,
                    arg_idx: 0,
                    bytes: vec![b'<'; 512],
                })
                .collect(),
            probe: None,
        };
        assert!(res.validate().is_ok());
        let text = render_result(0x401000, &res, true);
        assert!(text.lines().count() <= DEFAULT_MAX_LINES);
        assert!(text.len() <= DEFAULT_MAX_BYTES, "{}", text.len());
        assert!(text.ends_with("line group(s) omitted\n"));
        assert_eq!(
            text.matches("<<lyse:untrusted ").count(),
            text.matches("<<lyse:end ").count()
        );
    }
}
