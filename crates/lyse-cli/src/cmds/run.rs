#![forbid(unsafe_code)]

//! `lyse run [--bp 0xVA]... [--entry] [--mem 0xVA:LEN]... [--regs N] [--max-stops N]
//! [--timeout-ms N] [--backend auto|firecracker|lume|cold-linux|vphone|ios-device|android-emu|android-device] [--wait]`
//! (§3.1, §3.8, §5.7, §8.2 T4, INV-3-1, INV-OUT-1, INV-OUT-3).
//!
//! `lyse run` first reads the published capability matrix (`pub/caps.tsv`). When no
//! `run` cell of this host is usable, no Zone 3 backend is provisioned: the command
//! exits 4 without contacting `lysed`, which keeps it under G-READ (§3.9). Otherwise it
//! sends one closed `RunTrace` request. `lysed` runs the scripted trace to completion
//! in a disposable Zone 3 VM, so `--wait` is implied and accepted for symmetry.
//!
//! The output holds only closed values: enums, numbers, register names from the host
//! table, memory as hex, and target stdout/stderr as blob handles. Zone 3 evidence
//! supports a claim up to `Evidenced` only (INV-3-1).

use std::io::{self, Write};

use lexopt::prelude::*;
use lyse_proto::caps::{CapabilityMatrix, HostOsIsa, Operation, SupportLevel};
use lyse_proto::exit_code::ExitCode;
use lyse_proto::hash::hex_encode;
use lyse_proto::token::register_name;
use lyse_proto::wire::{
    DEFAULT_TRACE_MAX_STOPS, DEFAULT_TRACE_REG_SNAPSHOTS, DEFAULT_TRACE_WALL_MS, MAX_TRACE_STOPS,
    MAX_TRACE_WALL_MS, RunTraceResponse, TraceBackendKind, TraceBreakpoint, TraceEndReason,
    TraceMemProbe, TraceScript, TraceSummary, Zone3TraceRequest, Zone3TraceResponse,
};

use crate::cmds::{parse_hex_va, parse_u64_any};
use crate::daemon::send_run_trace;
use crate::env::LyseEnv;
use crate::error::CliError;
use crate::output::BoundedSpillWriter;

const USAGE: &str = "E_INVALID_REQUEST: usage: lyse run [--bp 0xVA]... [--entry] [--mem 0xVA:LEN]... [--regs N] [--max-stops N] [--timeout-ms N] [--backend auto|firecracker|lume|cold-linux|vphone|ios-device|android-emu|android-device] [--wait]";

/// Parsed `lyse run` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunArgs {
    pub backend: TraceBackendKind,
    pub script: TraceScript,
    pub wait: bool,
    /// `--help` was given; nothing else is validated.
    pub help: bool,
}

pub fn execute(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<ExitCode, CliError> {
    // Parse everything first so `--ws` is honored, but report `unsupported` before a
    // usage error: an unprovisioned host never runs a trace (INV-OUT-3).
    let parsed = parse_args(parser, ws_flag);
    if matches!(parsed, Ok(RunArgs { help: true, .. })) {
        return crate::cmds::print_verb_help(USAGE.trim_start_matches("E_INVALID_REQUEST: "));
    }
    let env = LyseEnv::from_process(ws_flag.clone());
    if !zone3_provisioned(&env) {
        return Err(CliError::unsupported(
            "E_UNSUPPORTED(run): no Zone 3 detonation backend is provisioned on this host",
        ));
    }
    let args = parsed?;
    let (slice, ws_dir) = env.resolve_workspace()?;
    let req = Zone3TraceRequest {
        slice_sha256: slice,
        backend: args.backend,
        script: args.script,
        wait: args.wait,
    };

    match send_run_trace(&env.daemon_sock(), req)? {
        RunTraceResponse::TraceCompleted(resp) => {
            if resp.slice_sha256 != slice || resp.summary.validate().is_err() {
                return Err(CliError::integrity(
                    "E_INTEGRITY_FAILURE: lysed returned a trace for another workspace or outside the closed schema",
                ));
            }
            let mut w = BoundedSpillWriter::new(ws_dir, "run");
            render_trace(&resp, &mut w)?;
            let mut out = io::stdout().lock();
            w.finish(&mut out)?;
            out.flush().map_err(io_err)?;
            Ok(exit_for_end(resp.summary.end))
        }
        RunTraceResponse::Unsupported { reasons } => {
            let rs: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
            Err(CliError::unsupported(format!(
                "E_UNSUPPORTED({})",
                rs.join(",")
            )))
        }
        RunTraceResponse::Error(err) => Err(CliError::from_typed_error(err)),
    }
}

fn arg_string(parser: &mut lexopt::Parser) -> Result<String, CliError> {
    parser
        .value()
        .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
        .string()
        .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))
}

fn parse_u32_flag(s: &str, flag: &str) -> Result<u32, CliError> {
    let v = parse_u64_any(s)?;
    u32::try_from(v).map_err(|_| CliError::usage(format!("E_INVALID_REQUEST: {flag} out of range")))
}

/// Parse `lyse run` flags into a validated closed [`TraceScript`].
pub fn parse_args(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<RunArgs, CliError> {
    let mut script = TraceScript {
        stop_on_entry: false,
        breakpoints: Vec::new(),
        max_stops: DEFAULT_TRACE_MAX_STOPS,
        max_wall_ms: DEFAULT_TRACE_WALL_MS,
        mem_probes: Vec::new(),
        max_reg_snapshots: DEFAULT_TRACE_REG_SNAPSHOTS,
    };
    let mut backend = TraceBackendKind::Auto;
    let mut wait = false;

    while let Some(arg) = parser
        .next()
        .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
    {
        match arg {
            Short('h') | Long("help") => {
                return Ok(RunArgs {
                    backend,
                    script,
                    wait,
                    help: true,
                });
            }
            Long("ws") => *ws_flag = Some(arg_string(parser)?),
            Long("bp") => script.breakpoints.push(TraceBreakpoint {
                va: parse_hex_va(&arg_string(parser)?)?,
            }),
            Long("entry") => script.stop_on_entry = true,
            Long("mem") => {
                let v = arg_string(parser)?;
                let (va, len) = v
                    .split_once(':')
                    .ok_or_else(|| CliError::usage("E_INVALID_REQUEST: --mem expects 0xVA:LEN"))?;
                let len = u16::try_from(parse_u64_any(len)?)
                    .map_err(|_| CliError::usage("E_INVALID_REQUEST: --mem LEN out of range"))?;
                script.mem_probes.push(TraceMemProbe {
                    va: parse_hex_va(va)?,
                    len,
                });
            }
            Long("regs") => {
                script.max_reg_snapshots = parse_u32_flag(&arg_string(parser)?, "--regs")?
            }
            Long("max-stops") => {
                script.max_stops = parse_u32_flag(&arg_string(parser)?, "--max-stops")?;
            }
            Long("timeout-ms") => {
                script.max_wall_ms = parse_u32_flag(&arg_string(parser)?, "--timeout-ms")?;
            }
            Long("backend") => {
                let v = arg_string(parser)?;
                backend = v.parse::<TraceBackendKind>().map_err(|_| {
                    CliError::usage(format!(
                        "E_INVALID_REQUEST: invalid --backend '{v}' (expected auto|firecracker|lume|cold-linux|vphone|ios-device|android-emu|android-device)"
                    ))
                })?;
            }
            Long("wait") => wait = true,
            _ => {
                return Err(CliError::usage(format!(
                    "{USAGE}; unexpected argument: {}",
                    arg.unexpected()
                )));
            }
        }
    }
    if script.breakpoints.is_empty() {
        // A script with no breakpoint records the entry stop.
        script.stop_on_entry = true;
    }
    script.validate().map_err(|_| {
        CliError::usage(format!(
            "E_INVALID_REQUEST: trace script outside caps (max-stops 1..={MAX_TRACE_STOPS}, timeout-ms 1..={MAX_TRACE_WALL_MS}, <=64 distinct --bp, <=16 --mem of 1..=256 bytes)"
        ))
    })?;
    Ok(RunArgs {
        backend,
        script,
        wait,
        help: false,
    })
}

/// `true` when the published capability matrix has a usable `run` cell for this host.
pub fn zone3_provisioned(env: &LyseEnv) -> bool {
    let Some(host) = current_host_os_isa() else {
        return false;
    };
    let Ok(text) = std::fs::read_to_string(env.caps_tsv()) else {
        return false;
    };
    let Ok(caps) = CapabilityMatrix::from_tsv(&text) else {
        return false;
    };
    caps.iter().any(|(k, c)| {
        k.host == host && k.op == Operation::Run && c.level != SupportLevel::Unsupported
    })
}

/// §3.8 exit code for a completed trace.
pub fn exit_for_end(end: TraceEndReason) -> ExitCode {
    match end {
        TraceEndReason::Exited | TraceEndReason::Terminated | TraceEndReason::MaxStops => {
            ExitCode::Success
        }
        TraceEndReason::WallTimeout => ExitCode::Timeout,
        TraceEndReason::AdapterError => ExitCode::JobFailed,
    }
}

/// Render the closed summary. Every value comes from an enum, a number, the host register
/// table, hex, or a blob hash.
pub fn render_trace(resp: &Zone3TraceResponse, w: &mut BoundedSpillWriter) -> Result<(), CliError> {
    let s: &TraceSummary = &resp.summary;
    let exit = s
        .exit_code
        .map_or_else(|| "-".to_string(), |c| c.to_string());
    w.push_line(format!(
        "trace backend={} end={} exit_code={exit} stops={} wall_ms={}",
        s.backend,
        s.end,
        s.stops.len(),
        s.wall_ms
    ))?;
    for (i, st) in s.stops.iter().enumerate() {
        let va = st
            .va
            .map_or_else(|| "-".to_string(), |v| format!("0x{v:x}"));
        let frames: Vec<String> = st.frames.iter().map(|f| format!("0x{f:x}")).collect();
        w.push_line(format!(
            "stop {i} reason={} tid={} pc=0x{:x} va={va} frames={}",
            st.reason,
            st.thread_id,
            st.pc,
            if frames.is_empty() {
                "-".to_string()
            } else {
                frames.join(",")
            }
        ))?;
        if !st.regs.is_empty() {
            let regs: Vec<String> = st
                .regs
                .iter()
                .filter_map(|r| register_name(r.reg).map(|n| format!("{n}=0x{:x}", r.value)))
                .collect();
            w.push_line(format!("  regs {}", regs.join(" ")))?;
        }
        for m in &st.mem {
            w.push_line(format!(
                "  mem 0x{:x} len={} hex={}",
                m.va,
                m.bytes.len(),
                hex_encode(&m.bytes)
            ))?;
        }
    }
    for o in &s.outputs {
        let hex = o.sha256.to_hex();
        w.push_line(format!(
            "out {} {} len={} truncated={} blob=ws/{}/blob/{hex}",
            o.stream,
            o.handle(),
            o.len,
            u8::from(o.truncated),
            resp.slice_sha256
        ))?;
    }
    w.push_line(format!(
        "# lyse run zone={} max_tier={}: Zone 3 evidence supports claims up to evidenced only",
        s.evidence_zone,
        s.max_tier.into_claim_tier()
    ))?;
    Ok(())
}

fn current_host_os_isa() -> Option<HostOsIsa> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        Some(HostOsIsa::MacosArm64)
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        Some(HostOsIsa::LinuxArm64)
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        Some(HostOsIsa::LinuxX86_64)
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "x86_64")
    )))]
    {
        None
    }
}

fn io_err(e: io::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: stdout write failed: {}", e.kind()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_proto::caps::{CapabilityCell, CapabilityKey, TargetFormatIsa};
    use lyse_proto::id::{Sha256, SliceSha256};
    use lyse_proto::token::lookup_register;
    use lyse_proto::wire::{
        TraceBlobRef, TraceMemRead, TraceOutputStream, TraceRegister, TraceStopEvent,
        TraceStopReason,
    };
    use std::path::PathBuf;

    fn parse(args: &[&str]) -> Result<RunArgs, CliError> {
        let mut p = lexopt::Parser::from_args(args.iter().copied());
        let mut ws = None;
        parse_args(&mut p, &mut ws)
    }

    #[test]
    fn parses_flags_into_closed_script() {
        let a = parse(&[
            "--bp",
            "0x401000",
            "--bp",
            "0x401200",
            "--max-stops",
            "5",
            "--timeout-ms",
            "2500",
            "--backend",
            "lume",
            "--mem",
            "0x601000:16",
            "--regs",
            "2",
            "--entry",
            "--wait",
        ])
        .unwrap();
        assert_eq!(a.backend, TraceBackendKind::Lume);
        assert!(a.wait && a.script.stop_on_entry);
        assert_eq!(a.script.breakpoints.len(), 2);
        assert_eq!(
            (
                a.script.max_stops,
                a.script.max_wall_ms,
                a.script.max_reg_snapshots
            ),
            (5, 2500, 2)
        );
        assert_eq!(
            a.script.mem_probes,
            vec![TraceMemProbe {
                va: 0x601000,
                len: 16
            }]
        );

        let d = parse(&[]).unwrap();
        assert!(
            d.script.stop_on_entry,
            "no breakpoint implies the entry stop"
        );
        assert_eq!(d.backend, TraceBackendKind::Auto);
    }

    #[test]
    fn parses_mobile_zone3_backends() {
        for (flag, expected) in [
            ("vphone", TraceBackendKind::Vphone),
            ("ios-device", TraceBackendKind::IosDevice),
            ("android-emu", TraceBackendKind::AndroidEmulator),
            ("android-device", TraceBackendKind::AndroidDevice),
        ] {
            let parsed = parse(&["--backend", flag]).unwrap();
            assert_eq!(parsed.backend, expected, "--backend {flag}");
            assert!(parsed.script.stop_on_entry);
        }
    }

    #[test]
    fn rejects_bad_flags_as_usage_errors() {
        for args in [
            &["--bp", "401000"][..],
            &["--backend", "gdb"],
            &["--max-stops", "0"],
            &["--max-stops", "100000"],
            &["--timeout-ms", "999999999"],
            &["--mem", "0x10"],
            &["--mem", "0x10:0"],
            &["--bp", "0x1", "--bp", "0x1"],
            &["trace-script"],
        ] {
            let e = parse(args).unwrap_err();
            assert_eq!(e.code, ExitCode::UsageError, "{args:?}");
        }
    }

    #[test]
    fn provisioning_preflight_reads_published_caps() {
        let dir = PathBuf::from(format!("/tmp/lcr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("pub")).unwrap();
        let env = LyseEnv {
            state_dir: dir.clone(),
            trust_pub_path: dir.join("trust.pub"),
            ws_override: None,
        };
        assert!(
            !zone3_provisioned(&env),
            "missing caps.tsv means unprovisioned"
        );
        let mut caps = CapabilityMatrix::wave1_default();
        std::fs::write(env.caps_tsv(), caps.to_tsv()).unwrap();
        assert!(
            !zone3_provisioned(&env),
            "Wave 1 matrix has every run cell unsupported"
        );
        if let Some(host) = current_host_os_isa() {
            caps.insert(
                CapabilityKey {
                    host,
                    guest: host.default_guest(),
                    target: TargetFormatIsa::ElfAarch64,
                    op: Operation::Run,
                },
                CapabilityCell::supported("conformance::elf_aarch64::run"),
            )
            .unwrap();
            std::fs::write(env.caps_tsv(), caps.to_tsv()).unwrap();
            assert!(zone3_provisioned(&env));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn renders_only_closed_values_within_bounds() {
        let mut s = TraceSummary::new(TraceBackendKind::Firecracker, TraceEndReason::MaxStops);
        s.wall_ms = 42;
        for i in 0..MAX_TRACE_STOPS as u64 {
            s.stops.push(TraceStopEvent {
                reason: TraceStopReason::Breakpoint,
                thread_id: 7,
                pc: 0x5555_0000 + i,
                va: Some(0x1000 + i),
                regs: vec![TraceRegister {
                    reg: lookup_register("rax").unwrap(),
                    value: 0x2a,
                }],
                frames: vec![0x5555_0000 + i],
                mem: vec![TraceMemRead {
                    va: 0x601000,
                    bytes: vec![0xde, 0xad],
                }],
            });
        }
        s.outputs.push(TraceBlobRef {
            stream: TraceOutputStream::Stdout,
            sha256: Sha256::digest(b"abc"),
            len: 3,
            truncated: false,
        });
        let resp = Zone3TraceResponse {
            slice_sha256: SliceSha256::digest(b"ws"),
            summary: s,
        };
        let dir = PathBuf::from(format!("/tmp/lcr-render-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("out")).unwrap();
        let mut w = BoundedSpillWriter::new(dir.clone(), "run");
        render_trace(&resp, &mut w).unwrap();
        let mut out = Vec::new();
        w.finish(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with(
            "trace backend=firecracker end=max_stops exit_code=- stops=256 wall_ms=42\n"
        ));
        assert!(text.contains(
            "stop 0 reason=breakpoint tid=7 pc=0x55550000 va=0x1000 frames=0x55550000\n"
        ));
        assert!(text.contains("  regs rax=0x2a\n"));
        assert!(text.contains("  mem 0x601000 len=2 hex=dead\n"));
        // INV-OUT-1: at most 200 printed lines plus the spill notice.
        assert!(
            text.lines().count() <= 201,
            "{} lines",
            text.lines().count()
        );
        assert!(text.len() <= 32 * 1024 + 512);
        std::fs::remove_dir_all(&dir).unwrap();

        // The blob line uses the canonical handle and hash only.
        let mut w = BoundedSpillWriter::new(PathBuf::from("/nonexistent"), "run");
        let mut small = resp.clone();
        small.summary.stops.clear();
        render_trace(&small, &mut w).unwrap();
        let mut out = Vec::new();
        w.finish(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("out stdout str@fo:0x0#ba7816bf8f01 len=3 truncated=0 blob=ws/"));
        assert!(text.ends_with("# lyse run zone=3 max_tier=evidenced: Zone 3 evidence supports claims up to evidenced only\n"));
    }

    #[test]
    fn sends_run_trace_to_lysed_and_reads_closed_reply() {
        use lyse_proto::wire::{
            DaemonRequest, ErrorCode, MAX_FRAME_LEN, TypedError, read_frame, write_frame,
        };
        use std::os::unix::net::UnixListener;

        let dir = PathBuf::from(format!("/tmp/lcr-sock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("lysed.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let slice = SliceSha256::digest(b"ws");
        let server = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for reply in [
                RunTraceResponse::TraceCompleted(Zone3TraceResponse {
                    slice_sha256: slice,
                    summary: TraceSummary::new(TraceBackendKind::Lume, TraceEndReason::Exited),
                }),
                RunTraceResponse::Error(TypedError::new(ErrorCode::Unsupported, 1)),
            ] {
                let (mut s, _) = listener.accept().unwrap();
                let req: DaemonRequest = read_frame(&mut s, MAX_FRAME_LEN).unwrap();
                seen.push(req);
                write_frame(&mut s, &reply).unwrap();
            }
            seen
        });
        let req = Zone3TraceRequest {
            slice_sha256: slice,
            backend: TraceBackendKind::Auto,
            script: parse(&["--bp", "0x1000"]).unwrap().script,
            wait: true,
        };
        let r1 = send_run_trace(&sock, req.clone()).unwrap();
        assert!(matches!(r1, RunTraceResponse::TraceCompleted(_)));
        let RunTraceResponse::Error(e) = send_run_trace(&sock, req.clone()).unwrap() else {
            panic!("expected error reply");
        };
        assert_eq!(CliError::from_typed_error(e).code, ExitCode::Unsupported);
        let seen = server.join().unwrap();
        assert_eq!(
            seen,
            vec![
                DaemonRequest::RunTrace(req.clone()),
                DaemonRequest::RunTrace(req)
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn exit_codes_follow_section_3_8() {
        assert_eq!(exit_for_end(TraceEndReason::Exited), ExitCode::Success);
        assert_eq!(exit_for_end(TraceEndReason::MaxStops), ExitCode::Success);
        assert_eq!(exit_for_end(TraceEndReason::WallTimeout), ExitCode::Timeout);
        assert_eq!(
            exit_for_end(TraceEndReason::AdapterError),
            ExitCode::JobFailed
        );
    }
}
