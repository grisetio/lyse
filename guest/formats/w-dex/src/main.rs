#![forbid(unsafe_code)]

//! `w-dex` CLI binary: analyzes APK/DEX/AXML/ARSC files and writes strictly
//! closed handle-only summaries to stdout, with typed error codes only on stderr.
//!
//! With `--wire`, it instead reads one length-prefixed Zone 2A `WorkerRequest` frame
//! from stdin and writes exactly one `WorkerResponse` frame to stdout. Wire mode never
//! writes text to stdout or stderr.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use lyse_proto::wire::{
    ErrorCode, TypedError, WireCodec, WorkerRequest, WorkerResponse, read_frame,
};
use w_dex::decompile::{DecompilerConfig, DexDecompilerKind, decompile_to_tokens};
use w_dex::{
    DexLimits, MAX_WIRE_REQUEST_LEN, analyze_bytes, format_closed_report, handle_wire_request,
};

const USAGE: &str = "\
usage: w-dex --sample <path> [--decompile jadx|ddc] [--decompiler-bin <path>] [--timeout-ms <ms>]
       w-dex --wire --sample <path>
";

struct Opts {
    sample: PathBuf,
    wire: bool,
    decompile: Option<DexDecompilerKind>,
    decompiler_bin: Option<PathBuf>,
    timeout_ms: u64,
}

enum Cmd {
    Run(Opts),
    Help,
    Version,
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Cmd, &'static str> {
    let mut sample: Option<PathBuf> = None;
    let mut decompile: Option<DexDecompilerKind> = None;
    let mut decompiler_bin: Option<PathBuf> = None;
    let mut timeout_ms = 10_000u64;
    let mut wire = false;

    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let flag = arg.to_str().unwrap_or("");
        match flag {
            "--help" | "-h" => return Ok(Cmd::Help),
            "--version" | "-V" => return Ok(Cmd::Version),
            "--wire" => wire = true,
            "--sample" => sample = Some(it.next().ok_or("missing --sample value")?.into()),
            "--decompile" => {
                let v = it.next().ok_or("missing --decompile value")?;
                decompile = match v.to_str() {
                    Some("jadx") => Some(DexDecompilerKind::Jadx),
                    Some("ddc") => Some(DexDecompilerKind::Ddc),
                    _ => return Err("unknown --decompile engine"),
                };
            }
            "--decompiler-bin" => {
                decompiler_bin = Some(it.next().ok_or("missing --decompiler-bin value")?.into());
            }
            "--timeout-ms" => {
                let v = it.next().ok_or("missing --timeout-ms value")?;
                timeout_ms = v
                    .to_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or("invalid --timeout-ms")?;
            }
            _ => return Err("unknown option"),
        }
    }

    let sample = sample.ok_or("missing --sample")?;
    if wire && decompile.is_some() {
        return Err("--wire cannot be combined with --decompile");
    }
    Ok(Cmd::Run(Opts {
        sample,
        wire,
        decompile,
        decompiler_bin,
        timeout_ms,
    }))
}

fn main() -> ExitCode {
    let opts = match parse_args(std::env::args_os().skip(1)) {
        Ok(Cmd::Run(o)) => o,
        Ok(Cmd::Help) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Cmd::Version) => {
            println!("w-dex {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            eprintln!("w-dex: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    if opts.wire {
        return run_wire(&opts.sample);
    }

    if let Some(kind) = opts.decompile {
        let mut cfg = match kind {
            DexDecompilerKind::Jadx => DecompilerConfig::jadx(opts.decompiler_bin),
            DexDecompilerKind::Ddc => DecompilerConfig::ddc(opts.decompiler_bin),
        };
        cfg.timeout = Duration::from_millis(opts.timeout_ms.max(1));
        match decompile_to_tokens(&cfg, &opts.sample) {
            Ok(tokens) => {
                println!("tokens={}", tokens.len());
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(4);
            }
        }
    }

    let limits = DexLimits::default();
    let bytes = match read_sample_capped(&opts.sample, limits.max_total_uncompressed) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(if e.code == ErrorCode::NotFound { 5 } else { 1 });
        }
    };

    match analyze_bytes(&bytes, &limits) {
        Ok(report) => {
            print!("{}", format_closed_report(&report, &bytes));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

/// Read up to `max_bytes` from `path` (works for regular files and read-only `/dev/vdb`
/// block devices). Fails closed with `SizeLimitExceeded` if more bytes are present.
fn read_sample_capped(path: &Path, max_bytes: usize) -> Result<Vec<u8>, TypedError> {
    let file = File::open(path).map_err(|_| TypedError::new(ErrorCode::NotFound, 1))?;
    let mut buf = Vec::new();
    let cap = (max_bytes as u64).saturating_add(1);
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|_| TypedError::new(ErrorCode::Internal, 2))?;
    if buf.len() > max_bytes {
        return Err(TypedError::new(
            ErrorCode::SizeLimitExceeded,
            max_bytes as u64,
        ));
    }
    Ok(buf)
}

/// Zone 2A wire mode: one request frame in, one response frame out, exit 0 once the
/// response is written. Failures become closed `WorkerResponse::Error` frames.
fn run_wire(sample: &Path) -> ExitCode {
    let limits = DexLimits::default();
    let response =
        match read_frame::<_, WorkerRequest>(&mut io::stdin().lock(), MAX_WIRE_REQUEST_LEN) {
            Err(_) => WorkerResponse::Error(TypedError::new(ErrorCode::InvalidRequest, 1)),
            Ok(request) => match read_sample_capped(sample, limits.max_total_uncompressed) {
                Ok(bytes) => handle_wire_request(&request, &bytes, &limits),
                Err(err) => WorkerResponse::Error(err),
            },
        };
    // Encode before writing so a response the codec refuses is replaced whole, never
    // after a partial frame.
    let frame = response
        .encode_frame()
        .or_else(|_| WorkerResponse::Error(TypedError::new(ErrorCode::Internal, 1)).encode_frame());
    let Ok(frame) = frame else {
        return ExitCode::from(1);
    };
    let mut out = io::stdout().lock();
    if out.write_all(&frame).and_then(|()| out.flush()).is_err() {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
