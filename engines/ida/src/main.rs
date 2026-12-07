#![forbid(unsafe_code)]

//! `w-ida`: closed `WorkerRequest` frames on stdin, closed `WorkerResponse`
//! frames on stdout. Stderr carries fixed usage text only and never echoes an
//! argument or any engine output (INV-RED-5).

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use lyse_engine_ida::{OpenFn, Service, ServiceConfig, serve};
use lyse_proto::hash::hex_decode_lower_fixed;
use lyse_proto::id::SliceSha256;

const USAGE: &str = "\
usage: w-ida --sample <path> [--idb <path>] [--slice <sha256-hex>]
             [--scratch <dir>] [--indent <n>]

Serves lyse WorkerRequest frames (AnalyzeT0T1, DecompileT3) on stdin and
writes WorkerResponse frames on stdout. IDA opens a private copy of the input
with saving disabled; the user's files are never written (NG-3).

  --sample   the sample lyse analyses (hashed for --slice when omitted)
  --idb      an existing .i64/.idb to read instead of re-analysing the sample
  --slice    the slice_sha256 this worker serves (64 lowercase hex digits)
  --scratch  parent of the private scratch directory (default: temp dir)
  --indent   spaces per indentation level in Hex-Rays output (default: 2)

Built without the `ida-sdk` feature, every request answers E_TIER_UNAVAILABLE.
";

struct Args {
    sample: PathBuf,
    idb: Option<PathBuf>,
    slice: Option<SliceSha256>,
    scratch: PathBuf,
    indent: usize,
}

enum ArgError {
    Help,
    Usage(&'static str),
}

fn parse(mut it: impl Iterator<Item = OsString>) -> Result<Args, ArgError> {
    let mut sample = None;
    let mut idb = None;
    let mut slice = None;
    let mut scratch = std::env::temp_dir();
    let mut indent = 2usize;
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("-h" | "--help") => return Err(ArgError::Help),
            Some("--sample") => {
                sample = Some(PathBuf::from(
                    it.next().ok_or(ArgError::Usage("missing --sample value"))?,
                ));
            }
            Some("--idb") => {
                idb = Some(PathBuf::from(
                    it.next().ok_or(ArgError::Usage("missing --idb value"))?,
                ));
            }
            Some("--scratch") => {
                scratch = PathBuf::from(
                    it.next()
                        .ok_or(ArgError::Usage("missing --scratch value"))?,
                );
            }
            Some("--slice") => {
                let v = it.next().ok_or(ArgError::Usage("missing --slice value"))?;
                let bytes = v
                    .to_str()
                    .and_then(hex_decode_lower_fixed::<32>)
                    .ok_or(ArgError::Usage("--slice must be 64 lowercase hex digits"))?;
                slice = Some(SliceSha256::from_bytes(bytes));
            }
            Some("--indent") => {
                let v = it.next().ok_or(ArgError::Usage("missing --indent value"))?;
                indent = v
                    .to_str()
                    .and_then(|s| s.parse().ok())
                    .filter(|n| (1..=16).contains(n))
                    .ok_or(ArgError::Usage("--indent must be 1 to 16"))?;
            }
            _ => return Err(ArgError::Usage("unknown argument")),
        }
    }
    Ok(Args {
        sample: sample.ok_or(ArgError::Usage("--sample is required"))?,
        idb,
        slice,
        scratch,
        indent,
    })
}

#[cfg(feature = "ida-sdk")]
fn opener(args: &Args) -> OpenFn {
    use lyse_engine_ida::backend::{Backend, IdaBackend, IdaConfig};
    let cfg = IdaConfig {
        sample: args.sample.clone(),
        idb: args.idb.clone(),
        scratch_root: args.scratch.clone(),
    };
    Box::new(move || IdaBackend::open(&cfg).map(|b| Box::new(b) as Box<dyn Backend>))
}

#[cfg(not(feature = "ida-sdk"))]
fn opener(args: &Args) -> OpenFn {
    let _ = (&args.idb, &args.scratch);
    Box::new(|| Err(lyse_engine_ida::backend::BackendError::SdkNotBuilt))
}

fn main() -> ExitCode {
    let args = match parse(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(ArgError::Help) => {
            let _ = io::stdout().write_all(USAGE.as_bytes());
            return ExitCode::SUCCESS;
        }
        Err(ArgError::Usage(msg)) => {
            let _ = writeln!(io::stderr(), "w-ida: {msg}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let slice = match args.slice {
        Some(s) => s,
        None => match std::fs::read(&args.sample) {
            Ok(bytes) => SliceSha256::digest(&bytes),
            Err(_) => {
                let _ = writeln!(io::stderr(), "w-ida: cannot read the sample");
                return ExitCode::from(2);
            }
        },
    };
    let mut cfg = ServiceConfig::new(slice);
    cfg.pseudocode.indent_width = args.indent;
    let mut svc = Service::new(cfg, opener(&args));
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    match serve(&mut stdin, &mut stdout, &mut svc) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(1),
    }
}
