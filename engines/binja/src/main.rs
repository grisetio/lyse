#![forbid(unsafe_code)]

//! `w-binja`: closed `WorkerRequest` frames on stdin, closed `WorkerResponse`
//! frames on stdout. Stderr carries fixed usage text only and never echoes an
//! argument or any engine output (INV-RED-5).

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use lyse_engine_binja::warp::WarpIndex;
use lyse_engine_binja::{OpenFn, Service, ServiceConfig, serve};
use lyse_proto::hash::hex_decode_lower_fixed;
use lyse_proto::id::SliceSha256;

const USAGE: &str = "\
usage: w-binja --sample <path> [--bndb <path>] [--warp <file>]...
               [--slice <sha256-hex>] [--scratch <dir>] [--indent <n>]

Serves lyse WorkerRequest frames (AnalyzeT0T1, DecompileT3) on stdin and
writes WorkerResponse frames on stdout. Binary Ninja loads a private copy of
the input and never saves; the user's files are never written (NG-3).

  --sample   the sample lyse analyses (hashed for --slice when omitted)
  --bndb     an existing .bndb to read instead of re-analysing the sample
  --warp     a WARP signature file for library matching (repeatable;
             needs the `warp` feature)
  --slice    the slice_sha256 this worker serves (64 lowercase hex digits)
  --scratch  parent of the private scratch directory (default: temp dir)
  --indent   spaces per indentation level in Pseudo C output (default: 4)

Built without the `binja-sdk` feature, every request answers
E_TIER_UNAVAILABLE.
";

struct Args {
    sample: PathBuf,
    bndb: Option<PathBuf>,
    warp: Vec<PathBuf>,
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
    let mut bndb = None;
    let mut warp = Vec::new();
    let mut slice = None;
    let mut scratch = std::env::temp_dir();
    let mut indent = 4usize;
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("-h" | "--help") => return Err(ArgError::Help),
            Some("--sample") => {
                sample = Some(PathBuf::from(
                    it.next().ok_or(ArgError::Usage("missing --sample value"))?,
                ));
            }
            Some("--bndb") => {
                bndb = Some(PathBuf::from(
                    it.next().ok_or(ArgError::Usage("missing --bndb value"))?,
                ));
            }
            Some("--warp") => {
                warp.push(PathBuf::from(
                    it.next().ok_or(ArgError::Usage("missing --warp value"))?,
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
        bndb,
        warp,
        slice,
        scratch,
        indent,
    })
}

#[cfg(feature = "warp")]
fn load_warp(paths: &[PathBuf]) -> Result<WarpIndex, &'static str> {
    let mut idx = WarpIndex::new();
    for p in paths {
        let meta = std::fs::metadata(p).map_err(|_| "cannot read a WARP file")?;
        if meta.len() > lyse_engine_binja::warp::MAX_WARP_FILE_BYTES as u64 {
            return Err("a WARP file is too large");
        }
        let bytes = std::fs::read(p).map_err(|_| "cannot read a WARP file")?;
        let one = WarpIndex::from_warp_bytes(&bytes).map_err(|_| "a WARP file is malformed")?;
        idx.merge(one);
    }
    Ok(idx)
}

#[cfg(not(feature = "warp"))]
fn load_warp(paths: &[PathBuf]) -> Result<WarpIndex, &'static str> {
    if paths.is_empty() {
        Ok(WarpIndex::new())
    } else {
        Err("--warp needs a build with the `warp` feature")
    }
}

#[cfg(feature = "binja-sdk")]
fn opener(args: &Args) -> OpenFn {
    use lyse_engine_binja::backend::{Backend, BinjaBackend, BinjaConfig};
    let cfg = BinjaConfig {
        sample: args.sample.clone(),
        bndb: args.bndb.clone(),
        scratch_root: args.scratch.clone(),
    };
    Box::new(move || BinjaBackend::open(&cfg).map(|b| Box::new(b) as Box<dyn Backend>))
}

#[cfg(not(feature = "binja-sdk"))]
fn opener(args: &Args) -> OpenFn {
    let _ = (&args.bndb, &args.scratch);
    Box::new(|| Err(lyse_engine_binja::backend::BackendError::SdkNotBuilt))
}

fn main() -> ExitCode {
    let args = match parse(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(ArgError::Help) => {
            let _ = io::stdout().write_all(USAGE.as_bytes());
            return ExitCode::SUCCESS;
        }
        Err(ArgError::Usage(msg)) => {
            let _ = writeln!(io::stderr(), "w-binja: {msg}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let warp = match load_warp(&args.warp) {
        Ok(w) => w,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "w-binja: {msg}");
            return ExitCode::from(2);
        }
    };
    let slice = match args.slice {
        Some(s) => s,
        None => match std::fs::read(&args.sample) {
            Ok(bytes) => SliceSha256::digest(&bytes),
            Err(_) => {
                let _ = writeln!(io::stderr(), "w-binja: cannot read the sample");
                return ExitCode::from(2);
            }
        },
    };
    let mut cfg = ServiceConfig::new(slice);
    cfg.pseudocode.indent_width = args.indent;
    let mut svc = Service::new(cfg, opener(&args), warp);
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    match serve(&mut stdin, &mut stdout, &mut svc) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(1),
    }
}
