#![forbid(unsafe_code)]

//! `w-libafl`: closed `FuzzRequest` frames on stdin, closed `FuzzResponse`
//! frames on stdout. Stderr carries fixed usage text only and never echoes an
//! argument, an input, or target output (INV-RED-5).

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use lyse_engine_libafl::corpus::DiskStore;
use lyse_engine_libafl::{Service, TargetFactory, serve};
use lyse_proto::hash::hex_decode_lower_fixed;
use lyse_proto::id::SliceSha256;

const USAGE: &str = "\
usage: w-libafl --sample <path> --corpus <dir> [--sleigh <dir>]
                [--slice <sha256-hex>]

Fuzzes one function of the sample under icicle-vm and reports unique crashes
as closed FuzzResponse frames on stdout. Inputs never leave as bytes: the
corpus directory holds them under their SHA-256 names, and frames carry only
those content addresses.

  --sample  the sample lyse analyses (hashed for --slice when omitted)
  --corpus  content-addressed corpus directory (seeds in, crash inputs out)
  --sleigh  Ghidra SLEIGH processor directory for icicle-vm
            (default: $GHIDRA_SRC/Ghidra/Processors)
  --slice   the slice_sha256 this worker serves (64 lowercase hex digits)

Built without the `libafl-fuzz` feature, every campaign answers
E_TIER_UNAVAILABLE.
";

struct Args {
    sample: PathBuf,
    corpus: PathBuf,
    sleigh: Option<PathBuf>,
    slice: Option<SliceSha256>,
}

enum ArgError {
    Help,
    Usage(&'static str),
}

fn parse(mut it: impl Iterator<Item = OsString>) -> Result<Args, ArgError> {
    let mut sample = None;
    let mut corpus = None;
    let mut sleigh = None;
    let mut slice = None;
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("-h" | "--help") => return Err(ArgError::Help),
            Some("--sample") => {
                sample = Some(PathBuf::from(
                    it.next().ok_or(ArgError::Usage("missing --sample value"))?,
                ));
            }
            Some("--corpus") => {
                corpus = Some(PathBuf::from(
                    it.next().ok_or(ArgError::Usage("missing --corpus value"))?,
                ));
            }
            Some("--sleigh") => {
                sleigh = Some(PathBuf::from(
                    it.next().ok_or(ArgError::Usage("missing --sleigh value"))?,
                ));
            }
            Some("--slice") => {
                let v = it.next().ok_or(ArgError::Usage("missing --slice value"))?;
                let bytes = v
                    .to_str()
                    .and_then(hex_decode_lower_fixed::<32>)
                    .ok_or(ArgError::Usage("--slice must be 64 lowercase hex digits"))?;
                slice = Some(SliceSha256::from_bytes(bytes));
            }
            _ => return Err(ArgError::Usage("unknown argument")),
        }
    }
    Ok(Args {
        sample: sample.ok_or(ArgError::Usage("--sample is required"))?,
        corpus: corpus.ok_or(ArgError::Usage("--corpus is required"))?,
        sleigh,
        slice,
    })
}

#[cfg(feature = "libafl-fuzz")]
fn factory(args: &Args) -> TargetFactory {
    use lyse_engine_libafl::executor::Target;
    use lyse_engine_libafl::icicle::{IcicleConfig, IcicleTarget};
    let sample = args.sample.clone();
    let sleigh = args.sleigh.clone().or_else(|| {
        std::env::var_os("GHIDRA_SRC").map(|g| PathBuf::from(g).join("Ghidra").join("Processors"))
    });
    Box::new(move |spec| {
        let cfg = IcicleConfig {
            sample: sample.clone(),
            sleigh_dir: sleigh.clone(),
            entry_va: spec.entry_va,
            max_input_len: spec.max_input_len,
            max_insns_per_exec: spec.max_insns_per_exec,
        };
        IcicleTarget::new(&cfg).map(|t| Box::new(t) as Box<dyn Target>)
    })
}

#[cfg(not(feature = "libafl-fuzz"))]
fn factory(args: &Args) -> TargetFactory {
    let _ = &args.sleigh;
    Box::new(|_| Err(lyse_engine_libafl::EngineError::BackendNotBuilt))
}

fn main() -> ExitCode {
    let args = match parse(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(ArgError::Help) => {
            let _ = io::stdout().write_all(USAGE.as_bytes());
            return ExitCode::SUCCESS;
        }
        Err(ArgError::Usage(msg)) => {
            let _ = writeln!(io::stderr(), "w-libafl: {msg}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let slice = match args.slice {
        Some(s) => s,
        None => match std::fs::read(&args.sample) {
            Ok(bytes) => SliceSha256::digest(&bytes),
            Err(_) => {
                let _ = writeln!(io::stderr(), "w-libafl: cannot read the sample");
                return ExitCode::from(2);
            }
        },
    };
    let store = match DiskStore::open(&args.corpus) {
        Ok(s) => s,
        Err(_) => {
            let _ = writeln!(io::stderr(), "w-libafl: cannot open the corpus directory");
            return ExitCode::from(2);
        }
    };
    let mut svc = Service::new(slice, factory(&args), Some(store));
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    match serve(&mut stdin, &mut stdout, &mut svc) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(1),
    }
}
