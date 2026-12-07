#![forbid(unsafe_code)]

//! `w-ebpf`: closed `TraceRequest` frames on stdin, closed `TraceResponse`
//! frames on stdout. Stderr carries fixed usage text only and never echoes an
//! argument, a path, or any traced data (INV-RED-5).

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use lyse_engine_ebpf::{OpenFn, Service, ServiceConfig, serve};
use lyse_proto::hash::hex_decode_lower_fixed;
use lyse_proto::id::SliceSha256;

const USAGE: &str = "\
usage: w-ebpf --sample <path> [--object <kern.o>] [--slice <sha256-hex>]
              [--blob-dir <dir>]

Runs scripted eBPF traces (NG-5) for lyse Zone 3. Reads TraceRequest frames
on stdin and writes TraceResponse frames on stdout: Started, one Event per
decoded record, then Done. Events carry numbers, closed enums, hashes, and
str@ handles only, and are capped at the Evidenced tier.

  --sample    the sample the uprobes attach to (hashed for --slice if omitted)
  --object    the kern/ eBPF object (required by the live collector)
  --slice     the slice_sha256 this collector serves (64 lowercase hex digits)
  --blob-dir  content-addressed store for captured payload bytes

Without the `aya-ebpf` feature on Linux, every request answers
E_TIER_UNAVAILABLE.
";

struct Args {
    sample: PathBuf,
    object: Option<PathBuf>,
    slice: Option<SliceSha256>,
    blob_dir: Option<PathBuf>,
}

enum ArgError {
    Help,
    Usage(&'static str),
}

fn value(it: &mut impl Iterator<Item = OsString>, msg: &'static str) -> Result<OsString, ArgError> {
    it.next().ok_or(ArgError::Usage(msg))
}

fn parse(mut it: impl Iterator<Item = OsString>) -> Result<Args, ArgError> {
    let mut sample = None;
    let mut object = None;
    let mut slice = None;
    let mut blob_dir = None;
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("-h" | "--help") => return Err(ArgError::Help),
            Some("--sample") => sample = Some(value(&mut it, "missing --sample value")?.into()),
            Some("--object") => object = Some(value(&mut it, "missing --object value")?.into()),
            Some("--blob-dir") => {
                blob_dir = Some(value(&mut it, "missing --blob-dir value")?.into());
            }
            Some("--slice") => {
                let v = value(&mut it, "missing --slice value")?;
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
        object,
        slice,
        blob_dir,
    })
}

#[cfg(all(feature = "aya-ebpf", target_os = "linux"))]
fn opener(args: &Args) -> OpenFn {
    use lyse_engine_ebpf::TraceBackend;
    use lyse_engine_ebpf::probe::live::{AyaBackend, AyaConfig};
    let object = args.object.clone();
    let sample = args.sample.clone();
    Box::new(move || {
        let object = object
            .clone()
            .ok_or(lyse_engine_ebpf::BackendError::LoadFailed)?;
        let b = AyaBackend::new(AyaConfig {
            object,
            sample: sample.clone(),
        })?;
        Ok(Box::new(b) as Box<dyn TraceBackend>)
    })
}

#[cfg(not(all(feature = "aya-ebpf", target_os = "linux")))]
fn opener(args: &Args) -> OpenFn {
    let _ = &args.object;
    Box::new(|| Err(lyse_engine_ebpf::BackendError::NotBuilt))
}

fn main() -> ExitCode {
    let args = match parse(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(ArgError::Help) => {
            let _ = io::stdout().write_all(USAGE.as_bytes());
            return ExitCode::SUCCESS;
        }
        Err(ArgError::Usage(msg)) => {
            let _ = writeln!(io::stderr(), "w-ebpf: {msg}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let slice = match args.slice {
        Some(s) => s,
        None => match std::fs::read(&args.sample) {
            Ok(bytes) => SliceSha256::digest(&bytes),
            Err(_) => {
                let _ = writeln!(io::stderr(), "w-ebpf: cannot read the sample");
                return ExitCode::from(2);
            }
        },
    };
    let mut cfg = ServiceConfig::new(slice);
    cfg.blob_dir = args.blob_dir.clone();
    let mut svc = Service::new(cfg, opener(&args));
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    match serve(&mut stdin, &mut stdout, &mut svc) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(1),
    }
}
