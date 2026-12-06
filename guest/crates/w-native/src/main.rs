#![forbid(unsafe_code)]

//! `w-native` binary: Zone 2A native binary analyzer serving `SliceScan`,
//! `AnalyzeT0T1`, and `MechCheck` over stdin/stdout via `lyse_proto::wire`.
//!
//! On Linux, passing `--lockdown` installs `lyse_jail::lock_down_no_exec()`
//! (INV-2A-5 `strict-rust` profile) after opening the read-only sample and
//! FLIRT files and before reading any untrusted wire frames or parsing bytes.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use w_native::flirt::FlirtBank;
use w_native::worker::{NativeWorker, serve};

const USAGE: &str = "\
usage: w-native [options]

Serves lyse_proto::wire WorkerRequest frames (SliceScan, AnalyzeT0T1, MechCheck)
on stdin and writes closed WorkerResponse frames to stdout.

options:
  --sample <path>      read-only sample or slice path (repeatable)
  --sample-fd <fd>     inherited read-only sample file descriptor (repeatable)
  --flirt <path>       FLIRT .pat or .sig signature bank (repeatable)
  --lockdown           install lyse-jail strict-rust lockdown after opening inputs (Linux)
  --help, --version
";

struct Opts {
    sample_paths: Vec<PathBuf>,
    sample_fds: Vec<u32>,
    flirt_paths: Vec<PathBuf>,
    lockdown: bool,
}

enum Cmd {
    Run(Opts),
    Help,
    Version,
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Cmd, &'static str> {
    let mut opts = Opts {
        sample_paths: Vec::new(),
        sample_fds: Vec::new(),
        flirt_paths: Vec::new(),
        lockdown: false,
    };
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let flag = arg.to_str().unwrap_or("");
        match flag {
            "--help" | "-h" => return Ok(Cmd::Help),
            "--version" | "-V" => return Ok(Cmd::Version),
            "--lockdown" => opts.lockdown = true,
            "--sample" => {
                let v = it.next().ok_or("--sample requires a path")?;
                opts.sample_paths.push(PathBuf::from(v));
            }
            "--sample-fd" => {
                let v = it.next().ok_or("--sample-fd requires a file descriptor")?;
                let fd = v
                    .to_str()
                    .and_then(|s| s.parse::<u32>().ok())
                    .ok_or("--sample-fd must be a non-negative integer")?;
                opts.sample_fds.push(fd);
            }
            "--flirt" => {
                let v = it.next().ok_or("--flirt requires a path")?;
                opts.flirt_paths.push(PathBuf::from(v));
            }
            _ => return Err("unknown option"),
        }
    }
    Ok(Cmd::Run(opts))
}

fn fd_path(fd: u32) -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        PathBuf::from(format!("/proc/self/fd/{fd}"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        PathBuf::from(format!("/dev/fd/{fd}"))
    }
}

fn load_worker(opts: &Opts) -> Result<NativeWorker, &'static str> {
    let mut sigs = Vec::new();
    for path in &opts.flirt_paths {
        let mut loaded = FlirtBank::load_file(path).map_err(|_| "E_VALIDATION_FAILED: flirt")?;
        sigs.append(&mut loaded);
    }
    let mut worker = NativeWorker::new(FlirtBank::from_signatures(sigs));

    for path in &opts.sample_paths {
        let bytes = fs::read(path).map_err(|_| "E_NOT_FOUND: sample")?;
        worker.add_sample_bytes(bytes);
    }
    for &fd in &opts.sample_fds {
        let bytes = fs::read(fd_path(fd)).map_err(|_| "E_NOT_FOUND: sample-fd")?;
        worker.add_sample_bytes(bytes);
    }

    Ok(worker)
}

#[cfg(target_os = "linux")]
fn apply_lockdown() -> Result<(), &'static str> {
    lyse_jail::lock_down_no_exec().map_err(|_| "E_INTERNAL: lockdown")?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn apply_lockdown() -> Result<(), &'static str> {
    Err("E_UNSUPPORTED: lockdown requires Linux")
}

fn main() -> ExitCode {
    let opts = match parse_args(std::env::args_os().skip(1)) {
        Ok(Cmd::Run(o)) => o,
        Ok(Cmd::Help) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Cmd::Version) => {
            println!("w-native {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            eprintln!("w-native: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    let mut worker = match load_worker(&opts) {
        Ok(w) => w,
        Err(code) => {
            eprintln!("w-native: {code}");
            return ExitCode::from(1);
        }
    };

    if opts.lockdown
        && let Err(code) = apply_lockdown()
    {
        eprintln!("w-native: {code}");
        return ExitCode::from(1);
    }

    match serve(&mut worker, io::stdin().lock(), io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("w-native: E_INTERNAL: wire stream failed");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_cli_flags() {
        let Ok(Cmd::Run(o)) = parse_args(args(&[
            "--sample",
            "/samples/a",
            "--sample-fd",
            "3",
            "--flirt",
            "/sigs/libc.pat",
            "--lockdown",
        ])) else {
            panic!("parse failed");
        };
        assert_eq!(o.sample_paths, vec![PathBuf::from("/samples/a")]);
        assert_eq!(o.sample_fds, vec![3]);
        assert_eq!(o.flirt_paths, vec![PathBuf::from("/sigs/libc.pat")]);
        assert!(o.lockdown);

        assert!(parse_args(args(&["--bogus"])).is_err());
        assert!(parse_args(args(&["--sample-fd", "abc"])).is_err());
    }
}
