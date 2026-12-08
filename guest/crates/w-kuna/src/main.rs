#![forbid(unsafe_code)]

//! `w-kuna` binary: serves `WorkerRequest::DecompileT2` and `DecompileT2Batch`
//! over stdin/stdout, on one persistent `kuna serve` process per sample.
//!
//! The process never writes target-derived text. Stdout carries only
//! `WorkerResponse` frames. Its own stderr carries only usage text and closed
//! error codes about its configuration, never `kuna` output (INV-RED-5).

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use w_kuna::pool::{
    DEFAULT_KUNA_BIN, DEFAULT_MAX_OUTPUT, DEFAULT_TIMEOUT, KunaPool, MAX_POOL_SIZE, PoolConfig,
};
use w_kuna::translate::HandleIndex;
use w_kuna::worker::{Sample, Worker, hash_file, load_facts, serve};

const USAGE: &str = "\
usage: w-kuna [options]

Serves lyse_proto::wire WorkerRequest::DecompileT2 and DecompileT2Batch frames
on stdin and writes WorkerResponse frames to stdout. Each sample gets a
persistent `kuna serve` process, started on its first request; a kuna without
`serve` falls back to one `kuna decompile` process per function.

options:
  --kuna-bin <path>      pinned kuna CLI (default: /usr/bin/kuna)
  --jail-bin <path>      run each kuna through `<path> --profile strict-rust ... --`
  --jail-arg <arg>       extra option for the jail, placed before `--` (repeatable)
  --pool-size <n>        concurrent kuna requests, 1..=64
                         (default: $LYSE_KUNA_POOL, else CPU count clamped to 2..=4)
  --timeout-ms <ms>      per-function wall-clock timeout (default: 5000)
  --max-output <bytes>   cap on one kuna answer (default: 4194304)
  --sample <path>        a slice this worker serves, keyed by its SHA-256 (repeatable)
  --idle-ms <ms>         shut down a kuna server idle this long; 0 keeps it
                         (default: 30000)
  --facts <path>         HandleFacts (or T0T1Result) frame for the preceding --sample
  --help, --version
";

struct Opts {
    cfg: PoolConfig,
    samples: Vec<(PathBuf, Option<PathBuf>)>,
}

enum Cmd {
    Run(Opts),
    Help,
    Version,
}

fn number<T: std::str::FromStr>(flag: &str, v: OsString) -> Result<T, String> {
    v.into_string()
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("{flag} needs a number"))
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Cmd, String> {
    let mut cfg = PoolConfig::new(DEFAULT_KUNA_BIN);
    let mut pool_size: Option<usize> = None;
    let mut samples: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let flag = a.to_str().unwrap_or("").to_owned();
        let mut value = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--help" | "-h" => return Ok(Cmd::Help),
            "--version" | "-V" => return Ok(Cmd::Version),
            "--kuna-bin" => cfg.kuna_bin = value()?.into(),
            "--jail-bin" => cfg.jail_bin = Some(value()?.into()),
            "--jail-arg" => cfg.jail_args.push(value()?),
            "--pool-size" => pool_size = Some(number(&flag, value()?)?),
            "--timeout-ms" => cfg.timeout = Duration::from_millis(number(&flag, value()?)?),
            "--max-output" => cfg.max_output = number(&flag, value()?)?,
            "--idle-ms" => {
                let ms: u64 = number(&flag, value()?)?;
                cfg.idle_timeout = (ms > 0).then(|| Duration::from_millis(ms));
            }
            "--sample" => samples.push((value()?.into(), None)),
            "--facts" => {
                let v = value()?;
                match samples.last_mut() {
                    Some((_, facts @ None)) => *facts = Some(v.into()),
                    Some(_) => return Err("--facts given twice for one --sample".into()),
                    None => return Err("--facts must follow --sample".into()),
                }
            }
            _ => return Err("unknown option".into()),
        }
    }
    let size = match pool_size {
        Some(n) => n,
        None => match std::env::var("LYSE_KUNA_POOL") {
            Ok(v) => v
                .parse()
                .map_err(|_| "LYSE_KUNA_POOL needs a number".to_string())?,
            Err(_) => cfg.size,
        },
    };
    if !(1..=MAX_POOL_SIZE).contains(&size) {
        return Err(format!("pool size must be 1..={MAX_POOL_SIZE}"));
    }
    cfg.size = size;
    if cfg.timeout.is_zero() {
        cfg.timeout = DEFAULT_TIMEOUT;
    }
    if cfg.max_output == 0 {
        cfg.max_output = DEFAULT_MAX_OUTPUT;
    }
    Ok(Cmd::Run(Opts { cfg, samples }))
}

fn build_worker(opts: Opts) -> Result<Worker, String> {
    let mut worker = Worker::new(KunaPool::new(opts.cfg));
    for (n, (path, facts)) in opts.samples.into_iter().enumerate() {
        // Absolute paths keep a sample from being read as a kuna option.
        let path = std::fs::canonicalize(&path)
            .map_err(|_| format!("E_NOT_FOUND: --sample #{n} is not readable"))?;
        let slice =
            hash_file(&path).map_err(|_| format!("E_NOT_FOUND: --sample #{n} is not readable"))?;
        let index = match facts {
            Some(f) => HandleIndex::from_handle_facts(
                &load_facts(&f, slice)
                    .map_err(|_| format!("E_INVALID_REQUEST: --facts for sample #{n}"))?,
            ),
            None => HandleIndex::new(),
        };
        worker.add_sample(slice, Sample { path, index });
    }
    Ok(worker)
}

fn main() -> ExitCode {
    let opts = match parse_args(std::env::args_os().skip(1)) {
        Ok(Cmd::Run(o)) => o,
        Ok(Cmd::Help) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Cmd::Version) => {
            println!("w-kuna {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            eprintln!("w-kuna: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let worker = match build_worker(opts) {
        Ok(w) => w,
        Err(msg) => {
            eprintln!("w-kuna: {msg}");
            return ExitCode::from(1);
        }
    };
    let in_flight = worker.pool().config().size * 2;
    match serve(&worker, io::stdin().lock(), io::stdout(), in_flight) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("w-kuna: E_INTERNAL: request stream failed");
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
    fn parses_flags() {
        let Ok(Cmd::Run(o)) = parse_args(args(&[
            "--kuna-bin",
            "/opt/kuna",
            "--jail-bin",
            "/bin/lyse-jail",
            "--jail-arg",
            "--namespaces",
            "--pool-size",
            "3",
            "--timeout-ms",
            "250",
            "--max-output",
            "1024",
            "--idle-ms",
            "1500",
            "--sample",
            "/a",
            "--facts",
            "/a.facts",
            "--sample",
            "/b",
        ])) else {
            panic!("parse failed");
        };
        assert_eq!(o.cfg.kuna_bin, PathBuf::from("/opt/kuna"));
        assert_eq!(o.cfg.jail_bin, Some(PathBuf::from("/bin/lyse-jail")));
        assert_eq!(o.cfg.jail_args, args(&["--namespaces"]));
        assert_eq!(o.cfg.size, 3);
        assert_eq!(o.cfg.timeout, Duration::from_millis(250));
        assert_eq!(o.cfg.max_output, 1024);
        assert_eq!(o.cfg.idle_timeout, Some(Duration::from_millis(1500)));
        assert_eq!(
            o.samples,
            vec![
                (PathBuf::from("/a"), Some(PathBuf::from("/a.facts"))),
                (PathBuf::from("/b"), None)
            ]
        );
    }

    #[test]
    fn defaults_and_errors() {
        let Ok(Cmd::Run(o)) = parse_args(args(&[])) else {
            panic!("parse failed");
        };
        assert_eq!(o.cfg.kuna_bin, PathBuf::from("/usr/bin/kuna"));
        assert_eq!(o.cfg.timeout, DEFAULT_TIMEOUT);
        assert_eq!(o.cfg.max_output, DEFAULT_MAX_OUTPUT);
        assert_eq!(o.cfg.idle_timeout, Some(w_kuna::pool::DEFAULT_IDLE_TIMEOUT));
        let Ok(Cmd::Run(o)) = parse_args(args(&["--idle-ms", "0"])) else {
            panic!("parse failed");
        };
        assert_eq!(o.cfg.idle_timeout, None);
        assert!(parse_args(args(&["--pool-size", "0"])).is_err());
        assert!(parse_args(args(&["--pool-size", "65"])).is_err());
        assert!(parse_args(args(&["--facts", "/x"])).is_err());
        assert!(parse_args(args(&["--sample", "/a", "--facts", "/x", "--facts", "/y"])).is_err());
        assert!(parse_args(args(&["--bogus"])).is_err());
        assert!(parse_args(args(&["--timeout-ms"])).is_err());
    }
}
