#![forbid(unsafe_code)]

//! `w-verify` CLI entrypoint.
//!
//! - Default mode (Zone 2B worker invoked by `lyse-guest`): reads one closed
//!   `WorkerRequest::VerifyCheck` frame from stdin, verifies it against the
//!   read-only sample device/file, and writes one `WorkerResponse::TypedVerdict`
//!   (or `WorkerResponse::Error`) frame to stdout.
//! - Internal `--role harness | target-emu | candidate-emu` modes: isolated
//!   child processes spawned by the coordinator for `equiv` mode (`INV-2B-5`).
//!
//! Toolchain pins: `--clang <path>` (or `$LYSE_CLANG`) and `--lld <path>` (or
//! `$LYSE_LLD` / `$LYSE_VERIFY_LLD`). A Nix wrapper script given for either is
//! replaced by the real binary it runs. The verifier compiles candidates with
//! `clang -c` and relocates the object itself, so `ld.lld` is never run here; a
//! pinned one is still checked at start so a broken image fails with its own
//! detail code instead of later and less clearly.
//!
//! A failed check is answered with `WorkerFailed` and the
//! [`w_verify::coordinator::verify_detail`] code of its class, and a one-line
//! reason goes to stderr (never to the host, INV-RED-5).

use std::io::{self, BufReader, BufWriter};
use std::path::PathBuf;
use std::process::ExitCode;

use lyse_proto::wire::{
    ErrorCode, MAX_FRAME_LEN, TypedError, WorkerRequest, WorkerResponse, read_frame, write_frame,
};
use w_verify::compile::resolve_lld_path;
use w_verify::{
    EmuRole, VerifierConfig, VerifyError, VerifyRequest, default_sleigh_processors_dir, emu,
    harness, run_verify_check,
};

enum RoleMode {
    Coordinator,
    Harness,
    TargetEmu,
    CandidateEmu,
}

struct CliArgs {
    role: RoleMode,
    sample_path: PathBuf,
    sleigh_dir: PathBuf,
    clang_path: Option<PathBuf>,
    lld_path: Option<PathBuf>,
    scratch_dir: Option<PathBuf>,
    no_jail_for_test: bool,
}

fn default_sample_path() -> PathBuf {
    if let Ok(p) = std::env::var("LYSE_SAMPLE_PATH")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    PathBuf::from("/dev/vdb")
}

fn parse_args() -> Result<CliArgs, String> {
    let mut role = RoleMode::Coordinator;
    let mut sample_path = default_sample_path();
    let mut sleigh_dir = default_sleigh_processors_dir();
    let mut clang_path = None;
    let mut lld_path = None;
    let mut scratch_dir = std::env::var("LYSE_SCRATCH_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let mut no_jail_for_test = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--role" => {
                let val = args.next().ok_or("missing value for --role")?;
                role = match val.as_str() {
                    "harness" => RoleMode::Harness,
                    "target-emu" => RoleMode::TargetEmu,
                    "candidate-emu" => RoleMode::CandidateEmu,
                    other => return Err(format!("unknown --role: {other}")),
                };
            }
            "--sample" => {
                sample_path = PathBuf::from(args.next().ok_or("missing value for --sample")?);
            }
            "--sleigh-dir" => {
                sleigh_dir = PathBuf::from(args.next().ok_or("missing value for --sleigh-dir")?);
            }
            "--clang" => {
                clang_path = Some(PathBuf::from(
                    args.next().ok_or("missing value for --clang")?,
                ));
            }
            "--lld" => {
                lld_path = Some(PathBuf::from(args.next().ok_or("missing value for --lld")?));
            }
            "--scratch" => {
                scratch_dir = Some(PathBuf::from(
                    args.next().ok_or("missing value for --scratch")?,
                ));
            }
            "--no-jail-for-test" => {
                no_jail_for_test = true;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(CliArgs {
        role,
        sample_path,
        sleigh_dir,
        clang_path,
        lld_path,
        scratch_dir,
        no_jail_for_test,
    })
}

/// The pinned `ld.lld` (`--lld`, `$LYSE_LLD`, `$LYSE_VERIFY_LLD`), resolved, if
/// one is pinned and it is not an executable file.
fn broken_lld_pin(explicit: Option<&std::path::Path>) -> Option<VerifyError> {
    let pinned = explicit.is_some()
        || ["LYSE_LLD", "LYSE_VERIFY_LLD"]
            .iter()
            .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()));
    if !pinned {
        return None;
    }
    let lld = resolve_lld_path(explicit);
    let runnable = std::fs::metadata(&lld).is_ok_and(|m| {
        use std::os::unix::fs::PermissionsExt;
        m.is_file() && m.permissions().mode() & 0o111 != 0
    });
    (!runnable).then(|| VerifyError::LldUnavailable(lld.display().to_string()))
}

/// One line for stderr: the detail code and the error text, printable ASCII
/// only and capped, so it stays a short operator hint.
fn stderr_reason(e: &VerifyError) -> String {
    const MAX: usize = 240;
    let text: String = e
        .to_string()
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .take(MAX)
        .collect();
    format!("w-verify: failed (detail {}): {text}", e.detail_code())
}

fn failed(e: &VerifyError) -> WorkerResponse {
    eprintln!("{}", stderr_reason(e));
    WorkerResponse::Error(TypedError::new(ErrorCode::WorkerFailed, e.detail_code()))
}

fn run_coordinator_stdio(args: CliArgs) -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());

    let req: WorkerRequest = match read_frame(&mut reader, MAX_FRAME_LEN) {
        Ok(r) => r,
        Err(_) => {
            let _ = write_frame(
                &mut writer,
                &WorkerResponse::Error(TypedError::new(ErrorCode::InvalidRequest, 1)),
            );
            return ExitCode::from(1);
        }
    };

    let verify_req = match req {
        WorkerRequest::VerifyCheck {
            nonce,
            seed,
            fn_id,
            expected_fn_hash,
            mode,
            claim_value,
            min_block_coverage_bps,
            max_cases,
        } => VerifyRequest {
            nonce,
            seed,
            fn_id,
            expected_fn_hash,
            mode,
            claim_value,
            min_block_coverage_bps,
            max_cases,
        },
        _ => {
            let _ = write_frame(
                &mut writer,
                &WorkerResponse::Error(TypedError::new(ErrorCode::Unsupported, 1)),
            );
            return ExitCode::from(1);
        }
    };

    if let Some(e) = broken_lld_pin(args.lld_path.as_deref()) {
        let _ = write_frame(&mut writer, &failed(&e));
        return ExitCode::from(1);
    }

    let sample_bytes = match std::fs::read(&args.sample_path) {
        Ok(b) => b,
        Err(_) => {
            let _ = write_frame(
                &mut writer,
                &WorkerResponse::Error(TypedError::new(ErrorCode::NotFound, 1)),
            );
            return ExitCode::from(1);
        }
    };

    let cfg = VerifierConfig {
        sleigh_processors_dir: args.sleigh_dir,
        clang_path: args.clang_path,
        scratch_dir: args.scratch_dir,
        worker_exe: None,
        no_jail_for_test: args.no_jail_for_test,
        ..VerifierConfig::default()
    };

    let resp = match run_verify_check(&cfg, &sample_bytes, &verify_req) {
        Ok(verdict) => WorkerResponse::TypedVerdict(verdict),
        Err(e) => failed(&e),
    };

    if write_frame(&mut writer, &resp).is_err() {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(_) => return ExitCode::from(2),
    };

    match args.role {
        RoleMode::Coordinator => run_coordinator_stdio(args),
        RoleMode::Harness => match harness::run_harness_role(args.no_jail_for_test) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::from(1),
        },
        RoleMode::TargetEmu => {
            match emu::run_emulator_role(EmuRole::Target, args.no_jail_for_test) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::from(1),
            }
        }
        RoleMode::CandidateEmu => {
            match emu::run_emulator_role(EmuRole::Candidate, args.no_jail_for_test) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::from(1),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pinned_lld_must_be_runnable() {
        let missing = std::path::Path::new("/nonexistent/lyse-test/ld.lld");
        let e = broken_lld_pin(Some(missing)).expect("missing pin is reported");
        assert!(matches!(e, VerifyError::LldUnavailable(_)));
        assert_eq!(e.detail_code(), 12);
        assert!(broken_lld_pin(Some(std::path::Path::new("/bin/sh"))).is_none());
    }

    #[test]
    fn stderr_reason_is_one_short_printable_line() {
        let e = VerifyError::EmuInit(format!("bad\nspec\u{1b}[31m {}", "x".repeat(1000)));
        let line = stderr_reason(&e);
        assert!(
            line.starts_with("w-verify: failed (detail 10): emulator init error: bad?spec?[31m ")
        );
        assert!(line.chars().all(|c| c.is_ascii_graphic() || c == ' '));
        assert!(line.len() < 300);
        assert_eq!(
            failed(&e),
            WorkerResponse::Error(TypedError::new(ErrorCode::WorkerFailed, 10))
        );
    }
}
