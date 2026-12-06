//! Minimal Zone 2B privilege-dropping spawner binary (`lyse-trust-spawner`, §5.3).
//!
//! Accepts a closed set of three minimal message types (`SpawnVmm` + 3 read-only FDs,
//! `KillVm`, `ProveVmm`) over an inherited Unix socketpair from `lyse-trustd`, forks,
//! drops privileges to `lyse-verify` UID/GID, sets `PR_SET_NO_NEW_PRIVS` + Landlock/seccomp
//! (Linux) or runs under `nix/seatbelt-vmm.sb` (macOS), and execs `lyse-vmm`.
//! Reads NO target bytes and has NO access to signing keys.

use std::os::fd::RawFd;
use std::path::PathBuf;
use std::process::ExitCode;

use lexopt::prelude::*;
use lyse_trust::spawner::{SpawnerConfig, run_spawner_loop};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("lyse-trust-spawner: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut control_fd: RawFd = std::env::var("LYSE_SPAWNER_FD")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);
    let mut vmm_path = PathBuf::from("lyse-vmm");
    let mut allowed_vsock_dir: Option<PathBuf> = None;
    let mut verify_uid: Option<u32> = None;
    let mut verify_gid: Option<u32> = None;
    let mut require_confinement = true;
    let mut seatbelt_profile: Option<PathBuf> =
        std::env::var_os("LYSE_SEATBELT_PROFILE").map(PathBuf::from);
    let mut libkrun_dir: Option<PathBuf> = std::env::var_os("LYSE_LIBKRUN_DIR")
        .or_else(|| std::env::var_os("LIBKRUN_LIB_DIR"))
        .map(PathBuf::from);
    let mut libiconv_dir: Option<PathBuf> =
        std::env::var_os("LYSE_LIBICONV_DIR").map(PathBuf::from);
    let mut probe_kernel: Option<PathBuf> = None;
    let mut probe_initramfs: Option<PathBuf> = None;

    let mut parser = lexopt::Parser::from_env();
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Long("control-fd") => {
                control_fd = parser
                    .value()
                    .map_err(|e| e.to_string())?
                    .parse()
                    .map_err(|e: lexopt::Error| e.to_string())?;
            }
            Long("vmm-bin") => {
                vmm_path = PathBuf::from(parser.value().map_err(|e| e.to_string())?);
            }
            Long("vsock-dir") => {
                allowed_vsock_dir = Some(PathBuf::from(parser.value().map_err(|e| e.to_string())?));
            }
            Long("verify-uid") => {
                verify_uid = Some(
                    parser
                        .value()
                        .map_err(|e| e.to_string())?
                        .parse()
                        .map_err(|e: lexopt::Error| e.to_string())?,
                );
            }
            Long("verify-gid") => {
                verify_gid = Some(
                    parser
                        .value()
                        .map_err(|e| e.to_string())?
                        .parse()
                        .map_err(|e: lexopt::Error| e.to_string())?,
                );
            }
            Long("seatbelt-profile") => {
                seatbelt_profile = Some(PathBuf::from(parser.value().map_err(|e| e.to_string())?));
            }
            Long("libkrun-dir") => {
                libkrun_dir = Some(PathBuf::from(parser.value().map_err(|e| e.to_string())?));
            }
            Long("libiconv-dir") => {
                libiconv_dir = Some(PathBuf::from(parser.value().map_err(|e| e.to_string())?));
            }
            Long("probe-kernel") => {
                probe_kernel = Some(PathBuf::from(parser.value().map_err(|e| e.to_string())?));
            }
            Long("probe-initramfs") => {
                probe_initramfs = Some(PathBuf::from(parser.value().map_err(|e| e.to_string())?));
            }
            Long("no-seatbelt") | Long("no-confinement") => {
                require_confinement = false;
            }
            Short('h') | Long("help") => {
                println!(
                    "Usage: lyse-trust-spawner [--control-fd N] [--vmm-bin PATH] [--vsock-dir DIR] \
                     [--verify-uid UID] [--verify-gid GID] [--seatbelt-profile PATH] \
                     [--libkrun-dir PATH] [--libiconv-dir PATH] [--probe-kernel PATH] \
                     [--probe-initramfs PATH] [--no-confinement]"
                );
                return Ok(());
            }
            _ => return Err(format!("unexpected argument: {}", arg.unexpected())),
        }
    }

    let config = SpawnerConfig {
        vmm_path,
        allowed_vsock_dir,
        verify_uid,
        verify_gid,
        require_confinement,
        seatbelt_profile,
        libkrun_dir,
        libiconv_dir,
        probe_kernel,
        probe_initramfs,
    };

    run_spawner_loop(control_fd, &config).map_err(|e| format!("spawner error: {e}"))
}
