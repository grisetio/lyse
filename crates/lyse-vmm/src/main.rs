//! `lyse-vmm` unprivileged single-VM microVM host binary (`docs/ARCHITECTURE.md` §5.4).
//!
//! One process hosts at most one microVM because `krun_start_enter()` takes over
//! the calling process and never returns on success.

use std::io;
use std::os::fd::RawFd;
use std::path::PathBuf;
use std::process::ExitCode;

use lyse_proto::exit_code::ExitCode as LyseExit;
use lyse_proto::id::{BinarySha256, Sha256};

use lyse_vmm::backends::{
    AppleContainerDetector, LibkrunConfig, LibkrunSandbox, ProcessJailConfig, ProcessJailedSandbox,
};
use lyse_vmm::confinement::{
    LinuxConfinementParams, apply_linux_confinement, verify_confinement_active,
};
use lyse_vmm::krun_ffi::KrunLib;
use lyse_vmm::sandbox::{
    DEFAULT_SCRATCH_QUOTA_MIB, DEFAULT_VSOCK_PORT, DiskAttachment, FileSource, KernelFormat,
    LaunchError, Sandbox, VmSpec, VmZone, VsockEndpoint,
};
use lyse_vmm::spec_io::read_spec_frame;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return LyseExit::UsageError.into();
    }

    match args[0].as_str() {
        "--prove" => cmd_prove(&args[1..]),
        "--self-test-confinement" => cmd_self_test_confinement(&args[1..]),
        "--run-vm" => cmd_run_vm(&args[1..]),
        "--detect-backends" => cmd_detect_backends(),
        other => {
            eprintln!("E_USAGE unknown mode: {other}");
            print_usage();
            LyseExit::UsageError.into()
        }
    }
}

fn print_usage() {
    eprintln!(
        "\
Usage:
  lyse-vmm --prove [--seatbelt-profile <path>] [--libkrun-dir <path>] [--libiconv-dir <path>]
                   [--kernel <path>] [--initramfs <path>] [--no-confinement]
  lyse-vmm --self-test-confinement [--canary <path>] [--apply-confinement]
  lyse-vmm --run-vm (--spec-stdin | <vm-flags>) [--apply-confinement] [--verify-confinement]
                    [--canary <path>] [--libkrun-dir <path>]
  lyse-vmm --detect-backends"
    );
}

fn next_arg<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, ExitCode> {
    *i += 1;
    match args.get(*i) {
        Some(v) => Ok(v.as_str()),
        None => {
            eprintln!("E_USAGE missing value for {flag}");
            Err(LyseExit::UsageError.into())
        }
    }
}

fn cmd_prove(args: &[String]) -> ExitCode {
    let mut cfg = LibkrunConfig::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seatbelt-profile" => match next_arg(args, &mut i, "--seatbelt-profile") {
                Ok(v) => cfg.seatbelt_profile = Some(PathBuf::from(v)),
                Err(code) => return code,
            },
            "--libkrun-dir" => match next_arg(args, &mut i, "--libkrun-dir") {
                Ok(v) => cfg.libkrun_dir = Some(PathBuf::from(v)),
                Err(code) => return code,
            },
            "--libiconv-dir" => match next_arg(args, &mut i, "--libiconv-dir") {
                Ok(v) => cfg.libiconv_dir = Some(PathBuf::from(v)),
                Err(code) => return code,
            },
            "--kernel" => match next_arg(args, &mut i, "--kernel") {
                Ok(v) => cfg.probe_kernel = Some(PathBuf::from(v)),
                Err(code) => return code,
            },
            "--initramfs" => match next_arg(args, &mut i, "--initramfs") {
                Ok(v) => cfg.probe_initramfs = Some(PathBuf::from(v)),
                Err(code) => return code,
            },
            "--no-confinement" => cfg.require_confinement = false,
            unknown => {
                eprintln!("E_USAGE unknown --prove flag: {unknown}");
                return LyseExit::UsageError.into();
            }
        }
        i += 1;
    }

    let sandbox = LibkrunSandbox::new(cfg);
    match sandbox.prove() {
        Ok(proof) => {
            print!("{proof}");
            LyseExit::Success.into()
        }
        Err(refusal) => {
            eprintln!("E_TIER_UNAVAILABLE {}", refusal.reason);
            eprintln!("{refusal}");
            LyseExit::Unsupported.into()
        }
    }
}

fn cmd_self_test_confinement(args: &[String]) -> ExitCode {
    let mut canary: Option<PathBuf> = None;
    let mut apply_linux = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--canary" => match next_arg(args, &mut i, "--canary") {
                Ok(v) => canary = Some(PathBuf::from(v)),
                Err(code) => return code,
            },
            "--apply-confinement" => apply_linux = true,
            unknown => {
                eprintln!("E_USAGE unknown --self-test-confinement flag: {unknown}");
                return LyseExit::UsageError.into();
            }
        }
        i += 1;
    }

    if apply_linux
        && let Err(msg) = apply_linux_confinement(&LinuxConfinementParams::for_self_test())
    {
        eprintln!("E_INTERNAL confinement_setup={msg}");
        return LyseExit::InternalError.into();
    }

    let report = verify_confinement_active(canary.as_deref());
    eprint!("{report}");
    if report.all_passed() {
        LyseExit::Success.into()
    } else {
        LyseExit::IntegrityFailure.into()
    }
}

fn cmd_detect_backends() -> ExitCode {
    let libkrun = LibkrunSandbox::new(LibkrunConfig::default());
    let jailed = ProcessJailedSandbox::new(ProcessJailConfig::default());
    let apple = AppleContainerDetector::new();

    match libkrun.prove() {
        Ok(p) => println!("libkrun: available tier={}", p.tier),
        Err(r) => println!("libkrun: refused reason={}", r.reason),
    }
    match jailed.prove() {
        Ok(p) => println!("process-jail: available tier={}", p.tier),
        Err(r) => println!("process-jail: refused reason={}", r.reason),
    }
    match apple.prove() {
        Ok(p) => println!("apple-container: available tier={} zones=2a,3", p.tier),
        Err(r) => println!("apple-container: refused reason={}", r.reason),
    }
    LyseExit::Success.into()
}

fn cmd_run_vm(args: &[String]) -> ExitCode {
    let mut spec_stdin = false;
    let mut apply_linux = false;
    let mut verify_conf = false;
    let mut canary: Option<PathBuf> = None;
    let mut libkrun_dir: Option<PathBuf> = None;

    let mut zone = VmZone::Zone2A;
    let mut binary_sha256: Option<BinarySha256> = None;
    let mut vcpus: u8 = 1;
    let mut ram_mib: u32 = 256;
    let mut kernel: Option<FileSource> = None;
    let mut kernel_format = KernelFormat::default_for_host();
    let mut initramfs: Option<FileSource> = None;
    let mut cmdline = String::from("quiet panic=-1");
    let mut rootfs_src: Option<FileSource> = None;
    let mut rootfs_id = String::from("vda");
    let mut rootfs_sha256: Option<Sha256> = None;
    let mut sample_src: Option<FileSource> = None;
    let mut sample_id = String::from("vdb");
    let mut sample_sha256: Option<Sha256> = None;
    let mut vsock_port: u32 = DEFAULT_VSOCK_PORT;
    let mut vsock_sock: Option<PathBuf> = None;
    let mut vsock_listen = false;
    let mut scratch_quota_mib: u32 = DEFAULT_SCRATCH_QUOTA_MIB;
    #[cfg(debug_assertions)]
    let mut debug_console_stdout = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--spec-stdin" => spec_stdin = true,
            "--apply-confinement" => apply_linux = true,
            "--verify-confinement" => verify_conf = true,
            "--canary" => match next_arg(args, &mut i, "--canary") {
                Ok(v) => canary = Some(PathBuf::from(v)),
                Err(code) => return code,
            },
            "--libkrun-dir" => match next_arg(args, &mut i, "--libkrun-dir") {
                Ok(v) => libkrun_dir = Some(PathBuf::from(v)),
                Err(code) => return code,
            },
            "--zone" => match next_arg(args, &mut i, "--zone") {
                Ok(v) => match v.parse::<VmZone>() {
                    Ok(z) => zone = z,
                    Err(e) => {
                        eprintln!("E_USAGE {e}");
                        return LyseExit::UsageError.into();
                    }
                },
                Err(code) => return code,
            },
            "--binary-sha256" => match next_arg(args, &mut i, "--binary-sha256") {
                Ok(v) => match v.parse::<BinarySha256>() {
                    Ok(h) => binary_sha256 = Some(h),
                    Err(e) => {
                        eprintln!("E_USAGE invalid --binary-sha256: {e}");
                        return LyseExit::UsageError.into();
                    }
                },
                Err(code) => return code,
            },
            "--vcpus" => match next_arg(args, &mut i, "--vcpus") {
                Ok(v) => match v.parse::<u8>() {
                    Ok(n) => vcpus = n,
                    Err(_) => {
                        eprintln!("E_USAGE invalid --vcpus: {v}");
                        return LyseExit::UsageError.into();
                    }
                },
                Err(code) => return code,
            },
            "--ram-mib" => match next_arg(args, &mut i, "--ram-mib") {
                Ok(v) => match v.parse::<u32>() {
                    Ok(n) => ram_mib = n,
                    Err(_) => {
                        eprintln!("E_USAGE invalid --ram-mib: {v}");
                        return LyseExit::UsageError.into();
                    }
                },
                Err(code) => return code,
            },
            "--kernel" => match next_arg(args, &mut i, "--kernel") {
                Ok(v) => kernel = Some(FileSource::Path(PathBuf::from(v))),
                Err(code) => return code,
            },
            "--kernel-fd" => match next_arg(args, &mut i, "--kernel-fd") {
                Ok(v) => match v.parse::<RawFd>() {
                    Ok(fd) => kernel = Some(FileSource::InheritedFd(fd)),
                    Err(_) => {
                        eprintln!("E_USAGE invalid --kernel-fd: {v}");
                        return LyseExit::UsageError.into();
                    }
                },
                Err(code) => return code,
            },
            "--kernel-format" => match next_arg(args, &mut i, "--kernel-format") {
                Ok(v) => match v.parse::<KernelFormat>() {
                    Ok(fmt) => kernel_format = fmt,
                    Err(e) => {
                        eprintln!("E_USAGE {e}");
                        return LyseExit::UsageError.into();
                    }
                },
                Err(code) => return code,
            },
            "--initramfs" => match next_arg(args, &mut i, "--initramfs") {
                Ok(v) => initramfs = Some(FileSource::Path(PathBuf::from(v))),
                Err(code) => return code,
            },
            "--initramfs-fd" => match next_arg(args, &mut i, "--initramfs-fd") {
                Ok(v) => match v.parse::<RawFd>() {
                    Ok(fd) => initramfs = Some(FileSource::InheritedFd(fd)),
                    Err(_) => {
                        eprintln!("E_USAGE invalid --initramfs-fd: {v}");
                        return LyseExit::UsageError.into();
                    }
                },
                Err(code) => return code,
            },
            "--cmdline" => match next_arg(args, &mut i, "--cmdline") {
                Ok(v) => cmdline = v.to_string(),
                Err(code) => return code,
            },
            "--rootfs" => match next_arg(args, &mut i, "--rootfs") {
                Ok(v) => rootfs_src = Some(FileSource::Path(PathBuf::from(v))),
                Err(code) => return code,
            },
            "--rootfs-fd" => match next_arg(args, &mut i, "--rootfs-fd") {
                Ok(v) => match v.parse::<RawFd>() {
                    Ok(fd) => rootfs_src = Some(FileSource::InheritedFd(fd)),
                    Err(_) => {
                        eprintln!("E_USAGE invalid --rootfs-fd: {v}");
                        return LyseExit::UsageError.into();
                    }
                },
                Err(code) => return code,
            },
            "--rootfs-id" => match next_arg(args, &mut i, "--rootfs-id") {
                Ok(v) => rootfs_id = v.to_string(),
                Err(code) => return code,
            },
            "--rootfs-sha256" => match next_arg(args, &mut i, "--rootfs-sha256") {
                Ok(v) => match v.parse::<Sha256>() {
                    Ok(h) => rootfs_sha256 = Some(h),
                    Err(e) => {
                        eprintln!("E_USAGE invalid --rootfs-sha256: {e}");
                        return LyseExit::UsageError.into();
                    }
                },
                Err(code) => return code,
            },
            "--sample" => match next_arg(args, &mut i, "--sample") {
                Ok(v) => sample_src = Some(FileSource::Path(PathBuf::from(v))),
                Err(code) => return code,
            },
            "--sample-fd" => match next_arg(args, &mut i, "--sample-fd") {
                Ok(v) => match v.parse::<RawFd>() {
                    Ok(fd) => sample_src = Some(FileSource::InheritedFd(fd)),
                    Err(_) => {
                        eprintln!("E_USAGE invalid --sample-fd: {v}");
                        return LyseExit::UsageError.into();
                    }
                },
                Err(code) => return code,
            },
            "--sample-id" => match next_arg(args, &mut i, "--sample-id") {
                Ok(v) => sample_id = v.to_string(),
                Err(code) => return code,
            },
            "--sample-sha256" => match next_arg(args, &mut i, "--sample-sha256") {
                Ok(v) => match v.parse::<Sha256>() {
                    Ok(h) => sample_sha256 = Some(h),
                    Err(e) => {
                        eprintln!("E_USAGE invalid --sample-sha256: {e}");
                        return LyseExit::UsageError.into();
                    }
                },
                Err(code) => return code,
            },
            "--vsock-port" => match next_arg(args, &mut i, "--vsock-port") {
                Ok(v) => match v.parse::<u32>() {
                    Ok(p) => vsock_port = p,
                    Err(_) => {
                        eprintln!("E_USAGE invalid --vsock-port: {v}");
                        return LyseExit::UsageError.into();
                    }
                },
                Err(code) => return code,
            },
            "--vsock-sock" => match next_arg(args, &mut i, "--vsock-sock") {
                Ok(v) => vsock_sock = Some(PathBuf::from(v)),
                Err(code) => return code,
            },
            "--vsock-listen" => vsock_listen = true,
            "--scratch-quota-mib" => match next_arg(args, &mut i, "--scratch-quota-mib") {
                Ok(v) => match v.parse::<u32>() {
                    Ok(n) => scratch_quota_mib = n,
                    Err(_) => {
                        eprintln!("E_USAGE invalid --scratch-quota-mib: {v}");
                        return LyseExit::UsageError.into();
                    }
                },
                Err(code) => return code,
            },
            #[cfg(debug_assertions)]
            "--debug-console-stdout" => debug_console_stdout = true,
            unknown => {
                eprintln!("E_USAGE unknown --run-vm flag: {unknown}");
                return LyseExit::UsageError.into();
            }
        }
        i += 1;
    }

    let spec = if spec_stdin {
        let mut stdin = io::stdin().lock();
        match read_spec_frame(&mut stdin) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("E_INVALID_REQUEST {e}");
                return LyseExit::UsageError.into();
            }
        }
    } else {
        let Some(kernel) = kernel else {
            eprintln!("E_USAGE --kernel or --kernel-fd is required");
            return LyseExit::UsageError.into();
        };
        let Some(vsock_sock) = vsock_sock else {
            eprintln!("E_USAGE --vsock-sock is required");
            return LyseExit::UsageError.into();
        };
        let rootfs = rootfs_src.map(|source| DiskAttachment {
            block_id: rootfs_id,
            source,
            expected_sha256: rootfs_sha256,
        });
        let sample = sample_src.map(|source| DiskAttachment {
            block_id: sample_id,
            source,
            expected_sha256: sample_sha256,
        });
        VmSpec {
            zone,
            binary_sha256,
            vcpus,
            ram_mib,
            kernel,
            kernel_format,
            initramfs,
            cmdline,
            rootfs,
            sample,
            vsock: VsockEndpoint {
                port: vsock_port,
                unix_socket: vsock_sock,
                listen: vsock_listen,
            },
            scratch_quota_mib,
            #[cfg(debug_assertions)]
            debug_console_stdout,
        }
    };

    if let Err(e) = spec.validate() {
        eprintln!("E_INVALID_REQUEST {e}");
        return LyseExit::UsageError.into();
    }

    if apply_linux {
        let params = LinuxConfinementParams::from_spec(&spec);
        if let Err(msg) = apply_linux_confinement(&params) {
            eprintln!("E_INTERNAL confinement_setup={msg}");
            return LyseExit::InternalError.into();
        }
    }

    if verify_conf {
        let report = verify_confinement_active(canary.as_deref());
        eprint!("{report}");
        if !report.all_passed() {
            eprintln!("E_INTEGRITY_FAILURE host_confinement_failed");
            return LyseExit::IntegrityFailure.into();
        }
    }

    let lib = match KrunLib::load(libkrun_dir.as_deref()) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("E_TIER_UNAVAILABLE {e}");
            return LyseExit::Unsupported.into();
        }
    };

    let mut ctx = match lib.create_ctx() {
        Ok(c) => c,
        Err(e) => return report_launch_error(e),
    };

    if let Err(e) = ctx.configure_from_spec(&spec) {
        return report_launch_error(e);
    }

    match ctx.start_enter() {
        Ok(()) => LyseExit::Success.into(),
        Err(e) => report_launch_error(e),
    }
}

fn report_launch_error(err: LaunchError) -> ExitCode {
    match err {
        LaunchError::HashMismatch { label, .. } => {
            eprintln!("E_INTEGRITY_FAILURE hash_mismatch={label}");
            LyseExit::IntegrityFailure.into()
        }
        LaunchError::WritableFdRejected { label } => {
            eprintln!("E_INTEGRITY_FAILURE writable_fd={label}");
            LyseExit::IntegrityFailure.into()
        }
        LaunchError::Refused(r) => {
            eprintln!("E_TIER_UNAVAILABLE {}", r.reason);
            LyseExit::Unsupported.into()
        }
        LaunchError::InvalidSpec(msg) => {
            eprintln!("E_INVALID_REQUEST {msg}");
            LyseExit::UsageError.into()
        }
        LaunchError::KrunApi { func, errno } => {
            eprintln!("E_INTERNAL krun_api={func} errno={errno}");
            LyseExit::InternalError.into()
        }
        LaunchError::ConfinementSetup(msg) => {
            eprintln!("E_INTERNAL confinement={msg}");
            LyseExit::InternalError.into()
        }
        LaunchError::SpawnFailed(msg) => {
            eprintln!("E_INTERNAL spawn={msg}");
            LyseExit::InternalError.into()
        }
        LaunchError::Io(e) => {
            eprintln!(
                "E_INTERNAL io_errno={}",
                e.raw_os_error().unwrap_or(libc::EIO)
            );
            LyseExit::InternalError.into()
        }
    }
}
