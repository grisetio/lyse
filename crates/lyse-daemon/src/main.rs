//! `lysed` — Zone 1B daemon binary (`docs/ARCHITECTURE.md` §3.4–§3.9, §5.4–§5.5).
//!
//! Accepts a socket-activated listening FD (`LISTEN_FDS` / `LISTEN_PID`) or binds
//! `<state>/run/lysed.sock` (`0660`), recovers interrupted `running` jobs (`INV-JOB-1`),
//! publishes `pub/caps.tsv` (`INV-CAP-1`), and serves `lyse` CLI requests over `lysed.sock`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use lexopt::prelude::*;
use lyse_daemon::util::take_socket_activation_listener;
use lyse_daemon::{
    DEFAULT_MAX_SAMPLE_BYTES, DaemonConfig, LyseDaemon, VmmZone2A, VmmZone2AConfig,
    Zone2ATransport, default_state_dir,
};
#[cfg(any(debug_assertions, feature = "local-guest-test"))]
use lyse_daemon::{LocalGuestConfig, LocalGuestZone2A};
use lyse_proto::id::Sha256;
use lyse_vmm::{
    KernelFormat, LibkrunConfig, LibkrunSandbox, ProcessJailConfig, ProcessJailedSandbox, Sandbox,
};

static SIG_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SIG_STOP.store(true, Ordering::SeqCst);
}

#[cfg(any(debug_assertions, feature = "local-guest-test"))]
const USAGE: &str = "\
lysed 0.1.0 — Zone 1B daemon for lyse

USAGE:
  lysed [options]

OPTIONS:
  --state <dir>                    State directory (default: $LYSE_STATE or /var/db/lyse | /var/lib/lyse)
  --sock <path>                    Unix socket path (default: <state>/run/lysed.sock)
  --trust-sock <path>              lyse-trustd socket path (default: <state>/run/trustd.sock)
  --backend <mode>                 Zone 2A backend: vmm | process-jail | local-guest
  --vmm-bin <path>                 Path to lyse-vmm executable (vmm backend)
  --seatbelt-profile <path>        Path to macOS Seatbelt profile (vmm backend)
  --kernel <path>                  Guest kernel image path (vmm backend)
  --kernel-format <fmt>            Kernel format: raw|elf|pe-gz|image-bz2|image-gz|image-zstd
  --initramfs <path>               Guest initramfs path (vmm backend)
  --rootfs <path>                  Read-only guest rootfs disk image (vmm backend)
  --rootfs-sha256 <hex>            Recorded SHA-256 of --rootfs (INV-VMM-3)
  --lyse-jail <path>               Path to lyse-jail binary (process-jail backend, Linux only)
  --lyse-guest <path>              Path to lyse-guest binary (process-jail / local-guest backend)
  --allow-local-guest-for-test     Explicit opt-in for local-guest backend (debug/test builds only)
  --w-native <path>                Path to w-native binary (local-guest backend)
  --w-kuna <path>                  Optional path to w-kuna binary (local-guest backend)
  --w-ghidra <path>                Optional path to w-ghidra binary (local-guest backend)
  --w-dex <path>                   Optional path to w-dex binary (local-guest backend)
  --w-apple <path>                 Optional path to w-apple binary (local-guest backend)
  --w-sleigh <path>                Optional path to w-sleigh binary (local-guest backend;
                                   default: an executable w-sleigh next to --w-native;
                                   gets --sleigh-dir $LYSE_SLEIGH_DIR when set)
  --w-native-arg <arg>             Extra w-native argument (local-guest backend, repeatable)
  --w-kuna-arg <arg>               Extra w-kuna argument (local-guest backend, repeatable)
  --w-ghidra-arg <arg>             Extra w-ghidra argument (local-guest backend, repeatable)
  --w-sleigh-arg <arg>             Extra w-sleigh argument (local-guest backend, repeatable)
  --kuna-bin <path>                Pinned kuna CLI for w-kuna (same as --w-kuna-arg --kuna-bin
                                   --w-kuna-arg <path>; local-guest backend)
  --guest-has-w-sleigh             The guest image ships w-sleigh (vmm / process-jail backend)
  --enable-eval                    Allow EvalFn micro-emulation on w-sleigh (also
                                   LYSE_ENABLE_EVAL=1; default: static solving only)
  --max-live-vms <n>               Maximum concurrent Zone 2A VMs/sessions (default: 4)
  --vm-idle-secs <n>               Idle eviction timeout in seconds (default: 300)
  --workers <n>                    Daemon worker thread count (default: 4)
  --max-sample-bytes <n>           Maximum accepted sample size in bytes (default: 2 GiB)
  --jobs-publish-ms <n>            jobs.db snapshot rate-limit interval in ms (default: 50)
  --facts-publish-ms <n>           facts.db snapshot rate-limit interval in ms (default: 250)
  --disable-bg-t3                  Disable background T3 decompilation queueing
  --bg-t2                          Warm T2 pseudocode for the top 48 app functions after open
  -h, --help                       Show this help
  -V, --version                    Show version
";

#[cfg(not(any(debug_assertions, feature = "local-guest-test")))]
const USAGE: &str = "\
lysed 0.1.0 — Zone 1B daemon for lyse

USAGE:
  lysed [options]

OPTIONS:
  --state <dir>              State directory (default: $LYSE_STATE or /var/db/lyse | /var/lib/lyse)
  --sock <path>              Unix socket path (default: <state>/run/lysed.sock)
  --trust-sock <path>        lyse-trustd socket path (default: <state>/run/trustd.sock)
  --backend <mode>           Zone 2A backend: vmm | process-jail
  --vmm-bin <path>           Path to lyse-vmm executable (required for vmm backend)
  --seatbelt-profile <path>  Path to macOS Seatbelt profile (vmm backend)
  --kernel <path>            Guest kernel image path (required for vmm backend)
  --kernel-format <fmt>      Kernel format: raw|elf|pe-gz|image-bz2|image-gz|image-zstd
  --initramfs <path>         Guest initramfs path (vmm backend)
  --rootfs <path>            Read-only guest rootfs disk image (vmm backend)
  --rootfs-sha256 <hex>      Recorded SHA-256 of --rootfs (INV-VMM-3)
  --lyse-jail <path>         Path to lyse-jail binary (process-jail backend, Linux only)
  --lyse-guest <path>        Path to lyse-guest binary (process-jail backend)
  --guest-has-w-sleigh       The guest image ships w-sleigh (vmm / process-jail backend)
  --enable-eval              Allow EvalFn micro-emulation on w-sleigh (also
                             LYSE_ENABLE_EVAL=1; default: static solving only)
  --max-live-vms <n>         Maximum concurrent Zone 2A VMs/sessions (default: 4)
  --vm-idle-secs <n>         Idle eviction timeout in seconds (default: 300)
  --workers <n>              Daemon worker thread count (default: 4)
  --max-sample-bytes <n>     Maximum accepted sample size in bytes (default: 2 GiB)
  --jobs-publish-ms <n>      jobs.db snapshot rate-limit interval in ms (default: 50)
  --facts-publish-ms <n>     facts.db snapshot rate-limit interval in ms (default: 250)
  --disable-bg-t3            Disable background T3 decompilation queueing
  --bg-t2                    Warm T2 pseudocode for the top 48 app functions after open
  -h, --help                 Show this help
  -V, --version              Show version
";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("lysed: {msg}");
            ExitCode::from(code)
        }
    }
}

fn run() -> Result<(), (u8, String)> {
    let mut state_dir = default_state_dir();
    let mut sock_path: Option<PathBuf> = None;
    let mut trust_sock_path: Option<PathBuf> = None;
    let mut backend: Option<String> = None;
    let mut vmm_bin: Option<PathBuf> = None;
    let mut seatbelt_profile: Option<PathBuf> = None;
    let mut kernel_path: Option<PathBuf> = None;
    let mut kernel_format = KernelFormat::default_for_host();
    let mut initramfs_path: Option<PathBuf> = None;
    let mut rootfs_path: Option<PathBuf> = None;
    let mut rootfs_sha256: Option<Sha256> = None;
    let mut lyse_jail_bin: Option<PathBuf> = None;
    let mut lyse_guest_bin: Option<PathBuf> = None;
    #[cfg(any(debug_assertions, feature = "local-guest-test"))]
    let mut allow_local_guest_for_test = false;
    #[cfg(any(debug_assertions, feature = "local-guest-test"))]
    let mut w_native_bin: Option<PathBuf> = None;
    #[cfg(any(debug_assertions, feature = "local-guest-test"))]
    let mut w_kuna_bin: Option<PathBuf> = None;
    #[cfg(any(debug_assertions, feature = "local-guest-test"))]
    let mut w_ghidra_bin: Option<PathBuf> = None;
    #[cfg(any(debug_assertions, feature = "local-guest-test"))]
    let mut w_dex_bin: Option<PathBuf> = None;
    #[cfg(any(debug_assertions, feature = "local-guest-test"))]
    let mut w_apple_bin: Option<PathBuf> = None;
    #[cfg(any(debug_assertions, feature = "local-guest-test"))]
    let mut w_sleigh_bin: Option<PathBuf> = None;
    #[cfg(any(debug_assertions, feature = "local-guest-test"))]
    let mut w_native_args: Vec<std::ffi::OsString> = Vec::new();
    #[cfg(any(debug_assertions, feature = "local-guest-test"))]
    let mut w_kuna_args: Vec<std::ffi::OsString> = Vec::new();
    #[cfg(any(debug_assertions, feature = "local-guest-test"))]
    let mut w_ghidra_args: Vec<std::ffi::OsString> = Vec::new();
    #[cfg(any(debug_assertions, feature = "local-guest-test"))]
    let mut w_sleigh_args: Vec<std::ffi::OsString> = Vec::new();
    let mut guest_has_w_sleigh = false;
    let mut enable_eval = std::env::var_os("LYSE_ENABLE_EVAL").is_some_and(|v| v == "1");
    let mut max_live_vms: usize = 4;
    let mut vm_idle_secs: u64 = 300;
    let mut workers: usize = 4;
    let mut max_sample_bytes: u64 = DEFAULT_MAX_SAMPLE_BYTES;
    let mut jobs_publish_ms: u64 = 50;
    let mut facts_publish_ms: u64 = 250;
    let mut disable_bg_t3 = false;
    let mut bg_t2 = false;

    let mut parser = lexopt::Parser::from_env();
    while let Some(arg) = parser.next().map_err(|e| (2u8, e.to_string()))? {
        match arg {
            Short('h') | Long("help") => {
                print!("{USAGE}");
                return Ok(());
            }
            Short('V') | Long("version") => {
                println!("lysed {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            Long("state") => state_dir = PathBuf::from(val(&mut parser)?),
            Long("sock") => sock_path = Some(PathBuf::from(val(&mut parser)?)),
            Long("trust-sock") => trust_sock_path = Some(PathBuf::from(val(&mut parser)?)),
            Long("backend") => backend = Some(val_str(&mut parser)?),
            Long("vmm-bin") => vmm_bin = Some(PathBuf::from(val(&mut parser)?)),
            Long("seatbelt-profile") => seatbelt_profile = Some(PathBuf::from(val(&mut parser)?)),
            Long("kernel") => kernel_path = Some(PathBuf::from(val(&mut parser)?)),
            Long("kernel-format") => {
                let s = val_str(&mut parser)?;
                kernel_format = s
                    .parse::<KernelFormat>()
                    .map_err(|e| (2, format!("invalid --kernel-format: {e}")))?;
            }
            Long("initramfs") => initramfs_path = Some(PathBuf::from(val(&mut parser)?)),
            Long("rootfs") => rootfs_path = Some(PathBuf::from(val(&mut parser)?)),
            Long("rootfs-sha256") => {
                let s = val_str(&mut parser)?;
                rootfs_sha256 = Some(
                    s.parse::<Sha256>()
                        .map_err(|e| (2, format!("invalid --rootfs-sha256: {e}")))?,
                );
            }
            Long("lyse-jail") => lyse_jail_bin = Some(PathBuf::from(val(&mut parser)?)),
            Long("lyse-guest") => lyse_guest_bin = Some(PathBuf::from(val(&mut parser)?)),
            #[cfg(any(debug_assertions, feature = "local-guest-test"))]
            Long("allow-local-guest-for-test") => allow_local_guest_for_test = true,
            #[cfg(any(debug_assertions, feature = "local-guest-test"))]
            Long("w-native") => w_native_bin = Some(PathBuf::from(val(&mut parser)?)),
            #[cfg(any(debug_assertions, feature = "local-guest-test"))]
            Long("w-kuna") => w_kuna_bin = Some(PathBuf::from(val(&mut parser)?)),
            #[cfg(any(debug_assertions, feature = "local-guest-test"))]
            Long("w-ghidra") => w_ghidra_bin = Some(PathBuf::from(val(&mut parser)?)),
            #[cfg(any(debug_assertions, feature = "local-guest-test"))]
            Long("w-dex") => w_dex_bin = Some(PathBuf::from(val(&mut parser)?)),
            #[cfg(any(debug_assertions, feature = "local-guest-test"))]
            Long("w-apple") => w_apple_bin = Some(PathBuf::from(val(&mut parser)?)),
            #[cfg(any(debug_assertions, feature = "local-guest-test"))]
            Long("w-sleigh") => w_sleigh_bin = Some(PathBuf::from(val(&mut parser)?)),
            #[cfg(any(debug_assertions, feature = "local-guest-test"))]
            Long("w-native-arg") => w_native_args.push(val(&mut parser)?),
            #[cfg(any(debug_assertions, feature = "local-guest-test"))]
            Long("w-kuna-arg") => w_kuna_args.push(val(&mut parser)?),
            #[cfg(any(debug_assertions, feature = "local-guest-test"))]
            Long("w-ghidra-arg") => w_ghidra_args.push(val(&mut parser)?),
            #[cfg(any(debug_assertions, feature = "local-guest-test"))]
            Long("w-sleigh-arg") => w_sleigh_args.push(val(&mut parser)?),
            Long("guest-has-w-sleigh") => guest_has_w_sleigh = true,
            Long("enable-eval") => enable_eval = true,
            #[cfg(any(debug_assertions, feature = "local-guest-test"))]
            Long("kuna-bin") => {
                let path = val(&mut parser)?;
                w_kuna_args.push("--kuna-bin".into());
                w_kuna_args.push(path);
            }
            Long("max-live-vms") => max_live_vms = val_parse(&mut parser)?,
            Long("vm-idle-secs") => vm_idle_secs = val_parse(&mut parser)?,
            Long("workers") => workers = val_parse(&mut parser)?,
            Long("max-sample-bytes") => max_sample_bytes = val_parse(&mut parser)?,
            Long("jobs-publish-ms") => jobs_publish_ms = val_parse(&mut parser)?,
            Long("facts-publish-ms") => facts_publish_ms = val_parse(&mut parser)?,
            Long("disable-bg-t3") => disable_bg_t3 = true,
            Long("bg-t2") => bg_t2 = true,
            _ => return Err((2, format!("unexpected argument: {}", arg.unexpected()))),
        }
    }

    let mut cfg = DaemonConfig::new(state_dir.clone());
    if let Some(p) = sock_path {
        cfg.sock_path = p;
    }
    if let Some(p) = trust_sock_path {
        cfg.trust_sock_path = p;
    }
    cfg.worker_threads = workers.max(1);
    cfg.max_sample_bytes = max_sample_bytes;
    cfg.jobs_publish_interval = Duration::from_millis(jobs_publish_ms);
    cfg.facts_publish_interval = Duration::from_millis(facts_publish_ms);
    cfg.enable_background_t3 = !disable_bg_t3;
    cfg.bg_t2 = bg_t2;
    cfg.enable_eval = enable_eval;

    let sock_dir = state_dir.join("daemon").join("vm-sock");

    let chosen_backend = backend.unwrap_or_else(|| "vmm".to_string());

    let transport: Arc<dyn Zone2ATransport> = match chosen_backend.as_str() {
        #[cfg(any(debug_assertions, feature = "local-guest-test"))]
        "local-guest" => {
            if !allow_local_guest_for_test {
                return Err((
                    2u8,
                    "--allow-local-guest-for-test is required to use --backend local-guest (dev/test builds only)"
                        .into(),
                ));
            }
            let guest = lyse_guest_bin.ok_or_else(|| {
                (
                    2u8,
                    "--lyse-guest is required for local-guest backend".into(),
                )
            })?;
            let native = w_native_bin
                .ok_or_else(|| (2u8, "--w-native is required for local-guest backend".into()))?;
            let mut lcfg = LocalGuestConfig::new(sock_dir, guest, native);
            lcfg.w_kuna_bin = w_kuna_bin;
            lcfg.w_ghidra_bin = w_ghidra_bin;
            lcfg.w_dex_bin = w_dex_bin;
            lcfg.w_apple_bin = w_apple_bin;
            // Without `--w-sleigh`, keep the `w-sleigh` found next to `--w-native`.
            if let Some(p) = w_sleigh_bin {
                lcfg.w_sleigh_bin = Some(p);
            }
            lcfg.w_sleigh_args = w_sleigh_args;
            lcfg.w_native_args = w_native_args;
            lcfg.w_kuna_args = w_kuna_args;
            lcfg.w_ghidra_args = w_ghidra_args;
            lcfg.max_live_vms = max_live_vms.max(1);
            lcfg.idle_timeout = Duration::from_secs(vm_idle_secs);
            Arc::new(LocalGuestZone2A::new(lcfg).map_err(|e| (1, e.to_string()))?)
        }
        #[cfg(not(any(debug_assertions, feature = "local-guest-test")))]
        "local-guest" => {
            return Err((
                2u8,
                "local-guest backend is disabled in release builds; configure a real Sandbox backend (--backend vmm or --backend process-jail)"
                    .into(),
            ));
        }
        "process-jail" => {
            let mut pj = ProcessJailConfig::default();
            if let Some(j) = lyse_jail_bin {
                pj.lyse_jail_binary = j;
            }
            if let Some(g) = lyse_guest_bin {
                pj.guest_entrypoint = g;
            }
            let sandbox: Box<dyn Sandbox + Send + Sync> = Box::new(ProcessJailedSandbox::new(pj));
            let mut vcfg = VmmZone2AConfig::new(
                sock_dir,
                kernel_path.unwrap_or_else(|| PathBuf::from("/dev/null")),
            );
            vcfg.kernel_format = kernel_format;
            vcfg.initramfs_path = initramfs_path;
            vcfg.rootfs_path = rootfs_path;
            vcfg.rootfs_sha256 = rootfs_sha256;
            vcfg.max_live_vms = max_live_vms.max(1);
            vcfg.idle_timeout = Duration::from_secs(vm_idle_secs);
            vcfg.sleigh_provisioned = guest_has_w_sleigh;
            Arc::new(VmmZone2A::new(sandbox, vcfg).map_err(|e| (1, e.to_string()))?)
        }
        "vmm" => {
            let vmm_binary = vmm_bin.ok_or_else(|| {
                (
                    2u8,
                    "--vmm-bin is required for --backend vmm (refusing to start without a real Sandbox VMM)"
                        .into(),
                )
            })?;
            let kernel = kernel_path.ok_or_else(|| {
                (
                    2u8,
                    "--kernel is required for --backend vmm (refusing to start without a guest kernel)"
                        .into(),
                )
            })?;
            let mut kcfg = LibkrunConfig {
                vmm_binary,
                probe_kernel: Some(kernel.clone()),
                probe_initramfs: initramfs_path.clone(),
                ..LibkrunConfig::default()
            };
            if let Some(s) = seatbelt_profile {
                kcfg.seatbelt_profile = Some(s);
            }
            let sandbox: Box<dyn Sandbox + Send + Sync> = Box::new(LibkrunSandbox::new(kcfg));
            let mut vcfg = VmmZone2AConfig::new(sock_dir, kernel);
            vcfg.kernel_format = kernel_format;
            vcfg.initramfs_path = initramfs_path;
            vcfg.rootfs_path = rootfs_path;
            vcfg.rootfs_sha256 = rootfs_sha256;
            vcfg.max_live_vms = max_live_vms.max(1);
            vcfg.idle_timeout = Duration::from_secs(vm_idle_secs);
            vcfg.sleigh_provisioned = guest_has_w_sleigh;
            Arc::new(VmmZone2A::new(sandbox, vcfg).map_err(|e| (1, e.to_string()))?)
        }
        other => {
            return Err((
                2,
                format!("unknown --backend '{other}' (expected vmm|process-jail)"),
            ));
        }
    };

    let daemon = match take_socket_activation_listener().map_err(|e| (1, e.to_string()))? {
        Some(listener) => LyseDaemon::start_with_listener(cfg, transport, listener, false),
        None => LyseDaemon::start(cfg, transport),
    }
    .map_err(|e| (1, format!("failed to start lysed: {e}")))?;

    // SAFETY: installing standard async-signal-safe atomic flag handler for SIGINT/SIGTERM.
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
    }

    while !SIG_STOP.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(50));
    }

    daemon.stop();
    Ok(())
}

fn val(parser: &mut lexopt::Parser) -> Result<std::ffi::OsString, (u8, String)> {
    parser.value().map_err(|e| (2u8, e.to_string()))
}

fn val_str(parser: &mut lexopt::Parser) -> Result<String, (u8, String)> {
    val(parser)?.string().map_err(|e| (2u8, e.to_string()))
}

fn val_parse<T: std::str::FromStr>(parser: &mut lexopt::Parser) -> Result<T, (u8, String)>
where
    T::Err: std::fmt::Display,
{
    val_str(parser)?
        .parse::<T>()
        .map_err(|e| (2u8, e.to_string()))
}
