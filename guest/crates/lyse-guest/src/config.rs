//! Configuration and command-line parsing. Platform-independent and free of
//! external dependencies.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::time::Duration;

use lyse_proto::wire::{ContainerKind, WorkerRequest};

use crate::transport::{TransportSpec, VMADDR_CID_HOST};

/// Default vsock port of the single host channel (INV-2A-3).
pub const DEFAULT_VSOCK_PORT: u32 = 5000;
/// Default per-request worker timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);
/// Default cap on one request frame from the host. The largest closed
/// `WorkerRequest` (a `VerifyCheck` with a maximal `Impl` claim) is far below.
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 1024 * 1024;
/// Default scratch tmpfs size in MiB (INV-2A-4: 1 GiB).
pub const DEFAULT_SCRATCH_MB: u64 = 1024;
/// Default sample block device checked for `BLKROGET == 1` (INV-OPEN-2).
pub const DEFAULT_SAMPLE_DEV: &str = "/dev/vdb";
/// Default scratch directory, a tmpfs in the microVM.
pub const DEFAULT_SCRATCH_DIR: &str = "/scratch";
/// Default `RLIMIT_AS` for `strict-rust` workers, in MiB.
pub const DEFAULT_STRICT_MEM_MB: u64 = 4096;
/// Default `RLIMIT_AS` for `jvm-decompiler` workers, in MiB.
pub const DEFAULT_JVM_MEM_MB: u64 = 16384;

/// Usage text for `--help` and usage errors.
pub const USAGE: &str = "\
usage:
  lyse-guest --zone 2a|2b (--jail-bin <path> | --no-jail-for-test) [options]

transport (exactly one; PID 1 defaults to vsock):
  --vsock-port <n>        connect to AF_VSOCK CID 2 (or --vsock-cid) on this port
                          (default 5000; Linux only)
  --vsock-cid <n>         vsock CID to connect to (default 2, the host)
  --socket-fd <fd>        serve an inherited, already connected Unix socket
                          (process-jailed-degraded tier)
  --unix-sock <path>      connect to a Unix socket (process-jailed-degraded tier)

workers:
  --w-native <path>       SliceScan, AnalyzeT0T1, MechCheck (strict-rust).
                          Resident: started on the first request, reused for
                          the next ones, and restarted after any failure
  --w-kuna <path>         DecompileT2, DecompileT2Batch. A jail launcher:
                          started directly with `--jail-bin` and `--jail-arg`
                          options that run every pooled kuna under
                          strict-rust. Resident: started on
                          the first T2 request, reused for the next ones, and
                          restarted after any failure
  --w-ghidra <path>       DecompileT3 (jvm-decompiler)
  --w-verify <path>       VerifyCheck, Zone 2B only (starts its own jailed
                          processes, INV-2B-5)
  --w-dex <path>          InspectApk, ExtractContainerSlice of an APK (strict-rust)
  --w-apple <path>        InspectIpa, ExtractContainerSlice of an IPA (strict-rust)
  --w-sleigh <path>       SolveTransform, EvalFn (strict-rust). Optional: a
                          missing program is answered Unsupported. Resident like
                          w-native
  --w-native-arg <arg>    extra argument for w-native (repeatable)
  --w-kuna-arg <arg>      extra argument for w-kuna (repeatable)
  --w-ghidra-arg <arg>    extra argument for w-ghidra (repeatable)
  --w-dex-arg <arg>       extra argument for w-dex (repeatable)
  --w-apple-arg <arg>     extra argument for w-apple (repeatable)
  --w-sleigh-arg <arg>    extra argument for w-sleigh (repeatable)

jail:
  --jail-bin <path>       start workers through lyse-jail
  --no-jail-for-test      start workers directly (tests only; refused with --init)
  --jail-ro <path>        extra read-only Landlock path (repeatable; the sample
                          device is always added)
  --jail-rw <path>        extra read-write Landlock path, never executable
                          (repeatable; for example /dev/null)
  --jail-exec <path>      executable Landlock path for jvm-decompiler (repeatable)
  --jail-namespaces       pass --namespaces to lyse-jail
  --mem-mb <n>            RLIMIT_AS for strict-rust workers (default 4096)
  --jvm-mem-mb <n>        RLIMIT_AS for jvm-decompiler workers (default 16384)

limits:
  --timeout-s <n>         per-request worker timeout (default 600; also RLIMIT_CPU)
  --max-request-bytes <n> cap on one request frame (default 1048576)
  --scratch <path>        worker scratch directory (default /scratch)

init (Linux PID 1; implied when the PID is 1):
  --init                  mount, self-check, serve, then power off
  --scratch-mb <n>        size of the /tmp and /scratch tmpfs (default 1024)
  --sample-dev <path>     read-only sample device to check (default /dev/vdb)
  --no-sample-dev         skip the sample device check

  --args-file <path>      read more arguments from <path>, one per line, at
                          this position (blank lines and lines starting with
                          `#` are skipped; not nested). The kernel passes at
                          most 32 init arguments, so images put the rest in
                          a file on their read-only root.

  --help, --version
";

/// The zone this guest serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zone {
    /// Zone 2A: analysis microVM (§5.5). Never runs `VerifyCheck`.
    Analysis,
    /// Zone 2B: ephemeral verifier microVM (§5.6). Serves one frame, then
    /// exits (INV-2B-1). Rejects every analysis request.
    Verifier,
}

impl Zone {
    /// The name used on the command line.
    pub const fn as_str(self) -> &'static str {
        match self {
            Zone::Analysis => "2a",
            Zone::Verifier => "2b",
        }
    }
}

/// `lyse-jail` profiles (INV-2A-5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JailProfile {
    /// Static Rust workers: no `execve` after start, no sockets.
    StrictRust,
    /// `w-ghidra`: OpenJDK JIT and `execve` of the JDK and `decompile`.
    JvmDecompiler,
}

impl JailProfile {
    /// The `--profile` value understood by `lyse-jail`.
    pub const fn as_str(self) -> &'static str {
        match self {
            JailProfile::StrictRust => "strict-rust",
            JailProfile::JvmDecompiler => "jvm-decompiler",
        }
    }
}

/// The worker programs a guest can start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WorkerKind {
    /// `w-native`: T0, T1, slice scan, and mechanical checks.
    Native,
    /// `w-kuna`: T2.
    Kuna,
    /// `w-ghidra`: T3.
    Ghidra,
    /// `w-verify`: Zone 2B verifier.
    Verify,
    /// `w-dex`: APK containers.
    Dex,
    /// `w-apple`: IPA containers.
    Apple,
    /// `w-sleigh`: SLEIGH p-code transform solving and micro-emulation.
    Sleigh,
}

impl WorkerKind {
    /// All kinds.
    pub const ALL: [WorkerKind; 7] = [
        WorkerKind::Native,
        WorkerKind::Kuna,
        WorkerKind::Ghidra,
        WorkerKind::Verify,
        WorkerKind::Dex,
        WorkerKind::Apple,
        WorkerKind::Sleigh,
    ];

    /// The binary name.
    pub const fn name(self) -> &'static str {
        match self {
            WorkerKind::Native => "w-native",
            WorkerKind::Kuna => "w-kuna",
            WorkerKind::Ghidra => "w-ghidra",
            WorkerKind::Verify => "w-verify",
            WorkerKind::Dex => "w-dex",
            WorkerKind::Apple => "w-apple",
            WorkerKind::Sleigh => "w-sleigh",
        }
    }

    /// The `lyse-jail` profile this worker runs under.
    ///
    /// `None` for the two jail launchers, which are started directly because
    /// they need the `execve` that `strict-rust` forbids:
    ///
    /// - `w-verify` starts the harness and the two emulators each under
    ///   `lyse-jail` (INV-2B-5).
    /// - `w-kuna` starts every pooled `kuna` process as
    ///   `lyse-jail --profile strict-rust ... -- kuna serve ... --json`
    ///   ([`WorkerKind::child_profile`]). `kuna` parses the target; `w-kuna`
    ///   reads only the sample's bytes (to hash it) and `kuna`'s JSON, with
    ///   no unsafe code and no external crates.
    pub const fn profile(self) -> Option<JailProfile> {
        match self {
            WorkerKind::Native | WorkerKind::Dex | WorkerKind::Apple | WorkerKind::Sleigh => {
                Some(JailProfile::StrictRust)
            }
            WorkerKind::Ghidra => Some(JailProfile::JvmDecompiler),
            WorkerKind::Kuna | WorkerKind::Verify => None,
        }
    }

    /// For a jail launcher that takes its jail from the supervisor, the
    /// profile of the processes it starts. The supervisor passes them the
    /// same jail it would use for a worker of that profile, as
    /// `--jail-bin <lyse-jail> --jail-arg <option>...`.
    pub const fn child_profile(self) -> Option<JailProfile> {
        match self {
            WorkerKind::Kuna => Some(JailProfile::StrictRust),
            _ => None,
        }
    }

    /// `true` for a worker that stays resident for the life of the VM and
    /// serves many requests over its framed stdin/stdout loop
    /// ([`crate::resident`]).
    ///
    /// `w-native`, `w-kuna`, and `w-sleigh`: each reads and hashes the sample
    /// once at start (`w-native` also caches its T0/T1 analysis for
    /// `MechCheck`, and `w-sleigh` its loaded SLEIGH specification and lifted
    /// functions), and Zone 2A serves one immutable sample per VM (INV-2A-1),
    /// so that work is the same for every request. `SliceScan` followed by
    /// `AnalyzeT0T1` then reads the sample once instead of twice. Every other
    /// worker stays a fresh process per request; `w-verify` must, because each
    /// Zone 2B VM serves exactly one check (INV-2B-1).
    pub const fn is_resident(self) -> bool {
        matches!(
            self,
            WorkerKind::Native | WorkerKind::Kuna | WorkerKind::Sleigh
        )
    }

    /// `true` for a worker a guest image may legitimately omit: `w-ghidra`
    /// needs a JDK that slim images do not ship, and `w-sleigh` needs compiled
    /// SLEIGH specifications. A request for an optional worker whose program
    /// is not installed is answered `Unsupported`, like an unconfigured one,
    /// instead of as a failed spawn.
    pub const fn is_optional(self) -> bool {
        matches!(self, WorkerKind::Ghidra | WorkerKind::Sleigh)
    }

    /// The zone that may run this worker.
    pub const fn zone(self) -> Zone {
        match self {
            WorkerKind::Verify => Zone::Verifier,
            _ => Zone::Analysis,
        }
    }

    /// The worker that serves a request kind.
    pub const fn for_request(req: &WorkerRequest) -> WorkerKind {
        match req {
            WorkerRequest::SliceScan { .. }
            | WorkerRequest::AnalyzeT0T1 { .. }
            | WorkerRequest::MechCheck { .. } => WorkerKind::Native,
            WorkerRequest::InspectApk { .. }
            | WorkerRequest::ExtractContainerSlice {
                kind: ContainerKind::Apk,
                ..
            } => WorkerKind::Dex,
            WorkerRequest::InspectIpa { .. }
            | WorkerRequest::ExtractContainerSlice {
                kind: ContainerKind::Ipa,
                ..
            } => WorkerKind::Apple,
            WorkerRequest::DecompileT2 { .. } | WorkerRequest::DecompileT2Batch { .. } => {
                WorkerKind::Kuna
            }
            WorkerRequest::DecompileT3 { .. } => WorkerKind::Ghidra,
            WorkerRequest::VerifyCheck { .. } => WorkerKind::Verify,
            WorkerRequest::SolveTransform(_) | WorkerRequest::EvalFn(_) => WorkerKind::Sleigh,
        }
    }

    /// Position in [`WorkerKind::ALL`].
    pub(crate) const fn index(self) -> usize {
        self as usize
    }
}

/// The wire tag of a request kind, used as numeric error detail.
pub const fn request_tag(req: &WorkerRequest) -> u64 {
    match req {
        WorkerRequest::SliceScan { .. } => 1,
        WorkerRequest::AnalyzeT0T1 { .. } => 2,
        WorkerRequest::DecompileT2 { .. } => 3,
        WorkerRequest::DecompileT3 { .. } => 4,
        WorkerRequest::MechCheck { .. } => 5,
        WorkerRequest::VerifyCheck { .. } => 6,
        WorkerRequest::InspectApk { .. } => 7,
        WorkerRequest::InspectIpa { .. } => 8,
        WorkerRequest::ExtractContainerSlice { .. } => 9,
        WorkerRequest::DecompileT2Batch { .. } => 10,
        WorkerRequest::SolveTransform(_) => 11,
        WorkerRequest::EvalFn(_) => 12,
    }
}

/// A program with fixed arguments and environment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkerCmd {
    /// The program.
    pub program: PathBuf,
    /// Arguments placed before nothing else; workers take no per-request argv.
    pub args: Vec<OsString>,
    /// The complete environment. Workers start with an empty environment plus
    /// these variables.
    pub env: Vec<(OsString, OsString)>,
}

impl WorkerCmd {
    /// A program with no arguments and an empty environment.
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: Vec::new(),
        }
    }
}

/// How `lyse-jail` is invoked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JailConfig {
    /// The `lyse-jail` program and any leading arguments.
    pub launcher: WorkerCmd,
    /// Read-only Landlock paths.
    pub ro: Vec<PathBuf>,
    /// Extra read-write Landlock paths besides the scratch directory.
    pub rw: Vec<PathBuf>,
    /// Executable Landlock paths, passed only for `jvm-decompiler`.
    pub exec: Vec<PathBuf>,
    /// Pass `--namespaces`.
    pub namespaces: bool,
    /// `--mem-mb` for `strict-rust`.
    pub strict_mem_mb: u64,
    /// `--mem-mb` for `jvm-decompiler`.
    pub jvm_mem_mb: u64,
}

impl JailConfig {
    /// A jail config with default limits.
    pub fn new(launcher: WorkerCmd) -> Self {
        Self {
            launcher,
            ro: Vec::new(),
            rw: Vec::new(),
            exec: Vec::new(),
            namespaces: false,
            strict_mem_mb: DEFAULT_STRICT_MEM_MB,
            jvm_mem_mb: DEFAULT_JVM_MEM_MB,
        }
    }
}

/// How workers are started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Launch {
    /// Through `lyse-jail` (INV-2A-5).
    Jail(JailConfig),
    /// Directly, for tests only.
    DirectForTest,
}

/// Supervisor configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The zone.
    pub zone: Zone,
    /// Worker programs, indexed by [`WorkerKind`]. `None` means the image does
    /// not carry that worker; its requests return `Unsupported`.
    pub workers: [Option<WorkerCmd>; WorkerKind::ALL.len()],
    /// How workers are started.
    pub launch: Launch,
    /// Writable scratch directory passed to `lyse-jail --rw`.
    pub scratch: PathBuf,
    /// Per-request timeout: from spawn to worker exit for a one-shot worker,
    /// and from request to response for a resident one.
    pub timeout: Duration,
    /// Cap on one request frame from the host.
    pub max_request_bytes: usize,
    /// Cap on one response frame from a worker (payload bytes).
    pub max_response_bytes: usize,
}

impl Config {
    /// A configuration with no workers and the default limits.
    pub fn new(zone: Zone, launch: Launch) -> Self {
        Self {
            zone,
            workers: Default::default(),
            launch,
            scratch: PathBuf::from(DEFAULT_SCRATCH_DIR),
            timeout: DEFAULT_TIMEOUT,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_response_bytes: lyse_proto::wire::MAX_FRAME_LEN,
        }
    }

    /// The configured program for a worker kind.
    pub fn worker(&self, kind: WorkerKind) -> Option<&WorkerCmd> {
        self.workers[kind.index()].as_ref()
    }

    /// Set the program for a worker kind.
    pub fn set_worker(&mut self, kind: WorkerKind, cmd: WorkerCmd) {
        self.workers[kind.index()] = Some(cmd);
    }
}

/// PID 1 options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitOpts {
    /// Size of the `/tmp` and `/scratch` tmpfs mounts in MiB.
    pub scratch_mb: u64,
    /// Sample device to check for `BLKROGET == 1`, or `None` to skip.
    pub sample_dev: Option<PathBuf>,
}

impl Default for InitOpts {
    fn default() -> Self {
        Self {
            scratch_mb: DEFAULT_SCRATCH_MB,
            sample_dev: Some(PathBuf::from(DEFAULT_SAMPLE_DEV)),
        }
    }
}

/// A parsed command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cli {
    /// Serve.
    Run {
        /// Supervisor configuration.
        config: Box<Config>,
        /// The host channel.
        transport: TransportSpec,
        /// `Some` when running as PID 1 (`--init` or PID 1).
        init: Option<InitOpts>,
    },
    /// Print usage.
    Help,
    /// Print the version.
    Version,
}

/// A usage error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageError(pub String);

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}

fn err<T>(msg: impl Into<String>) -> Result<T, UsageError> {
    Err(UsageError(msg.into()))
}

fn utf8<'a>(flag: &str, v: &'a OsStr) -> Result<&'a str, UsageError> {
    v.to_str()
        .ok_or_else(|| UsageError(format!("{flag}: value is not valid UTF-8")))
}

fn positive(flag: &str, v: &OsStr) -> Result<u64, UsageError> {
    let s = utf8(flag, v)?;
    match s.parse::<u64>() {
        Ok(0) => err(format!("{flag}: must be greater than zero")),
        Ok(n) => Ok(n),
        Err(_) => err(format!("{flag}: `{s}` is not a positive integer")),
    }
}

fn u32_value(flag: &str, v: &OsStr) -> Result<u32, UsageError> {
    let s = utf8(flag, v)?;
    s.parse::<u32>()
        .map_err(|_| UsageError(format!("{flag}: `{s}` is not a valid u32")))
}

fn path(flag: &str, v: &OsStr) -> Result<PathBuf, UsageError> {
    if v.is_empty() {
        return err(format!("{flag}: empty path"));
    }
    Ok(PathBuf::from(v))
}

fn set_once<T>(slot: &mut Option<T>, flag: &str, v: T) -> Result<(), UsageError> {
    if slot.is_some() {
        return err(format!("{flag} given more than once"));
    }
    *slot = Some(v);
    Ok(())
}

/// The arguments in an `--args-file`: one per line, verbatim, with blank
/// lines and `#` comment lines skipped.
pub fn args_file_lines(text: &str) -> Vec<OsString> {
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(OsString::from)
        .collect()
}

/// Replace every `--args-file <path>` with the arguments the file holds.
fn expand_args_files<I>(args: I) -> Result<Vec<OsString>, UsageError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut out = Vec::new();
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        if arg != "--args-file" {
            out.push(arg);
            continue;
        }
        let path = it
            .next()
            .ok_or_else(|| UsageError("--args-file needs a value".into()))?;
        let text = std::fs::read_to_string(&path)
            .map_err(|e| UsageError(format!("--args-file {path:?}: {e}")))?;
        let lines = args_file_lines(&text);
        if lines.iter().any(|l| l == "--args-file") {
            return err("--args-file: files do not nest");
        }
        out.extend(lines);
    }
    Ok(out)
}

/// Parse the arguments after `argv[0]`. `is_pid1` forces init mode.
pub fn parse<I>(args: I, is_pid1: bool) -> Result<Cli, UsageError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut it = expand_args_files(args)?.into_iter();
    let mut zone = None;
    let mut vsock_port = None;
    let mut vsock_cid = None;
    let mut socket_fd = None;
    let mut unix_sock = None;
    let mut workers: [Option<PathBuf>; WorkerKind::ALL.len()] = Default::default();
    let mut worker_args: [Vec<OsString>; WorkerKind::ALL.len()] = Default::default();
    let mut jail_bin = None;
    let mut no_jail = false;
    let mut jail_ro = Vec::new();
    let mut jail_rw = Vec::new();
    let mut jail_exec = Vec::new();
    let mut jail_ns = false;
    let mut mem_mb = None;
    let mut jvm_mem_mb = None;
    let mut timeout_s = None;
    let mut max_req = None;
    let mut scratch = None;
    let mut init_flag = false;
    let mut scratch_mb = None;
    let mut sample_dev = None;
    let mut no_sample_dev = false;

    while let Some(arg) = it.next() {
        let Some(flag) = arg.to_str() else {
            return err(format!("unexpected argument {arg:?}"));
        };
        let mut value = |name: &str| -> Result<OsString, UsageError> {
            it.next()
                .ok_or_else(|| UsageError(format!("{name} needs a value")))
        };
        match flag {
            "--help" | "-h" => return Ok(Cli::Help),
            "--version" | "-V" => return Ok(Cli::Version),
            "--zone" => {
                let v = value(flag)?;
                let z = match utf8(flag, &v)? {
                    "2a" | "2A" => Zone::Analysis,
                    "2b" | "2B" => Zone::Verifier,
                    other => return err(format!("--zone: unknown zone `{other}` (2a or 2b)")),
                };
                set_once(&mut zone, flag, z)?;
            }
            "--vsock-port" => set_once(&mut vsock_port, flag, u32_value(flag, &value(flag)?)?)?,
            "--vsock-cid" => set_once(&mut vsock_cid, flag, u32_value(flag, &value(flag)?)?)?,
            "--socket-fd" => {
                let v = value(flag)?;
                let s = utf8(flag, &v)?;
                let fd =
                    s.parse::<i32>().ok().filter(|fd| *fd >= 0).ok_or_else(|| {
                        UsageError(format!("--socket-fd: `{s}` is not a valid fd"))
                    })?;
                set_once(&mut socket_fd, flag, fd)?;
            }
            "--unix-sock" => set_once(&mut unix_sock, flag, path(flag, &value(flag)?)?)?,
            "--w-native" => set_once(&mut workers[0], flag, path(flag, &value(flag)?)?)?,
            "--w-kuna" => set_once(&mut workers[1], flag, path(flag, &value(flag)?)?)?,
            "--w-ghidra" => set_once(&mut workers[2], flag, path(flag, &value(flag)?)?)?,
            "--w-verify" => set_once(&mut workers[3], flag, path(flag, &value(flag)?)?)?,
            "--w-dex" => set_once(&mut workers[4], flag, path(flag, &value(flag)?)?)?,
            "--w-apple" => set_once(&mut workers[5], flag, path(flag, &value(flag)?)?)?,
            "--w-sleigh" => set_once(&mut workers[6], flag, path(flag, &value(flag)?)?)?,
            "--w-native-arg" => worker_args[0].push(value(flag)?),
            "--w-kuna-arg" => worker_args[1].push(value(flag)?),
            "--w-ghidra-arg" => worker_args[2].push(value(flag)?),
            "--w-dex-arg" => worker_args[4].push(value(flag)?),
            "--w-apple-arg" => worker_args[5].push(value(flag)?),
            "--w-sleigh-arg" => worker_args[6].push(value(flag)?),
            "--jail-bin" => set_once(&mut jail_bin, flag, path(flag, &value(flag)?)?)?,
            "--no-jail-for-test" => no_jail = true,
            "--jail-ro" => jail_ro.push(path(flag, &value(flag)?)?),
            "--jail-rw" => jail_rw.push(path(flag, &value(flag)?)?),
            "--jail-exec" => jail_exec.push(path(flag, &value(flag)?)?),
            "--jail-namespaces" => jail_ns = true,
            "--mem-mb" => set_once(&mut mem_mb, flag, positive(flag, &value(flag)?)?)?,
            "--jvm-mem-mb" => set_once(&mut jvm_mem_mb, flag, positive(flag, &value(flag)?)?)?,
            "--timeout-s" => set_once(&mut timeout_s, flag, positive(flag, &value(flag)?)?)?,
            "--max-request-bytes" => set_once(&mut max_req, flag, positive(flag, &value(flag)?)?)?,
            "--scratch" => set_once(&mut scratch, flag, path(flag, &value(flag)?)?)?,
            "--init" => init_flag = true,
            "--scratch-mb" => set_once(&mut scratch_mb, flag, positive(flag, &value(flag)?)?)?,
            "--sample-dev" => set_once(&mut sample_dev, flag, path(flag, &value(flag)?)?)?,
            "--no-sample-dev" => no_sample_dev = true,
            other => return err(format!("unknown argument `{other}`")),
        }
    }

    let Some(zone) = zone else {
        return err("missing --zone 2a|2b");
    };
    let init = init_flag || is_pid1;

    // Transport.
    let vsock_given = vsock_port.is_some() || vsock_cid.is_some();
    let chosen = [vsock_given, socket_fd.is_some(), unix_sock.is_some()];
    if chosen.iter().filter(|&&c| c).count() > 1 {
        return err("use only one of --vsock-port/--vsock-cid, --socket-fd, and --unix-sock");
    }
    let transport = if let Some(fd) = socket_fd {
        TransportSpec::SocketFd(fd)
    } else if let Some(p) = unix_sock {
        TransportSpec::UnixPath(p)
    } else if vsock_given || init {
        TransportSpec::Vsock {
            cid: vsock_cid.unwrap_or(VMADDR_CID_HOST),
            port: vsock_port.unwrap_or(DEFAULT_VSOCK_PORT),
        }
    } else {
        return err("missing transport: --vsock-port, --socket-fd, or --unix-sock");
    };

    // Init options.
    if sample_dev.is_some() && no_sample_dev {
        return err("use only one of --sample-dev and --no-sample-dev");
    }
    if !init && (scratch_mb.is_some() || sample_dev.is_some() || no_sample_dev) {
        return err("--scratch-mb, --sample-dev, and --no-sample-dev need --init");
    }
    let sample = if no_sample_dev {
        None
    } else {
        Some(sample_dev.unwrap_or_else(|| PathBuf::from(DEFAULT_SAMPLE_DEV)))
    };
    let init_opts = init.then(|| InitOpts {
        scratch_mb: scratch_mb.unwrap_or(DEFAULT_SCRATCH_MB),
        sample_dev: sample.clone(),
    });

    // Launch mode. Fail closed: the jail is never implied off.
    let launch = match (jail_bin, no_jail) {
        (Some(_), true) => return err("use only one of --jail-bin and --no-jail-for-test"),
        (None, false) => return err("missing --jail-bin (or --no-jail-for-test in tests)"),
        (None, true) => {
            if init {
                return err("--no-jail-for-test is refused in init mode (INV-2A-5)");
            }
            if !jail_ro.is_empty() || !jail_rw.is_empty() || !jail_exec.is_empty() || jail_ns {
                return err(
                    "--jail-ro, --jail-rw, --jail-exec, and --jail-namespaces need --jail-bin",
                );
            }
            if mem_mb.is_some() || jvm_mem_mb.is_some() {
                return err("--mem-mb and --jvm-mem-mb need --jail-bin");
            }
            Launch::DirectForTest
        }
        (Some(bin), false) => {
            let mut j = JailConfig::new(WorkerCmd::new(bin));
            // Workers read the sample; it is always a read-only path.
            if let Some(dev) = init_opts.as_ref().and_then(|i| i.sample_dev.clone()) {
                j.ro.push(dev);
            }
            for p in jail_ro {
                if !j.ro.contains(&p) {
                    j.ro.push(p);
                }
            }
            for p in jail_rw {
                if !j.rw.contains(&p) {
                    j.rw.push(p);
                }
            }
            j.exec = jail_exec;
            j.namespaces = jail_ns;
            j.strict_mem_mb = mem_mb.unwrap_or(DEFAULT_STRICT_MEM_MB);
            j.jvm_mem_mb = jvm_mem_mb.unwrap_or(DEFAULT_JVM_MEM_MB);
            Launch::Jail(j)
        }
    };

    let mut config = Config::new(zone, launch);
    for ((kind, p), args) in WorkerKind::ALL.into_iter().zip(workers).zip(worker_args) {
        let Some(p) = p else {
            if !args.is_empty() {
                return err(format!("--{}-arg needs --{}", kind.name(), kind.name()));
            }
            continue;
        };
        if kind.zone() != zone {
            return err(format!(
                "--{}: not served in zone {}",
                kind.name(),
                zone.as_str()
            ));
        }
        let mut cmd = WorkerCmd::new(p);
        cmd.args = args;
        config.set_worker(kind, cmd);
    }
    if let Some(s) = scratch {
        config.scratch = s;
    }
    if let Some(t) = timeout_s {
        config.timeout = Duration::from_secs(t);
    }
    if let Some(m) = max_req {
        config.max_request_bytes = usize::try_from(m)
            .unwrap_or(usize::MAX)
            .min(lyse_proto::wire::MAX_FRAME_LEN);
    }

    Ok(Cli::Run {
        config: Box::new(config),
        transport,
        init: init_opts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Cli, UsageError> {
        parse(args.iter().map(OsString::from), false)
    }

    fn run(cli: Cli) -> (Config, TransportSpec, Option<InitOpts>) {
        match cli {
            Cli::Run {
                config,
                transport,
                init,
            } => (*config, transport, init),
            other => panic!("expected Run, got {other:?}"),
        }
    }

    #[test]
    fn analysis_with_jail_and_socket_fd() {
        let (c, t, init) = run(p(&[
            "--zone",
            "2a",
            "--socket-fd",
            "3",
            "--jail-bin",
            "/bin/lyse-jail",
            "--w-native",
            "/bin/w-native",
            "--w-kuna",
            "/bin/w-kuna",
            "--jail-ro",
            "/sample",
            "--jail-namespaces",
            "--timeout-s",
            "30",
        ])
        .unwrap());
        assert_eq!(t, TransportSpec::SocketFd(3));
        assert!(init.is_none());
        assert_eq!(c.zone, Zone::Analysis);
        assert_eq!(c.timeout, Duration::from_secs(30));
        assert_eq!(
            c.worker(WorkerKind::Native).unwrap().program,
            PathBuf::from("/bin/w-native")
        );
        assert!(c.worker(WorkerKind::Ghidra).is_none());
        let Launch::Jail(j) = c.launch else {
            panic!("expected jail")
        };
        assert_eq!(j.launcher.program, PathBuf::from("/bin/lyse-jail"));
        assert_eq!(j.ro, vec![PathBuf::from("/sample")]);
        assert!(j.namespaces);
        assert_eq!(j.strict_mem_mb, DEFAULT_STRICT_MEM_MB);
    }

    #[test]
    fn pid1_defaults_to_vsock_and_checks_sample() {
        let args = ["--zone", "2b", "--jail-bin", "/j", "--w-verify", "/v"];
        let (c, t, init) = run(parse(args.iter().map(OsString::from), true).unwrap());
        assert_eq!(
            t,
            TransportSpec::Vsock {
                cid: VMADDR_CID_HOST,
                port: DEFAULT_VSOCK_PORT
            }
        );
        let init = init.unwrap();
        assert_eq!(init.scratch_mb, DEFAULT_SCRATCH_MB);
        assert_eq!(init.sample_dev, Some(PathBuf::from(DEFAULT_SAMPLE_DEV)));
        let Launch::Jail(j) = c.launch else {
            panic!("expected jail")
        };
        assert_eq!(j.ro, vec![PathBuf::from(DEFAULT_SAMPLE_DEV)]);
    }

    #[test]
    fn init_options() {
        let (_, t, init) = run(p(&[
            "--zone",
            "2a",
            "--init",
            "--jail-bin",
            "/j",
            "--vsock-port",
            "6000",
            "--scratch-mb",
            "64",
            "--no-sample-dev",
        ])
        .unwrap());
        assert_eq!(
            t,
            TransportSpec::Vsock {
                cid: VMADDR_CID_HOST,
                port: 6000
            }
        );
        assert_eq!(
            init,
            Some(InitOpts {
                scratch_mb: 64,
                sample_dev: None
            })
        );
    }

    #[test]
    fn fails_closed() {
        let base = ["--zone", "2a", "--unix-sock", "/s"];
        let with = |extra: &[&str]| {
            let mut v: Vec<&str> = base.to_vec();
            v.extend_from_slice(extra);
            p(&v)
        };
        // No launch mode: the jail is never implicitly off.
        assert!(with(&[]).is_err());
        assert!(with(&["--jail-bin", "/j", "--no-jail-for-test"]).is_err());
        assert!(with(&["--no-jail-for-test", "--init"]).is_err());
        assert!(with(&["--no-jail-for-test", "--jail-ro", "/x"]).is_err());
        assert!(with(&["--no-jail-for-test", "--mem-mb", "10"]).is_err());
        assert!(with(&["--no-jail-for-test"]).is_ok());
        // Zone mismatch for worker flags.
        assert!(with(&["--no-jail-for-test", "--w-verify", "/v"]).is_err());
        assert!(
            p(&[
                "--zone",
                "2b",
                "--unix-sock",
                "/s",
                "--no-jail-for-test",
                "--w-native",
                "/n"
            ])
            .is_err()
        );
        // Transports are exclusive and required outside init.
        assert!(with(&["--no-jail-for-test", "--socket-fd", "3"]).is_err());
        assert!(p(&["--zone", "2a", "--no-jail-for-test"]).is_err());
        // Init-only options.
        assert!(with(&["--no-jail-for-test", "--scratch-mb", "5"]).is_err());
        // Bad values.
        assert!(with(&["--no-jail-for-test", "--timeout-s", "0"]).is_err());
        assert!(with(&["--no-jail-for-test", "--timeout-s", "x"]).is_err());
        assert!(p(&["--zone", "2c"]).is_err());
        assert!(p(&["--unix-sock", "/s", "--no-jail-for-test"]).is_err());
        assert!(p(&["--zone", "2a", "--socket-fd", "-1", "--no-jail-for-test"]).is_err());
        assert!(with(&["--no-jail-for-test", "--bogus"]).is_err());
        assert!(with(&["--no-jail-for-test", "--zone", "2a"]).is_err());
    }

    #[test]
    fn worker_args_and_jail_rw() {
        let (c, _, _) = run(p(&[
            "--zone",
            "2a",
            "--unix-sock",
            "/s",
            "--jail-bin",
            "/bin/lyse-jail",
            "--w-kuna",
            "/bin/w-kuna",
            "--w-kuna-arg",
            "--sample",
            "--w-kuna-arg",
            "/dev/vdb",
            "--w-ghidra",
            "/bin/w-ghidra",
            "--w-ghidra-arg",
            "--headless",
            "--jail-rw",
            "/dev/null",
            "--jail-rw",
            "/dev/null",
        ])
        .unwrap());
        let kuna = c.worker(WorkerKind::Kuna).unwrap();
        assert_eq!(kuna.args, ["--sample", "/dev/vdb"]);
        assert_eq!(c.worker(WorkerKind::Ghidra).unwrap().args, ["--headless"]);
        let Launch::Jail(j) = c.launch else {
            panic!("expected jail")
        };
        assert_eq!(j.rw, vec![PathBuf::from("/dev/null")]);

        // An argument for a worker the image does not carry is a usage error.
        let base = ["--zone", "2a", "--unix-sock", "/s", "--jail-bin", "/j"];
        let with = |extra: &[&str]| {
            let mut v: Vec<&str> = base.to_vec();
            v.extend_from_slice(extra);
            p(&v)
        };
        assert!(with(&["--w-native-arg", "--lockdown"]).is_err());
        assert!(with(&["--w-kuna-arg"]).is_err());
        assert!(
            p(&[
                "--zone",
                "2a",
                "--unix-sock",
                "/s",
                "--no-jail-for-test",
                "--jail-rw",
                "/dev/null"
            ])
            .is_err()
        );
    }

    #[test]
    fn mobile_container_workers() {
        let (c, _, _) = run(p(&[
            "--zone",
            "2a",
            "--unix-sock",
            "/s",
            "--jail-bin",
            "/bin/lyse-jail",
            "--w-dex",
            "/bin/w-dex",
            "--w-dex-arg",
            "--wire",
            "--w-dex-arg",
            "--sample",
            "--w-dex-arg",
            "/dev/vdb",
            "--w-apple",
            "/bin/w-apple",
            "--w-apple-arg",
            "--wire",
            "--w-apple-arg",
            "--sample",
            "--w-apple-arg",
            "/dev/vdb",
        ])
        .unwrap());
        let dex = c.worker(WorkerKind::Dex).unwrap();
        assert_eq!(dex.program, PathBuf::from("/bin/w-dex"));
        assert_eq!(dex.args, ["--wire", "--sample", "/dev/vdb"]);
        let apple = c.worker(WorkerKind::Apple).unwrap();
        assert_eq!(apple.program, PathBuf::from("/bin/w-apple"));
        assert_eq!(apple.args, ["--wire", "--sample", "/dev/vdb"]);
        assert!(c.worker(WorkerKind::Native).is_none());

        let base = ["--unix-sock", "/s", "--no-jail-for-test"];
        let with = |zone: &str, extra: &[&str]| {
            let mut v: Vec<&str> = vec!["--zone", zone];
            v.extend_from_slice(&base);
            v.extend_from_slice(extra);
            p(&v)
        };
        // Each flag alone is accepted in Zone 2A.
        assert!(with("2a", &["--w-dex", "/d"]).is_ok());
        assert!(with("2a", &["--w-apple", "/a"]).is_ok());
        // Zone 2B never runs a container worker.
        for flag in ["--w-dex", "--w-apple"] {
            let e = with("2b", &[flag, "/x"]).unwrap_err();
            assert_eq!(e.0, format!("{flag}: not served in zone 2b"));
        }
        let e = with("2b", &["--w-verify", "/v", "--w-dex", "/d"]).unwrap_err();
        assert_eq!(e.0, "--w-dex: not served in zone 2b");
        // An argument for a worker the image does not carry.
        let e = with("2a", &["--w-dex-arg", "--wire"]).unwrap_err();
        assert_eq!(e.0, "--w-dex-arg needs --w-dex");
        let e = with("2a", &["--w-apple-arg", "--wire"]).unwrap_err();
        assert_eq!(e.0, "--w-apple-arg needs --w-apple");
        // Each argument goes to its own worker only.
        let e = with("2a", &["--w-dex", "/d", "--w-apple-arg", "--wire"]).unwrap_err();
        assert_eq!(e.0, "--w-apple-arg needs --w-apple");
        let e = with("2a", &["--w-apple", "/a", "--w-dex-arg", "--wire"]).unwrap_err();
        assert_eq!(e.0, "--w-dex-arg needs --w-dex");
        // Values are required, and each program is given once.
        assert!(with("2a", &["--w-dex"]).is_err());
        assert!(with("2a", &["--w-apple", ""]).is_err());
        assert!(with("2a", &["--w-dex-arg"]).is_err());
        assert!(with("2a", &["--w-dex", "/d", "--w-dex", "/d"]).is_err());
        assert!(with("2a", &["--w-apple", "/a", "--w-apple", "/a"]).is_err());
    }

    #[test]
    fn w_sleigh_worker_is_zone_2a_only() {
        let (c, _, _) = run(p(&[
            "--zone",
            "2a",
            "--unix-sock",
            "/s",
            "--jail-bin",
            "/bin/lyse-jail",
            "--w-sleigh",
            "/bin/w-sleigh",
            "--w-sleigh-arg",
            "--sleigh-dir",
            "--w-sleigh-arg",
            "/usr/share/sleigh",
            "--w-sleigh-arg",
            "--sample",
            "--w-sleigh-arg",
            "/dev/vdb",
        ])
        .unwrap());
        let sleigh = c.worker(WorkerKind::Sleigh).unwrap();
        assert_eq!(sleigh.program, PathBuf::from("/bin/w-sleigh"));
        assert_eq!(
            sleigh.args,
            ["--sleigh-dir", "/usr/share/sleigh", "--sample", "/dev/vdb"]
        );
        assert!(c.worker(WorkerKind::Native).is_none());

        let base = ["--unix-sock", "/s", "--no-jail-for-test"];
        let with = |zone: &str, extra: &[&str]| {
            let mut v: Vec<&str> = vec!["--zone", zone];
            v.extend_from_slice(&base);
            v.extend_from_slice(extra);
            p(&v)
        };
        // Optional: a Zone 2A image may omit it.
        let (c, _, _) = run(with("2a", &[]).unwrap());
        assert!(c.worker(WorkerKind::Sleigh).is_none());
        // INV-2B-1: Zone 2B never runs w-sleigh.
        let e = with("2b", &["--w-sleigh", "/x"]).unwrap_err();
        assert_eq!(e.0, "--w-sleigh: not served in zone 2b");
        let e = with("2b", &["--w-verify", "/v", "--w-sleigh", "/x"]).unwrap_err();
        assert_eq!(e.0, "--w-sleigh: not served in zone 2b");
        let e = with("2a", &["--w-sleigh-arg", "--sample"]).unwrap_err();
        assert_eq!(e.0, "--w-sleigh-arg needs --w-sleigh");
        assert!(with("2a", &["--w-sleigh"]).is_err());
        assert!(with("2a", &["--w-sleigh", "/a", "--w-sleigh", "/a"]).is_err());
    }

    #[test]
    fn args_file_is_expanded_in_place() {
        let dir = std::env::temp_dir().join(format!("lyse-guest-args-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("init.args");
        std::fs::write(
            &f,
            "# worker\n--w-kuna\n/bin/w-kuna\n\n--w-kuna-arg\n--sample\n--w-kuna-arg\n/dev/v db\n",
        )
        .unwrap();
        let fs = f.to_str().unwrap();
        let (c, _, _) = run(p(&[
            "--zone",
            "2a",
            "--unix-sock",
            "/s",
            "--args-file",
            fs,
            "--jail-bin",
            "/j",
        ])
        .unwrap());
        let kuna = c.worker(WorkerKind::Kuna).unwrap();
        assert_eq!(kuna.program, PathBuf::from("/bin/w-kuna"));
        assert_eq!(kuna.args, ["--sample", "/dev/v db"]);

        std::fs::write(&f, "--args-file\n/x\n").unwrap();
        assert!(p(&["--zone", "2a", "--args-file", fs]).is_err());
        assert!(p(&["--zone", "2a", "--args-file", "/nonexistent/lyse"]).is_err());
        assert!(p(&["--zone", "2a", "--args-file"]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn help_and_version() {
        assert_eq!(p(&["--help"]).unwrap(), Cli::Help);
        assert_eq!(p(&["-V"]).unwrap(), Cli::Version);
    }

    #[test]
    fn routing_table() {
        use lyse_proto::id::{BinarySha256, SliceId, SliceSha256};
        let s = SliceSha256::digest(b"s");
        let reqs = [
            (
                WorkerRequest::SliceScan {
                    binary_sha256: BinarySha256::digest(b"b"),
                    file_size: 1,
                },
                WorkerKind::Native,
            ),
            (
                WorkerRequest::AnalyzeT0T1 {
                    slice_sha256: s,
                    slice_id: SliceId::Thin,
                    slice_offset: 0,
                    slice_len: 1,
                },
                WorkerKind::Native,
            ),
            (
                WorkerRequest::DecompileT2 {
                    slice_sha256: s,
                    entry_va: 1,
                },
                WorkerKind::Kuna,
            ),
            (
                WorkerRequest::DecompileT2Batch {
                    slice_sha256: s,
                    entry_vas: vec![1, 2],
                },
                WorkerKind::Kuna,
            ),
            (
                WorkerRequest::DecompileT3 {
                    slice_sha256: s,
                    entry_va: 1,
                },
                WorkerKind::Ghidra,
            ),
            (
                WorkerRequest::InspectApk {
                    binary_sha256: BinarySha256::digest(b"apk"),
                    file_size: 1,
                },
                WorkerKind::Dex,
            ),
            (
                WorkerRequest::InspectIpa {
                    binary_sha256: BinarySha256::digest(b"ipa"),
                    file_size: 1,
                },
                WorkerKind::Apple,
            ),
            (
                WorkerRequest::ExtractContainerSlice {
                    kind: ContainerKind::Apk,
                    entry_index: 0,
                    offset: 0,
                    max_len: 1,
                },
                WorkerKind::Dex,
            ),
            (
                WorkerRequest::ExtractContainerSlice {
                    kind: ContainerKind::Ipa,
                    entry_index: 0,
                    offset: 0,
                    max_len: 1,
                },
                WorkerKind::Apple,
            ),
        ];
        for (r, k) in reqs {
            assert_eq!(WorkerKind::for_request(&r), k);
        }
        let solve = WorkerRequest::SolveTransform(lyse_proto::wire::SolveTransformRequest {
            slice_sha256: s,
            entry_va: 1,
            mode: lyse_proto::wire::SolveMode::Summary,
            inputs: Vec::new(),
            goal: lyse_proto::wire::SolveGoal::Auto,
            max_steps: 1,
            timeout_ms: 1,
        });
        let eval = WorkerRequest::EvalFn(lyse_proto::wire::EvalFnRequest {
            slice_sha256: s,
            entry_va: 1,
            mode: lyse_proto::wire::EvalMode::Call,
            args: Vec::new(),
            taps: Vec::new(),
            captures: Vec::new(),
            max_insns: 1,
        });
        for (r, tag) in [(solve, 11), (eval, 12)] {
            assert_eq!(WorkerKind::for_request(&r), WorkerKind::Sleigh);
            assert_eq!(request_tag(&r), tag);
        }
        assert_eq!(WorkerKind::Sleigh.name(), "w-sleigh");
        assert_eq!(WorkerKind::Sleigh.profile(), Some(JailProfile::StrictRust));
        assert_eq!(WorkerKind::Sleigh.child_profile(), None);
        assert_eq!(WorkerKind::Sleigh.zone(), Zone::Analysis);
        assert!(WorkerKind::Sleigh.is_resident());
        assert!(WorkerKind::Sleigh.is_optional());
        // `parse` zips flags with `ALL`, so `ALL` must be in index order.
        for (i, k) in WorkerKind::ALL.into_iter().enumerate() {
            assert_eq!(k.index(), i);
        }
        for k in [WorkerKind::Dex, WorkerKind::Apple] {
            assert_eq!(k.profile(), Some(JailProfile::StrictRust));
            assert_eq!(k.child_profile(), None);
            assert_eq!(k.zone(), Zone::Analysis);
        }
        assert_eq!(WorkerKind::Dex.name(), "w-dex");
        assert_eq!(WorkerKind::Apple.name(), "w-apple");
        assert_eq!(WorkerKind::Native.profile(), Some(JailProfile::StrictRust));
        assert_eq!(WorkerKind::Kuna.profile(), None);
        assert_eq!(
            WorkerKind::Kuna.child_profile(),
            Some(JailProfile::StrictRust)
        );
        assert_eq!(WorkerKind::Native.child_profile(), None);
        assert_eq!(
            WorkerKind::Ghidra.profile(),
            Some(JailProfile::JvmDecompiler)
        );
        assert_eq!(WorkerKind::Verify.profile(), None);
    }
}
