#![forbid(unsafe_code)]

//! Zone 3 detonation backends (`docs/ARCHITECTURE.md` §5.4, §5.7, §8.2 T4, INV-3-1).
//!
//! Zone 3 executes the target in a disposable VM that is reverted after every run:
//!
//! | Target | Backend |
//! |---|---|
//! | Linux ELF | [`FirecrackerZone3`] (`v1.18.0`, snapshot load and discard) on Linux, or [`ColdLinuxZone3`] (cold `libkrun`, or Apple `container` `1.7.1` detected at runtime) |
//! | macOS Mach-O | [`LumeZone3`] (`0.20.0`, telemetry off, user-provisioned image cloned and deleted per run) |
//!
//! A backend only starts the VM and hands back a [`DetonationVm`] with the endpoint of
//! the guest's `lldb-dap`. `lysed` drives the trace with `lyse-trace-dap`. Dropping
//! the [`DetonationVm`] kills the VM and runs every revert step.
//!
//! **INV-3-1.** [`Zone3Evidence`] is the only evidence token this module mints. Its
//! tier is fixed at `Evidenced` by a compile-time assertion, and
//! [`Zone3Evidence::check_attestation_tier`] refuses `Verified` and `Human`.

use core::fmt;
use std::collections::{BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::claim::{ClaimTier, SubmittableClaimTier};
use lyse_proto::id::Sha256;
use lyse_proto::wire::{TraceBackendKind, ZONE3_EVIDENCE_ZONE, ZONE3_MAX_TIER};

use crate::backends::{
    AppleContainerDetector, LibkrunConfig, LibkrunSandbox, host_hypervisor_available,
};
use crate::sandbox::{
    DiskAttachment, FileSource, KernelFormat, Sandbox, VmSpec, VmZone, VsockEndpoint,
};

/// Pinned Firecracker release (`docs/SOTA-STACK.md`).
pub const FIRECRACKER_VERSION: &str = "v1.18.0";
/// Pinned Lume release (`docs/SOTA-STACK.md`).
pub const LUME_VERSION: &str = "0.20.0";
/// Apple `container` release lyse is tested against. Detected at runtime, never a Nix input.
pub const APPLE_CONTAINER_VERSION: &str = "1.7.1";
/// Default guest vsock port on which the guest agent bridges `lldb-dap`.
pub const DEFAULT_DAP_VSOCK_PORT: u32 = 4711;
/// Default path of the materialized target inside a Linux guest.
pub const DEFAULT_LINUX_GUEST_PROGRAM: &str = "/run/lyse/target";
/// Default path of the target inside a Lume macOS guest (Lume shared-directory mount).
pub const DEFAULT_MACOS_GUEST_PROGRAM: &str = "/Volumes/My Shared Files/lyse/target";
/// Default path of the target inside an iOS guest or device.
pub const DEFAULT_IOS_GUEST_PROGRAM: &str = "/var/mobile/lyse/target";
/// Default path of the target inside an Android emulator or device.
pub const DEFAULT_ANDROID_GUEST_PROGRAM: &str = "/data/local/tmp/lyse/target";
/// Timeout for one backend tool invocation (clone, stop, delete, probe).
pub const TOOL_TIMEOUT: Duration = Duration::from_secs(60);

pub use crate::zone3_mobile::{
    AndroidDeviceConfig, AndroidDeviceZone3, AndroidEmuEngine, AndroidEmulatorConfig,
    AndroidEmulatorZone3, IosDeviceConfig, IosDeviceZone3, VphoneConfig, VphoneZone3,
};

// ===========================================================================
// INV-3-1 evidence token
// ===========================================================================

/// Proof-of-origin for Zone 3 evidence. It can support a claim up to `Evidenced`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Zone3Evidence {
    _sealed: (),
}

impl Zone3Evidence {
    /// The zone that produced the evidence.
    pub const ZONE: u8 = 3;
    /// The highest tier Zone 3 evidence can support (INV-3-1).
    pub const MAX_TIER: ClaimTier = ClaimTier::Evidenced;

    pub const fn new() -> Self {
        Self { _sealed: () }
    }

    pub const fn evidence_zone(&self) -> u8 {
        Self::ZONE
    }

    pub const fn max_tier(&self) -> ClaimTier {
        Self::MAX_TIER
    }

    /// The tier as the wire type that has no `Verified` or `Human` variant.
    pub const fn submittable_tier(&self) -> SubmittableClaimTier {
        ZONE3_MAX_TIER
    }

    /// Clamp a requested tier to what Zone 3 evidence can support.
    pub fn cap(&self, requested: ClaimTier) -> ClaimTier {
        if requested.as_u8() > Self::MAX_TIER.as_u8() {
            Self::MAX_TIER
        } else {
            requested
        }
    }

    /// Runtime guard: Zone 3 can never back a `Verified` attestation or a `Human` claim.
    pub fn check_attestation_tier(
        &self,
        tier: ClaimTier,
    ) -> Result<SubmittableClaimTier, Zone3Error> {
        match tier {
            ClaimTier::Guess => Ok(SubmittableClaimTier::Guess),
            ClaimTier::Evidenced => Ok(SubmittableClaimTier::Evidenced),
            ClaimTier::Verified | ClaimTier::Human => Err(Zone3Error::VerifiedForbidden),
        }
    }
}

impl Default for Zone3Evidence {
    fn default() -> Self {
        Self::new()
    }
}

// Compile-time INV-3-1 guard: changing the tier or zone constants breaks the build.
const _: () = {
    assert!(Zone3Evidence::MAX_TIER.as_u8() == ClaimTier::Evidenced.as_u8());
    assert!(Zone3Evidence::MAX_TIER.as_u8() < ClaimTier::Verified.as_u8());
    assert!(ZONE3_MAX_TIER.as_u8() == ClaimTier::Evidenced.as_u8());
    assert!(Zone3Evidence::ZONE == ZONE3_EVIDENCE_ZONE);
};

// ===========================================================================
// Targets, refusals, errors
// ===========================================================================

/// Instruction set of a guest or target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GuestArch {
    X86_64,
    Aarch64,
}

impl GuestArch {
    /// Architecture of this host. Zone 3 never runs a target of another ISA.
    pub const fn host() -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        {
            Some(Self::X86_64)
        }
        #[cfg(target_arch = "aarch64")]
        {
            Some(Self::Aarch64)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            None
        }
    }
}

/// What Zone 3 can execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Zone3Target {
    LinuxElf(GuestArch),
    MacosMachO(GuestArch),
    IosApp(GuestArch),
    AndroidApk(Option<GuestArch>),
}

impl Zone3Target {
    /// Map a workspace target format. PE, unknown, and 32-bit or non-x86/Arm64 formats
    /// (`ElfX86`, `ElfArm32`, `PeX86`, `ElfRiscv64`, `ElfRiscv32`, `ElfMips`) have no
    /// Zone 3 backend: no guest image runs them.
    pub const fn from_format(f: TargetFormatIsa) -> Option<Self> {
        match f {
            TargetFormatIsa::ElfX86_64 => Some(Self::LinuxElf(GuestArch::X86_64)),
            TargetFormatIsa::ElfAarch64 => Some(Self::LinuxElf(GuestArch::Aarch64)),
            TargetFormatIsa::MachoX86_64 => Some(Self::MacosMachO(GuestArch::X86_64)),
            TargetFormatIsa::MachoArm64 | TargetFormatIsa::MachoArm64e => {
                Some(Self::MacosMachO(GuestArch::Aarch64))
            }
            TargetFormatIsa::IosIpa => Some(Self::IosApp(GuestArch::Aarch64)),
            TargetFormatIsa::AndroidApk => Some(Self::AndroidApk(None)),
            TargetFormatIsa::PeX86_64
            | TargetFormatIsa::Other
            | TargetFormatIsa::ElfX86
            | TargetFormatIsa::ElfArm32
            | TargetFormatIsa::PeX86
            | TargetFormatIsa::ElfRiscv64
            | TargetFormatIsa::ElfRiscv32
            | TargetFormatIsa::ElfMips => None,
        }
    }

    pub const fn arch(self) -> Option<GuestArch> {
        match self {
            Self::LinuxElf(a) | Self::MacosMachO(a) | Self::IosApp(a) => Some(a),
            Self::AndroidApk(a) => a,
        }
    }

    /// `true` when the target ISA equals the host ISA.
    pub fn same_isa_as_host(self) -> bool {
        matches!((GuestArch::host(), self.arch()), (Some(h), Some(a)) if h == a)
    }

    /// Default program path inside the guest.
    pub const fn default_guest_program(self) -> &'static str {
        match self {
            Self::LinuxElf(_) => DEFAULT_LINUX_GUEST_PROGRAM,
            Self::MacosMachO(_) => DEFAULT_MACOS_GUEST_PROGRAM,
            Self::IosApp(_) => DEFAULT_IOS_GUEST_PROGRAM,
            Self::AndroidApk(_) => DEFAULT_ANDROID_GUEST_PROGRAM,
        }
    }
}

/// Closed reason a Zone 3 backend refuses to run. Maps to `E_UNSUPPORTED(<code>)`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Zone3Refusal {
    NotProvisioned = 1,
    UnsupportedTarget = 2,
    CrossIsa = 3,
    UnsupportedPlatform = 4,
    HypervisorUnavailable = 5,
    ToolUnavailable = 6,
    ImageUnavailable = 7,
    TelemetryNotDisabled = 8,
    BackendMismatch = 9,
    NetworkNotIsolated = 10,
}

impl Zone3Refusal {
    pub const fn code(self) -> u64 {
        self as u64
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotProvisioned => "zone3_not_provisioned",
            Self::UnsupportedTarget => "unsupported_target",
            Self::CrossIsa => "cross_isa",
            Self::UnsupportedPlatform => "unsupported_platform",
            Self::HypervisorUnavailable => "hypervisor_unavailable",
            Self::ToolUnavailable => "tool_unavailable",
            Self::ImageUnavailable => "image_unavailable",
            Self::TelemetryNotDisabled => "telemetry_not_disabled",
            Self::BackendMismatch => "backend_mismatch",
            Self::NetworkNotIsolated => "network_not_isolated",
        }
    }
}

impl fmt::Display for Zone3Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Zone 3 launch error. Carries closed codes only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Zone3Error {
    Refused(Zone3Refusal),
    InvalidSpec,
    Io(io::ErrorKind),
    /// A backend tool or API answered with a failure status.
    ToolFailed(u16),
    /// INV-3-1: an attempt to use Zone 3 evidence for `Verified` or `Human`.
    VerifiedForbidden,
}

impl fmt::Display for Zone3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(r) => write!(f, "E_UNSUPPORTED({r})"),
            Self::InvalidSpec => f.write_str("E_INVALID_REQUEST(zone3_spec)"),
            Self::Io(k) => write!(f, "E_INTERNAL(zone3_io:{k:?})"),
            Self::ToolFailed(s) => write!(f, "E_WORKER_FAILED(zone3_tool:{s})"),
            Self::VerifiedForbidden => f.write_str("E_UNAUTHORIZED(inv_3_1)"),
        }
    }
}

impl std::error::Error for Zone3Error {}

impl From<Zone3Refusal> for Zone3Error {
    fn from(r: Zone3Refusal) -> Self {
        Self::Refused(r)
    }
}

impl From<io::Error> for Zone3Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e.kind())
    }
}

/// Successful [`Zone3Backend::probe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone3Proof {
    pub backend: TraceBackendKind,
    pub tool: PathBuf,
    pub evidence: Zone3Evidence,
}

/// One detonation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetonationSpec {
    /// Immutable `0444` store copy of the slice (`samples/<slice_sha256>`).
    pub sample: PathBuf,
    pub sample_sha256: Sha256,
    pub target: Zone3Target,
    /// Lowercase hex run identifier, 8 to 32 digits. Names the per-run directory and clone.
    pub run_id: String,
    /// Optional SHA-256 of the expected APK manifest package name (from Zone 2A).
    /// Required and verified by [`AndroidDeviceZone3`] before calling `adb install`.
    pub expected_package_sha256: Option<Sha256>,
}

impl DetonationSpec {
    pub fn validate(&self) -> Result<(), Zone3Error> {
        let id_ok = (8..=32).contains(&self.run_id.len())
            && self
                .run_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !id_ok || !self.sample.is_absolute() {
            return Err(Zone3Error::InvalidSpec);
        }
        Ok(())
    }
}

// ===========================================================================
// DAP endpoint and connection
// ===========================================================================

/// Where the guest's `lldb-dap` is reachable from the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DapEndpoint {
    /// Host Unix socket (libkrun vsock mapping, or a test adapter).
    Unix(PathBuf),
    /// TCP address on a host-only network (Lume, Apple `container`).
    Tcp(SocketAddr),
    /// Firecracker hybrid vsock: connect to `uds`, then `CONNECT <port>\n`.
    FirecrackerVsock { uds: PathBuf, port: u32 },
}

/// Connected byte stream to `lldb-dap`.
#[derive(Debug)]
pub enum DapConn {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl DapConn {
    pub fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Unix(s) => s.set_read_timeout(d),
            Self::Tcp(s) => s.set_read_timeout(d),
        }
    }

    pub fn set_write_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Unix(s) => s.set_write_timeout(d),
            Self::Tcp(s) => s.set_write_timeout(d),
        }
    }
}

impl Read for DapConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.read(buf),
            Self::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for DapConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.write(buf),
            Self::Tcp(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Unix(s) => s.flush(),
            Self::Tcp(s) => s.flush(),
        }
    }
}

impl DapEndpoint {
    /// Connect, retrying until `timeout` while the guest agent starts listening.
    pub fn connect(&self, timeout: Duration) -> io::Result<DapConn> {
        let deadline = Instant::now() + timeout;
        loop {
            let attempt = self.connect_once(deadline);
            match attempt {
                Ok(c) => {
                    // Best effort: macOS reports EINVAL here once the peer has already closed.
                    let _ = c.set_write_timeout(Some(Duration::from_secs(10)));
                    return Ok(c);
                }
                Err(e) if Instant::now() >= deadline => return Err(e),
                Err(_) => thread::sleep(Duration::from_millis(50)),
            }
        }
    }

    fn connect_once(&self, deadline: Instant) -> io::Result<DapConn> {
        match self {
            Self::Unix(p) => UnixStream::connect(p).map(DapConn::Unix),
            Self::Tcp(a) => {
                let left = deadline
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(10));
                TcpStream::connect_timeout(a, left).map(DapConn::Tcp)
            }
            Self::FirecrackerVsock { uds, port } => {
                let mut s = UnixStream::connect(uds)?;
                s.set_read_timeout(Some(Duration::from_secs(2)))?;
                s.write_all(format!("CONNECT {port}\n").as_bytes())?;
                // Firecracker answers `OK <host_port>\n`. Read byte by byte, at most 32 bytes.
                let mut line = Vec::with_capacity(32);
                let mut b = [0u8; 1];
                while line.len() < 32 {
                    if s.read(&mut b)? == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    if b[0] == b'\n' {
                        break;
                    }
                    line.push(b[0]);
                }
                if !line.starts_with(b"OK ") {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                let _ = s.set_read_timeout(None);
                Ok(DapConn::Unix(s))
            }
        }
    }
}

// ===========================================================================
// Disposable VM handle with revert-on-drop
// ===========================================================================

/// One revert action, run in order when the VM is reverted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevertStep {
    /// Run a backend tool (`lume stop`, `lume delete`, `container delete`).
    Command {
        program: PathBuf,
        args: Vec<OsString>,
        envs: Vec<(OsString, OsString)>,
    },
    /// Remove a per-run directory tree.
    RemoveDir(PathBuf),
}

type PostAttachHook = Box<dyn FnOnce() -> Result<(), Zone3Error> + Send>;

/// A running, disposable detonation VM. Dropping it reverts the VM.
pub struct DetonationVm {
    backend: TraceBackendKind,
    endpoint: DapEndpoint,
    guest_program: String,
    attach_pid: Option<u32>,
    post_attach_hook: Option<PostAttachHook>,
    child: Option<Child>,
    revert_steps: Vec<RevertStep>,
    reverted: bool,
}

impl fmt::Debug for DetonationVm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DetonationVm")
            .field("backend", &self.backend)
            .field("endpoint", &self.endpoint)
            .field("attach_pid", &self.attach_pid)
            .field("has_post_attach_hook", &self.post_attach_hook.is_some())
            .field("pid", &self.child.as_ref().map(Child::id))
            .field("revert_steps", &self.revert_steps.len())
            .field("reverted", &self.reverted)
            .finish()
    }
}

impl DetonationVm {
    pub fn new(
        backend: TraceBackendKind,
        endpoint: DapEndpoint,
        guest_program: impl Into<String>,
    ) -> Self {
        Self {
            backend,
            endpoint,
            guest_program: guest_program.into(),
            attach_pid: None,
            post_attach_hook: None,
            child: None,
            revert_steps: Vec::new(),
            reverted: false,
        }
    }

    /// Attach to a live guest process PID over DAP instead of launching a binary.
    pub fn with_attach_pid(mut self, pid: u32) -> Self {
        self.attach_pid = Some(pid);
        self
    }

    /// Update the live guest PID to attach to over DAP.
    pub fn set_attach_pid(&mut self, pid: Option<u32>) {
        self.attach_pid = pid;
    }

    /// Register a one-shot hook to release a debug-waiting target after DAP attach
    /// (for example JDWP `VirtualMachine.Resume` + `Dispose` for Android `am start -D`).
    pub fn with_post_attach_hook<F>(mut self, f: F) -> Self
    where
        F: FnOnce() -> Result<(), Zone3Error> + Send + 'static,
    {
        self.post_attach_hook = Some(Box::new(f));
        self
    }

    /// Set or replace the one-shot post-attach hook.
    pub fn set_post_attach_hook<F>(&mut self, f: F)
    where
        F: FnOnce() -> Result<(), Zone3Error> + Send + 'static,
    {
        self.post_attach_hook = Some(Box::new(f));
    }

    /// Take and invoke the post-attach hook if registered; returns `Ok(())` when absent.
    pub fn release_debug_wait(&mut self) -> Result<(), Zone3Error> {
        if let Some(hook) = self.post_attach_hook.take() {
            hook()
        } else {
            Ok(())
        }
    }

    /// Update the guest program path once resolved during backend launch.
    pub fn set_guest_program(&mut self, guest_program: impl Into<String>) {
        self.guest_program = guest_program.into();
    }

    /// Attach the VM process. It is killed and reaped first on revert.
    pub fn with_child(mut self, child: Child) -> Self {
        self.child = Some(child);
        self
    }

    /// Returns `true` when an attached VM child process has already exited.
    pub(crate) fn child_exited(&mut self) -> bool {
        self.child
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(Some(_))))
    }

    pub fn push_revert(&mut self, step: RevertStep) {
        self.revert_steps.push(step);
    }

    /// Insert steps that must run before every step registered so far.
    pub fn prepend_revert(&mut self, steps: Vec<RevertStep>) {
        let rest = std::mem::replace(&mut self.revert_steps, steps);
        self.revert_steps.extend(rest);
    }

    pub fn with_revert(mut self, step: RevertStep) -> Self {
        self.push_revert(step);
        self
    }

    pub fn backend(&self) -> TraceBackendKind {
        self.backend
    }

    pub fn endpoint(&self) -> &DapEndpoint {
        &self.endpoint
    }

    pub fn guest_program(&self) -> &str {
        &self.guest_program
    }

    pub fn attach_pid(&self) -> Option<u32> {
        self.attach_pid
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    pub fn is_reverted(&self) -> bool {
        self.reverted
    }

    /// Kill the VM process, run every revert step, and remove per-run state.
    /// Idempotent. Every step runs even when an earlier one fails; the first error is returned.
    pub fn revert(&mut self) -> io::Result<()> {
        if self.reverted {
            return Ok(());
        }
        self.reverted = true;
        self.post_attach_hook = None;
        let mut first_err: Option<io::Error> = None;
        if let Some(mut child) = self.child.take() {
            if let Ok(None) = child.try_wait() {
                let _ = child.kill();
            }
            if let Err(e) = child.wait() {
                first_err.get_or_insert(e);
            }
        }
        for step in std::mem::take(&mut self.revert_steps) {
            let r = match step {
                RevertStep::Command {
                    program,
                    args,
                    envs,
                } => {
                    let mut cmd = Command::new(&program);
                    cmd.args(&args).envs(envs);
                    run_tool(cmd, TOOL_TIMEOUT).and_then(|ok| {
                        if ok {
                            Ok(())
                        } else {
                            Err(io::Error::other("revert command failed"))
                        }
                    })
                }
                RevertStep::RemoveDir(dir) => match fs::remove_dir_all(&dir) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                    other => other,
                },
            };
            if let Err(e) = r {
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
    }
}

impl Drop for DetonationVm {
    fn drop(&mut self) {
        let _ = self.revert();
    }
}

// ===========================================================================
// Backend trait and selection
// ===========================================================================

/// A Zone 3 detonation backend (§5.4).
pub trait Zone3Backend: Send + Sync + fmt::Debug {
    fn kind(&self) -> TraceBackendKind;
    fn supports(&self, target: Zone3Target) -> bool;
    /// Maximum concurrent runs supported by this backend. Backends sharing a
    /// fixed TCP `dap_addr` return `1` so concurrent traces never attach to
    /// another run's `lldb-dap`.
    fn max_concurrency(&self) -> usize {
        usize::MAX
    }
    /// Check that the host can run this backend right now. Never starts a VM.
    fn probe(&self) -> Result<Zone3Proof, Zone3Refusal>;
    /// Start one disposable VM for `spec`.
    fn launch(&self, spec: &DetonationSpec) -> Result<DetonationVm, Zone3Error>;
    /// Re-verify network isolation after the guest VM has booted and its network
    /// interface exists, before the daemon launches the untrusted sample over DAP.
    /// Backends without a host network interface (Firecracker, cold `libkrun`)
    /// return `Ok(())`.
    fn verify_post_launch_isolation(&self) -> Result<(), Zone3Refusal> {
        Ok(())
    }
}

/// Preference order for `TraceBackendKind::Auto`.
///
/// Physical devices (`IosDevice`, `AndroidDevice`) are never selected automatically;
/// they run only when explicitly requested via `--backend ios-device` or `--backend android-device`.
pub const fn auto_preference(target: Zone3Target) -> &'static [TraceBackendKind] {
    match target {
        Zone3Target::LinuxElf(_) => &[TraceBackendKind::Firecracker, TraceBackendKind::ColdLinux],
        Zone3Target::MacosMachO(_) => &[TraceBackendKind::Lume],
        Zone3Target::IosApp(_) => &[TraceBackendKind::Vphone],
        Zone3Target::AndroidApk(_) => &[TraceBackendKind::AndroidEmulator],
    }
}

/// Pick the backend for `target`. An explicit request is honored only when that backend
/// supports the target and proves itself. `Auto` walks [`auto_preference`].
pub fn select_backend(
    backends: &[Arc<dyn Zone3Backend>],
    target: Zone3Target,
    requested: TraceBackendKind,
) -> Result<Arc<dyn Zone3Backend>, Zone3Refusal> {
    let target_requires_host_isa = matches!(
        target,
        Zone3Target::LinuxElf(_) | Zone3Target::MacosMachO(_)
    ) && !matches!(
        requested,
        TraceBackendKind::IosDevice | TraceBackendKind::AndroidDevice
    );
    if target_requires_host_isa && !target.same_isa_as_host() {
        return Err(Zone3Refusal::CrossIsa);
    }
    let order: Vec<TraceBackendKind> = if requested.is_concrete() {
        vec![requested]
    } else {
        auto_preference(target).to_vec()
    };
    let mut refusal = None;
    for kind in order {
        for b in backends.iter().filter(|b| b.kind() == kind) {
            if !b.supports(target) {
                refusal.get_or_insert(Zone3Refusal::BackendMismatch);
                continue;
            }
            match b.probe() {
                Ok(_) => return Ok(Arc::clone(b)),
                Err(r) => {
                    refusal.get_or_insert(r);
                }
            }
        }
    }
    if requested.is_concrete() && refusal.is_none() {
        return Err(Zone3Refusal::NotProvisioned);
    }
    Err(refusal.unwrap_or(Zone3Refusal::NotProvisioned))
}

// ===========================================================================
// Shared helpers
// ===========================================================================

/// Find `name` as an explicit file, else on `PATH`.
pub fn find_tool(explicit: Option<&Path>, name: &str) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return p.is_file().then(|| p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    std::env::split_paths(&path_var)
        .map(|d| d.join(name))
        .find(|c| c.is_file())
}

/// Spawn a command, retrying briefly on `ExecutableFileBusy` (`ETXTBSY` on Linux).
pub(crate) fn spawn_retry(cmd: &mut Command) -> io::Result<Child> {
    for attempt in 0..5 {
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && attempt < 4 => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(e),
        }
    }
    cmd.spawn()
}

/// Run a tool with stdio closed (INV-RED-5) and a hard timeout. Returns its success.
pub fn run_tool(mut cmd: Command, timeout: Duration) -> io::Result<bool> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = spawn_retry(&mut cmd)?;
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.success());
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Run a host probe tool with a wall-clock timeout and bounded stdout capture (64 KiB).
pub(crate) fn run_tool_stdout(mut cmd: Command, timeout: Duration) -> io::Result<Option<String>> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = spawn_retry(&mut cmd)?;
    let stdout = child.stdout.take();
    let reader = thread::spawn(move || -> Vec<u8> {
        let Some(r) = stdout else {
            return Vec::new();
        };
        let mut buf = Vec::new();
        let mut limited = r.take(64 * 1024);
        let _ = limited.read_to_end(&mut buf);
        let mut rest = limited.into_inner();
        let _ = io::copy(&mut rest, &mut io::sink());
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(20));
    };
    let bytes = reader.join().unwrap_or_default();
    if status.success() {
        Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
    } else {
        Ok(None)
    }
}

/// Run `/sbin/pfctl` with bounded stdout capture. Tries `/sbin/pfctl` directly first,
/// then falls back to non-interactive `/usr/bin/sudo -n /sbin/pfctl` so a non-root
/// `lyse-daemon` user can read `/dev/pf` when granted narrow passwordless `sudoers`
/// rules for these read-only queries:
/// - `/sbin/pfctl -s info`
/// - `/sbin/pfctl -sr`
/// - `/sbin/pfctl -s Interfaces -v`
/// - `/sbin/pfctl -s nat`
/// - `/sbin/pfctl -s Anchors`
/// - `/sbin/pfctl -a <path> -s Anchors` (recursive anchor walk)
/// - `/sbin/pfctl -a <path> -s nat` (recursive NAT/RDR/BINAT pass-bypass check)
/// - `/sbin/pfctl -a <anchor> -sr`
///
/// In `sudoers`, constrain `<path>` to a single anchor path token (for example with
/// `sudo` 1.9+ regex `/sbin/pfctl ^-a [A-Za-z0-9._/-]+ -s (Anchors|nat)$`) rather than
/// an unrestricted `*` glob. Uses absolute paths only so a writable `PATH` entry cannot
/// spoof output; never prompts and fails closed if denied.
fn run_pfctl(args: &[&str]) -> Option<String> {
    let mut direct = Command::new("/sbin/pfctl");
    direct.args(args);
    if let Ok(Some(out)) = run_tool_stdout(direct, TOOL_TIMEOUT) {
        return Some(out);
    }
    let mut sudo = Command::new("/usr/bin/sudo");
    sudo.arg("-n").arg("/sbin/pfctl").args(args);
    match run_tool_stdout(sudo, TOOL_TIMEOUT) {
        Ok(Some(out)) => Some(out),
        _ => None,
    }
}

/// Returns `true` when `pfctl -s info` reports `Status: Enabled`.
pub fn pf_is_enabled(info_stdout: &str) -> bool {
    info_stdout
        .lines()
        .any(|line| line.trim().starts_with("Status: Enabled"))
}

/// Returns `true` when the active main `pfctl -sr` ruleset attaches `anchor`
/// directly (`anchor "<anchor>"` with empty remainder or `all`) BEFORE any
/// other `anchor` or `pass ... quick` rule that could bypass it.
///
/// Wildcard attachments (`anchor "<parent>/*"`) are rejected so no sibling
/// anchor can sort ahead of the lyse anchor.
pub fn pf_ruleset_evaluates_anchor(main_rules_stdout: &str, anchor: &str) -> bool {
    let direct = format!("anchor \"{anchor}\"");
    for raw in main_rules_stdout.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix(direct.as_str()) {
            let tail = rest.trim();
            return tail.is_empty() || tail == "all";
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        match tokens.first().copied() {
            // An earlier anchor (e.g. `com.apple/*` or Internet Sharing) or
            // `pass ... quick` runs before the lyse block and can bypass it.
            Some("anchor") | Some("anchor-all") => return false,
            Some("pass") if tokens.contains(&"quick") => return false,
            _ => {}
        }
    }
    false
}

/// Parse the output interface name (`interface: <iface>`) from `/sbin/route -n get <ip>`,
/// strictly requiring a live **on-link** route.
///
/// Rejects default routes (`destination: default`, `0.0.0.0`, `::`), any route with an IP
/// `gateway:` line, any route carrying the `GATEWAY`, `REJECT`, or `BLACKHOLE` flag (or
/// missing `UP`), missing `destination:`/`flags:` fields, and `lo0` or invalid names.
pub fn parse_route_interface(route_stdout: &str) -> Option<String> {
    let mut destination: Option<&str> = None;
    let mut gateway: Option<&str> = None;
    let mut iface: Option<&str> = None;
    let mut flags: Option<&str> = None;

    for raw in route_stdout.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("destination:") {
            destination = Some(rest.trim());
        } else if let Some(rest) = line.strip_prefix("gateway:") {
            gateway = Some(rest.trim());
        } else if let Some(rest) = line.strip_prefix("interface:") {
            iface = Some(rest.trim());
        } else if let Some(rest) = line.strip_prefix("flags:") {
            flags = Some(rest.trim());
        }
    }

    let dest = destination?;
    if dest.is_empty() || matches!(dest, "default" | "0.0.0.0" | "::") {
        return None;
    }

    if let Some(gw) = gateway {
        // Only a pure link-layer reference (`link#<digits>`) is on-link; any IP or
        // hostname gateway means traffic leaves through a router rather than the bridge.
        let link_id = gw.strip_prefix("link#")?;
        if link_id.is_empty() || !link_id.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }

    let flag_list = flags?.strip_prefix('<')?.strip_suffix('>')?;
    let mut has_up = false;
    for flag in flag_list.split(',').map(str::trim) {
        if flag == "UP" {
            has_up = true;
        }
        if matches!(flag, "GATEWAY" | "REJECT" | "BLACKHOLE") {
            return None;
        }
    }
    if !has_up {
        return None;
    }

    let iface = iface?;
    is_valid_guest_iface(iface).then(|| iface.to_string())
}

fn is_valid_guest_iface(iface: &str) -> bool {
    !iface.is_empty()
        && iface != "lo0"
        && iface != "!"
        && iface.len() <= 32
        && iface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Returns `true` when `pfctl -s Interfaces -v` does NOT mark `iface` with `(skip)`.
pub fn pf_interface_not_skipped(ifaces_stdout: &str, iface: &str) -> bool {
    for raw in ifaces_stdout.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix(iface)
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
            && rest.contains("(skip)")
        {
            return false;
        }
    }
    true
}

/// Returns `true` when `pfctl -s nat` contains no `rdr pass`, `nat pass`, or `binat pass`
/// rules that bypass filter rules entirely.
pub fn pf_nat_has_no_pass_bypass(nat_stdout: &str) -> bool {
    for raw in nat_stdout.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if matches!(tokens.first().copied(), Some("nat" | "rdr" | "binat"))
            && tokens.get(1).copied() == Some("pass")
        {
            return false;
        }
    }
    true
}

/// Parse child anchor paths printed by `pfctl -s Anchors` or `pfctl -a <parent> -s Anchors`.
/// Fails closed (`None`) if any non-empty line is not a valid anchor path.
pub fn parse_pf_anchors(parent: Option<&str>, anchors_stdout: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for raw in anchors_stdout.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let name = LumeConfig::valid_pf_anchor(Some(line))?;
        let full = match parent {
            None => name.to_string(),
            Some(p) => {
                if name == p || name.starts_with(&format!("{p}/")) {
                    name.to_string()
                } else {
                    format!("{p}/{name}")
                }
            }
        };
        LumeConfig::valid_pf_anchor(Some(&full))?;
        out.push(full);
    }
    Some(out)
}

/// Recursively walk the root NAT ruleset and every loaded `pf` anchor (`-s Anchors`,
/// `-a <path> -s Anchors`, `-a <path> -s nat`), returning `true` only when every query
/// succeeds and contains zero `nat pass`, `rdr pass`, or `binat pass` rules.
///
/// Bounded by depth 8 and 256 anchors; fails closed on any error or bound exceeded.
pub fn verify_pf_nat_tree<FNat, FAnchors>(mut fetch_nat: FNat, mut fetch_anchors: FAnchors) -> bool
where
    FNat: FnMut(Option<&str>) -> Option<String>,
    FAnchors: FnMut(Option<&str>) -> Option<String>,
{
    const MAX_ANCHOR_DEPTH: usize = 8;
    const MAX_ANCHORS: usize = 256;

    let Some(root_nat) = fetch_nat(None) else {
        return false;
    };
    if !pf_nat_has_no_pass_bypass(&root_nat) {
        return false;
    }
    let Some(root_anchors_out) = fetch_anchors(None) else {
        return false;
    };
    let Some(root_anchors) = parse_pf_anchors(None, &root_anchors_out) else {
        return false;
    };

    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<(String, usize)> = root_anchors.into_iter().map(|a| (a, 1)).collect();
    while let Some((anchor, depth)) = queue.pop_front() {
        if !visited.insert(anchor.clone()) {
            continue;
        }
        if visited.len() > MAX_ANCHORS || depth > MAX_ANCHOR_DEPTH {
            return false;
        }
        let Some(nat) = fetch_nat(Some(&anchor)) else {
            return false;
        };
        if !pf_nat_has_no_pass_bypass(&nat) {
            return false;
        }
        let Some(sub_out) = fetch_anchors(Some(&anchor)) else {
            return false;
        };
        let Some(sub_anchors) = parse_pf_anchors(Some(&anchor), &sub_out) else {
            return false;
        };
        for child in sub_anchors {
            if !visited.contains(&child) {
                queue.push_back((child, depth + 1));
            }
        }
    }
    true
}

fn verify_pf_nat_tree_live() -> bool {
    verify_pf_nat_tree(
        |anchor| match anchor {
            None => run_pfctl(&["-s", "nat"]),
            Some(a) => run_pfctl(&["-a", a, "-s", "nat"]),
        },
        |anchor| match anchor {
            None => run_pfctl(&["-s", "Anchors"]),
            Some(a) => run_pfctl(&["-a", a, "-s", "Anchors"]),
        },
    )
}

/// Strict allow-list parser for the canonical `pfctl -sr` egress-blocking rule:
/// `block [drop|return] in [log] quick on <iface> all [label "..."]`
/// Returns `Some(iface)` when valid.
fn canonical_egress_block_iface(line: &str) -> Option<&str> {
    // Strip optional trailing `label "<...>"` before strict token matching.
    let core = if let Some(idx) = line.find(" label \"") {
        let label_part = &line[idx + " label \"".len()..];
        if !label_part.ends_with('"') || label_part[..label_part.len() - 1].contains('"') {
            return None;
        }
        line[..idx].trim_end()
    } else {
        line
    };
    let tokens: Vec<&str> = core.split_whitespace().collect();
    let mut i = 0;
    if tokens.get(i).copied() != Some("block") {
        return None;
    }
    i += 1;
    if matches!(tokens.get(i).copied(), Some("drop" | "return")) {
        i += 1;
    }
    if tokens.get(i).copied() != Some("in") {
        return None;
    }
    i += 1;
    if tokens.get(i).copied() == Some("log") {
        i += 1;
    }
    if tokens.get(i).copied() != Some("quick") {
        return None;
    }
    i += 1;
    if tokens.get(i).copied() != Some("on") {
        return None;
    }
    i += 1;
    let iface = tokens.get(i).copied()?;
    if !is_valid_guest_iface(iface) {
        return None;
    }
    i += 1;
    (tokens.get(i).copied() == Some("all") && i + 1 == tokens.len()).then_some(iface)
}

/// Parse an anchor's `pfctl -a <anchor> -sr` output against the strict allow-list and
/// return every interface covered by a canonical `block ... in ... quick on <iface> all`
/// rule. Fails closed (`None`) if any rule violates the allow-list or if any `pass` rule
/// appears before a `block` rule.
fn pf_anchor_blocked_ifaces(rules_stdout: &str, dap_addr: SocketAddr) -> Option<Vec<String>> {
    let dap_ip = dap_addr.ip().to_string();
    let dap_port = dap_addr.port().to_string();
    let mut blocked_ifaces: Vec<String> = Vec::new();
    let mut saw_pass = false;
    for raw in rules_stdout.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        match tokens.first().copied() {
            Some("block") => {
                if saw_pass {
                    return None;
                }
                let iface = canonical_egress_block_iface(line)?;
                blocked_ifaces.push(iface.to_string());
            }
            Some("pass") => {
                if blocked_ifaces.is_empty() {
                    // Never allow `pass` before the egress block.
                    return None;
                }
                let has_out = tokens.contains(&"out");
                let has_in = tokens.contains(&"in");
                let has_quick = tokens.contains(&"quick");
                let has_proto_tcp = tokens.windows(2).any(|w| w == ["proto", "tcp"]);
                let has_dap_ip = tokens.windows(2).any(|w| w == ["to", dap_ip.as_str()]);
                let has_dap_port = tokens.windows(2).any(|w| w == ["port", dap_port.as_str()])
                    || tokens
                        .windows(3)
                        .any(|w| w == ["port", "=", dap_port.as_str()]);
                let has_keep_state = tokens.windows(2).any(|w| w == ["keep", "state"]);
                if !(has_out
                    && !has_in
                    && has_quick
                    && has_proto_tcp
                    && has_dap_ip
                    && has_dap_port
                    && has_keep_state)
                {
                    return None;
                }
                saw_pass = true;
            }
            _ => return None,
        }
    }
    (!blocked_ifaces.is_empty()).then_some(blocked_ifaces)
}

/// Returns `true` when `pfctl -a <anchor> -sr` enforces strict guest egress blocking:
///
/// Expected anchor ruleset (for example on `bridge100`; additional canonical `block`
/// lines may be listed when vmnet bridge numbering varies across concurrent VMs):
/// ```pf
/// block drop in quick on bridge100 all
/// pass out quick on bridge100 proto tcp to <dap_ip> port <dap_port> keep state
/// ```
///
/// Rules enforced (allow-list only):
/// - All `block` rules must precede any `pass` rule.
/// - Every `block` rule must match the exact canonical allow-list
///   `block [drop|return] in [log] quick on <iface> all [label "..."]` (never `!` or
///   `lo0`, no narrowing clauses like `proto`, `port`, `inet`, `user`, `group`, `tagged`,
///   `probability`, `tos`, or `fragment`), and when `expected_iface` is provided, at least
///   one canonical `block` rule must cover `expected_iface`.
/// - Any `pass` rule after the block(s) must strictly be an outbound stateful TCP rule
///   to the configured `dap_addr` (`pass out quick ... proto tcp ... to <ip> port [=] <port> ... keep state`).
/// - Any other rule in the anchor is rejected.
pub fn pf_anchor_blocks_egress(
    rules_stdout: &str,
    dap_addr: SocketAddr,
    expected_iface: Option<&str>,
) -> bool {
    let Some(ifaces) = pf_anchor_blocked_ifaces(rules_stdout, dap_addr) else {
        return false;
    };
    match expected_iface {
        Some(exp) => ifaces.iter().any(|i| i == exp),
        None => true,
    }
}

fn resolve_guest_route_interface(dap_addr: SocketAddr) -> Option<String> {
    if dap_addr.ip().is_loopback() || dap_addr.ip().is_unspecified() {
        return None;
    }
    let mut cmd = Command::new("/sbin/route");
    cmd.args(["-n", "get", &dap_addr.ip().to_string()]);
    match run_tool_stdout(cmd, TOOL_TIMEOUT) {
        Ok(Some(out)) => parse_route_interface(&out),
        _ => None,
    }
}

/// Static pre-launch `pf` verification called in `probe()` before the guest VM boots.
///
/// Checks `pf` is enabled, the direct anchor is attached FIRST in the main ruleset,
/// the anchor contains valid canonical egress-blocking rule(s), none of those interfaces
/// are marked `(skip)`, and no `nat/rdr/binat pass` rule exists in the root ruleset or
/// any loaded anchor. If an on-link route to `dap_addr` already exists, verifies the
/// anchor covers that exact interface immediately; otherwise the live on-link interface
/// is enforced in [`verify_pf_anchor_post_launch`] after the VM starts and before the
/// untrusted sample executes.
pub(crate) fn verify_pf_anchor_pre_launch(anchor: &str, dap_addr: SocketAddr) -> bool {
    if dap_addr.ip().is_loopback() || dap_addr.ip().is_unspecified() {
        return false;
    }
    let Some(info) = run_pfctl(&["-s", "info"]) else {
        return false;
    };
    if !pf_is_enabled(&info) {
        return false;
    }
    let Some(main_rules) = run_pfctl(&["-sr"]) else {
        return false;
    };
    if !pf_ruleset_evaluates_anchor(&main_rules, anchor) {
        return false;
    }
    let Some(anchor_rules) = run_pfctl(&["-a", anchor, "-sr"]) else {
        return false;
    };
    let Some(blocked_ifaces) = pf_anchor_blocked_ifaces(&anchor_rules, dap_addr) else {
        return false;
    };
    let Some(ifaces) = run_pfctl(&["-s", "Interfaces", "-v"]) else {
        return false;
    };
    if let Some(guest_iface) = resolve_guest_route_interface(dap_addr) {
        if !blocked_ifaces.iter().any(|i| i == &guest_iface)
            || !pf_interface_not_skipped(&ifaces, &guest_iface)
        {
            return false;
        }
    } else if !blocked_ifaces
        .iter()
        .all(|iface| pf_interface_not_skipped(&ifaces, iface))
    {
        return false;
    }
    verify_pf_nat_tree_live()
}

/// Live post-launch `pf` verification called after the guest VM boots (once the vmnet
/// bridge and on-link route exist) and BEFORE the daemon executes the untrusted sample
/// over DAP.
///
/// Re-verifies `pf` enabled, direct anchor still FIRST in the main ruleset (catching
/// dynamic anchors inserted by `InternetSharing` on VM start), recursive NAT anchor tree
/// clean, live on-link guest interface resolved via `/sbin/route -n get <dap_ip>`, that
/// interface not `(skip)`, and the anchor's canonical block rule covering that exact
/// interface.
pub(crate) fn verify_pf_anchor_post_launch(anchor: &str, dap_addr: SocketAddr) -> bool {
    let Some(guest_iface) = resolve_guest_route_interface(dap_addr) else {
        return false;
    };
    let Some(info) = run_pfctl(&["-s", "info"]) else {
        return false;
    };
    if !pf_is_enabled(&info) {
        return false;
    }
    let Some(ifaces) = run_pfctl(&["-s", "Interfaces", "-v"]) else {
        return false;
    };
    if !pf_interface_not_skipped(&ifaces, &guest_iface) {
        return false;
    }
    if !verify_pf_nat_tree_live() {
        return false;
    }
    let Some(main_rules) = run_pfctl(&["-sr"]) else {
        return false;
    };
    if !pf_ruleset_evaluates_anchor(&main_rules, anchor) {
        return false;
    }
    let Some(anchor_rules) = run_pfctl(&["-a", anchor, "-sr"]) else {
        return false;
    };
    pf_anchor_blocks_egress(&anchor_rules, dap_addr, Some(guest_iface.as_str()))
}

/// Returns `true` when `container network inspect <net>` JSON output declares
/// a host-only or internal network and does not report `"mode":"nat"`.
pub fn container_network_is_host_only(inspect_json: &str) -> bool {
    let compact: String = inspect_json
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact.contains("\"mode\":\"nat\"") {
        return false;
    }
    compact.contains("\"mode\":\"hostOnly\"") || compact.contains("\"internal\":true")
}

fn verify_container_network_host_only(tool: &Path, network: &str) -> bool {
    let mut cmd = Command::new(tool);
    cmd.args(["network", "inspect", network]);
    matches!(
        run_tool_stdout(cmd, TOOL_TIMEOUT),
        Ok(Some(out)) if container_network_is_host_only(&out)
    )
}

pub(crate) fn create_run_dir(run_root: &Path, run_id: &str) -> io::Result<PathBuf> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(run_root)?;
    let dir = run_root.join(run_id);
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    Ok(dir)
}

/// Copy the immutable sample into the per-run directory with `mode` and check its hash.
pub(crate) fn stage_sample(spec: &DetonationSpec, dst: &Path, mode: u32) -> Result<(), Zone3Error> {
    let bytes = fs::read(&spec.sample)?;
    if Sha256::digest(&bytes) != spec.sample_sha256 {
        return Err(Zone3Error::InvalidSpec);
    }
    fs::write(dst, &bytes)?;
    fs::set_permissions(dst, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Paths embedded in JSON or tool arguments must be absolute, printable, and quote-free.
pub(crate) fn validate_config_path(p: &Path) -> bool {
    p.is_absolute()
        && p.to_str().is_some_and(|s| {
            s.len() <= 1024
                && !s
                    .bytes()
                    .any(|b| b.is_ascii_control() || b == b'"' || b == b'\\')
        })
}

// ===========================================================================
// Firecracker (Linux, ELF)
// ===========================================================================

/// Provisioned Firecracker snapshot. The snapshot must have been taken with no network
/// interface, the root drive at the relative path `rootfs.ext4`, the sample drive at
/// `sample`, and the vsock device at the relative path `v.sock`. Firecracker runs with
/// the per-run directory as its working directory, so every run gets its own copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirecrackerConfig {
    pub binary: Option<PathBuf>,
    pub snapshot_state: PathBuf,
    pub snapshot_mem: PathBuf,
    pub rootfs: PathBuf,
    pub run_root: PathBuf,
    pub vsock_port: u32,
    pub guest_program: String,
    pub kvm_path: PathBuf,
    pub api_timeout: Duration,
}

impl FirecrackerConfig {
    pub fn new(
        snapshot_state: PathBuf,
        snapshot_mem: PathBuf,
        rootfs: PathBuf,
        run_root: PathBuf,
    ) -> Self {
        Self {
            binary: None,
            snapshot_state,
            snapshot_mem,
            rootfs,
            run_root,
            vsock_port: DEFAULT_DAP_VSOCK_PORT,
            guest_program: DEFAULT_LINUX_GUEST_PROGRAM.to_string(),
            kvm_path: PathBuf::from("/dev/kvm"),
            api_timeout: Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FirecrackerZone3 {
    cfg: FirecrackerConfig,
}

impl FirecrackerZone3 {
    pub fn new(cfg: FirecrackerConfig) -> Self {
        Self { cfg }
    }

    pub fn config(&self) -> &FirecrackerConfig {
        &self.cfg
    }

    /// `firecracker --api-sock <dir>/fc.sock --id lyse-z3-<run> --level Error`, cwd = run dir,
    /// empty environment, stdio closed.
    pub fn spawn_command(&self, bin: &Path, run_dir: &Path, run_id: &str) -> Command {
        let mut cmd = Command::new(bin);
        cmd.arg("--api-sock")
            .arg(run_dir.join("fc.sock"))
            .arg("--id")
            .arg(format!("lyse-z3-{run_id}"))
            .arg("--level")
            .arg("Error")
            .current_dir(run_dir)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    }

    /// Body of `PUT /snapshot/load`. No `network_overrides`: the VM has no host network.
    pub fn snapshot_load_body(&self) -> String {
        format!(
            "{{\"snapshot_path\":\"{}\",\"mem_backend\":{{\"backend_type\":\"File\",\"backend_path\":\"{}\"}},\"enable_diff_snapshots\":false,\"resume_vm\":true}}",
            self.cfg.snapshot_state.display(),
            self.cfg.snapshot_mem.display()
        )
    }
}

/// Minimal HTTP/1.1 `PUT` over a Unix socket (Firecracker API). Returns the status code.
pub fn http_put_unix(sock: &Path, path: &str, body: &str, timeout: Duration) -> io::Result<u16> {
    let mut s = UnixStream::connect(sock)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    let req = format!(
        "PUT {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes())?;
    let mut resp = Vec::with_capacity(256);
    let mut buf = [0u8; 512];
    while !resp.windows(2).any(|w| w == b"\r\n") && resp.len() < 4096 {
        let n = s.read(&mut buf)?;
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&buf[..n]);
    }
    let line_end = resp
        .windows(2)
        .position(|w| w == b"\r\n")
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    let line = core::str::from_utf8(&resp[..line_end]).map_err(|_| io::ErrorKind::InvalidData)?;
    let mut parts = line.split(' ');
    match (parts.next(), parts.next()) {
        (Some(v), Some(code)) if v.starts_with("HTTP/1.") && code.len() == 3 => code
            .parse::<u16>()
            .map_err(|_| io::ErrorKind::InvalidData.into()),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

fn wait_for_socket(p: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if UnixStream::connect(p).is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    false
}

impl Zone3Backend for FirecrackerZone3 {
    fn kind(&self) -> TraceBackendKind {
        TraceBackendKind::Firecracker
    }

    fn supports(&self, target: Zone3Target) -> bool {
        matches!(target, Zone3Target::LinuxElf(_))
    }

    fn probe(&self) -> Result<Zone3Proof, Zone3Refusal> {
        if !cfg!(target_os = "linux") {
            return Err(Zone3Refusal::UnsupportedPlatform);
        }
        let kvm_ok = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.cfg.kvm_path)
            .is_ok();
        if !kvm_ok {
            return Err(Zone3Refusal::HypervisorUnavailable);
        }
        let tool = find_tool(self.cfg.binary.as_deref(), "firecracker")
            .ok_or(Zone3Refusal::ToolUnavailable)?;
        for p in [
            &self.cfg.snapshot_state,
            &self.cfg.snapshot_mem,
            &self.cfg.rootfs,
        ] {
            if !validate_config_path(p) || !p.is_file() {
                return Err(Zone3Refusal::ImageUnavailable);
            }
        }
        Ok(Zone3Proof {
            backend: TraceBackendKind::Firecracker,
            tool,
            evidence: Zone3Evidence::new(),
        })
    }

    fn launch(&self, spec: &DetonationSpec) -> Result<DetonationVm, Zone3Error> {
        spec.validate()?;
        if !self.supports(spec.target) {
            return Err(Zone3Refusal::BackendMismatch.into());
        }
        let proof = self.probe()?;
        let run_dir = create_run_dir(&self.cfg.run_root, &spec.run_id)?;
        let mut vm = DetonationVm::new(
            TraceBackendKind::Firecracker,
            DapEndpoint::FirecrackerVsock {
                uds: run_dir.join("v.sock"),
                port: self.cfg.vsock_port,
            },
            self.cfg.guest_program.clone(),
        )
        .with_revert(RevertStep::RemoveDir(run_dir.clone()));

        stage_sample(spec, &run_dir.join("sample"), 0o444)?;
        // Per-run writable copy so guest writes never persist into later runs
        // or collide across concurrent traces (§5.7: reverts after each run).
        let rootfs_copy = run_dir.join("rootfs.ext4");
        fs::copy(&self.cfg.rootfs, &rootfs_copy)?;
        fs::set_permissions(&rootfs_copy, fs::Permissions::from_mode(0o600))?;
        let child = self
            .spawn_command(&proof.tool, &run_dir, &spec.run_id)
            .spawn()?;
        vm = vm.with_child(child);

        let api = run_dir.join("fc.sock");
        if !wait_for_socket(&api, self.cfg.api_timeout) {
            return Err(Zone3Error::Io(io::ErrorKind::TimedOut));
        }
        let status = http_put_unix(
            &api,
            "/snapshot/load",
            &self.snapshot_load_body(),
            self.cfg.api_timeout,
        )?;
        if !(200..300).contains(&status) {
            return Err(Zone3Error::ToolFailed(status));
        }
        Ok(vm)
    }
}

// ===========================================================================
// Lume (macOS, Mach-O)
// ===========================================================================

/// Lume backend configuration. The macOS image is provisioned by the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LumeConfig {
    pub binary: Option<PathBuf>,
    /// Name of the user-provisioned base VM. Never run directly; cloned per run.
    pub base_image: String,
    /// Address where the guest agent exposes `lldb-dap` on the host-only network.
    pub dap_addr: SocketAddr,
    /// Required macOS `pf` anchor name (for example `"com.lyse/zone3-lume"`) whose
    /// rules block outbound traffic from Lume's vmnet bridge. Upstream `lume run` only
    /// offers `nat` or `bridged` (never `none` or host-only), so `probe()` checks the
    /// static `pf` configuration before launch, and `verify_post_launch_isolation()`
    /// re-verifies the live on-link vmnet bridge after the VM boots and before the
    /// untrusted sample runs over DAP. Both checks require `pf` enabled (`-s info`),
    /// the direct anchor FIRST in the main ruleset (`-sr`), canonical block rule(s) in
    /// `-a <anchor> -sr`, the guest interface not `(skip)` (`-s Interfaces -v`), and
    /// zero `nat/rdr/binat pass` rules in the root ruleset or any loaded anchor
    /// (`-s nat`, `-s Anchors`, `-a <path> -s Anchors`, `-a <path> -s nat`). Non-root
    /// `lyse-daemon` deployments need narrow passwordless `sudoers` rules for those
    /// read-only `/sbin/pfctl` queries; otherwise Lume fails closed
    /// (`NetworkNotIsolated`). `bridged` is never used.
    pub pf_anchor: Option<String>,
    pub run_root: PathBuf,
    pub guest_program: String,
    /// Environment forced on every `lume` invocation to disable telemetry.
    pub telemetry_env: Vec<(String, String)>,
    /// Arguments appended to every `lume` invocation to disable telemetry.
    pub telemetry_args: Vec<String>,
}

impl LumeConfig {
    pub fn new(base_image: impl Into<String>, dap_addr: SocketAddr, run_root: PathBuf) -> Self {
        Self {
            binary: None,
            base_image: base_image.into(),
            dap_addr,
            pf_anchor: None,
            run_root,
            guest_program: DEFAULT_MACOS_GUEST_PROGRAM.to_string(),
            telemetry_env: vec![("LUME_TELEMETRY".into(), "0".into())],
            telemetry_args: vec!["--no-telemetry".into()],
        }
    }

    pub fn with_pf_anchor(mut self, anchor: impl Into<String>) -> Self {
        self.pf_anchor = Some(anchor.into());
        self
    }

    fn valid_name(s: &str) -> bool {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    }

    /// Validate a macOS `pf` anchor name (no leading `-`, no `..`, safe charset).
    pub fn valid_pf_anchor(anchor: Option<&str>) -> Option<&str> {
        let a = anchor?;
        if a.is_empty() || a.len() > 128 || a.starts_with('-') || a.contains("..") {
            return None;
        }
        if !a
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
        {
            return None;
        }
        Some(a)
    }

    /// Reject missing, NAT, or bridged network names for Apple `container` networks.
    pub fn valid_container_network_name(net: Option<&str>) -> Option<&str> {
        let n = net?;
        if !Self::valid_name(n) {
            return None;
        }
        let lower = n.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "default" | "nat" | "bridge" | "bridged" | "host"
        ) || lower.starts_with("bridged")
        {
            return None;
        }
        Some(n)
    }

    /// `true` when telemetry is explicitly off by both environment and flag.
    pub fn telemetry_off(&self) -> bool {
        self.telemetry_env
            .iter()
            .any(|(k, v)| k == "LUME_TELEMETRY" && v == "0")
            && self.telemetry_args.iter().any(|a| a == "--no-telemetry")
    }
}

#[derive(Debug, Clone)]
pub struct LumeZone3 {
    cfg: LumeConfig,
}

impl LumeZone3 {
    pub fn new(cfg: LumeConfig) -> Self {
        Self { cfg }
    }

    pub fn config(&self) -> &LumeConfig {
        &self.cfg
    }

    /// Name of the per-run clone.
    pub fn clone_name(run_id: &str) -> String {
        format!("lyse-z3-{run_id}")
    }

    fn args_with_telemetry_off<S: AsRef<OsStr>>(&self, args: &[S]) -> Vec<OsString> {
        let mut v: Vec<OsString> = args.iter().map(|a| a.as_ref().to_os_string()).collect();
        v.extend(self.cfg.telemetry_args.iter().map(OsString::from));
        v
    }

    fn telemetry_envs(&self) -> Vec<(OsString, OsString)> {
        self.cfg
            .telemetry_env
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect()
    }

    /// Build one `lume` invocation with telemetry forced off and stdio closed.
    pub fn command<S: AsRef<OsStr>>(&self, bin: &Path, args: &[S]) -> Command {
        let mut cmd = Command::new(bin);
        cmd.args(self.args_with_telemetry_off(args))
            .envs(self.telemetry_envs())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    }

    /// Revert steps for one clone: stop it, then delete it.
    pub fn revert_steps(&self, bin: &Path, clone: &str) -> Vec<RevertStep> {
        [vec!["stop", clone], vec!["delete", clone, "--force"]]
            .into_iter()
            .map(|args| RevertStep::Command {
                program: bin.to_path_buf(),
                args: self.args_with_telemetry_off(&args),
                envs: self.telemetry_envs(),
            })
            .collect()
    }
}

impl Zone3Backend for LumeZone3 {
    fn kind(&self) -> TraceBackendKind {
        TraceBackendKind::Lume
    }

    fn supports(&self, target: Zone3Target) -> bool {
        matches!(target, Zone3Target::MacosMachO(_))
    }

    fn max_concurrency(&self) -> usize {
        // Fixed `dap_addr` cannot be shared by concurrent clones.
        1
    }

    fn probe(&self) -> Result<Zone3Proof, Zone3Refusal> {
        // Telemetry and host-side egress firewall isolation are checked first so
        // misconfiguration is refused on every host.
        if !self.cfg.telemetry_off() {
            return Err(Zone3Refusal::TelemetryNotDisabled);
        }
        let anchor = LumeConfig::valid_pf_anchor(self.cfg.pf_anchor.as_deref())
            .ok_or(Zone3Refusal::NetworkNotIsolated)?;
        if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            return Err(Zone3Refusal::UnsupportedPlatform);
        }
        if !verify_pf_anchor_pre_launch(anchor, self.cfg.dap_addr) {
            return Err(Zone3Refusal::NetworkNotIsolated);
        }
        if !host_hypervisor_available() {
            return Err(Zone3Refusal::HypervisorUnavailable);
        }
        let tool =
            find_tool(self.cfg.binary.as_deref(), "lume").ok_or(Zone3Refusal::ToolUnavailable)?;
        if !LumeConfig::valid_name(&self.cfg.base_image)
            || !validate_config_path(&self.cfg.run_root)
        {
            return Err(Zone3Refusal::ImageUnavailable);
        }
        match run_tool(
            self.command(&tool, &["get", self.cfg.base_image.as_str()]),
            TOOL_TIMEOUT,
        ) {
            Ok(true) => Ok(Zone3Proof {
                backend: TraceBackendKind::Lume,
                tool,
                evidence: Zone3Evidence::new(),
            }),
            _ => Err(Zone3Refusal::ImageUnavailable),
        }
    }

    fn launch(&self, spec: &DetonationSpec) -> Result<DetonationVm, Zone3Error> {
        spec.validate()?;
        if !self.supports(spec.target) {
            return Err(Zone3Refusal::BackendMismatch.into());
        }
        let proof = self.probe()?;
        let clone = Self::clone_name(&spec.run_id);
        let run_dir = create_run_dir(&self.cfg.run_root, &spec.run_id)?;
        let shared = run_dir.join("lyse");
        fs::DirBuilder::new().mode(0o755).create(&shared)?;
        let mut vm = DetonationVm::new(
            TraceBackendKind::Lume,
            DapEndpoint::Tcp(self.cfg.dap_addr),
            self.cfg.guest_program.clone(),
        )
        .with_revert(RevertStep::RemoveDir(run_dir.clone()));
        stage_sample(spec, &shared.join("target"), 0o555)?;

        if !run_tool(
            self.command(
                &proof.tool,
                &["clone", self.cfg.base_image.as_str(), clone.as_str()],
            ),
            TOOL_TIMEOUT,
        )? {
            return Err(Zone3Error::ToolFailed(1));
        }
        // From here the clone exists: revert stops and deletes it before removing the run dir.
        vm.prepend_revert(self.revert_steps(&proof.tool, &clone));
        // `probe()` already verified an active host-side `pf` block anchor covering
        // the Lume NAT subnet. Always force `--network nat` (never `bridged`).
        let mut shared_arg = shared.into_os_string();
        shared_arg.push(":ro");
        let run_args: Vec<OsString> = vec![
            "run".into(),
            clone.into(),
            "--no-display".into(),
            "--network".into(),
            "nat".into(),
            "--shared-dir".into(),
            shared_arg,
        ];
        let child = self.command(&proof.tool, &run_args).spawn()?;
        Ok(vm.with_child(child))
    }

    fn verify_post_launch_isolation(&self) -> Result<(), Zone3Refusal> {
        let anchor = LumeConfig::valid_pf_anchor(self.cfg.pf_anchor.as_deref())
            .ok_or(Zone3Refusal::NetworkNotIsolated)?;
        if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            return Err(Zone3Refusal::UnsupportedPlatform);
        }
        if !verify_pf_anchor_post_launch(anchor, self.cfg.dap_addr) {
            return Err(Zone3Refusal::NetworkNotIsolated);
        }
        Ok(())
    }
}

// ===========================================================================
// Cold Linux VM (libkrun or Apple container), ELF on macOS or Linux
// ===========================================================================

/// Cold Linux engine.
#[derive(Debug, Clone)]
pub enum ColdEngine {
    /// A fresh `libkrun` microVM per run through the `lyse-vmm` binary.
    Libkrun {
        libkrun: LibkrunConfig,
        kernel: PathBuf,
        rootfs: PathBuf,
        rootfs_sha256: Sha256,
    },
    /// Apple `container` (macOS 26+), detected at runtime.
    ///
    /// Both `probe()` (pre-launch) and `verify_post_launch_isolation()` (after container
    /// start, before sample launch over DAP) verify:
    /// 1. `container network inspect <network>` reports `"mode": "hostOnly"` / `"internal": true`.
    /// 2. An active macOS `pf` anchor (`pf_anchor`) is enabled, attached directly FIRST in
    ///    the main ruleset, blocks guest egress on the live on-link bridge interface, and
    ///    has no `nat/rdr/binat pass` bypass in any loaded anchor (`apple/container#2062`
    ///    reported raw-IP TCP egress on host-only networks in release 1.2.0 and has not
    ///    been independently re-tested on pinned 1.7.1, so the host firewall anchor is
    ///    required in code).
    AppleContainer {
        binary: Option<PathBuf>,
        image: String,
        dap_addr: SocketAddr,
        /// Explicit internal/host-only network name passed via `--network <name>` and
        /// verified by `container network inspect <name>` in `probe()`.
        network: Option<String>,
        /// Required macOS `pf` anchor name verified in `probe()` to block raw-IP egress.
        pf_anchor: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct ColdLinuxConfig {
    pub engine: ColdEngine,
    pub run_root: PathBuf,
    pub vsock_port: u32,
    pub guest_program: String,
}

impl ColdLinuxConfig {
    pub fn new(engine: ColdEngine, run_root: PathBuf) -> Self {
        Self {
            engine,
            run_root,
            vsock_port: DEFAULT_DAP_VSOCK_PORT,
            guest_program: DEFAULT_LINUX_GUEST_PROGRAM.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ColdLinuxZone3 {
    cfg: ColdLinuxConfig,
}

impl ColdLinuxZone3 {
    pub fn new(cfg: ColdLinuxConfig) -> Self {
        Self { cfg }
    }

    pub fn config(&self) -> &ColdLinuxConfig {
        &self.cfg
    }

    fn container_name(run_id: &str) -> String {
        format!("lyse-z3-{run_id}")
    }

    /// `container run --rm --name <n> --network <net> --mount type=bind,source=<dir>,target=/run/lyse,readonly <image>`.
    pub fn container_run_args(
        image: &str,
        name: &str,
        network: &str,
        shared: &Path,
    ) -> Vec<OsString> {
        let mut mount = OsString::from("type=bind,source=");
        mount.push(shared.as_os_str());
        mount.push(",target=/run/lyse,readonly");
        vec![
            "run".into(),
            "--rm".into(),
            "--name".into(),
            name.into(),
            "--network".into(),
            network.into(),
            "--mount".into(),
            mount,
            image.into(),
        ]
    }
}

impl Zone3Backend for ColdLinuxZone3 {
    fn kind(&self) -> TraceBackendKind {
        TraceBackendKind::ColdLinux
    }

    fn supports(&self, target: Zone3Target) -> bool {
        matches!(target, Zone3Target::LinuxElf(_))
    }

    fn max_concurrency(&self) -> usize {
        match self.cfg.engine {
            ColdEngine::Libkrun { .. } => usize::MAX,
            // Fixed `dap_addr` cannot be shared by concurrent containers.
            ColdEngine::AppleContainer { .. } => 1,
        }
    }

    fn probe(&self) -> Result<Zone3Proof, Zone3Refusal> {
        match &self.cfg.engine {
            ColdEngine::Libkrun {
                libkrun,
                kernel,
                rootfs,
                ..
            } => {
                if !host_hypervisor_available() {
                    return Err(Zone3Refusal::HypervisorUnavailable);
                }
                if !libkrun.vmm_binary.is_file() {
                    return Err(Zone3Refusal::ToolUnavailable);
                }
                if !kernel.is_file() || !rootfs.is_file() {
                    return Err(Zone3Refusal::ImageUnavailable);
                }
                Ok(Zone3Proof {
                    backend: TraceBackendKind::ColdLinux,
                    tool: libkrun.vmm_binary.clone(),
                    evidence: Zone3Evidence::new(),
                })
            }
            ColdEngine::AppleContainer {
                binary,
                image,
                dap_addr,
                network,
                pf_anchor,
            } => {
                let net = LumeConfig::valid_container_network_name(network.as_deref())
                    .ok_or(Zone3Refusal::NetworkNotIsolated)?;
                let anchor = LumeConfig::valid_pf_anchor(pf_anchor.as_deref())
                    .ok_or(Zone3Refusal::NetworkNotIsolated)?;
                if !cfg!(target_os = "macos") {
                    return Err(Zone3Refusal::UnsupportedPlatform);
                }
                if !verify_pf_anchor_pre_launch(anchor, *dap_addr) {
                    return Err(Zone3Refusal::NetworkNotIsolated);
                }
                if !LumeConfig::valid_name(image.split(['/', ':']).next_back().unwrap_or("")) {
                    return Err(Zone3Refusal::ImageUnavailable);
                }
                let det = match binary {
                    Some(b) => AppleContainerDetector::with_binary(b.clone()),
                    None => AppleContainerDetector::new(),
                };
                det.prove().map_err(|r| match r.reason {
                    crate::sandbox::RefusalReason::HypervisorUnavailable => {
                        Zone3Refusal::HypervisorUnavailable
                    }
                    crate::sandbox::RefusalReason::UnsupportedPlatform => {
                        Zone3Refusal::UnsupportedPlatform
                    }
                    _ => Zone3Refusal::ToolUnavailable,
                })?;
                let tool = det.find_binary().ok_or(Zone3Refusal::ToolUnavailable)?;
                if !verify_container_network_host_only(&tool, net) {
                    return Err(Zone3Refusal::NetworkNotIsolated);
                }
                Ok(Zone3Proof {
                    backend: TraceBackendKind::ColdLinux,
                    tool,
                    evidence: Zone3Evidence::new(),
                })
            }
        }
    }

    fn launch(&self, spec: &DetonationSpec) -> Result<DetonationVm, Zone3Error> {
        spec.validate()?;
        if !self.supports(spec.target) {
            return Err(Zone3Refusal::BackendMismatch.into());
        }
        let proof = self.probe()?;
        let run_dir = create_run_dir(&self.cfg.run_root, &spec.run_id)?;
        match &self.cfg.engine {
            ColdEngine::Libkrun {
                libkrun,
                kernel,
                rootfs,
                rootfs_sha256,
            } => {
                let dap_sock = run_dir.join("dap.sock");
                let vm = DetonationVm::new(
                    TraceBackendKind::ColdLinux,
                    DapEndpoint::Unix(dap_sock.clone()),
                    self.cfg.guest_program.clone(),
                )
                .with_revert(RevertStep::RemoveDir(run_dir.clone()));
                let vsock = VsockEndpoint {
                    port: self.cfg.vsock_port,
                    unix_socket: dap_sock,
                    listen: true,
                };
                let spec_vm = VmSpec {
                    zone: VmZone::Zone3,
                    binary_sha256: None,
                    vcpus: 2,
                    ram_mib: 1024,
                    kernel: FileSource::Path(kernel.clone()),
                    kernel_format: KernelFormat::default_for_host(),
                    initramfs: None,
                    cmdline: "console=hvc0 ro lyse.zone=3".to_string(),
                    rootfs: Some(DiskAttachment {
                        block_id: "root".to_string(),
                        source: FileSource::Path(rootfs.clone()),
                        expected_sha256: Some(*rootfs_sha256),
                    }),
                    sample: Some(DiskAttachment {
                        block_id: "sample".to_string(),
                        source: FileSource::Path(spec.sample.clone()),
                        expected_sha256: Some(spec.sample_sha256),
                    }),
                    vsock,
                    scratch_quota_mib: 1024,
                    #[cfg(debug_assertions)]
                    debug_console_stdout: false,
                };
                let handle = LibkrunSandbox::new(libkrun.clone())
                    .launch(&spec_vm)
                    .map_err(|_| Zone3Error::ToolFailed(2))?;
                match handle.into_child() {
                    Some(child) => Ok(vm.with_child(child)),
                    None => Err(Zone3Error::ToolFailed(3)),
                }
            }
            ColdEngine::AppleContainer {
                image,
                dap_addr,
                network,
                ..
            } => {
                let net = LumeConfig::valid_container_network_name(network.as_deref())
                    .ok_or(Zone3Refusal::NetworkNotIsolated)?;
                let name = Self::container_name(&spec.run_id);
                let shared = run_dir.join("lyse");
                fs::DirBuilder::new().mode(0o755).create(&shared)?;
                let mut vm = DetonationVm::new(
                    TraceBackendKind::ColdLinux,
                    DapEndpoint::Tcp(*dap_addr),
                    self.cfg.guest_program.clone(),
                )
                .with_revert(RevertStep::Command {
                    program: proof.tool.clone(),
                    args: vec!["stop".into(), name.clone().into()],
                    envs: Vec::new(),
                })
                .with_revert(RevertStep::Command {
                    program: proof.tool.clone(),
                    args: vec!["delete".into(), "--force".into(), name.clone().into()],
                    envs: Vec::new(),
                })
                .with_revert(RevertStep::RemoveDir(run_dir.clone()));
                stage_sample(spec, &shared.join("target"), 0o555)?;
                let child = Command::new(&proof.tool)
                    .args(Self::container_run_args(image, &name, net, &shared))
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?;
                vm = vm.with_child(child);
                Ok(vm)
            }
        }
    }

    fn verify_post_launch_isolation(&self) -> Result<(), Zone3Refusal> {
        match &self.cfg.engine {
            ColdEngine::Libkrun { .. } => Ok(()),
            ColdEngine::AppleContainer {
                binary,
                dap_addr,
                network,
                pf_anchor,
                ..
            } => {
                let net = LumeConfig::valid_container_network_name(network.as_deref())
                    .ok_or(Zone3Refusal::NetworkNotIsolated)?;
                let anchor = LumeConfig::valid_pf_anchor(pf_anchor.as_deref())
                    .ok_or(Zone3Refusal::NetworkNotIsolated)?;
                if !cfg!(target_os = "macos") {
                    return Err(Zone3Refusal::UnsupportedPlatform);
                }
                if !verify_pf_anchor_post_launch(anchor, *dap_addr) {
                    return Err(Zone3Refusal::NetworkNotIsolated);
                }
                let det = match binary {
                    Some(b) => AppleContainerDetector::with_binary(b.clone()),
                    None => AppleContainerDetector::new(),
                };
                let tool = det.find_binary().ok_or(Zone3Refusal::NetworkNotIsolated)?;
                if !verify_container_network_host_only(&tool, net) {
                    return Err(Zone3Refusal::NetworkNotIsolated);
                }
                Ok(())
            }
        }
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Short temp dir under `/tmp` (Unix socket paths must stay below 104 bytes on macOS).
    struct TmpDir(PathBuf);

    impl TmpDir {
        fn new(tag: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let p = PathBuf::from(format!("/tmp/lz3-{tag}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Debug)]
    struct FakeBackend {
        kind: TraceBackendKind,
        elf: bool,
        macho: bool,
        probe: Result<(), Zone3Refusal>,
    }

    impl Zone3Backend for FakeBackend {
        fn kind(&self) -> TraceBackendKind {
            self.kind
        }
        fn supports(&self, t: Zone3Target) -> bool {
            match t {
                Zone3Target::LinuxElf(_) => self.elf,
                Zone3Target::MacosMachO(_) => self.macho,
                Zone3Target::IosApp(_) | Zone3Target::AndroidApk(_) => false,
            }
        }
        fn probe(&self) -> Result<Zone3Proof, Zone3Refusal> {
            self.probe.map(|()| Zone3Proof {
                backend: self.kind,
                tool: PathBuf::from("/fake"),
                evidence: Zone3Evidence::new(),
            })
        }
        fn launch(&self, _spec: &DetonationSpec) -> Result<DetonationVm, Zone3Error> {
            Err(Zone3Error::ToolFailed(0))
        }
    }

    fn fake(kind: TraceBackendKind, probe: Result<(), Zone3Refusal>) -> Arc<dyn Zone3Backend> {
        let (elf, macho) = match kind {
            TraceBackendKind::Lume => (false, true),
            _ => (true, false),
        };
        Arc::new(FakeBackend {
            kind,
            elf,
            macho,
            probe,
        })
    }

    fn host_elf() -> Zone3Target {
        Zone3Target::LinuxElf(GuestArch::host().unwrap())
    }

    fn host_macho() -> Zone3Target {
        Zone3Target::MacosMachO(GuestArch::host().unwrap())
    }

    #[test]
    fn target_mapping_covers_elf_macho_mobile_and_refuses_pe() {
        assert_eq!(
            Zone3Target::from_format(TargetFormatIsa::ElfX86_64),
            Some(Zone3Target::LinuxElf(GuestArch::X86_64))
        );
        assert_eq!(
            Zone3Target::from_format(TargetFormatIsa::MachoArm64e),
            Some(Zone3Target::MacosMachO(GuestArch::Aarch64))
        );
        assert_eq!(
            Zone3Target::from_format(TargetFormatIsa::IosIpa),
            Some(Zone3Target::IosApp(GuestArch::Aarch64))
        );
        assert_eq!(
            Zone3Target::from_format(TargetFormatIsa::AndroidApk),
            Some(Zone3Target::AndroidApk(None))
        );
        assert_eq!(Zone3Target::AndroidApk(None).arch(), None);
        assert_eq!(
            Zone3Target::AndroidApk(Some(GuestArch::Aarch64)).arch(),
            Some(GuestArch::Aarch64)
        );
        assert_eq!(Zone3Target::from_format(TargetFormatIsa::PeX86_64), None);
        assert_eq!(Zone3Target::from_format(TargetFormatIsa::Other), None);
        for f in [
            TargetFormatIsa::ElfX86,
            TargetFormatIsa::ElfArm32,
            TargetFormatIsa::PeX86,
            TargetFormatIsa::ElfRiscv64,
            TargetFormatIsa::ElfRiscv32,
            TargetFormatIsa::ElfMips,
        ] {
            assert_eq!(Zone3Target::from_format(f), None, "{f:?}");
        }
    }

    #[test]
    fn auto_selects_firecracker_then_cold_linux_for_elf_and_lume_for_macho() {
        use TraceBackendKind::*;
        let all = vec![
            fake(ColdLinux, Ok(())),
            fake(Firecracker, Ok(())),
            fake(Lume, Ok(())),
        ];
        assert_eq!(
            select_backend(&all, host_elf(), Auto).unwrap().kind(),
            Firecracker
        );
        assert_eq!(
            select_backend(&all, host_macho(), Auto).unwrap().kind(),
            Lume
        );

        let fc_down = vec![
            fake(Firecracker, Err(Zone3Refusal::HypervisorUnavailable)),
            fake(ColdLinux, Ok(())),
        ];
        assert_eq!(
            select_backend(&fc_down, host_elf(), Auto).unwrap().kind(),
            ColdLinux
        );
        assert_eq!(
            select_backend(&fc_down, host_macho(), Auto).unwrap_err(),
            Zone3Refusal::NotProvisioned
        );
        // Explicit requests are honored only for a matching, proven backend.
        assert_eq!(
            select_backend(&all, host_elf(), ColdLinux).unwrap().kind(),
            ColdLinux
        );
        assert_eq!(
            select_backend(&all, host_elf(), Lume).unwrap_err(),
            Zone3Refusal::BackendMismatch
        );
        assert_eq!(
            select_backend(&fc_down, host_elf(), Firecracker).unwrap_err(),
            Zone3Refusal::HypervisorUnavailable
        );
        assert_eq!(
            select_backend(&fc_down, host_elf(), Lume).unwrap_err(),
            Zone3Refusal::NotProvisioned
        );
        assert_eq!(
            select_backend(&[], host_elf(), Auto).unwrap_err(),
            Zone3Refusal::NotProvisioned
        );
        // Never a cross-ISA detonation.
        let other = match GuestArch::host().unwrap() {
            GuestArch::X86_64 => GuestArch::Aarch64,
            GuestArch::Aarch64 => GuestArch::X86_64,
        };
        assert_eq!(
            select_backend(&all, Zone3Target::LinuxElf(other), Auto).unwrap_err(),
            Zone3Refusal::CrossIsa
        );
    }

    #[test]
    fn inv_3_1_zone3_evidence_never_backs_verified() {
        let ev = Zone3Evidence::new();
        assert_eq!(ev.max_tier(), ClaimTier::Evidenced);
        assert_eq!(ev.submittable_tier(), SubmittableClaimTier::Evidenced);
        assert_eq!(ev.evidence_zone(), 3);
        assert_eq!(ev.cap(ClaimTier::Verified), ClaimTier::Evidenced);
        assert_eq!(ev.cap(ClaimTier::Human), ClaimTier::Evidenced);
        assert_eq!(ev.cap(ClaimTier::Guess), ClaimTier::Guess);
        assert_eq!(
            ev.check_attestation_tier(ClaimTier::Verified),
            Err(Zone3Error::VerifiedForbidden)
        );
        assert_eq!(
            ev.check_attestation_tier(ClaimTier::Human),
            Err(Zone3Error::VerifiedForbidden)
        );
        assert_eq!(
            ev.check_attestation_tier(ClaimTier::Evidenced),
            Ok(SubmittableClaimTier::Evidenced)
        );
    }

    #[test]
    fn lume_forces_telemetry_off_on_every_invocation() {
        let tmp = TmpDir::new("lume");
        let addr: SocketAddr = "127.0.0.1:4711".parse().unwrap();
        let lume = LumeZone3::new(LumeConfig::new("macos-base", addr, tmp.0.clone()));
        assert!(lume.config().telemetry_off());

        let cmd = lume.command(Path::new("/opt/lume"), &["get", "macos-base"]);
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(args, ["get", "macos-base", "--no-telemetry"]);
        let envs: Vec<_> = cmd.get_envs().collect();
        assert!(envs.contains(&(OsStr::new("LUME_TELEMETRY"), Some(OsStr::new("0")))));

        let steps = lume.revert_steps(Path::new("/opt/lume"), &LumeZone3::clone_name("0123abcd"));
        assert_eq!(steps.len(), 2);
        for s in &steps {
            let RevertStep::Command { args, envs, .. } = s else {
                panic!("expected command step");
            };
            assert!(args.iter().any(|a| a == "--no-telemetry"));
            assert!(envs.iter().any(|(k, v)| k == "LUME_TELEMETRY" && v == "0"));
        }
        let RevertStep::Command { args, .. } = &steps[1] else {
            unreachable!()
        };
        assert_eq!(
            args[..3],
            ["delete", "lyse-z3-0123abcd", "--force"].map(OsString::from)
        );

        // Turning telemetry back on makes the backend refuse on every host.
        let mut cfg = LumeConfig::new("macos-base", addr, tmp.0.clone());
        cfg.telemetry_env.clear();
        assert_eq!(
            LumeZone3::new(cfg.clone()).probe().unwrap_err(),
            Zone3Refusal::TelemetryNotDisabled
        );
        cfg = LumeConfig::new("macos-base", addr, tmp.0.clone());
        cfg.telemetry_args = vec![];
        assert_eq!(
            LumeZone3::new(cfg).probe().unwrap_err(),
            Zone3Refusal::TelemetryNotDisabled
        );
    }

    #[test]
    fn backends_refuse_when_unavailable() {
        let tmp = TmpDir::new("refuse");
        let missing = tmp.0.join("missing");
        let spec = DetonationSpec {
            sample: tmp.0.join("sample"),
            sample_sha256: Sha256::digest(b"x"),
            target: host_elf(),
            run_id: "0123456789abcdef".into(),
            expected_package_sha256: None,
        };

        let mut fc_cfg = FirecrackerConfig::new(
            missing.join("vm.state"),
            missing.join("vm.mem"),
            missing.join("rootfs.ext4"),
            tmp.0.join("run"),
        );
        fc_cfg.binary = Some(missing.join("firecracker"));
        fc_cfg.kvm_path = missing.join("kvm");
        let fc = FirecrackerZone3::new(fc_cfg);
        let r = fc.probe().unwrap_err();
        assert!(matches!(
            r,
            Zone3Refusal::UnsupportedPlatform | Zone3Refusal::HypervisorUnavailable
        ));
        assert_eq!(fc.launch(&spec).unwrap_err(), Zone3Error::Refused(r));

        let mut lcfg = LumeConfig::new("base", "127.0.0.1:1".parse().unwrap(), tmp.0.join("run"));
        lcfg.binary = Some(missing.join("lume"));
        let lume = LumeZone3::new(lcfg);
        assert!(lume.probe().is_err());
        let mut mspec = spec.clone();
        mspec.target = host_macho();
        assert!(matches!(lume.launch(&mspec), Err(Zone3Error::Refused(_))));
        assert_eq!(
            lume.launch(&spec).unwrap_err(),
            Zone3Error::Refused(Zone3Refusal::BackendMismatch)
        );

        let cold = ColdLinuxZone3::new(ColdLinuxConfig::new(
            ColdEngine::Libkrun {
                libkrun: LibkrunConfig {
                    vmm_binary: missing.join("lyse-vmm"),
                    ..LibkrunConfig::default()
                },
                kernel: missing.join("kernel"),
                rootfs: missing.join("rootfs"),
                rootfs_sha256: Sha256::digest(b"r"),
            },
            tmp.0.join("run"),
        ));
        assert!(cold.probe().is_err());
        assert!(matches!(cold.launch(&spec), Err(Zone3Error::Refused(_))));
        // Nothing was created for refused launches.
        assert!(!tmp.0.join("run").exists());

        let bad = DetonationSpec {
            run_id: "../../etc".into(),
            ..spec
        };
        assert_eq!(bad.validate().unwrap_err(), Zone3Error::InvalidSpec);
    }

    #[test]
    fn detonation_vm_reverts_on_drop_and_explicitly() {
        let tmp = TmpDir::new("revert");
        let run_dir = tmp.0.join("run-1");
        fs::create_dir_all(run_dir.join("nested")).unwrap();
        fs::write(run_dir.join("nested/state"), b"guest state").unwrap();
        let marker = tmp.0.join("revert-ran");

        let child = Command::new("/bin/sh")
            .args(["-c", "sleep 30"])
            .spawn()
            .unwrap();
        let pid = child.id();
        let vm = DetonationVm::new(
            TraceBackendKind::Firecracker,
            DapEndpoint::Unix(run_dir.join("v.sock")),
            DEFAULT_LINUX_GUEST_PROGRAM,
        )
        .with_child(child)
        .with_revert(RevertStep::Command {
            program: PathBuf::from("/bin/sh"),
            args: vec![
                "-c".into(),
                format!("echo reverted > {}", marker.display()).into(),
            ],
            envs: Vec::new(),
        })
        .with_revert(RevertStep::RemoveDir(run_dir.clone()));
        assert_eq!(vm.pid(), Some(pid));
        drop(vm);
        assert!(!run_dir.exists(), "per-run state removed on drop");
        assert!(marker.is_file(), "revert command ran on drop");
        let alive = Command::new("/bin/sh")
            .args(["-c", &format!("kill -0 {pid} 2>/dev/null")])
            .status()
            .unwrap();
        assert!(!alive.success(), "VM process killed and reaped on drop");

        // Explicit revert is idempotent and continues past a failing step.
        let dir2 = tmp.0.join("run-2");
        fs::create_dir_all(&dir2).unwrap();
        let mut vm = DetonationVm::new(
            TraceBackendKind::Lume,
            DapEndpoint::Tcp("127.0.0.1:1".parse().unwrap()),
            DEFAULT_MACOS_GUEST_PROGRAM,
        )
        .with_revert(RevertStep::Command {
            program: tmp.0.join("does-not-exist"),
            args: Vec::new(),
            envs: Vec::new(),
        })
        .with_revert(RevertStep::RemoveDir(dir2.clone()));
        assert!(vm.revert().is_err());
        assert!(!dir2.exists());
        assert!(vm.is_reverted());
        assert!(vm.revert().is_ok());
    }

    #[test]
    fn firecracker_command_snapshot_body_and_http_put() {
        let tmp = TmpDir::new("fc");
        let cfg = FirecrackerConfig::new(
            PathBuf::from("/var/lib/lyse/zone3/fc/vm.state"),
            PathBuf::from("/var/lib/lyse/zone3/fc/vm.mem"),
            PathBuf::from("/var/lib/lyse/zone3/fc/rootfs.ext4"),
            tmp.0.clone(),
        );
        let fc = FirecrackerZone3::new(cfg);
        let cmd = fc.spawn_command(Path::new("/usr/bin/firecracker"), &tmp.0, "0011aabb");
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args[0], "--api-sock");
        assert!(args.contains(&"lyse-z3-0011aabb".to_string()));
        assert!(!args.iter().any(|a| a.contains("no-seccomp")));
        assert_eq!(cmd.get_current_dir(), Some(tmp.0.as_path()));
        let body = fc.snapshot_load_body();
        assert!(body.contains("\"resume_vm\":true"));
        assert!(body.contains("\"backend_type\":\"File\""));
        assert!(
            !body.contains("network"),
            "no host network on snapshot load"
        );
        assert!(!validate_config_path(Path::new("/x/\"evil")));
        assert!(!validate_config_path(Path::new("relative")));

        let sock = tmp.0.join("api.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).unwrap();
                req.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
            String::from_utf8(req).unwrap()
        });
        let status = http_put_unix(&sock, "/snapshot/load", "{}", Duration::from_secs(2)).unwrap();
        assert_eq!(status, 204);
        assert!(
            srv.join()
                .unwrap()
                .starts_with("PUT /snapshot/load HTTP/1.1\r\n")
        );
    }

    #[test]
    fn firecracker_vsock_handshake_and_unix_connect() {
        let tmp = TmpDir::new("vsock");
        let uds = tmp.0.join("v.sock");
        let listener = UnixListener::bind(&uds).unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            loop {
                s.read_exact(&mut b).unwrap();
                if b[0] == b'\n' {
                    break;
                }
                line.push(b[0]);
            }
            s.write_all(b"OK 1073741824\n").unwrap();
            s.write_all(b"ping").unwrap();
            String::from_utf8(line).unwrap()
        });
        let ep = DapEndpoint::FirecrackerVsock { uds, port: 4711 };
        let mut c = ep.connect(Duration::from_secs(2)).unwrap();
        let mut got = [0u8; 4];
        c.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");
        assert_eq!(srv.join().unwrap(), "CONNECT 4711");

        // Connecting retries until the guest agent listens, then gives up at the timeout.
        let ep = DapEndpoint::Unix(tmp.0.join("absent.sock"));
        let t0 = Instant::now();
        assert!(ep.connect(Duration::from_millis(150)).is_err());
        assert!(t0.elapsed() >= Duration::from_millis(150));
    }

    #[test]
    fn apple_container_run_args_mount_sample_dir_read_only() {
        let args = ColdLinuxZone3::container_run_args(
            "lyse/z3-linux:1",
            "lyse-z3-ab",
            "lyse-hostonly",
            Path::new("/r/lyse"),
        );
        let s: Vec<_> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(s[0], "run");
        assert!(s.contains(&"--rm".to_string()));
        assert!(s.windows(2).any(|w| w == ["--network", "lyse-hostonly"]));
        assert!(s.contains(&"type=bind,source=/r/lyse,target=/run/lyse,readonly".to_string()));
        assert_eq!(s.last().unwrap(), "lyse/z3-linux:1");

        // S6/S7: fixed-TCP backends cap concurrency at 1 and fail closed on network isolation.
        let tmp = TmpDir::new("net-iso");
        let addr: SocketAddr = "127.0.0.1:4711".parse().unwrap();
        let lume = LumeZone3::new(LumeConfig::new("base", addr, tmp.0.clone()));
        assert_eq!(lume.max_concurrency(), 1);
        assert_eq!(lume.probe().unwrap_err(), Zone3Refusal::NetworkNotIsolated);
        let lume_bad_anchor =
            LumeZone3::new(LumeConfig::new("base", addr, tmp.0.clone()).with_pf_anchor("../bad"));
        assert_eq!(
            lume_bad_anchor.probe().unwrap_err(),
            Zone3Refusal::NetworkNotIsolated
        );

        // `bridged`, `nat`, `default`, `bridge`, `host` are all rejected for container networks.
        for bad in ["default", "nat", "bridge", "bridged", "bridged-en0", "host"] {
            assert!(
                LumeConfig::valid_container_network_name(Some(bad)).is_none(),
                "expected {bad} to be rejected"
            );
        }
        assert_eq!(
            LumeConfig::valid_container_network_name(Some("lyse-hostonly")),
            Some("lyse-hostonly")
        );

        // `pf_is_enabled`, `pf_ruleset_evaluates_anchor`, `pf_anchor_blocks_egress`,
        // and `container_network_is_host_only` parsers.
        assert!(!pf_is_enabled("Status: Disabled\n"));
        assert!(pf_is_enabled("Status: Enabled for 0 days 01:02:03\n"));

        // Main ruleset anchor attachment checks: direct anchor MUST appear before
        // any other anchor (e.g. `com.apple/*`) or `pass ... quick`.
        assert!(!pf_ruleset_evaluates_anchor(
            "anchor \"com.apple/*\" all\n",
            "com.lyse/zone3-lume"
        ));
        assert!(!pf_ruleset_evaluates_anchor(
            "anchor \"com.apple/*\" all\nanchor \"com.lyse/zone3-lume\" all\n",
            "com.lyse/zone3-lume"
        ));
        assert!(!pf_ruleset_evaluates_anchor(
            "anchor \"com.lyse/*\" all\n",
            "com.lyse/zone3-lume"
        ));
        assert!(pf_ruleset_evaluates_anchor(
            "anchor \"com.lyse/zone3-lume\" all\nanchor \"com.apple/*\" all\n",
            "com.lyse/zone3-lume"
        ));
        assert!(pf_ruleset_evaluates_anchor(
            "anchor \"com.lyse/zone3-lume\"\n",
            "com.lyse/zone3-lume"
        ));
        // Filtered attachment or preceding `pass quick` are rejected.
        assert!(!pf_ruleset_evaluates_anchor(
            "anchor \"com.lyse/zone3-lume\" on lo0 all\n",
            "com.lyse/zone3-lume"
        ));
        assert!(!pf_ruleset_evaluates_anchor(
            "anchor \"com.lyse/zone3-lume\" out all\n",
            "com.lyse/zone3-lume"
        ));
        assert!(!pf_ruleset_evaluates_anchor(
            "pass in quick all\nanchor \"com.lyse/zone3-lume\" all\n",
            "com.lyse/zone3-lume"
        ));

        // Route interface (strictly on-link), interface skip, and recursive NAT pass-bypass checks:
        // On-link cloning subnet route and ARP-resolved host route pass:
        assert_eq!(
            parse_route_interface(
                "   route to: 192.168.64.10\ndestination: 192.168.64.0\n       mask: 255.255.255.0\n  interface: bridge100\n      flags: <UP,DONE,CLONING>\n"
            ),
            Some("bridge100".to_string())
        );
        assert_eq!(
            parse_route_interface(
                "   route to: 192.168.64.10\ndestination: 192.168.64.10\n  interface: bridge101\n      flags: <UP,HOST,DONE,LLINFO,WASCLONED,IFSCOPE,IFREF>\n"
            ),
            Some("bridge101".to_string())
        );
        assert_eq!(
            parse_route_interface(
                "   route to: 192.168.64.10\ndestination: 192.168.64.0\n    gateway: link#18\n  interface: bridge100\n      flags: <UP,DONE,CLONING>\n"
            ),
            Some("bridge100".to_string())
        );
        // Default route, IP gateway, GATEWAY flag, missing fields, and lo0 are all rejected:
        assert_eq!(
            parse_route_interface(
                "   route to: 192.168.64.10\ndestination: default\n    gateway: 192.168.1.254\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n"
            ),
            None
        );
        assert_eq!(
            parse_route_interface(
                "   route to: 192.168.64.10\ndestination: 192.168.64.0\n    gateway: 10.0.0.1\n  interface: en0\n      flags: <UP,DONE,STATIC>\n"
            ),
            None
        );
        assert_eq!(
            parse_route_interface(
                "   route to: 192.168.64.10\ndestination: 192.168.64.0\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC>\n"
            ),
            None
        );
        assert_eq!(
            parse_route_interface("   route to: 192.168.64.10\n  interface: bridge100\n"),
            None
        );
        assert_eq!(
            parse_route_interface(
                "   route to: 127.0.0.1\ndestination: 127.0.0.1\n  interface: lo0\n      flags: <UP,HOST,DONE,LOCAL>\n"
            ),
            None
        );
        assert!(!pf_interface_not_skipped(
            "bridge100 (skip)\nlo0 (skip)\n",
            "bridge100"
        ));
        assert!(pf_interface_not_skipped(
            "bridge100\nlo0 (skip)\n",
            "bridge100"
        ));
        assert!(!pf_nat_has_no_pass_bypass(
            "nat pass on en0 from 192.168.64.0/24 to any -> (en0)\n"
        ));
        assert!(!pf_nat_has_no_pass_bypass(
            "rdr pass on bridge100 proto udp to any port 53 -> 127.0.0.1\n"
        ));
        assert!(pf_nat_has_no_pass_bypass(
            "nat on en0 from 192.168.64.0/24 to any -> (en0)\n"
        ));

        // Recursive NAT anchor tree walk catches `nat/rdr/binat pass` inside nested anchors
        // (such as macOS `com.apple/*` / `com.apple.internet-sharing/*`) and fails closed on errors:
        assert_eq!(
            parse_pf_anchors(None, "  com.apple\n  com.lyse\n").unwrap(),
            vec!["com.apple", "com.lyse"]
        );
        assert_eq!(
            parse_pf_anchors(
                Some("com.apple"),
                "  com.apple/250.ApplicationFirewall\n  internet-sharing\n"
            )
            .unwrap(),
            vec![
                "com.apple/250.ApplicationFirewall",
                "com.apple/internet-sharing"
            ]
        );
        assert!(parse_pf_anchors(None, "  ../bad\n").is_none());

        // Clean nested anchor tree passes:
        assert!(verify_pf_nat_tree(
            |a| match a {
                None =>
                    Some("nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n".into()),
                Some("com.apple") => Some(String::new()),
                Some("com.apple/internet-sharing") => {
                    Some("nat on en0 from 192.168.64.0/24 to any -> (en0)\n".into())
                }
                _ => Some(String::new()),
            },
            |a| match a {
                None => Some("  com.apple\n".into()),
                Some("com.apple") => Some("  com.apple/internet-sharing\n".into()),
                _ => Some(String::new()),
            },
        ));
        // Nested `rdr pass` inside `com.apple/internet-sharing` is caught and rejected:
        assert!(!verify_pf_nat_tree(
            |a| match a {
                None => Some("nat-anchor \"com.apple/*\" all\n".into()),
                Some("com.apple") => Some(String::new()),
                Some("com.apple/internet-sharing") => {
                    Some("rdr pass on bridge100 proto udp to any port 53 -> 127.0.0.1\n".into())
                }
                _ => Some(String::new()),
            },
            |a| match a {
                None => Some("  com.apple\n".into()),
                Some("com.apple") => Some("  com.apple/internet-sharing\n".into()),
                _ => Some(String::new()),
            },
        ));
        // Failing `pfctl` query on any child anchor fails closed:
        assert!(!verify_pf_nat_tree(
            |a| match a {
                None => Some(String::new()),
                Some("com.apple") => None,
                _ => Some(String::new()),
            },
            |a| match a {
                None => Some("  com.apple\n".into()),
                _ => Some(String::new()),
            },
        ));
        // Exceeding max recursion depth fails closed:
        assert!(!verify_pf_nat_tree(
            |_| Some(String::new()),
            |a| match a {
                None => Some("a0\n".into()),
                Some(p) => Some(format!("{p}/n\n")),
            },
        ));

        // Anchor egress-blocking ruleset checks (strict allow-list):
        let dap: SocketAddr = "192.168.64.10:4711".parse().unwrap();
        let br = Some("bridge100");
        assert!(!pf_anchor_blocks_egress("", dap, br));
        assert!(!pf_anchor_blocks_egress(
            "# block drop in quick on bridge100 all\n",
            dap,
            br
        ));
        // `pass quick` ahead of block is rejected.
        assert!(!pf_anchor_blocks_egress(
            "pass in quick on bridge100 all\nblock drop in quick on bridge100 all\n",
            dap,
            br
        ));
        // Negated interface, wrong interface, and all narrowing predicates are rejected.
        for bad_rule in [
            "block drop in quick on ! bridge100 all\n",
            "block drop in quick on lo0 all\n",
            "block drop in quick on en0 all\n",
            "block drop in quick on bridge100 all user = 501\n",
            "block drop in quick on bridge100 all group = 20\n",
            "block drop in quick on bridge100 all tagged FOO\n",
            "block drop in quick on bridge100 all probability 1%\n",
            "block drop in quick on bridge100 all tos 0x10\n",
            "block drop in quick on bridge100 all fragment\n",
            "block drop in quick on bridge100 proto tcp all\n",
            "block drop out quick on bridge100 all\n",
            "block drop in quick inet on bridge100 all\n",
            "block drop in quick on bridge100 from 192.168.64.0/24 to ! 192.168.64.0/24\n",
            "block drop in on bridge100 all\n",
        ] {
            assert!(
                !pf_anchor_blocks_egress(bad_rule, dap, br),
                "expected bad pf block rule to be rejected: {bad_rule}"
            );
        }
        assert!(!pf_anchor_blocks_egress(
            "block drop in quick on bridge100 all\npass out all\n",
            dap,
            br
        ));
        assert!(!pf_anchor_blocks_egress(
            "block drop in quick on bridge100 all\npass out quick on bridge100 proto tcp to 192.168.64.99 port 4711 keep state\n",
            dap,
            br
        ));
        // Canonical allow-list rules (both pf.conf syntax and `pfctl -sr` normalized output):
        assert!(pf_anchor_blocks_egress(
            "block drop in quick on bridge100 all\npass out quick on bridge100 proto tcp to 192.168.64.10 port 4711 keep state\n",
            dap,
            br
        ));
        assert!(pf_anchor_blocks_egress(
            "block drop in log quick on bridge100 all label \"lyse-z3\"\npass out quick on bridge100 inet proto tcp from any to 192.168.64.10 port = 4711 flags S/SA keep state\n",
            dap,
            br
        ));
        assert!(pf_anchor_blocks_egress(
            "block drop in quick on bridge100 all\n",
            dap,
            br
        ));
        // Multiple canonical block rules cover dynamic vmnet bridge numbering (bridge100/bridge101):
        assert!(pf_anchor_blocks_egress(
            "block drop in quick on bridge100 all\nblock drop in quick on bridge101 all\npass out quick on bridge101 proto tcp to 192.168.64.10 port 4711 keep state\n",
            dap,
            Some("bridge101")
        ));
        // A `block` rule placed after a `pass` rule is rejected:
        assert!(!pf_anchor_blocks_egress(
            "block drop in quick on bridge100 all\npass out quick on bridge100 proto tcp to 192.168.64.10 port 4711 keep state\nblock drop in quick on bridge101 all\n",
            dap,
            Some("bridge101")
        ));
        assert!(container_network_is_host_only(
            r#"[{"id":"lyse-hostonly","config":{"mode":"hostOnly"}}]"#
        ));
        assert!(container_network_is_host_only(
            r#"{"name":"lyse-int","internal":true}"#
        ));
        assert!(!container_network_is_host_only(
            r#"[{"id":"lyse-nat","config":{"mode":"nat"}}]"#
        ));
        assert!(!container_network_is_host_only(
            r#"[{"id":"lyse-nat","config":{"mode":"nat"},"meta":{"internal":true}}]"#
        ));

        let ac = ColdLinuxZone3::new(ColdLinuxConfig::new(
            ColdEngine::AppleContainer {
                binary: None,
                image: "lyse/z3-linux:1".into(),
                dap_addr: addr,
                network: None,
                pf_anchor: None,
            },
            tmp.0.clone(),
        ));
        assert_eq!(ac.max_concurrency(), 1);
        assert_eq!(ac.probe().unwrap_err(), Zone3Refusal::NetworkNotIsolated);

        let ac_no_pf = ColdLinuxZone3::new(ColdLinuxConfig::new(
            ColdEngine::AppleContainer {
                binary: None,
                image: "lyse/z3-linux:1".into(),
                dap_addr: addr,
                network: Some("lyse-hostonly".into()),
                pf_anchor: None,
            },
            tmp.0.clone(),
        ));
        assert_eq!(
            ac_no_pf.probe().unwrap_err(),
            Zone3Refusal::NetworkNotIsolated
        );
    }
}
