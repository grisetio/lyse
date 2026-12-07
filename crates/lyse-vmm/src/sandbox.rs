//! Core `Sandbox` trait, VM specification, proof, refusal, and handle types (§5.4–§5.8).

use core::fmt;
use core::str::FromStr;
use std::io;
use std::os::fd::RawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdout, ExitStatus};

use lyse_proto::attest::IsolationTier;
use lyse_proto::id::{BinarySha256, Sha256};

/// Default vsock port used for host <-> guest worker RPC (§5.5, INV-2A-3).
pub const DEFAULT_VSOCK_PORT: u32 = 5000;

/// Default guest scratch tmpfs quota in MiB (§5.5, INV-2A-4).
pub const DEFAULT_SCRATCH_QUOTA_MIB: u32 = 1024;

/// Maximum vCPUs accepted in a [`VmSpec`].
pub const MAX_VCPUS: u8 = 16;

/// Minimum RAM in MiB accepted in a [`VmSpec`].
pub const MIN_RAM_MIB: u32 = 64;

/// Maximum RAM in MiB accepted in a [`VmSpec`].
pub const MAX_RAM_MIB: u32 = 16_384;

/// Core virtualization / confinement backend trait (`docs/ARCHITECTURE.md` §5.4).
pub trait Sandbox {
    fn tier(&self) -> IsolationTier;
    fn prove(&self) -> Result<Proof, Refusal>;
    fn launch(&self, spec: &VmSpec) -> Result<VmHandle, LaunchError>;
}

/// Isolation zone served by a VM instance (§5.2, §5.5–§5.7).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmZone {
    Zone2A = 1,
    Zone2B = 2,
    Zone3 = 3,
}

impl VmZone {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Zone2A),
            2 => Some(Self::Zone2B),
            3 => Some(Self::Zone3),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zone2A => "2a",
            Self::Zone2B => "2b",
            Self::Zone3 => "3",
        }
    }
}

impl fmt::Display for VmZone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for VmZone {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "2a" | "zone2a" | "zone-2a" => Ok(Self::Zone2A),
            "2b" | "zone2b" | "zone-2b" => Ok(Self::Zone2B),
            "3" | "zone3" | "zone-3" => Ok(Self::Zone3),
            _ => Err(format!("invalid VM zone: {s}")),
        }
    }
}

/// Identifies which concrete [`Sandbox`] backend produced a [`Proof`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackendKind {
    Libkrun,
    ProcessJail,
    AppleContainer,
}

impl BackendKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Libkrun => "libkrun",
            Self::ProcessJail => "process-jail",
            Self::AppleContainer => "apple-container",
        }
    }
}

impl fmt::Display for BackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Guest kernel image format constants matching `include/libkrun.h` v1.19.8.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KernelFormat {
    Raw = 0,
    Elf = 1,
    PeGz = 2,
    ImageBz2 = 3,
    ImageGz = 4,
    ImageZstd = 5,
}

impl KernelFormat {
    /// Default format for `nix/kernel.nix` on the host architecture (`Image` raw on aarch64,
    /// `vmlinux` ELF on x86_64).
    pub const fn default_for_host() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            Self::Raw
        }
        #[cfg(target_arch = "x86_64")]
        {
            Self::Elf
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            Self::Raw
        }
    }

    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Raw),
            1 => Some(Self::Elf),
            2 => Some(Self::PeGz),
            3 => Some(Self::ImageBz2),
            4 => Some(Self::ImageGz),
            5 => Some(Self::ImageZstd),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Elf => "elf",
            Self::PeGz => "pe-gz",
            Self::ImageBz2 => "image-bz2",
            Self::ImageGz => "image-gz",
            Self::ImageZstd => "image-zstd",
        }
    }
}

impl fmt::Display for KernelFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for KernelFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "raw" => Ok(Self::Raw),
            "elf" => Ok(Self::Elf),
            "pe-gz" | "pegz" => Ok(Self::PeGz),
            "image-bz2" | "bz2" => Ok(Self::ImageBz2),
            "image-gz" | "gz" => Ok(Self::ImageGz),
            "image-zstd" | "zstd" => Ok(Self::ImageZstd),
            _ => Err(format!("invalid kernel format: {s}")),
        }
    }
}

/// Source of a read-only host file passed to the VM: either an explicit host path
/// or an inherited read-only file descriptor (`INV-2B-3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileSource {
    Path(PathBuf),
    InheritedFd(RawFd),
}

impl FileSource {
    /// Resolve to a path string consumable by `libkrun` (`krun_set_kernel`, `krun_add_disk*`).
    ///
    /// Inherited file descriptors resolve to `/dev/fd/<N>` on macOS and
    /// `/proc/self/fd/<N>` on Linux.
    pub fn resolve_for_krun(&self) -> PathBuf {
        match self {
            Self::Path(p) => p.clone(),
            Self::InheritedFd(fd) => fd_to_proc_path(*fd),
        }
    }

    /// Return the underlying path if this source is path-backed.
    pub fn as_path(&self) -> Option<&Path> {
        match self {
            Self::Path(p) => Some(p.as_path()),
            Self::InheritedFd(_) => None,
        }
    }

    /// Return the inherited FD if this source is FD-backed.
    pub fn as_fd(&self) -> Option<RawFd> {
        match self {
            Self::Path(_) => None,
            Self::InheritedFd(fd) => Some(*fd),
        }
    }

    pub fn validate(&self, label: &str) -> Result<(), LaunchError> {
        match self {
            Self::Path(p) => {
                if p.as_os_str().is_empty() {
                    return Err(LaunchError::InvalidSpec(format!("{label} path is empty")));
                }
                if p.as_os_str().as_encoded_bytes().contains(&0) {
                    return Err(LaunchError::InvalidSpec(format!(
                        "{label} path contains NUL byte"
                    )));
                }
                Ok(())
            }
            Self::InheritedFd(fd) => {
                if *fd < 3 {
                    return Err(LaunchError::InvalidSpec(format!(
                        "{label} inherited fd must be >= 3, got {fd}"
                    )));
                }
                Ok(())
            }
        }
    }
}

/// Platform path for referring to an inherited file descriptor.
pub fn fd_to_proc_path(fd: RawFd) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from(format!("/dev/fd/{fd}"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        PathBuf::from(format!("/proc/self/fd/{fd}"))
    }
}

/// A read-only raw block device attached to a microVM (`INV-VMM-3`, `INV-OPEN-2`).
///
/// There is intentionally no writable option: every disk exposed by `lyse-vmm`
/// is mounted strictly read-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskAttachment {
    /// VirtIO block identifier (for example `"vda"` for rootfs, `"vdb"` for sample).
    pub block_id: String,
    pub source: FileSource,
    /// Expected SHA-256 digest verified on the host prior to entering the VM.
    pub expected_sha256: Option<Sha256>,
}

impl DiskAttachment {
    pub fn validate(&self, label: &str, require_sha256: bool) -> Result<(), LaunchError> {
        if self.block_id.is_empty() || self.block_id.len() > 32 {
            return Err(LaunchError::InvalidSpec(format!(
                "{label} block_id length must be in 1..=32"
            )));
        }
        if !self
            .block_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(LaunchError::InvalidSpec(format!(
                "{label} block_id contains invalid characters: {}",
                self.block_id
            )));
        }
        self.source.validate(label)?;
        if require_sha256 && self.expected_sha256.is_none() {
            return Err(LaunchError::InvalidSpec(format!(
                "{label} requires a recorded SHA-256 hash (INV-VMM-3)"
            )));
        }
        Ok(())
    }
}

/// Single allowed vsock port mapped to one host Unix domain socket (`INV-2A-3`, `INV-2B-4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VsockEndpoint {
    pub port: u32,
    pub unix_socket: PathBuf,
    /// `false`: host daemon listens on `unix_socket` and `lyse-vmm` connects outbound.
    /// `true`: `libkrun` binds `unix_socket` for host-initiated connections.
    pub listen: bool,
}

impl VsockEndpoint {
    pub fn new(port: u32, unix_socket: impl Into<PathBuf>) -> Self {
        Self {
            port,
            unix_socket: unix_socket.into(),
            listen: false,
        }
    }

    pub fn validate(&self) -> Result<(), LaunchError> {
        if self.port == 0 {
            return Err(LaunchError::InvalidSpec(
                "vsock port must be non-zero".to_string(),
            ));
        }
        if self.unix_socket.as_os_str().is_empty() {
            return Err(LaunchError::InvalidSpec(
                "vsock unix_socket path must not be empty".to_string(),
            ));
        }
        if self.unix_socket.as_os_str().as_encoded_bytes().contains(&0) {
            return Err(LaunchError::InvalidSpec(
                "vsock unix_socket path contains NUL byte".to_string(),
            ));
        }
        Ok(())
    }
}

/// Complete launch specification for a single microVM (`lyse-vmm` hosts one VM per process).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmSpec {
    pub zone: VmZone,
    /// Identity of the single binary served by this VM (`INV-2A-1`).
    pub binary_sha256: Option<BinarySha256>,
    pub vcpus: u8,
    pub ram_mib: u32,
    pub kernel: FileSource,
    pub kernel_format: KernelFormat,
    pub initramfs: Option<FileSource>,
    pub cmdline: String,
    /// Read-only guest root disk image with mandatory recorded SHA-256 (`INV-VMM-3`).
    pub rootfs: Option<DiskAttachment>,
    /// Read-only target sample disk (`INV-OPEN-2`, `INV-2A-1`).
    pub sample: Option<DiskAttachment>,
    /// Single allowed vsock channel (`INV-2A-3`, `INV-2B-4`).
    pub vsock: VsockEndpoint,
    /// Guest tmpfs scratch quota in MiB (`INV-2A-4`, default 1024 MiB).
    pub scratch_quota_mib: u32,
    /// Debug-only console forwarding to stdout. Absent in release builds (`INV-RED-5`).
    #[cfg(debug_assertions)]
    pub debug_console_stdout: bool,
}

impl VmSpec {
    /// Validate all static invariants of the VM specification before launch.
    pub fn validate(&self) -> Result<(), LaunchError> {
        if self.vcpus == 0 || self.vcpus > MAX_VCPUS {
            return Err(LaunchError::InvalidSpec(format!(
                "vcpus must be in 1..={MAX_VCPUS}, got {}",
                self.vcpus
            )));
        }
        if self.ram_mib < MIN_RAM_MIB || self.ram_mib > MAX_RAM_MIB {
            return Err(LaunchError::InvalidSpec(format!(
                "ram_mib must be in {MIN_RAM_MIB}..={MAX_RAM_MIB}, got {}",
                self.ram_mib
            )));
        }
        self.kernel.validate("kernel")?;
        if let Some(ref initramfs) = self.initramfs {
            initramfs.validate("initramfs")?;
        }
        if self.initramfs.is_none() && self.rootfs.is_none() {
            return Err(LaunchError::InvalidSpec(
                "VmSpec must specify at least an initramfs or a read-only rootfs image".to_string(),
            ));
        }
        if self.cmdline.as_bytes().contains(&0) {
            return Err(LaunchError::InvalidSpec(
                "cmdline contains NUL byte".to_string(),
            ));
        }
        if let Some(ref rootfs) = self.rootfs {
            // INV-VMM-3: every rootfs disk image requires a recorded SHA-256.
            rootfs.validate("rootfs", true)?;
        }
        if let Some(ref sample) = self.sample {
            sample.validate("sample", false)?;
            if let (Some(bin_sha), Some(disk_sha)) = (self.binary_sha256, sample.expected_sha256)
                && *bin_sha.as_sha256() != disk_sha
            {
                return Err(LaunchError::InvalidSpec(
                    "sample expected_sha256 disagrees with VmSpec.binary_sha256".to_string(),
                ));
            }
        }
        if let (Some(rootfs), Some(sample)) = (&self.rootfs, &self.sample)
            && rootfs.block_id == sample.block_id
        {
            return Err(LaunchError::InvalidSpec(format!(
                "rootfs and sample share the same block_id '{}'",
                rootfs.block_id
            )));
        }
        self.vsock.validate()?;
        if self.scratch_quota_mib == 0 {
            return Err(LaunchError::InvalidSpec(
                "scratch_quota_mib must be > 0 (INV-2A-4)".to_string(),
            ));
        }
        Ok(())
    }

    /// Effective expected SHA-256 for the sample disk, if either `sample.expected_sha256`
    /// or `binary_sha256` is specified.
    pub fn effective_sample_sha256(&self) -> Option<Sha256> {
        self.sample
            .as_ref()
            .and_then(|s| s.expected_sha256)
            .or_else(|| self.binary_sha256.map(|b| *b.as_sha256()))
    }
}

/// Structured proof returned by [`Sandbox::prove`] recording which invariants were verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub tier: IsolationTier,
    pub backend: BackendKind,
    pub hypervisor_available: bool,
    pub no_libkrunfw: bool,
    pub host_confinement_active: bool,
    pub no_inet_in_guest: bool,
    pub readonly_disks: bool,
    pub vsock_isolated: bool,
    pub max_vcpus: Option<u32>,
}

impl Proof {
    /// True when every invariant required for `microvm-strict` is proven.
    pub const fn is_strict_complete(&self) -> bool {
        matches!(self.tier, IsolationTier::MicrovmStrict)
            && self.hypervisor_available
            && self.no_libkrunfw
            && self.host_confinement_active
            && self.no_inet_in_guest
            && self.readonly_disks
            && self.vsock_isolated
    }
}

impl fmt::Display for Proof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "tier={}", self.tier)?;
        writeln!(f, "backend={}", self.backend)?;
        writeln!(f, "hypervisor_available={}", self.hypervisor_available)?;
        writeln!(f, "no_libkrunfw={}", self.no_libkrunfw)?;
        writeln!(
            f,
            "host_confinement_active={}",
            self.host_confinement_active
        )?;
        writeln!(f, "no_inet_in_guest={}", self.no_inet_in_guest)?;
        writeln!(f, "readonly_disks={}", self.readonly_disks)?;
        writeln!(f, "vsock_isolated={}", self.vsock_isolated)?;
        if let Some(max) = self.max_vcpus {
            writeln!(f, "max_vcpus={max}")?;
        }
        Ok(())
    }
}

/// Typed reason why a [`Sandbox`] refused its declared tier (`INV-TIER-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusalReason {
    HypervisorUnavailable,
    LibkrunUnavailable,
    LibkrunfwDetected,
    LibkrunFeatureMismatch,
    ConfinementFailed,
    GuestProbeFailed,
    UnsupportedPlatform,
    ZoneNotAllowedForBackend,
    ToolUnavailable,
    IoError,
}

impl RefusalReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HypervisorUnavailable => "hypervisor_unavailable",
            Self::LibkrunUnavailable => "libkrun_unavailable",
            Self::LibkrunfwDetected => "libkrunfw_detected",
            Self::LibkrunFeatureMismatch => "libkrun_feature_mismatch",
            Self::ConfinementFailed => "confinement_failed",
            Self::GuestProbeFailed => "guest_probe_failed",
            Self::UnsupportedPlatform => "unsupported_platform",
            Self::ZoneNotAllowedForBackend => "zone_not_allowed_for_backend",
            Self::ToolUnavailable => "tool_unavailable",
            Self::IoError => "io_error",
        }
    }
}

impl fmt::Display for RefusalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Refusal returned by [`Sandbox::prove`] when a tier cannot be proven (`INV-TIER-1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub tier: IsolationTier,
    pub backend: BackendKind,
    pub reason: RefusalReason,
    pub detail: String,
}

impl Refusal {
    pub fn new(
        tier: IsolationTier,
        backend: BackendKind,
        reason: RefusalReason,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            tier,
            backend,
            reason,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "sandbox refusal (backend={}, tier={}, reason={}): {}",
            self.backend, self.tier, self.reason, self.detail
        )
    }
}

impl std::error::Error for Refusal {}

/// Error returned when launching or configuring a VM fails.
#[derive(Debug)]
pub enum LaunchError {
    InvalidSpec(String),
    Refused(Refusal),
    HashMismatch {
        label: &'static str,
        expected: Sha256,
        actual: Sha256,
    },
    WritableFdRejected {
        label: &'static str,
    },
    ConfinementSetup(String),
    KrunApi {
        func: &'static str,
        errno: i32,
    },
    SpawnFailed(String),
    Io(io::Error),
}

impl fmt::Display for LaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSpec(msg) => write!(f, "invalid VmSpec: {msg}"),
            Self::Refused(r) => write!(f, "{r}"),
            Self::HashMismatch {
                label,
                expected,
                actual,
            } => write!(
                f,
                "SHA-256 mismatch for {label}: expected {expected}, got {actual}"
            ),
            Self::WritableFdRejected { label } => {
                write!(f, "inherited fd for {label} is not O_RDONLY (INV-OPEN-2)")
            }
            Self::ConfinementSetup(msg) => write!(f, "host confinement setup failed: {msg}"),
            Self::KrunApi { func, errno } => write!(f, "libkrun {func} failed with errno {errno}"),
            Self::SpawnFailed(msg) => write!(f, "failed to spawn VM host process: {msg}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for LaunchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Refused(r) => Some(r),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Refusal> for LaunchError {
    fn from(r: Refusal) -> Self {
        Self::Refused(r)
    }
}

impl From<io::Error> for LaunchError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Handle to a running single-VM child process (`lyse-vmm` or `lyse-jail`).
///
/// Dropping a `VmHandle` terminates and reaps the child process if it is still
/// running, preventing orphan microVMs (critical for ephemeral Zone 2B checks).
#[derive(Debug)]
pub struct VmHandle {
    child: Option<Child>,
    pid: u32,
    zone: VmZone,
    tier: IsolationTier,
    vsock_socket: PathBuf,
    binary_sha256: Option<BinarySha256>,
}

impl VmHandle {
    pub fn new(
        child: Child,
        zone: VmZone,
        tier: IsolationTier,
        vsock_socket: PathBuf,
        binary_sha256: Option<BinarySha256>,
    ) -> Self {
        let pid = child.id();
        Self {
            child: Some(child),
            pid,
            zone,
            tier,
            vsock_socket,
            binary_sha256,
        }
    }

    pub const fn pid(&self) -> u32 {
        self.pid
    }

    pub const fn zone(&self) -> VmZone {
        self.zone
    }

    pub const fn tier(&self) -> IsolationTier {
        self.tier
    }

    pub fn vsock_socket(&self) -> &Path {
        &self.vsock_socket
    }

    pub const fn binary_sha256(&self) -> Option<BinarySha256> {
        self.binary_sha256
    }

    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.as_mut().and_then(|c| c.stdout.take())
    }

    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.as_mut().and_then(|c| c.stderr.take())
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match self.child.as_mut() {
            Some(c) => c.try_wait(),
            None => Ok(None),
        }
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        let mut child = self.child.take().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "VmHandle already waited")
        })?;
        child.wait()
    }

    pub fn kill(&mut self) -> io::Result<()> {
        if let Some(ref mut child) = self.child {
            child.kill()?;
        }
        Ok(())
    }

    pub fn kill_and_wait(&mut self) -> io::Result<ExitStatus> {
        let mut child = self.child.take().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "VmHandle already waited")
        })?;
        let _ = child.kill();
        child.wait()
    }

    /// Detach and return the underlying [`Child`] without killing it on drop.
    pub fn into_child(mut self) -> Option<Child> {
        self.child.take()
    }
}

impl Drop for VmHandle {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take()
            && let Ok(None) = child.try_wait()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> VmSpec {
        VmSpec {
            zone: VmZone::Zone2A,
            binary_sha256: Some(BinarySha256::digest(b"sample")),
            vcpus: 1,
            ram_mib: 256,
            kernel: FileSource::Path(PathBuf::from("/nix/store/kernel/Image")),
            kernel_format: KernelFormat::Raw,
            initramfs: Some(FileSource::Path(PathBuf::from(
                "/nix/store/initramfs.cpio.gz",
            ))),
            cmdline: "quiet panic=-1".to_string(),
            rootfs: Some(DiskAttachment {
                block_id: "vda".to_string(),
                source: FileSource::Path(PathBuf::from("/var/lib/lyse/images/zone2a.raw")),
                expected_sha256: Some(Sha256::digest(b"rootfs")),
            }),
            sample: Some(DiskAttachment {
                block_id: "vdb".to_string(),
                source: FileSource::Path(PathBuf::from("/var/lib/lyse/samples/abc")),
                expected_sha256: Some(Sha256::digest(b"sample")),
            }),
            vsock: VsockEndpoint::new(5000, "/var/run/lyse/vm1.sock"),
            scratch_quota_mib: DEFAULT_SCRATCH_QUOTA_MIB,
            #[cfg(debug_assertions)]
            debug_console_stdout: false,
        }
    }

    #[test]
    fn valid_spec_passes_validation() {
        let spec = sample_spec();
        spec.validate().expect("valid spec should pass");
    }

    #[test]
    fn rootfs_without_sha256_is_rejected() {
        let mut spec = sample_spec();
        spec.rootfs.as_mut().unwrap().expected_sha256 = None;
        let err = spec.validate().unwrap_err();
        assert!(matches!(err, LaunchError::InvalidSpec(_)));
    }

    #[test]
    fn duplicate_block_ids_rejected() {
        let mut spec = sample_spec();
        spec.sample.as_mut().unwrap().block_id = "vda".to_string();
        assert!(matches!(spec.validate(), Err(LaunchError::InvalidSpec(_))));
    }

    #[test]
    fn mismatched_sample_and_binary_sha256_rejected() {
        let mut spec = sample_spec();
        spec.sample.as_mut().unwrap().expected_sha256 = Some(Sha256::digest(b"other"));
        assert!(matches!(spec.validate(), Err(LaunchError::InvalidSpec(_))));
    }

    #[test]
    fn inherited_fd_below_3_rejected() {
        let mut spec = sample_spec();
        spec.kernel = FileSource::InheritedFd(2);
        assert!(matches!(spec.validate(), Err(LaunchError::InvalidSpec(_))));
    }

    #[test]
    fn zero_vsock_port_rejected() {
        let mut spec = sample_spec();
        spec.vsock.port = 0;
        assert!(matches!(spec.validate(), Err(LaunchError::InvalidSpec(_))));
    }

    #[test]
    fn zone_and_kernel_format_roundtrip() {
        for z in [VmZone::Zone2A, VmZone::Zone2B, VmZone::Zone3] {
            assert_eq!(z.to_string().parse::<VmZone>().unwrap(), z);
            assert_eq!(VmZone::from_u8(z.as_u8()), Some(z));
        }
        for f in [
            KernelFormat::Raw,
            KernelFormat::Elf,
            KernelFormat::PeGz,
            KernelFormat::ImageBz2,
            KernelFormat::ImageGz,
            KernelFormat::ImageZstd,
        ] {
            assert_eq!(f.to_string().parse::<KernelFormat>().unwrap(), f);
            assert_eq!(KernelFormat::from_u32(f as u32), Some(f));
        }
    }
}
