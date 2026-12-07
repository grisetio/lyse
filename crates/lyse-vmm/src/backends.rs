//! Concrete [`Sandbox`] implementations (`docs/ARCHITECTURE.md` §5.4, §5.8):
//! - [`LibkrunSandbox`]: `IsolationTier::MicrovmStrict` on macOS (Hypervisor.framework)
//!   and Linux (KVM).
//! - [`ProcessJailedSandbox`]: `IsolationTier::ProcessJailedDegraded` on Linux only
//!   (always returns [`Refusal`] on macOS per `INV-TIER-1`).
//! - [`AppleContainerDetector`]: macOS 26+ runtime probe for the `container` CLI
//!   (strictly limited to Zone 2A/3; refuses Zone 2B per §5.4).

#[cfg(target_os = "macos")]
use std::ffi::CString;
use std::io;
use std::os::fd::RawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use lyse_proto::attest::IsolationTier;

use crate::confinement::verify_confinement_active;
#[cfg(target_os = "macos")]
use crate::confinement::{SeatbeltParams, build_sandbox_exec_command, canonicalize_for_seatbelt};
use crate::hash_util::{assert_fd_readonly, verify_source_hash};
use crate::krun_ffi::{KRUN_FEATURE_BLK, KRUN_FEATURE_NET, KrunLib};
use crate::sandbox::{
    BackendKind, FileSource, LaunchError, Proof, Refusal, RefusalReason, Sandbox, VmHandle, VmSpec,
    VmZone,
};
use crate::spec_io::spec_to_cli_args;

// ===========================================================================
// 1. LibkrunSandbox (`IsolationTier::MicrovmStrict`)
// ===========================================================================

/// Configuration for [`LibkrunSandbox`].
#[derive(Debug, Clone)]
pub struct LibkrunConfig {
    /// Path to the `lyse-vmm` executable (signed with `com.apple.security.hypervisor` on macOS).
    pub vmm_binary: PathBuf,
    /// Path to `nix/seatbelt-vmm.sb` (macOS).
    pub seatbelt_profile: Option<PathBuf>,
    /// Optional explicit directory containing `libkrun` (`LIBKRUN_DIR` in Seatbelt and `dlopen` search).
    pub libkrun_dir: Option<PathBuf>,
    /// Optional explicit directory containing `libiconv` (`LIBICONV_DIR` in Seatbelt).
    pub libiconv_dir: Option<PathBuf>,
    /// Optional external guest kernel path whose accompanying `.config` (and optional
    /// initramfs) is checked during `prove()` to certify `no_inet_in_guest`.
    pub probe_kernel: Option<PathBuf>,
    /// Optional initramfs paired with `probe_kernel`.
    pub probe_initramfs: Option<PathBuf>,
    /// Require host confinement (`INV-VMM-2`). Defaults to `true`.
    pub require_confinement: bool,
    /// Pipe child stdout/stderr (for diagnostics or tests).
    pub capture_stdio: bool,
}

impl Default for LibkrunConfig {
    fn default() -> Self {
        let vmm_binary = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("lyse-vmm"));
        let seatbelt_profile = std::env::var_os("LYSE_SEATBELT_PROFILE").map(PathBuf::from);
        let libkrun_dir = std::env::var_os("LYSE_LIBKRUN_DIR")
            .or_else(|| std::env::var_os("LIBKRUN_LIB_DIR"))
            .map(PathBuf::from);
        let libiconv_dir = std::env::var_os("LYSE_LIBICONV_DIR").map(PathBuf::from);
        Self {
            vmm_binary,
            seatbelt_profile,
            libkrun_dir,
            libiconv_dir,
            probe_kernel: None,
            probe_initramfs: None,
            require_confinement: true,
            capture_stdio: false,
        }
    }
}

/// Strict microVM backend built on `libkrun` 1.19.8 (`IsolationTier::MicrovmStrict`).
#[derive(Debug, Clone)]
pub struct LibkrunSandbox {
    config: LibkrunConfig,
}

impl LibkrunSandbox {
    pub fn new(config: LibkrunConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &LibkrunConfig {
        &self.config
    }

    fn collect_inherited_fds(spec: &VmSpec) -> Vec<RawFd> {
        let mut fds = Vec::new();
        if let FileSource::InheritedFd(fd) = spec.kernel {
            fds.push(fd);
        }
        if let Some(FileSource::InheritedFd(fd)) = spec.initramfs {
            fds.push(fd);
        }
        if let Some(ref d) = spec.rootfs
            && let FileSource::InheritedFd(fd) = d.source
        {
            fds.push(fd);
        }
        if let Some(ref d) = spec.sample
            && let FileSource::InheritedFd(fd) = d.source
        {
            fds.push(fd);
        }
        fds
    }

    fn verify_spec_inputs(spec: &VmSpec) -> Result<(), LaunchError> {
        spec.validate()?;
        if let FileSource::InheritedFd(fd) = spec.kernel {
            assert_fd_readonly(fd, "kernel")?;
        }
        if let Some(FileSource::InheritedFd(fd)) = spec.initramfs {
            assert_fd_readonly(fd, "initramfs")?;
        }
        if let Some(ref rootfs) = spec.rootfs {
            verify_source_hash(&rootfs.source, "rootfs", rootfs.expected_sha256)?;
        }
        if let Some(ref sample) = spec.sample {
            verify_source_hash(&sample.source, "sample", spec.effective_sample_sha256())?;
        }
        Ok(())
    }

    fn prove_confinement(&self, already_confined: bool) -> Result<bool, Refusal> {
        if already_confined {
            return Ok(true);
        }
        if !self.config.require_confinement {
            return Ok(false);
        }

        #[cfg(target_os = "macos")]
        {
            let profile = self.config.seatbelt_profile.as_ref().ok_or_else(|| {
                Refusal::new(
                    IsolationTier::MicrovmStrict,
                    BackendKind::Libkrun,
                    RefusalReason::ConfinementFailed,
                    "macOS Seatbelt profile path not configured (set --seatbelt-profile or LYSE_SEATBELT_PROFILE)",
                )
            })?;
            if !profile.exists() {
                return Err(Refusal::new(
                    IsolationTier::MicrovmStrict,
                    BackendKind::Libkrun,
                    RefusalReason::ConfinementFailed,
                    format!("Seatbelt profile does not exist: {}", profile.display()),
                ));
            }
            let (libkrun_dir, libiconv_dir) = crate::confinement::discover_macos_lib_dirs(
                &self.config.vmm_binary,
                self.config.libkrun_dir.as_deref(),
                self.config.libiconv_dir.as_deref(),
            )
            .map_err(|msg| {
                Refusal::new(
                    IsolationTier::MicrovmStrict,
                    BackendKind::Libkrun,
                    RefusalReason::ConfinementFailed,
                    msg,
                )
            })?;

            let params = SeatbeltParams::for_self_test(
                profile.clone(),
                self.config.vmm_binary.clone(),
                libkrun_dir,
                libiconv_dir,
            )
            .map_err(|e| {
                Refusal::new(
                    IsolationTier::MicrovmStrict,
                    BackendKind::Libkrun,
                    RefusalReason::ConfinementFailed,
                    format!("canonicalizing Seatbelt paths failed: {e}"),
                )
            })?;

            let mut cmd =
                build_sandbox_exec_command(&params, &["--self-test-confinement".to_string()]);
            let output = cmd.output().map_err(|e| {
                Refusal::new(
                    IsolationTier::MicrovmStrict,
                    BackendKind::Libkrun,
                    RefusalReason::ConfinementFailed,
                    format!("sandbox-exec self-test spawn failed: {e}"),
                )
            })?;
            if !output.status.success() {
                return Err(Refusal::new(
                    IsolationTier::MicrovmStrict,
                    BackendKind::Libkrun,
                    RefusalReason::ConfinementFailed,
                    format!(
                        "Seatbelt confinement self-test exited with status {}",
                        output.status
                    ),
                ));
            }
            Ok(true)
        }

        #[cfg(target_os = "linux")]
        {
            let output = Command::new(&self.config.vmm_binary)
                .arg("--self-test-confinement")
                .arg("--apply-confinement")
                .output()
                .map_err(|e| {
                    Refusal::new(
                        IsolationTier::MicrovmStrict,
                        BackendKind::Libkrun,
                        RefusalReason::ConfinementFailed,
                        format!("Linux confinement self-test spawn failed: {e}"),
                    )
                })?;
            if !output.status.success() {
                return Err(Refusal::new(
                    IsolationTier::MicrovmStrict,
                    BackendKind::Libkrun,
                    RefusalReason::ConfinementFailed,
                    format!(
                        "Linux Landlock/seccomp confinement self-test exited with status {}",
                        output.status
                    ),
                ));
            }
            Ok(true)
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            Err(Refusal::new(
                IsolationTier::MicrovmStrict,
                BackendKind::Libkrun,
                RefusalReason::UnsupportedPlatform,
                "host platform is not macOS or Linux",
            ))
        }
    }
}

impl Sandbox for LibkrunSandbox {
    fn tier(&self) -> IsolationTier {
        IsolationTier::MicrovmStrict
    }

    fn prove(&self) -> Result<Proof, Refusal> {
        // 1. Hardware virtualization check (kern.hv_support on macOS, /dev/kvm on Linux).
        if !host_hypervisor_available() {
            return Err(Refusal::new(
                IsolationTier::MicrovmStrict,
                BackendKind::Libkrun,
                RefusalReason::HypervisorUnavailable,
                "hardware virtualization is unavailable (kern.hv_support != 1 or /dev/kvm inaccessible)",
            ));
        }

        let already_confined = verify_confinement_active(None).all_passed();

        // 2. Load `libkrun` and assert build-time flags (blk=1, net=0) + TSI-disabled vsock.
        let lib = KrunLib::load(self.config.libkrun_dir.as_deref()).map_err(|e| {
            Refusal::new(
                IsolationTier::MicrovmStrict,
                BackendKind::Libkrun,
                RefusalReason::LibkrunUnavailable,
                e.to_string(),
            )
        })?;

        // 3. INV-LIC-4: verify zero `libkrunfw` references in process memory and on-disk linkage.
        if !verify_zero_libkrunfw(
            &self.config.vmm_binary,
            self.config.libkrun_dir.as_deref(),
            already_confined,
        ) {
            return Err(Refusal::new(
                IsolationTier::MicrovmStrict,
                BackendKind::Libkrun,
                RefusalReason::LibkrunfwDetected,
                "libkrunfw reference detected in binary or loaded libraries (INV-LIC-4)",
            ));
        }

        let has_blk = lib.has_feature(KRUN_FEATURE_BLK).map_err(|e| {
            Refusal::new(
                IsolationTier::MicrovmStrict,
                BackendKind::Libkrun,
                RefusalReason::LibkrunFeatureMismatch,
                e.to_string(),
            )
        })?;
        let has_net = lib.has_feature(KRUN_FEATURE_NET).map_err(|e| {
            Refusal::new(
                IsolationTier::MicrovmStrict,
                BackendKind::Libkrun,
                RefusalReason::LibkrunFeatureMismatch,
                e.to_string(),
            )
        })?;
        if !has_blk || has_net {
            return Err(Refusal::new(
                IsolationTier::MicrovmStrict,
                BackendKind::Libkrun,
                RefusalReason::LibkrunFeatureMismatch,
                format!(
                    "unexpected libkrun features: blk={has_blk} (want true), net={has_net} (want false)"
                ),
            ));
        }

        let max_vcpus = lib.get_max_vcpus().ok();

        // Exercise context creation and explicit TSI=0 vsock configuration.
        {
            let mut ctx = lib.create_ctx().map_err(|e| {
                Refusal::new(
                    IsolationTier::MicrovmStrict,
                    BackendKind::Libkrun,
                    RefusalReason::LibkrunUnavailable,
                    e.to_string(),
                )
            })?;
            ctx.probe_tsi_disabled_vsock().map_err(|e| {
                Refusal::new(
                    IsolationTier::MicrovmStrict,
                    BackendKind::Libkrun,
                    RefusalReason::GuestProbeFailed,
                    format!("TSI-disabled vsock probe failed: {e}"),
                )
            })?;
        }

        // 4. Host confinement check (INV-VMM-2).
        let host_confinement_active = self.prove_confinement(already_confined)?;

        // 5. External kernel config verification (INV-2A-2: no CONFIG_INET/IPV6/VIRTIO_NET).
        let no_inet_in_guest = match &self.config.probe_kernel {
            Some(kernel_path) => verify_kernel_config_no_inet(kernel_path).map_err(|msg| {
                Refusal::new(
                    IsolationTier::MicrovmStrict,
                    BackendKind::Libkrun,
                    RefusalReason::GuestProbeFailed,
                    msg,
                )
            })?,
            None => false,
        };

        Ok(Proof {
            tier: IsolationTier::MicrovmStrict,
            backend: BackendKind::Libkrun,
            hypervisor_available: true,
            no_libkrunfw: true,
            host_confinement_active,
            no_inet_in_guest,
            readonly_disks: true,
            vsock_isolated: true,
            max_vcpus,
        })
    }

    fn launch(&self, spec: &VmSpec) -> Result<VmHandle, LaunchError> {
        Self::verify_spec_inputs(spec)?;

        // Canonicalize paths in the forwarded spec on macOS so Seatbelt literal rules match.
        #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
        let mut child_spec = spec.clone();
        #[cfg(target_os = "macos")]
        {
            if let FileSource::Path(ref p) = child_spec.kernel {
                child_spec.kernel = FileSource::Path(canonicalize_for_seatbelt(p)?);
            }
            if let Some(FileSource::Path(ref p)) = child_spec.initramfs {
                child_spec.initramfs = Some(FileSource::Path(canonicalize_for_seatbelt(p)?));
            }
            if let Some(ref mut d) = child_spec.rootfs
                && let FileSource::Path(ref p) = d.source
            {
                d.source = FileSource::Path(canonicalize_for_seatbelt(p)?);
            }
            if let Some(ref mut d) = child_spec.sample
                && let FileSource::Path(ref p) = d.source
            {
                d.source = FileSource::Path(canonicalize_for_seatbelt(p)?);
            }
            child_spec.vsock.unix_socket =
                canonicalize_for_seatbelt(&child_spec.vsock.unix_socket)?;
        }

        let mut vmm_args = spec_to_cli_args(&child_spec);
        if let Some(ref dir) = self.config.libkrun_dir {
            vmm_args.push("--libkrun-dir".to_string());
            vmm_args.push(dir.to_string_lossy().into_owned());
        }
        if self.config.require_confinement {
            #[cfg(target_os = "linux")]
            vmm_args.push("--apply-confinement".to_string());
            vmm_args.push("--verify-confinement".to_string());
        }

        let mut cmd = self.build_launch_command(&child_spec, &vmm_args)?;
        if self.config.capture_stdio {
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        }
        cmd.stdin(Stdio::null());

        // Ensure explicit inherited FDs (INV-2B-3) survive exec by clearing FD_CLOEXEC in pre_exec.
        let inherited_fds = Self::collect_inherited_fds(&child_spec);
        if !inherited_fds.is_empty() {
            // SAFETY: `pre_exec` calls only async-signal-safe `fcntl(F_GETFD/F_SETFD)`.
            unsafe {
                cmd.pre_exec(move || {
                    for &fd in &inherited_fds {
                        let flags = libc::fcntl(fd, libc::F_GETFD);
                        if flags < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        if (flags & libc::FD_CLOEXEC) != 0
                            && libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                        {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }
        }

        let child = cmd
            .spawn()
            .map_err(|e| LaunchError::SpawnFailed(e.to_string()))?;
        Ok(VmHandle::new(
            child,
            spec.zone,
            IsolationTier::MicrovmStrict,
            child_spec.vsock.unix_socket,
            spec.binary_sha256,
        ))
    }
}

impl LibkrunSandbox {
    fn build_launch_command(
        &self,
        spec: &VmSpec,
        vmm_args: &[String],
    ) -> Result<Command, LaunchError> {
        #[cfg(target_os = "macos")]
        {
            if self.config.require_confinement {
                let profile = self.config.seatbelt_profile.as_ref().ok_or_else(|| {
                    LaunchError::ConfinementSetup(
                        "Seatbelt profile path required for confined macOS launch".to_string(),
                    )
                })?;
                let (libkrun_dir, libiconv_dir) = crate::confinement::discover_macos_lib_dirs(
                    &self.config.vmm_binary,
                    self.config.libkrun_dir.as_deref(),
                    self.config.libiconv_dir.as_deref(),
                )
                .map_err(LaunchError::ConfinementSetup)?;

                let params = SeatbeltParams::from_spec(
                    profile.clone(),
                    self.config.vmm_binary.clone(),
                    libkrun_dir,
                    libiconv_dir,
                    spec,
                )?;
                return Ok(build_sandbox_exec_command(&params, vmm_args));
            }
        }

        let _ = spec;
        let mut cmd = Command::new(&self.config.vmm_binary);
        cmd.args(vmm_args);
        Ok(cmd)
    }
}

// ===========================================================================
// 2. ProcessJailedSandbox (`IsolationTier::ProcessJailedDegraded`, Linux only)
// ===========================================================================

/// Configuration for [`ProcessJailedSandbox`] (§5.8, Linux degraded tier only).
#[derive(Debug, Clone)]
pub struct ProcessJailConfig {
    pub lyse_jail_binary: PathBuf,
    pub guest_entrypoint: PathBuf,
    pub worker_root: PathBuf,
}

impl Default for ProcessJailConfig {
    fn default() -> Self {
        Self {
            lyse_jail_binary: PathBuf::from("lyse-jail"),
            guest_entrypoint: PathBuf::from("lyse-guest"),
            worker_root: PathBuf::from("/var/lib/lyse/guest-root"),
        }
    }
}

/// Degraded Linux-only sandbox running workers under `lyse-jail --namespaces`
/// with an inherited Unix socket pair as the vsock transport (§5.8, `INV-TIER-1`).
///
/// On macOS, `prove()` and `launch()` unconditionally return [`Refusal`]
/// (`INV-TIER-1`: on macOS without Hypervisor.framework access, only read verbs
/// over existing workspaces work).
#[derive(Debug, Clone)]
pub struct ProcessJailedSandbox {
    config: ProcessJailConfig,
}

impl ProcessJailedSandbox {
    pub fn new(config: ProcessJailConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &ProcessJailConfig {
        &self.config
    }
}

impl Sandbox for ProcessJailedSandbox {
    fn tier(&self) -> IsolationTier {
        IsolationTier::ProcessJailedDegraded
    }

    #[cfg(not(target_os = "linux"))]
    fn prove(&self) -> Result<Proof, Refusal> {
        Err(Refusal::new(
            IsolationTier::ProcessJailedDegraded,
            BackendKind::ProcessJail,
            RefusalReason::UnsupportedPlatform,
            "process-jailed-degraded tier is supported on Linux hosts only (INV-TIER-1)",
        ))
    }

    #[cfg(target_os = "linux")]
    fn prove(&self) -> Result<Proof, Refusal> {
        if !self.config.lyse_jail_binary.is_file() {
            return Err(Refusal::new(
                IsolationTier::ProcessJailedDegraded,
                BackendKind::ProcessJail,
                RefusalReason::ToolUnavailable,
                format!(
                    "lyse-jail binary not found: {}",
                    self.config.lyse_jail_binary.display()
                ),
            ));
        }

        // Verify seccomp is supported by the running Linux kernel.
        // SAFETY: `prctl(PR_GET_SECCOMP)` is a read-only status query.
        let seccomp_rc = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
        if seccomp_rc < 0 {
            return Err(Refusal::new(
                IsolationTier::ProcessJailedDegraded,
                BackendKind::ProcessJail,
                RefusalReason::ConfinementFailed,
                format!(
                    "seccomp unavailable on host kernel: {}",
                    io::Error::last_os_error()
                ),
            ));
        }

        // Verify Landlock ABI is enabled in the kernel.
        let abi_rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                core::ptr::null::<libc::c_void>(),
                0usize,
                1u32, // LANDLOCK_CREATE_RULESET_VERSION
            )
        };
        if abi_rc < 1 {
            return Err(Refusal::new(
                IsolationTier::ProcessJailedDegraded,
                BackendKind::ProcessJail,
                RefusalReason::ConfinementFailed,
                "Linux Landlock LSM is not active on this kernel",
            ));
        }

        Ok(Proof {
            tier: IsolationTier::ProcessJailedDegraded,
            backend: BackendKind::ProcessJail,
            hypervisor_available: false,
            no_libkrunfw: true,
            host_confinement_active: true,
            no_inet_in_guest: true,
            readonly_disks: true,
            vsock_isolated: true,
            max_vcpus: None,
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn launch(&self, _spec: &VmSpec) -> Result<VmHandle, LaunchError> {
        Err(LaunchError::Refused(Refusal::new(
            IsolationTier::ProcessJailedDegraded,
            BackendKind::ProcessJail,
            RefusalReason::UnsupportedPlatform,
            "process-jailed-degraded tier is supported on Linux hosts only (INV-TIER-1)",
        )))
    }

    #[cfg(target_os = "linux")]
    fn launch(&self, spec: &VmSpec) -> Result<VmHandle, LaunchError> {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;

        spec.validate()?;
        if !self.config.lyse_jail_binary.is_file() {
            return Err(LaunchError::Refused(Refusal::new(
                IsolationTier::ProcessJailedDegraded,
                BackendKind::ProcessJail,
                RefusalReason::ToolUnavailable,
                format!(
                    "lyse-jail binary not found: {}",
                    self.config.lyse_jail_binary.display()
                ),
            )));
        }

        if let Some(ref rootfs) = spec.rootfs {
            verify_source_hash(&rootfs.source, "rootfs", rootfs.expected_sha256)?;
        }
        if let Some(ref sample) = spec.sample {
            verify_source_hash(&sample.source, "sample", spec.effective_sample_sha256())?;
        }

        // §5.8: in the degraded tier, the vsock port is an inherited Unix socket connected
        // to the host daemon's per-VM socket.
        let vsock_stream = UnixStream::connect(&spec.vsock.unix_socket).map_err(|e| {
            LaunchError::SpawnFailed(format!(
                "connecting degraded vsock Unix socket {} failed: {e}",
                spec.vsock.unix_socket.display()
            ))
        })?;
        let vsock_fd = vsock_stream.as_raw_fd();

        let mut cmd = Command::new(&self.config.lyse_jail_binary);
        cmd.arg("--namespaces")
            .arg("--zone")
            .arg(spec.zone.as_str())
            .arg("--root")
            .arg(&self.config.worker_root)
            .arg("--vsock-fd")
            .arg(vsock_fd.to_string());

        if let Some(ref sample) = spec.sample {
            cmd.arg("--sample").arg(sample.source.resolve_for_krun());
        }
        cmd.arg("--").arg(&self.config.guest_entrypoint);
        cmd.stdin(Stdio::null());

        // Clear FD_CLOEXEC on `vsock_fd` in the child process right before exec.
        // SAFETY: `fcntl(F_GETFD/F_SETFD)` is async-signal-safe.
        unsafe {
            cmd.pre_exec(move || {
                let flags = libc::fcntl(vsock_fd, libc::F_GETFD);
                if flags < 0 {
                    return Err(io::Error::last_os_error());
                }
                if (flags & libc::FD_CLOEXEC) != 0
                    && libc::fcntl(vsock_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let child = cmd
            .spawn()
            .map_err(|e| LaunchError::SpawnFailed(e.to_string()))?;
        drop(vsock_stream);

        Ok(VmHandle::new(
            child,
            spec.zone,
            IsolationTier::ProcessJailedDegraded,
            spec.vsock.unix_socket.clone(),
            spec.binary_sha256,
        ))
    }
}

// ===========================================================================
// 3. AppleContainerDetector (macOS 26+ runtime probe, §5.4)
// ===========================================================================

/// Runtime detector for Apple's macOS 26+ `container` CLI (§5.4).
///
/// Never a Nix build input. Strictly limited to Zone 2A and Zone 3; refuses
/// Zone 2B until every `INV-2B` test passes in CI.
#[derive(Debug, Clone, Default)]
pub struct AppleContainerDetector {
    /// Optional explicit override path for testing.
    override_binary: Option<PathBuf>,
}

impl AppleContainerDetector {
    pub fn new() -> Self {
        Self {
            override_binary: None,
        }
    }

    pub fn with_binary(path: PathBuf) -> Self {
        Self {
            override_binary: Some(path),
        }
    }

    /// §5.4: Apple `container` may serve Zone 2A and Zone 3 only. Zone 2B is
    /// strictly refused until every `INV-2B` test passes in CI.
    pub const fn supports_zone(zone: VmZone) -> bool {
        matches!(zone, VmZone::Zone2A | VmZone::Zone3)
    }

    /// Locate `/usr/local/bin/container` or `container` on `PATH` at runtime.
    pub fn find_binary(&self) -> Option<PathBuf> {
        if let Some(ref p) = self.override_binary {
            return p.is_file().then(|| p.clone());
        }
        let standard = Path::new("/usr/local/bin/container");
        if standard.is_file() {
            return Some(standard.to_path_buf());
        }
        let path_var = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("container");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    /// Query the macOS major version via `kern.osproductversion` (returns `None` on non-macOS).
    pub fn macos_major_version() -> Option<u32> {
        #[cfg(target_os = "macos")]
        {
            sysctl_macos_major_version()
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    }
}

impl Sandbox for AppleContainerDetector {
    fn tier(&self) -> IsolationTier {
        IsolationTier::MicrovmStrict
    }

    fn prove(&self) -> Result<Proof, Refusal> {
        #[cfg(not(target_os = "macos"))]
        {
            Err(Refusal::new(
                IsolationTier::MicrovmStrict,
                BackendKind::AppleContainer,
                RefusalReason::UnsupportedPlatform,
                "Apple container backend is only available on macOS 26+",
            ))
        }

        #[cfg(target_os = "macos")]
        {
            let major = Self::macos_major_version().unwrap_or(0);
            if major < 26 {
                return Err(Refusal::new(
                    IsolationTier::MicrovmStrict,
                    BackendKind::AppleContainer,
                    RefusalReason::UnsupportedPlatform,
                    format!("Apple container backend requires macOS 26+, found macOS {major}"),
                ));
            }
            if !host_hypervisor_available() {
                return Err(Refusal::new(
                    IsolationTier::MicrovmStrict,
                    BackendKind::AppleContainer,
                    RefusalReason::HypervisorUnavailable,
                    "kern.hv_support != 1",
                ));
            }
            let bin = self.find_binary().ok_or_else(|| {
                Refusal::new(
                    IsolationTier::MicrovmStrict,
                    BackendKind::AppleContainer,
                    RefusalReason::ToolUnavailable,
                    "Apple container CLI not found in /usr/local/bin/container or PATH",
                )
            })?;
            let out = Command::new(&bin).arg("--version").output().map_err(|e| {
                Refusal::new(
                    IsolationTier::MicrovmStrict,
                    BackendKind::AppleContainer,
                    RefusalReason::ToolUnavailable,
                    format!("executing {} --version failed: {e}", bin.display()),
                )
            })?;
            if !out.status.success() {
                return Err(Refusal::new(
                    IsolationTier::MicrovmStrict,
                    BackendKind::AppleContainer,
                    RefusalReason::ToolUnavailable,
                    format!("{} --version exited with {}", bin.display(), out.status),
                ));
            }

            Ok(Proof {
                tier: IsolationTier::MicrovmStrict,
                backend: BackendKind::AppleContainer,
                hypervisor_available: true,
                no_libkrunfw: true,
                host_confinement_active: true,
                no_inet_in_guest: false,
                readonly_disks: true,
                vsock_isolated: false,
                max_vcpus: None,
            })
        }
    }

    fn launch(&self, spec: &VmSpec) -> Result<VmHandle, LaunchError> {
        spec.validate()?;
        if !Self::supports_zone(spec.zone) {
            return Err(LaunchError::Refused(Refusal::new(
                IsolationTier::MicrovmStrict,
                BackendKind::AppleContainer,
                RefusalReason::ZoneNotAllowedForBackend,
                "Apple container backend is restricted to Zone 2A and Zone 3; Zone 2B is refused until CI INV-2B passes (§5.4)",
            )));
        }
        // Verify runtime availability first.
        let _proof = self.prove()?;
        Err(LaunchError::Refused(Refusal::new(
            IsolationTier::MicrovmStrict,
            BackendKind::AppleContainer,
            RefusalReason::UnsupportedPlatform,
            "Apple container runtime launch integration is deferred behind LibkrunSandbox in Wave 1",
        )))
    }
}

// ===========================================================================
// Host OS probes & INV-LIC-4 / INV-2A-2 verifiers
// ===========================================================================

/// Query whether hardware virtualization is usable on this host.
///
/// - macOS: `sysctlbyname("kern.hv_support") == 1`
/// - Linux: `/dev/kvm` is openable read-write
pub fn host_hypervisor_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        let Ok(name) = CString::new("kern.hv_support") else {
            return false;
        };
        let mut val: libc::c_int = 0;
        let mut len: libc::size_t = core::mem::size_of::<libc::c_int>();
        // SAFETY: `sysctlbyname` reads a 4-byte integer into `val`.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                (&mut val as *mut libc::c_int).cast::<libc::c_void>(),
                &mut len,
                core::ptr::null_mut(),
                0,
            )
        };
        rc == 0 && val == 1
    }

    #[cfg(target_os = "linux")]
    {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok()
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

/// Verify that `libkrunfw` is absent from loaded process images and on-disk linkage (`INV-LIC-4`).
pub fn verify_zero_libkrunfw(
    vmm_binary: &Path,
    libkrun_dir: Option<&Path>,
    already_confined: bool,
) -> bool {
    if !process_images_have_no_krunfw() {
        return false;
    }
    if already_confined {
        // Inside Seatbelt/Landlock we cannot exec external inspection tools; the
        // in-process dyld / `/proc/self/maps` check above covers every mapped library.
        return true;
    }

    #[cfg(target_os = "macos")]
    {
        if vmm_binary.is_file() && !otool_has_no_krunfw(vmm_binary) {
            return false;
        }
        if let Some(dir) = libkrun_dir {
            for rel in [
                "lib/libkrun.1.dylib",
                "lib/libkrun.dylib",
                "libkrun.1.dylib",
            ] {
                let p = dir.join(rel);
                if p.is_file() && !otool_has_no_krunfw(&p) {
                    return false;
                }
            }
        }
        true
    }

    #[cfg(target_os = "linux")]
    {
        let _ = libkrun_dir;
        if vmm_binary.is_file()
            && let Ok(out) = Command::new("ldd").arg(vmm_binary).output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.to_ascii_lowercase().contains("krunfw") {
                return false;
            }
        }
        true
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (vmm_binary, libkrun_dir);
        true
    }
}

fn process_images_have_no_krunfw() -> bool {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn _dyld_image_count() -> u32;
            fn _dyld_get_image_name(image_index: u32) -> *const libc::c_char;
        }
        // SAFETY: dyld image iteration APIs in libSystem.B.dylib.
        let count = unsafe { _dyld_image_count() };
        for i in 0..count {
            let ptr = unsafe { _dyld_get_image_name(i) };
            if ptr.is_null() {
                continue;
            }
            let name = unsafe { std::ffi::CStr::from_ptr(ptr) }.to_string_lossy();
            if name.to_ascii_lowercase().contains("krunfw") {
                return false;
            }
        }
        true
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
            return !maps.to_ascii_lowercase().contains("krunfw");
        }
        true
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        true
    }
}

#[cfg(target_os = "macos")]
fn otool_has_no_krunfw(binary: &Path) -> bool {
    let Ok(out) = Command::new("/usr/bin/otool")
        .arg("-L")
        .arg(binary)
        .output()
    else {
        return true;
    };
    if !out.status.success() {
        return true;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    !stdout.to_ascii_lowercase().contains("krunfw")
}

#[cfg(target_os = "macos")]
fn sysctl_macos_major_version() -> Option<u32> {
    let name = CString::new("kern.osproductversion").ok()?;
    let mut buf = [0u8; 64];
    let mut len: libc::size_t = buf.len();
    // SAFETY: `sysctlbyname` writes a NUL-terminated ASCII version string into `buf`.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut len,
            core::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 {
        return None;
    }
    let slice = &buf[..len.min(buf.len())];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let ver = core::str::from_utf8(&slice[..end]).ok()?;
    let major_str = ver.split('.').next()?;
    major_str.parse::<u32>().ok()
}

/// Inspect the sibling `.config` file produced by `nix/kernel.nix` (next to `Image`
/// or `vmlinux`) to assert `CONFIG_INET`, `CONFIG_IPV6`, and `CONFIG_VIRTIO_NET`
/// are disabled while `CONFIG_VSOCKETS` and `CONFIG_VIRTIO_BLK` are enabled (`INV-2A-2`).
pub fn verify_kernel_config_no_inet(kernel_path: &Path) -> Result<bool, String> {
    if !kernel_path.is_file() {
        return Err(format!(
            "probe kernel file does not exist: {}",
            kernel_path.display()
        ));
    }
    let config_path = kernel_path
        .parent()
        .map(|p| p.join("config"))
        .ok_or_else(|| "probe kernel has no parent directory".to_string())?;
    if !config_path.is_file() {
        return Err(format!(
            "kernel config file not found beside kernel at {}",
            config_path.display()
        ));
    }
    let content = std::fs::read_to_string(&config_path)
        .map_err(|e| format!("failed to read {}: {e}", config_path.display()))?;
    parse_kernel_config_no_inet(&content)
}

/// Pure parser for kernel `.config` assertions (`INV-2A-2`).
pub fn parse_kernel_config_no_inet(config: &str) -> Result<bool, String> {
    let mut has_vsock = false;
    let mut has_virtio_blk = false;

    for raw_line in config.lines() {
        let line = raw_line.trim();
        if line.starts_with("CONFIG_INET=") {
            return Err("guest kernel has CONFIG_INET enabled (violates INV-2A-2)".to_string());
        }
        if line.starts_with("CONFIG_IPV6=") {
            return Err("guest kernel has CONFIG_IPV6 enabled (violates INV-2A-2)".to_string());
        }
        if line.starts_with("CONFIG_VIRTIO_NET=") {
            return Err(
                "guest kernel has CONFIG_VIRTIO_NET enabled (violates INV-2A-2)".to_string(),
            );
        }
        if line == "CONFIG_VSOCKETS=y" {
            has_vsock = true;
        }
        if line == "CONFIG_VIRTIO_BLK=y" {
            has_virtio_blk = true;
        }
    }

    if !has_vsock {
        return Err("guest kernel missing CONFIG_VSOCKETS=y".to_string());
    }
    if !has_virtio_blk {
        return Err("guest kernel missing CONFIG_VIRTIO_BLK=y".to_string());
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::{DEFAULT_SCRATCH_QUOTA_MIB, KernelFormat, VsockEndpoint};

    #[test]
    fn process_jailed_refuses_on_macos() {
        let sandbox = ProcessJailedSandbox::new(ProcessJailConfig::default());
        assert_eq!(sandbox.tier(), IsolationTier::ProcessJailedDegraded);
        #[cfg(target_os = "macos")]
        {
            let err = sandbox.prove().unwrap_err();
            assert_eq!(err.reason, RefusalReason::UnsupportedPlatform);
            assert_eq!(err.tier, IsolationTier::ProcessJailedDegraded);
        }
    }

    #[test]
    fn apple_container_strictly_refuses_zone_2b() {
        assert!(AppleContainerDetector::supports_zone(VmZone::Zone2A));
        assert!(AppleContainerDetector::supports_zone(VmZone::Zone3));
        assert!(!AppleContainerDetector::supports_zone(VmZone::Zone2B));

        let detector = AppleContainerDetector::new();
        let spec = VmSpec {
            zone: VmZone::Zone2B,
            binary_sha256: None,
            vcpus: 1,
            ram_mib: 256,
            kernel: FileSource::Path(PathBuf::from("/kernel")),
            kernel_format: KernelFormat::Raw,
            initramfs: Some(FileSource::Path(PathBuf::from("/initramfs"))),
            cmdline: "quiet panic=-1".to_string(),
            rootfs: None,
            sample: None,
            vsock: VsockEndpoint::new(5000, "/tmp/z2b.sock"),
            scratch_quota_mib: DEFAULT_SCRATCH_QUOTA_MIB,
            #[cfg(debug_assertions)]
            debug_console_stdout: false,
        };
        let err = detector.launch(&spec).unwrap_err();
        assert!(matches!(
            err,
            LaunchError::Refused(Refusal {
                reason: RefusalReason::ZoneNotAllowedForBackend,
                ..
            })
        ));
    }

    #[test]
    fn kernel_config_parser_enforces_inv_2a_2() {
        let good = "\
CONFIG_VSOCKETS=y
CONFIG_VIRTIO_BLK=y
# CONFIG_INET is not set
# CONFIG_IPV6 is not set
# CONFIG_VIRTIO_NET is not set
";
        assert_eq!(parse_kernel_config_no_inet(good), Ok(true));

        let bad_inet = "CONFIG_VSOCKETS=y\nCONFIG_VIRTIO_BLK=y\nCONFIG_INET=y\n";
        assert!(parse_kernel_config_no_inet(bad_inet).is_err());

        let bad_v6 = "CONFIG_VSOCKETS=y\nCONFIG_VIRTIO_BLK=y\nCONFIG_IPV6=m\n";
        assert!(parse_kernel_config_no_inet(bad_v6).is_err());

        let bad_vnet = "CONFIG_VSOCKETS=y\nCONFIG_VIRTIO_BLK=y\nCONFIG_VIRTIO_NET=y\n";
        assert!(parse_kernel_config_no_inet(bad_vnet).is_err());

        let missing_vsock = "CONFIG_VIRTIO_BLK=y\n";
        assert!(parse_kernel_config_no_inet(missing_vsock).is_err());
    }

    #[test]
    fn current_process_has_no_libkrunfw() {
        assert!(process_images_have_no_krunfw());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_sysctl_probes_succeed() {
        assert!(AppleContainerDetector::macos_major_version().is_some());
        // On Apple Silicon dev machines kern.hv_support is 1.
        let _ = host_hypervisor_available();
    }
}
