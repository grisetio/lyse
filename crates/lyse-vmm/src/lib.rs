//! `lyse-vmm`: unprivileged single-VM microVM host and [`Sandbox`] trait
//! (`docs/ARCHITECTURE.md` §5.4–§5.8, §8.3 component 5).
//!
//! Clean-room component #5:
//! - Hand-written `libkrun` 1.19.8 C FFI (`krun_ffi`) with zero `bindgen`,
//!   zero `krun-sys`, and zero `libkrunfw` (`INV-LIC-4`).
//! - Host confinement (`confinement`) via macOS Seatbelt (`nix/seatbelt-vmm.sb`)
//!   and Linux `PR_SET_NO_NEW_PRIVS` + Landlock + seccomp/netns (`INV-VMM-2`).
//! - Three [`Sandbox`] backends (`backends`): [`LibkrunSandbox`],
//!   [`ProcessJailedSandbox`] (Linux only), and [`AppleContainerDetector`]
//!   (macOS 26+ runtime probe, Zone 2A/3 only).
//! - Wave 2 Zone 3 detonation backends (`zone3`, `zone3_mobile`): Firecracker, Lume
//!   (telemetry off), cold `libkrun` or Apple `container` Linux VM, and mobile backends
//!   (`VphoneZone3`, `IosDeviceZone3`, `AndroidEmulatorZone3`, `AndroidDeviceZone3`)
//!   (§5.7, INV-3-1).

pub mod backends;
pub mod confinement;
pub mod hash_util;
pub mod krun_ffi;
pub mod sandbox;
pub mod spec_io;
pub mod zone3;
pub mod zone3_mobile;

pub use backends::{
    AppleContainerDetector, LibkrunConfig, LibkrunSandbox, ProcessJailConfig, ProcessJailedSandbox,
};
pub use confinement::{
    ConfinementReport, LinuxConfinementParams, ProbeOutcome, SeatbeltParams,
    verify_confinement_active,
};
pub use sandbox::{
    BackendKind, DEFAULT_SCRATCH_QUOTA_MIB, DEFAULT_VSOCK_PORT, DiskAttachment, FileSource,
    KernelFormat, LaunchError, Proof, Refusal, RefusalReason, Sandbox, VmHandle, VmSpec, VmZone,
    VsockEndpoint,
};
pub use zone3_mobile::{
    AndroidDeviceConfig, AndroidDeviceZone3, AndroidEmuEngine, AndroidEmulatorConfig,
    AndroidEmulatorZone3, IosDeviceConfig, IosDeviceZone3, VphoneConfig, VphoneZone3,
};
