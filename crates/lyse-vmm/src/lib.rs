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
