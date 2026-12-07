//! Clean-room `libkrun` 1.19.8 C FFI declarations and safe VM builder
//! (`docs/ARCHITECTURE.md` §2.3 `INV-LIC-4`, §5.4 `INV-VMM-3`, §5.5 `INV-2A-2`/`3`,
//! §6.4 `INV-RED-5`, §8.3 component 5).
//!
//! All signatures and constants are written directly from the public
//! `include/libkrun.h` v1.19.8 header (Apache-2.0) with zero `bindgen` and zero
//! `krun-sys`.
//!
//! Safety invariants enforced structurally:
//! - `krun_set_root`, `krun_add_virtiofs*`, and `krun_add_net_*` are omitted so
//!   no host directory passthrough or virtual NIC can be configured.
//! - `libkrunfw` is never linked or opened via `dlopen` (`INV-LIC-4`).
//! - Every block device is forced to `KRUN_DISK_FORMAT_RAW` with `read_only = true`
//!   after verifying its host-side SHA-256 (`INV-VMM-3`, `INV-OPEN-2`).
//! - Explicit vsock strictly calls `krun_disable_implicit_vsock` ->
//!   `krun_add_vsock(ctx, 0)` (TSI disabled) -> `krun_add_vsock_port2` (`INV-2A-2`/`3`).
//! - Release builds disable all guest console forwarding (`INV-RED-5`).

use core::ffi::{c_char, c_int};
use core::fmt;
use std::ffi::CString;
use std::path::Path;
#[cfg(not(lyse_link_libkrun))]
use std::path::PathBuf;

use crate::hash_util::{assert_fd_readonly, verify_source_hash};
use crate::sandbox::{FileSource, LaunchError, VmSpec};

// ===========================================================================
// Constants from `include/libkrun.h` v1.19.8
// ===========================================================================

pub const KRUN_LOG_TARGET_DEFAULT: c_int = -1;
pub const KRUN_LOG_LEVEL_OFF: u32 = 0;
pub const KRUN_LOG_LEVEL_ERROR: u32 = 1;
pub const KRUN_LOG_LEVEL_WARN: u32 = 2;
pub const KRUN_LOG_LEVEL_INFO: u32 = 3;
pub const KRUN_LOG_LEVEL_DEBUG: u32 = 4;
pub const KRUN_LOG_LEVEL_TRACE: u32 = 5;

pub const KRUN_LOG_STYLE_AUTO: u32 = 0;
pub const KRUN_LOG_STYLE_ALWAYS: u32 = 1;
pub const KRUN_LOG_STYLE_NEVER: u32 = 2;
pub const KRUN_LOG_OPTION_NO_ENV: u32 = 1;

pub const KRUN_KERNEL_FORMAT_RAW: u32 = 0;
pub const KRUN_KERNEL_FORMAT_ELF: u32 = 1;
pub const KRUN_KERNEL_FORMAT_PE_GZ: u32 = 2;
pub const KRUN_KERNEL_FORMAT_IMAGE_BZ2: u32 = 3;
pub const KRUN_KERNEL_FORMAT_IMAGE_GZ: u32 = 4;
pub const KRUN_KERNEL_FORMAT_IMAGE_ZSTD: u32 = 5;

pub const KRUN_DISK_FORMAT_RAW: u32 = 0;
pub const KRUN_DISK_FORMAT_QCOW2: u32 = 1;
pub const KRUN_DISK_FORMAT_VMDK: u32 = 2;

pub const KRUN_SYNC_NONE: u32 = 0;
pub const KRUN_SYNC_RELAXED: u32 = 1;
pub const KRUN_SYNC_FULL: u32 = 2;

/// TSI flags defined by `libkrun.h`. `lyse-vmm` ALWAYS passes `0` to `krun_add_vsock`.
pub const KRUN_TSI_HIJACK_INET: u32 = 1 << 0;
pub const KRUN_TSI_HIJACK_UNIX: u32 = 1 << 1;

pub const KRUN_FEATURE_NET: u64 = 0;
pub const KRUN_FEATURE_BLK: u64 = 1;
pub const KRUN_FEATURE_INIT_BLOB: u64 = 11;

// ===========================================================================
// Error type for loading `libkrun`
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KrunLoadError {
    ForbiddenLibkrunfwPath(String),
    LibraryNotFound(String),
    MissingSymbol(&'static str),
}

impl fmt::Display for KrunLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForbiddenLibkrunfwPath(p) => {
                write!(f, "refusing to load libkrunfw path (INV-LIC-4): {p}")
            }
            Self::LibraryNotFound(msg) => write!(f, "libkrun dynamic library unavailable: {msg}"),
            Self::MissingSymbol(sym) => write!(f, "libkrun missing required symbol: {sym}"),
        }
    }
}

impl std::error::Error for KrunLoadError {}

// ===========================================================================
// Direct link-time FFI declarations (when `LIBKRUN_LIB_DIR` was set in build.rs)
// ===========================================================================

#[cfg(lyse_link_libkrun)]
#[allow(dead_code)]
mod raw {
    use core::ffi::{c_char, c_int};

    unsafe extern "C" {
        pub fn krun_set_log_level(level: u32) -> i32;
        pub fn krun_init_log(target_fd: c_int, level: u32, style: u32, options: u32) -> i32;
        pub fn krun_create_ctx() -> i32;
        pub fn krun_free_ctx(ctx_id: u32) -> i32;
        pub fn krun_set_vm_config(ctx_id: u32, num_vcpus: u8, ram_mib: u32) -> i32;
        pub fn krun_get_max_vcpus() -> i32;
        pub fn krun_has_feature(feature: u64) -> i32;
        pub fn krun_set_reset_exit_code(ctx_id: u32, code: u8) -> i32;
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        pub fn krun_get_shutdown_eventfd(ctx_id: u32) -> i32;
        pub fn krun_set_kernel(
            ctx_id: u32,
            kernel_path: *const c_char,
            kernel_format: u32,
            initramfs: *const c_char,
            cmdline: *const c_char,
        ) -> i32;
        pub fn krun_add_disk(
            ctx_id: u32,
            block_id: *const c_char,
            disk_path: *const c_char,
            read_only: bool,
        ) -> i32;
        pub fn krun_add_disk2(
            ctx_id: u32,
            block_id: *const c_char,
            disk_path: *const c_char,
            disk_format: u32,
            read_only: bool,
        ) -> i32;
        pub fn krun_add_disk3(
            ctx_id: u32,
            block_id: *const c_char,
            disk_path: *const c_char,
            disk_format: u32,
            read_only: bool,
            direct_io: bool,
            sync_mode: u32,
        ) -> i32;
        pub fn krun_disable_implicit_vsock(ctx_id: u32) -> i32;
        pub fn krun_add_vsock(ctx_id: u32, tsi_features: u32) -> i32;
        pub fn krun_add_vsock_port(ctx_id: u32, port: u32, c_filepath: *const c_char) -> i32;
        pub fn krun_add_vsock_port2(
            ctx_id: u32,
            port: u32,
            c_filepath: *const c_char,
            listen: bool,
        ) -> i32;
        pub fn krun_disable_implicit_console(ctx_id: u32) -> i32;
        pub fn krun_set_console_output(ctx_id: u32, c_filepath: *const c_char) -> i32;
        pub fn krun_add_serial_console_default(
            ctx_id: u32,
            input_fd: c_int,
            output_fd: c_int,
        ) -> i32;
        pub fn krun_add_virtio_console_default(
            ctx_id: u32,
            input_fd: c_int,
            output_fd: c_int,
            err_fd: c_int,
        ) -> i32;
        pub fn krun_set_workdir(ctx_id: u32, workdir_path: *const c_char) -> i32;
        pub fn krun_set_exec(
            ctx_id: u32,
            exec_path: *const c_char,
            argv: *const *const c_char,
            envp: *const *const c_char,
        ) -> i32;
        pub fn krun_start_enter(ctx_id: u32) -> i32;
    }
}

// ===========================================================================
// Function pointer table (used by both linked and `dlopen` modes)
// ===========================================================================

#[allow(dead_code)]
struct KrunSymbols {
    set_log_level: unsafe extern "C" fn(u32) -> i32,
    init_log: unsafe extern "C" fn(c_int, u32, u32, u32) -> i32,
    create_ctx: unsafe extern "C" fn() -> i32,
    free_ctx: unsafe extern "C" fn(u32) -> i32,
    set_vm_config: unsafe extern "C" fn(u32, u8, u32) -> i32,
    get_max_vcpus: unsafe extern "C" fn() -> i32,
    has_feature: unsafe extern "C" fn(u64) -> i32,
    set_reset_exit_code: unsafe extern "C" fn(u32, u8) -> i32,
    get_shutdown_eventfd: Option<unsafe extern "C" fn(u32) -> i32>,
    set_kernel: unsafe extern "C" fn(u32, *const c_char, u32, *const c_char, *const c_char) -> i32,
    add_disk: unsafe extern "C" fn(u32, *const c_char, *const c_char, bool) -> i32,
    add_disk2: unsafe extern "C" fn(u32, *const c_char, *const c_char, u32, bool) -> i32,
    add_disk3: Option<
        unsafe extern "C" fn(u32, *const c_char, *const c_char, u32, bool, bool, u32) -> i32,
    >,
    disable_implicit_vsock: unsafe extern "C" fn(u32) -> i32,
    add_vsock: unsafe extern "C" fn(u32, u32) -> i32,
    add_vsock_port: unsafe extern "C" fn(u32, u32, *const c_char) -> i32,
    add_vsock_port2: unsafe extern "C" fn(u32, u32, *const c_char, bool) -> i32,
    disable_implicit_console: unsafe extern "C" fn(u32) -> i32,
    set_console_output: Option<unsafe extern "C" fn(u32, *const c_char) -> i32>,
    add_serial_console_default: unsafe extern "C" fn(u32, c_int, c_int) -> i32,
    add_virtio_console_default: unsafe extern "C" fn(u32, c_int, c_int, c_int) -> i32,
    set_workdir: Option<unsafe extern "C" fn(u32, *const c_char) -> i32>,
    set_exec: Option<
        unsafe extern "C" fn(u32, *const c_char, *const *const c_char, *const *const c_char) -> i32,
    >,
    start_enter: unsafe extern "C" fn(u32) -> i32,
}

// SAFETY: `KrunSymbols` holds immutable function pointers to loaded `libkrun` C entry points.
unsafe impl Send for KrunSymbols {}
unsafe impl Sync for KrunSymbols {}

/// Loaded handle to `libkrun` 1.19.8 (either dynamically linked at build time
/// when `LIBKRUN_LIB_DIR` was provided, or loaded at runtime via `dlopen` of
/// `libkrun` only).
pub struct KrunLib {
    syms: &'static KrunSymbols,
    loaded_from: &'static str,
}

impl KrunLib {
    /// Load or return the process-wide `libkrun` symbol table.
    ///
    /// Never opens `libkrunfw` (`INV-LIC-4`).
    pub fn load(explicit_dir: Option<&Path>) -> Result<Self, KrunLoadError> {
        if let Some(dir) = explicit_dir {
            validate_libkrun_candidate(dir)?;
        }

        #[cfg(lyse_link_libkrun)]
        {
            static LINKED_SYMS: KrunSymbols = KrunSymbols {
                set_log_level: raw::krun_set_log_level,
                init_log: raw::krun_init_log,
                create_ctx: raw::krun_create_ctx,
                free_ctx: raw::krun_free_ctx,
                set_vm_config: raw::krun_set_vm_config,
                get_max_vcpus: raw::krun_get_max_vcpus,
                has_feature: raw::krun_has_feature,
                set_reset_exit_code: raw::krun_set_reset_exit_code,
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                get_shutdown_eventfd: Some(raw::krun_get_shutdown_eventfd),
                #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
                get_shutdown_eventfd: None,
                set_kernel: raw::krun_set_kernel,
                add_disk: raw::krun_add_disk,
                add_disk2: raw::krun_add_disk2,
                add_disk3: Some(raw::krun_add_disk3),
                disable_implicit_vsock: raw::krun_disable_implicit_vsock,
                add_vsock: raw::krun_add_vsock,
                add_vsock_port: raw::krun_add_vsock_port,
                add_vsock_port2: raw::krun_add_vsock_port2,
                disable_implicit_console: raw::krun_disable_implicit_console,
                set_console_output: Some(raw::krun_set_console_output),
                add_serial_console_default: raw::krun_add_serial_console_default,
                add_virtio_console_default: raw::krun_add_virtio_console_default,
                set_workdir: Some(raw::krun_set_workdir),
                set_exec: Some(raw::krun_set_exec),
                start_enter: raw::krun_start_enter,
            };
            Ok(Self {
                syms: &LINKED_SYMS,
                loaded_from: "linked-libkrun",
            })
        }

        #[cfg(not(lyse_link_libkrun))]
        {
            dlopen_loader::load_cached(explicit_dir)
        }
    }

    pub const fn loaded_from(&self) -> &'static str {
        self.loaded_from
    }

    pub fn set_log_level(&self, level: u32) -> Result<(), LaunchError> {
        // SAFETY: `set_log_level` accepts a plain `u32`.
        let rc = unsafe { (self.syms.set_log_level)(level) };
        check_rc("krun_set_log_level", rc)
    }

    pub fn init_log(
        &self,
        target_fd: c_int,
        level: u32,
        style: u32,
        options: u32,
    ) -> Result<(), LaunchError> {
        // SAFETY: `init_log` takes integer arguments only.
        let rc = unsafe { (self.syms.init_log)(target_fd, level, style, options) };
        check_rc("krun_init_log", rc)
    }

    pub fn get_max_vcpus(&self) -> Result<u32, LaunchError> {
        // SAFETY: zero-argument query into `libkrun`.
        let rc = unsafe { (self.syms.get_max_vcpus)() };
        if rc < 0 {
            Err(LaunchError::KrunApi {
                func: "krun_get_max_vcpus",
                errno: -rc,
            })
        } else {
            Ok(rc as u32)
        }
    }

    /// Query a build-time `KRUN_FEATURE_*` flag (`Ok(true)` if 1, `Ok(false)` if 0).
    pub fn has_feature(&self, feature: u64) -> Result<bool, LaunchError> {
        // SAFETY: pure integer query into `libkrun`.
        let rc = unsafe { (self.syms.has_feature)(feature) };
        match rc {
            0 => Ok(false),
            1 => Ok(true),
            neg if neg < 0 => Err(LaunchError::KrunApi {
                func: "krun_has_feature",
                errno: -neg,
            }),
            other => Err(LaunchError::KrunApi {
                func: "krun_has_feature",
                errno: other,
            }),
        }
    }

    /// Assert that `libkrun` was built with `blk` enabled and `net` disabled
    /// (matching `nix/libkrun.nix`).
    pub fn verify_build_features(&self) -> Result<(), LaunchError> {
        let has_blk = self.has_feature(KRUN_FEATURE_BLK)?;
        if !has_blk {
            return Err(LaunchError::InvalidSpec(
                "libkrun was built without KRUN_FEATURE_BLK (required for INV-VMM-3)".to_string(),
            ));
        }
        let has_net = self.has_feature(KRUN_FEATURE_NET)?;
        if has_net {
            return Err(LaunchError::InvalidSpec(
                "libkrun was built with KRUN_FEATURE_NET enabled (violates INV-2A-2)".to_string(),
            ));
        }
        Ok(())
    }

    /// Create a fresh `libkrun` VM context.
    pub fn create_ctx(&self) -> Result<KrunContext<'_>, LaunchError> {
        // SAFETY: `krun_create_ctx` takes no arguments and returns a new context ID or negative errno.
        let rc = unsafe { (self.syms.create_ctx)() };
        if rc < 0 {
            return Err(LaunchError::KrunApi {
                func: "krun_create_ctx",
                errno: -rc,
            });
        }
        Ok(KrunContext {
            lib: self,
            ctx_id: rc as u32,
            entered: false,
            vsock_configured: false,
        })
    }
}

/// Safe RAII wrapper around a `libkrun` context ID.
///
/// Frees the context on drop if `start_enter()` has not taken ownership.
pub struct KrunContext<'a> {
    lib: &'a KrunLib,
    ctx_id: u32,
    entered: bool,
    vsock_configured: bool,
}

impl<'a> KrunContext<'a> {
    pub const fn id(&self) -> u32 {
        self.ctx_id
    }

    pub fn set_vm_config(&mut self, num_vcpus: u8, ram_mib: u32) -> Result<(), LaunchError> {
        // SAFETY: `self.ctx_id` is a live context created by `krun_create_ctx`.
        let rc = unsafe { (self.lib.syms.set_vm_config)(self.ctx_id, num_vcpus, ram_mib) };
        check_rc("krun_set_vm_config", rc)
    }

    pub fn set_reset_exit_code(&mut self, code: u8) -> Result<(), LaunchError> {
        // SAFETY: `self.ctx_id` is valid.
        let rc = unsafe { (self.lib.syms.set_reset_exit_code)(self.ctx_id, code) };
        check_rc("krun_set_reset_exit_code", rc)
    }

    /// Disable the implicit console device (`INV-RED-5`).
    pub fn disable_implicit_console(&mut self) -> Result<(), LaunchError> {
        // SAFETY: `self.ctx_id` is valid.
        let rc = unsafe { (self.lib.syms.disable_implicit_console)(self.ctx_id) };
        check_rc("krun_disable_implicit_console", rc)
    }

    /// Debug-only helper: duplicate `STDOUT_FILENO` and attach it as a serial console.
    ///
    /// Compiled ONLY in debug builds (`INV-RED-5`: release builds contain no option
    /// that forwards a guest console to the host).
    #[cfg(debug_assertions)]
    pub fn attach_debug_serial_stdout(&mut self) -> Result<(), LaunchError> {
        // SAFETY: `dup(STDOUT_FILENO)` yields a new FD owned by `libkrun` upon success.
        let dup_fd = unsafe { libc::dup(libc::STDOUT_FILENO) };
        if dup_fd < 0 {
            return Err(LaunchError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: `self.ctx_id` is valid; `-1` disables serial input; `libkrun` takes ownership of `dup_fd`.
        let rc = unsafe { (self.lib.syms.add_serial_console_default)(self.ctx_id, -1, dup_fd) };
        if rc < 0 {
            // SAFETY: `libkrun` rejected the call, so close the dup'd FD ourselves.
            unsafe {
                libc::close(dup_fd);
            }
        }
        check_rc("krun_add_serial_console_default", rc)
    }

    /// Configure explicit vsock with TSI disabled (`tsi_features = 0`) and map ONLY
    /// one guest vsock port to one host Unix domain socket (`INV-2A-2`, `INV-2A-3`, `INV-2B-4`).
    ///
    /// Enforces Track A2's mandatory call order:
    /// 1. `krun_disable_implicit_vsock(ctx)`
    /// 2. `krun_add_vsock(ctx, 0)`
    /// 3. `krun_add_vsock_port2(ctx, port, unix_sock, listen)`
    pub fn configure_isolated_vsock(
        &mut self,
        port: u32,
        unix_socket: &Path,
        listen: bool,
    ) -> Result<(), LaunchError> {
        if self.vsock_configured {
            return Err(LaunchError::InvalidSpec(
                "vsock port already configured; only one vsock port is permitted (INV-2A-3)"
                    .to_string(),
            ));
        }
        if port == 0 {
            return Err(LaunchError::InvalidSpec(
                "vsock port must be non-zero".to_string(),
            ));
        }
        let sock_cstr = path_to_cstring(unix_socket, "vsock unix_socket")?;

        // 1. Disable implicit vsock (which otherwise enables TSI HIJACK_INET).
        // SAFETY: `self.ctx_id` is live.
        let rc = unsafe { (self.lib.syms.disable_implicit_vsock)(self.ctx_id) };
        check_rc("krun_disable_implicit_vsock", rc)?;

        // 2. Add explicit vsock with tsi_features = 0 (TSI completely off).
        // SAFETY: `self.ctx_id` is live and implicit vsock was just disabled.
        let rc = unsafe { (self.lib.syms.add_vsock)(self.ctx_id, 0) };
        check_rc("krun_add_vsock", rc)?;

        // 3. Map the single allowed vsock port.
        // SAFETY: `sock_cstr` is a valid NUL-terminated path for the duration of the call.
        let rc = unsafe {
            (self.lib.syms.add_vsock_port2)(self.ctx_id, port, sock_cstr.as_ptr(), listen)
        };
        check_rc("krun_add_vsock_port2", rc)?;

        self.vsock_configured = true;
        Ok(())
    }

    /// Verify explicit TSI-disabled vsock initialization without mapping a socket
    /// (used by `LibkrunSandbox::prove()`).
    pub fn probe_tsi_disabled_vsock(&mut self) -> Result<(), LaunchError> {
        // SAFETY: `self.ctx_id` is live.
        let rc = unsafe { (self.lib.syms.disable_implicit_vsock)(self.ctx_id) };
        check_rc("krun_disable_implicit_vsock", rc)?;
        // SAFETY: `self.ctx_id` is live.
        let rc = unsafe { (self.lib.syms.add_vsock)(self.ctx_id, 0) };
        check_rc("krun_add_vsock", rc)?;
        Ok(())
    }

    /// Attach a strictly read-only raw block device (`INV-VMM-3`, `INV-OPEN-2`).
    pub fn add_readonly_raw_disk(
        &mut self,
        block_id: &str,
        disk_path: &Path,
    ) -> Result<(), LaunchError> {
        let id_cstr = str_to_cstring(block_id, "block_id")?;
        let path_cstr = path_to_cstring(disk_path, "disk_path")?;
        // SAFETY: both C strings are valid NUL-terminated pointers; format is forced RAW
        // and `read_only` is unconditionally `true`.
        let rc = unsafe {
            (self.lib.syms.add_disk2)(
                self.ctx_id,
                id_cstr.as_ptr(),
                path_cstr.as_ptr(),
                KRUN_DISK_FORMAT_RAW,
                true,
            )
        };
        check_rc("krun_add_disk2", rc)
    }

    /// Configure the external guest Linux kernel (`INV-LIC-4`, `INV-2A-2`).
    pub fn set_external_kernel(
        &mut self,
        kernel_path: &Path,
        kernel_format: u32,
        initramfs_path: Option<&Path>,
        cmdline: &str,
    ) -> Result<(), LaunchError> {
        let kernel_cstr = path_to_cstring(kernel_path, "kernel_path")?;
        let initramfs_cstr = match initramfs_path {
            Some(p) => Some(path_to_cstring(p, "initramfs_path")?),
            None => None,
        };
        let cmdline_cstr = if cmdline.is_empty() {
            None
        } else {
            Some(str_to_cstring(cmdline, "cmdline")?)
        };

        let initramfs_ptr = initramfs_cstr
            .as_ref()
            .map_or(core::ptr::null(), |s| s.as_ptr());
        let cmdline_ptr = cmdline_cstr
            .as_ref()
            .map_or(core::ptr::null(), |s| s.as_ptr());

        // SAFETY: all non-null C string pointers remain alive across `krun_set_kernel`.
        let rc = unsafe {
            (self.lib.syms.set_kernel)(
                self.ctx_id,
                kernel_cstr.as_ptr(),
                kernel_format,
                initramfs_ptr,
                cmdline_ptr,
            )
        };
        check_rc("krun_set_kernel", rc)
    }

    /// Apply a validated [`VmSpec`] in the exact Track A2 safe sequence and verify
    /// all host-side SHA-256 digests and read-only FD invariants before launch.
    pub fn configure_from_spec(&mut self, spec: &VmSpec) -> Result<(), LaunchError> {
        spec.validate()?;
        self.lib.verify_build_features()?;

        // Verify inherited FDs are strictly O_RDONLY (INV-OPEN-2, INV-2B-3).
        if let FileSource::InheritedFd(fd) = spec.kernel {
            assert_fd_readonly(fd, "kernel")?;
        }
        if let Some(FileSource::InheritedFd(fd)) = spec.initramfs {
            assert_fd_readonly(fd, "initramfs")?;
        }

        // Verify host-side SHA-256 of rootfs image (mandatory per INV-VMM-3).
        if let Some(ref rootfs) = spec.rootfs {
            verify_source_hash(&rootfs.source, "rootfs", rootfs.expected_sha256)?;
        }

        // Verify host-side SHA-256 / O_RDONLY of sample (INV-OPEN-2, INV-2A-1).
        if let Some(ref sample) = spec.sample {
            verify_source_hash(&sample.source, "sample", spec.effective_sample_sha256())?;
        }

        #[cfg(debug_assertions)]
        let log_level = KRUN_LOG_LEVEL_WARN;
        #[cfg(not(debug_assertions))]
        let log_level = KRUN_LOG_LEVEL_OFF;
        self.lib.set_log_level(log_level)?;

        self.set_vm_config(spec.vcpus, spec.ram_mib)?;

        // Always suppress implicit console (INV-RED-5).
        self.disable_implicit_console()?;
        #[cfg(debug_assertions)]
        if spec.debug_console_stdout {
            self.attach_debug_serial_stdout()?;
        }

        // Explicit vsock with TSI = 0 and a single allowed port (INV-2A-2, INV-2A-3).
        self.configure_isolated_vsock(spec.vsock.port, &spec.vsock.unix_socket, spec.vsock.listen)?;

        // Attach strictly read-only raw block devices (INV-VMM-3, INV-OPEN-2).
        if let Some(ref rootfs) = spec.rootfs {
            let resolved = rootfs.source.resolve_for_krun();
            self.add_readonly_raw_disk(&rootfs.block_id, &resolved)?;
        }
        if let Some(ref sample) = spec.sample {
            let resolved = sample.source.resolve_for_krun();
            self.add_readonly_raw_disk(&sample.block_id, &resolved)?;
        }

        // External kernel without libkrunfw (INV-LIC-4).
        let kernel_path = spec.kernel.resolve_for_krun();
        let initramfs_path = spec.initramfs.as_ref().map(FileSource::resolve_for_krun);
        self.set_external_kernel(
            &kernel_path,
            spec.kernel_format as u32,
            initramfs_path.as_deref(),
            &spec.cmdline,
        )?;

        Ok(())
    }

    /// Consume the context and enter the microVM (`krun_start_enter`).
    ///
    /// On success, `libkrun` takes over the process and calls `exit()` when the
    /// guest shuts down, so this function only returns `Err` if VM startup fails.
    pub fn start_enter(mut self) -> Result<(), LaunchError> {
        self.entered = true;
        // SAFETY: `self.ctx_id` was created and configured by this context and is
        // consumed by `krun_start_enter`.
        let rc = unsafe { (self.lib.syms.start_enter)(self.ctx_id) };
        Err(LaunchError::KrunApi {
            func: "krun_start_enter",
            errno: if rc < 0 { -rc } else { rc },
        })
    }
}

impl Drop for KrunContext<'_> {
    fn drop(&mut self) {
        if !self.entered {
            // SAFETY: context has not been consumed by `krun_start_enter`.
            let _ = unsafe { (self.lib.syms.free_ctx)(self.ctx_id) };
        }
    }
}

fn check_rc(func: &'static str, rc: i32) -> Result<(), LaunchError> {
    if rc < 0 {
        Err(LaunchError::KrunApi { func, errno: -rc })
    } else {
        Ok(())
    }
}

fn str_to_cstring(s: &str, label: &str) -> Result<CString, LaunchError> {
    CString::new(s)
        .map_err(|_| LaunchError::InvalidSpec(format!("{label} contains interior NUL byte")))
}

fn path_to_cstring(path: &Path, label: &str) -> Result<CString, LaunchError> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| LaunchError::InvalidSpec(format!("{label} contains interior NUL byte")))
}

/// Validate a candidate library path so `dlopen` can never touch `libkrunfw` (`INV-LIC-4`).
pub(crate) fn validate_libkrun_candidate(candidate: &Path) -> Result<(), KrunLoadError> {
    let text = candidate.to_string_lossy();
    if text.to_ascii_lowercase().contains("krunfw") {
        return Err(KrunLoadError::ForbiddenLibkrunfwPath(text.into_owned()));
    }
    Ok(())
}

// ===========================================================================
// Runtime `dlopen` fallback when `LIBKRUN_LIB_DIR` was not set at build time
// ===========================================================================

#[cfg(not(lyse_link_libkrun))]
mod dlopen_loader {
    use super::*;
    use core::ffi::c_void;
    use std::sync::OnceLock;

    static CACHED: OnceLock<(KrunSymbols, &'static str)> = OnceLock::new();

    #[cfg(target_os = "macos")]
    const SONAMES: &[&str] = &["libkrun.1.dylib", "libkrun.dylib"];
    #[cfg(not(target_os = "macos"))]
    const SONAMES: &[&str] = &["libkrun.so.1", "libkrun.so"];

    pub(super) fn load_cached(explicit_dir: Option<&Path>) -> Result<KrunLib, KrunLoadError> {
        if let Some((syms, origin)) = CACHED.get() {
            return Ok(KrunLib {
                syms,
                loaded_from: origin,
            });
        }

        let candidates = build_candidate_list(explicit_dir)?;
        let mut last_err = String::from("no candidate libkrun library loaded");

        for cand in candidates {
            validate_libkrun_candidate(&cand)?;
            let c_path = match path_to_cstring(&cand, "libkrun") {
                Ok(c) => c,
                Err(_) => continue,
            };

            // SAFETY: `c_path` is a valid NUL-terminated path; `RTLD_NOW | RTLD_LOCAL`
            // loads `libkrun` only (validated not to be `libkrunfw`). We intentionally
            // keep the Rust cdylib mapped for the lifetime of the process.
            let handle =
                unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            if handle.is_null() {
                // SAFETY: `dlerror` returns a thread-local C string describing the last dlopen error.
                let err_ptr = unsafe { libc::dlerror() };
                if !err_ptr.is_null() {
                    let msg = unsafe { std::ffi::CStr::from_ptr(err_ptr) }
                        .to_string_lossy()
                        .into_owned();
                    last_err = format!("{} ({msg})", cand.display());
                } else {
                    last_err = format!("{} (unknown dlopen error)", cand.display());
                }
                continue;
            }

            let syms = unsafe { resolve_symbols(handle)? };
            let origin: &'static str =
                Box::leak(cand.to_string_lossy().into_owned().into_boxed_str());
            let _ = CACHED.set((syms, origin));
            let (cached_syms, cached_origin) = CACHED.get().expect("OnceLock just populated");
            return Ok(KrunLib {
                syms: cached_syms,
                loaded_from: cached_origin,
            });
        }

        Err(KrunLoadError::LibraryNotFound(last_err))
    }

    fn build_candidate_list(explicit_dir: Option<&Path>) -> Result<Vec<PathBuf>, KrunLoadError> {
        let mut out = Vec::new();

        if let Some(dir) = explicit_dir {
            validate_libkrun_candidate(dir)?;
            if dir.is_file() {
                out.push(dir.to_path_buf());
            } else {
                for name in SONAMES {
                    out.push(dir.join(name));
                    out.push(dir.join("lib").join(name));
                }
            }
        }

        if let Ok(env_path) = std::env::var("LYSE_LIBKRUN_PATH") {
            let p = PathBuf::from(env_path);
            if !p.as_os_str().is_empty() {
                validate_libkrun_candidate(&p)?;
                out.push(p);
            }
        }

        if let Ok(env_dir) = std::env::var("LIBKRUN_LIB_DIR") {
            let p = PathBuf::from(env_dir);
            if !p.as_os_str().is_empty() {
                validate_libkrun_candidate(&p)?;
                for name in SONAMES {
                    out.push(p.join(name));
                }
            }
        }

        for name in SONAMES {
            out.push(PathBuf::from(name));
        }

        Ok(out)
    }

    unsafe fn dlsym_req<T: Copy>(
        handle: *mut c_void,
        name: &'static str,
    ) -> Result<T, KrunLoadError> {
        let c_name = CString::new(name).map_err(|_| KrunLoadError::MissingSymbol(name))?;
        let ptr = unsafe { libc::dlsym(handle, c_name.as_ptr()) };
        if ptr.is_null() {
            return Err(KrunLoadError::MissingSymbol(name));
        }
        // SAFETY: `T` is a C function pointer with the exact size and alignment of `*mut c_void`.
        Ok(unsafe { core::mem::transmute_copy::<*mut c_void, T>(&ptr) })
    }

    unsafe fn dlsym_opt<T: Copy>(handle: *mut c_void, name: &'static str) -> Option<T> {
        let c_name = CString::new(name).ok()?;
        let ptr = unsafe { libc::dlsym(handle, c_name.as_ptr()) };
        if ptr.is_null() {
            None
        } else {
            // SAFETY: `T` is a C function pointer matching `include/libkrun.h`.
            Some(unsafe { core::mem::transmute_copy::<*mut c_void, T>(&ptr) })
        }
    }

    unsafe fn resolve_symbols(handle: *mut c_void) -> Result<KrunSymbols, KrunLoadError> {
        Ok(KrunSymbols {
            set_log_level: unsafe { dlsym_req(handle, "krun_set_log_level")? },
            init_log: unsafe { dlsym_req(handle, "krun_init_log")? },
            create_ctx: unsafe { dlsym_req(handle, "krun_create_ctx")? },
            free_ctx: unsafe { dlsym_req(handle, "krun_free_ctx")? },
            set_vm_config: unsafe { dlsym_req(handle, "krun_set_vm_config")? },
            get_max_vcpus: unsafe { dlsym_req(handle, "krun_get_max_vcpus")? },
            has_feature: unsafe { dlsym_req(handle, "krun_has_feature")? },
            set_reset_exit_code: unsafe { dlsym_req(handle, "krun_set_reset_exit_code")? },
            get_shutdown_eventfd: unsafe { dlsym_opt(handle, "krun_get_shutdown_eventfd") },
            set_kernel: unsafe { dlsym_req(handle, "krun_set_kernel")? },
            add_disk: unsafe { dlsym_req(handle, "krun_add_disk")? },
            add_disk2: unsafe { dlsym_req(handle, "krun_add_disk2")? },
            add_disk3: unsafe { dlsym_opt(handle, "krun_add_disk3") },
            disable_implicit_vsock: unsafe { dlsym_req(handle, "krun_disable_implicit_vsock")? },
            add_vsock: unsafe { dlsym_req(handle, "krun_add_vsock")? },
            add_vsock_port: unsafe { dlsym_req(handle, "krun_add_vsock_port")? },
            add_vsock_port2: unsafe { dlsym_req(handle, "krun_add_vsock_port2")? },
            disable_implicit_console: unsafe {
                dlsym_req(handle, "krun_disable_implicit_console")?
            },
            set_console_output: unsafe { dlsym_opt(handle, "krun_set_console_output") },
            add_serial_console_default: unsafe {
                dlsym_req(handle, "krun_add_serial_console_default")?
            },
            add_virtio_console_default: unsafe {
                dlsym_req(handle, "krun_add_virtio_console_default")?
            },
            set_workdir: unsafe { dlsym_opt(handle, "krun_set_workdir") },
            set_exec: unsafe { dlsym_opt(handle, "krun_set_exec") },
            start_enter: unsafe { dlsym_req(handle, "krun_start_enter")? },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_libkrun_1_19_8_header() {
        assert_eq!(KRUN_LOG_TARGET_DEFAULT, -1);
        assert_eq!(KRUN_LOG_LEVEL_OFF, 0);
        assert_eq!(KRUN_LOG_LEVEL_TRACE, 5);
        assert_eq!(KRUN_KERNEL_FORMAT_RAW, 0);
        assert_eq!(KRUN_KERNEL_FORMAT_ELF, 1);
        assert_eq!(KRUN_KERNEL_FORMAT_IMAGE_ZSTD, 5);
        assert_eq!(KRUN_DISK_FORMAT_RAW, 0);
        assert_eq!(KRUN_TSI_HIJACK_INET, 1);
        assert_eq!(KRUN_TSI_HIJACK_UNIX, 2);
        assert_eq!(KRUN_FEATURE_NET, 0);
        assert_eq!(KRUN_FEATURE_BLK, 1);
        assert_eq!(KRUN_FEATURE_INIT_BLOB, 11);
    }

    #[test]
    fn libkrunfw_candidate_is_always_rejected() {
        let err = validate_libkrun_candidate(Path::new(
            "/nix/store/abc-libkrunfw-5/lib/libkrunfw.5.dylib",
        ))
        .unwrap_err();
        assert!(matches!(err, KrunLoadError::ForbiddenLibkrunfwPath(_)));
        assert!(
            validate_libkrun_candidate(Path::new(
                "/nix/store/abc-libkrun-1.19.8/lib/libkrun.1.dylib"
            ))
            .is_ok()
        );
    }
}
