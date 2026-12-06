# Clean-Room Provenance Record: `crates/lyse-vmm`

Component #5 (`docs/ARCHITECTURE.md` §8.3): clean-room `libkrun` C FFI binding,
`Sandbox` trait, backend detectors, and host confinement wrappers.

## License and Compliance

- Crate license: `FSL-1.1-ALv2`, from the repository root `LICENSE` (`INV-LIC-1`).
- Zero code was copied from GPL, LGPL, or source-available implementations.
- Zero `libkrunfw` static linkage or `dlopen` (`INV-LIC-4`). The guest kernel is
  always supplied as an external data file via `krun_set_kernel()`.
- Zero `bindgen`, zero `krun-sys`, zero `serde`, zero `tokio`, and zero
  binary-format parser crates (`INV-OPEN-3`).

## Public References Used

1. **`containers/libkrun` v1.19.8 public C header (`include/libkrun.h`, Apache-2.0):**
   - Verified C ABI function signatures, error conventions (negative `errno`),
     and constants (`KRUN_LOG_*`, `KRUN_KERNEL_FORMAT_*`, `KRUN_DISK_FORMAT_*`,
     `KRUN_SYNC_*`, `KRUN_TSI_*`, `KRUN_FEATURE_*`).
   - Verified mandatory vsock call order (`krun_disable_implicit_vsock` ->
     `krun_add_vsock(ctx, 0)` -> `krun_add_vsock_port2`) to disable Transparent
     Socket Impersonation (TSI).
   - Verified console suppression (`krun_disable_implicit_console`) and external
     kernel loading (`krun_set_kernel`) without `libkrunfw`.
2. **Apple macOS documentation and Track A2 spike findings:**
   - Apple Hypervisor.framework entitlement (`com.apple.security.hypervisor`)
     and `kern.hv_support` / `kern.osproductversion` `sysctl(3)` interfaces.
   - macOS `sandbox-exec(1)` / Seatbelt profile language and empirical findings
     documented in `spikes/macos-krun/README.md` and `nix/seatbelt-vmm.sb`.
   - macOS `dyld(3)` (`_dyld_image_count`, `_dyld_get_image_name`) and
     `otool(1)` dynamic dependency inspection.
3. **Linux kernel documentation and man pages:**
   - `kvm(4)` (`/dev/kvm` availability probe).
   - `prctl(2)` (`PR_SET_NO_NEW_PRIVS`, `PR_SET_SECCOMP`, `PR_GET_SECCOMP`).
   - `seccomp(2)` and Linux classic BPF filter layout (`struct sock_filter`,
     `struct sock_fprog`, `struct seccomp_data`, `AUDIT_ARCH_X86_64`,
     `AUDIT_ARCH_AARCH64`).
   - `landlock(7)` and the Apache-2.0/MIT `landlock` Rust crate (`0.4.x`).
   - `unshare(2)` and `namespaces(7)` (`CLONE_NEWNET`).
4. **POSIX / libc standards:**
   - `dlopen(3)` / `dlsym(3)` for optional runtime loading of `libkrun` when
     `LIBKRUN_LIB_DIR` is not set at link time (`INV-WS-1`).
   - `fcntl(2)` (`F_GETFL`, `F_GETFD`, `F_SETFD`), `pread(2)` (`FileExt::read_at`),
     `socket(2)`, `connect(2)`, and `open(2)`.
5. **Project Architecture Specification:**
   - `docs/ARCHITECTURE.md` §2.3 (`INV-LIC-4`), §3.6 (`INV-OPEN-2`, `INV-OPEN-3`),
     §5.4 (`INV-VMM-1..3`), §5.5 (`INV-2A-1..4`), §5.6 (`INV-2B-1..4`),
     §5.8 (`INV-TIER-1..2`), §6.4 (`INV-RED-5`), §8.3, §9.1, and §9.5.
