# macOS `libkrun` + External Kernel + Ad-hoc `codesign` + Seatbelt Kill-Gate Spike

This directory proves the Step 1 and Step 2 kill gates from `docs/ARCHITECTURE.md` (§2.3 `INV-LIC-4`, §5.4 `INV-VMM-1`/`2`/`3`, §5.5 `INV-2A-2`/`3`, §8.3 component 5, and §9.5) on Apple Silicon macOS.

## Host Environment

- Host OS: macOS 27.2.1 (`Darwin 27.2.0`, `RELEASE_ARM64_T6041`), `kern.hv_support = 1`
- Nix: 2.35.3, pinned `nixpkgs` rev `31ecbaca1bdefa45dffc409f0250bd8039ea0010` (`rustc 1.99.0`)
- Remote `aarch64-linux` Nix builder: `ssh-ng://nix-ssh@oracle.tail5d2fd9.ts.net`
- `libkrun`: `1.19.8` built from `https://github.com/containers/libkrun/archive/refs/tags/v1.19.8.tar.gz` via `nix/libkrun.nix`
- Guest Linux kernel: `6.18.59` minimal `allnoconfig` + explicit fragment via `nix/kernel.nix` (6.5 MiB uncompressed `Image`)

## How to Run

```bash
./spikes/macos-krun/run-spike.sh        # 1 full kill-gate run
./spikes/macos-krun/run-spike.sh 5      # 5 consecutive runs
```

## Verified Kill Gates

### 1. `INV-LIC-4`: Zero `libkrunfw` Linkage and Zero `dlopen`

`nix/libkrun.nix` builds `libkrun` 1.19.8 with `--no-default-features --features blk` (disabling `init-blob`, `net`, `gpu`, `snd`, `input`, `efi`, and `tee`) and patches `src/libkrun/src/lib.rs` so `static KRUNFW` evaluates to `LazyLock::new(|| None)` instead of calling `dlopen("libkrunfw.5.dylib")` / `dlopen("libkrunfw.so.5")`.

- `aarch64-darwin` `otool -L libkrun.1.19.8.dylib`: links only itself (`$out/lib/libkrun.1.dylib`), `/System/Library/Frameworks/Hypervisor.framework/Versions/A/Hypervisor`, Nix `libiconv.2.dylib`, and `/usr/lib/libSystem.B.dylib`.
- `aarch64-darwin` `nix path-info -r`: 2 store paths total (`libkrun`, `libiconv`). Zero `libkrunfw`.
- `aarch64-linux` `nix path-info -r` (built on remote builder): `libkrun`, `glibc`, `gcc-lib`, `libidn2`, `libunistring`. Zero `libkrunfw`.
- `x86_64-linux`: `nix eval` instantiates both `nix/libkrun.nix` and `nix/kernel.nix` cleanly.
- Spike binary `otool -L`: links only `$out/lib/libkrun.1.dylib` and `/usr/lib/libSystem.B.dylib`.

### 2. `INV-2A-2` + `INV-2A-3`: External Kernel, No `CONFIG_INET`/`CONFIG_IPV6`, Explicit Vsock Only

`nix/kernel.nix` builds Linux 6.18.59 from `allnoconfig` with build-time assertions that fail if `CONFIG_INET`, `CONFIG_IPV6`, or `CONFIG_VIRTIO_NET` appear in `.config`.

Inside the booted guest (`spikes/macos-krun/guest-init.c`, static musl PID 1 in a 27 KiB initramfs):

```text
LYSE_SPIKE_BOOT_OK pid=1
LYSE_GUEST_CHECK AF_INET=DENIED errno=97 (Address family not supported by protocol)
LYSE_GUEST_CHECK AF_INET6=DENIED errno=97 (Address family not supported by protocol)
LYSE_GUEST_CHECK VSOCK_ALLOWED_PORT=OK reply=LYSE_VSOCK_PONG
LYSE_GUEST_CHECK VSOCK_DENIED_PORT=DENIED_TIMEOUT
LYSE_GUEST_CHECK RO_BLK=OPENED blk_ro=1 pwrite=-1(errno=1) fsync=0(errno=0)
LYSE_GUEST_CHECK LANDLOCK_ABI=7
LYSE_GUEST_CHECK NO_NEW_PRIVS=OK
LYSE_SPIKE_DONE failures=0
reboot: Power down
```

Note on unmapped vsock ports: in `libkrun` 1.19.8 (`src/devices/src/virtio/vsock/muxer.rs:548`), `process_op_request` ignores `OP_REQUEST` packets for ports not present in `unix_ipc_port_map` without sending an explicit `OP_RST`, so a guest `connect()` on an unmapped port times out instead of returning immediate `ECONNREFUSED`. Connections to unmapped ports cannot succeed.

### 3. `INV-VMM-1` + `INV-VMM-2` + `INV-VMM-3`: Ad-hoc `codesign` + Seatbelt + Hypervisor.framework + Read-Only Block Image

- Binary is signed ad hoc with `codesign -s - --entitlements spikes/macos-krun/entitlements.plist --force`. `codesign -d --entitlements -` confirms only `com.apple.security.hypervisor = true`.
- Running the signed binary inside `/usr/bin/sandbox-exec -f nix/seatbelt-vmm.sb ...` passes both negative confinement checks and positive VM execution in the same process:

```text
LYSE_HOST_CHECK OPEN_ETC_PASSWD=DENIED path=/etc/passwd errno=1 (Operation not permitted)
LYSE_HOST_CHECK OPEN_CANARY=DENIED path=/private/tmp/lyse-spike.8eeqkB/canary-secret.txt errno=1 (Operation not permitted)
LYSE_HOST_CHECK AF_INET_CONNECT=DENIED errno=1 (Operation not permitted)
LYSE_HOST_CHECK AF_INET6_CONNECT=DENIED errno=1 (Operation not permitted)
LYSE_HOST_CHECK AF_UNIX_SYSLOG_CONNECT=DENIED path=/private/var/run/syslog errno=1 (Operation not permitted)
LYSE_HOST_CONFINEMENT_DONE failures=0
```

- A 64 KiB read-only raw block image (`chmod 0444`) attached via `krun_add_disk(ctx, "vda", path, true)` reports `BLKROGET = 1` inside the guest, rejects `pwrite()` with `EPERM`, and keeps an identical SHA-256 on the host after VM exit.

#### macOS 27 Seatbelt Findings

Two empirical findings on macOS 27.2.1 (`Darwin 27.2.0`):

1. `Hypervisor.framework` requires **zero** `mach-lookup` rules and **zero** `iokit-open` rules under Seatbelt `(deny default)`. Apple Silicon `hv_vm_create` / `hv_vcpu_run` transitions work directly through kernel traps once the binary carries `com.apple.security.hypervisor`.
2. `dyld4::CacheFinder` (`libignition`) aborts with `SIGABRT` before `main()` unless Seatbelt allows `file-read-data` on `(literal "/")` (used as an `openat` root) and `file-read*` + `file-map-executable` on the system Cryptex shared-cache paths (`/System/Cryptexes/OS`, `/System/Volumes/Preboot/Cryptexes/OS`, `/System/Volumes/Preboot/Cryptexes/Incoming/OS`). None of those grant access to `/etc/passwd`, `/Users`, `/tmp`, or `/var`.
3. Seatbelt matches resolved physical paths. On macOS, callers passing paths under `/tmp` or `/var` to `-D` parameters must canonicalize them first (for example `/private/tmp/...` and `/private/var/...`).

## Cold VM Boot Measurements

Measured across 10 consecutive cold runs on Apple Silicon (M4 Max / `ARM64_T6041`, 1 vCPU, 256 MiB RAM, 6.5 MiB kernel, 27 KiB initramfs, full `sandbox-exec` spawn + host confinement checks + Hypervisor.framework VM init + Linux 6.18.59 boot + guest PID 1 checks):

| Metric | Run 1 (first launch after ad-hoc `codesign`) | Runs 2-10 min | Runs 2-10 p50 | Runs 2-10 max |
| --- | ---: | ---: | ---: | ---: |
| `sandbox-exec` spawn to guest `LYSE_SPIKE_BOOT_OK` | 170.2 ms | 19.1 ms | 19.3 ms | 19.7 ms |
| `sandbox-exec` spawn to vsock `LYSE_VSOCK_PONG` | 172.8 ms | 19.9 ms | 20.1 ms | 20.6 ms |
| `sandbox-exec` spawn to clean `POWER_OFF` exit (includes 200 ms denied-port poll) | 388.5 ms | 223.0 ms | 245.7 ms | 299.2 ms |

Run 1 incurs a one-time ~150 ms macOS `syspolicyd` / `XProtectService` scan on a newly signed executable. Every subsequent cold VM launch boots Linux to PID 1 in under 20 ms.

## Section 8.3 Component 5: `libkrun` FFI Comparison (`krun-sys` vs Thin Hand-Written C FFI)

Recommendation: **Use a thin hand-written `extern "C"` FFI module inside `lyse-vmm` instead of `krun-sys`.**

### Comparison

| Criterion | Upstream `krun-sys` (in `containers/libkrun` 1.19.8) | Thin hand-written `extern "C"` module in `lyse-vmm` |
| --- | --- | --- |
| Extra Cargo dependencies | `bindgen 0.72.1` + `pkg-config 0.3` (~38 transitive build-dependency crates) | **0** extra crates (uses `core::ffi::{c_char, c_int}`) |
| `INV-LIC-3` audit rows (`licenses/audit.tsv`) | ~38 additional crates to audit and pin | **0** additional audit rows |
| Native build-time toolchain | Requires `libclang` (`llvmPackages.libclang`) in Nix `nativeBuildInputs` | Only `libkrun` library path (`cargo:rustc-link-lib=krun`) |
| Header version alignment | `krun-sys` in the 1.19.8 repo is still labeled `1.11.1` and wraps `include/libkrun.h` through `bindgen` | Declares the exact 1.19.8 symbols `lyse-vmm` uses, checked against `include/libkrun.h` |
| Safety ergonomics | Raw `unsafe extern "C"` generated bindings; still requires a safe wrapper | Same safe wrapper, with ~60 lines of explicit declarations |

### Verified `libkrun` 1.19.8 C API Reference for Wave B `lyse-vmm`

All signatures below are verified directly against `include/libkrun.h` and `src/libkrun/src/lib.rs` in `containers/libkrun` tag `v1.19.8`. Every function returns `0` (or a non-negative ID/FD) on success and a negative `errno` (`-EINVAL`, `-ENOENT`, `-EEXIST`, `-ENODEV`, etc.) on failure.

#### Constants

```c
/* Logging */
#define KRUN_LOG_TARGET_DEFAULT (-1)
#define KRUN_LOG_LEVEL_OFF      0
#define KRUN_LOG_LEVEL_ERROR    1
#define KRUN_LOG_LEVEL_WARN     2
#define KRUN_LOG_LEVEL_INFO     3
#define KRUN_LOG_LEVEL_DEBUG    4
#define KRUN_LOG_LEVEL_TRACE    5
#define KRUN_LOG_STYLE_AUTO     0
#define KRUN_LOG_STYLE_ALWAYS   1
#define KRUN_LOG_STYLE_NEVER    2
#define KRUN_LOG_OPTION_NO_ENV  1

/* Kernel formats for krun_set_kernel() */
#define KRUN_KERNEL_FORMAT_RAW        0  /* aarch64: uncompressed Image; x86_64: raw bundled */
#define KRUN_KERNEL_FORMAT_ELF        1  /* x86_64: uncompressed vmlinux ELF */
#define KRUN_KERNEL_FORMAT_PE_GZ      2  /* aarch64/riscv64: gzipped PE */
#define KRUN_KERNEL_FORMAT_IMAGE_BZ2  3  /* x86_64 */
#define KRUN_KERNEL_FORMAT_IMAGE_GZ   4  /* x86_64 */
#define KRUN_KERNEL_FORMAT_IMAGE_ZSTD 5  /* x86_64 */

/* Disk formats and sync modes for krun_add_disk2() / krun_add_disk3() */
#define KRUN_DISK_FORMAT_RAW   0
#define KRUN_DISK_FORMAT_QCOW2 1
#define KRUN_DISK_FORMAT_VMDK  2

#define KRUN_SYNC_NONE    0
#define KRUN_SYNC_RELAXED 1
#define KRUN_SYNC_FULL    2

/* TSI feature flags for krun_add_vsock() — ALWAYS pass 0 in lyse */
#define KRUN_TSI_HIJACK_INET (1u << 0)
#define KRUN_TSI_HIJACK_UNIX (1u << 1)

/* Feature probe constants for krun_has_feature() */
#define KRUN_FEATURE_NET       0
#define KRUN_FEATURE_BLK       1
#define KRUN_FEATURE_INIT_BLOB 11
```

#### Functions Used by `lyse-vmm`

```c
/* Lifecycle and logging */
int32_t krun_set_log_level(uint32_t level);
int32_t krun_init_log(int target_fd, uint32_t level, uint32_t style, uint32_t options);
int32_t krun_create_ctx(void);
int32_t krun_free_ctx(uint32_t ctx_id);
int32_t krun_set_vm_config(uint32_t ctx_id, uint8_t num_vcpus, uint32_t ram_mib);
int32_t krun_get_max_vcpus(void);
int32_t krun_has_feature(uint64_t feature);
int32_t krun_set_reset_exit_code(uint32_t ctx_id, uint8_t code);
int32_t krun_get_shutdown_eventfd(uint32_t ctx_id); /* macOS aarch64 only */
int32_t krun_start_enter(uint32_t ctx_id);          /* does not return on success */

/* External kernel (INV-LIC-4) */
int32_t krun_set_kernel(uint32_t ctx_id,
                        const char *kernel_path,
                        uint32_t kernel_format,
                        const char *initramfs,   /* nullable */
                        const char *cmdline);    /* nullable */

/* Read-only block devices (INV-VMM-3, INV-OPEN-2) */
int32_t krun_add_disk(uint32_t ctx_id,
                      const char *block_id,
                      const char *disk_path,
                      bool read_only);
int32_t krun_add_disk2(uint32_t ctx_id,
                       const char *block_id,
                       const char *disk_path,
                       uint32_t disk_format,
                       bool read_only);
int32_t krun_add_disk3(uint32_t ctx_id,
                       const char *block_id,
                       const char *disk_path,
                       uint32_t disk_format,
                       bool read_only,
                       bool direct_io,
                       uint32_t sync_mode);

/* Explicit vsock with TSI disabled (INV-2A-2, INV-2A-3) */
int32_t krun_disable_implicit_vsock(uint32_t ctx_id);
int32_t krun_add_vsock(uint32_t ctx_id, uint32_t tsi_features); /* pass 0 */
int32_t krun_add_vsock_port(uint32_t ctx_id, uint32_t port, const char *c_filepath);
int32_t krun_add_vsock_port2(uint32_t ctx_id,
                             uint32_t port,
                             const char *c_filepath,
                             bool listen);

/* Console control (INV-RED-5: release builds disable guest console forwarding) */
int32_t krun_disable_implicit_console(uint32_t ctx_id);
int32_t krun_add_serial_console_default(uint32_t ctx_id, int input_fd, int output_fd);
int32_t krun_add_virtio_console_default(uint32_t ctx_id, int input_fd, int output_fd, int err_fd);
```

#### Behavioral Notes for Wave B `lyse-vmm`

1. **Mandatory TSI disable call order:** Without `krun_disable_implicit_vsock(ctx)`, `libkrun` defaults to `VsockConfig::Implicit` and enables `TsiFlags::HIJACK_INET` whenever no `virtio-net` device is configured. `lyse-vmm` must call, in order:
   1. `krun_disable_implicit_vsock(ctx)`
   2. `krun_add_vsock(ctx, 0)` (calling `krun_add_vsock` before `krun_disable_implicit_vsock` returns `-EEXIST`)
   3. `krun_add_vsock_port2(ctx, port, unix_sock_path, listen)` (calling `krun_add_vsock_port2` while vsock is disabled returns `-ENODEV`)
2. **`listen` flag on `krun_add_vsock_port2`:**
   - `listen = false`: the host daemon binds and listens on `unix_sock_path`, and `lyse-vmm` connects outbound when the guest connects to `VMADDR_CID_HOST (2)` on `port`. This works with Seatbelt granting only `(allow network-outbound (local unix-socket (literal ...)))`.
   - `listen = true`: `libkrun` creates and binds `unix_sock_path` (returning `-EEXIST` if it already exists) so the host can connect into a guest vsock listener.
3. **Console suppression (`INV-RED-5`):** Call `krun_disable_implicit_console(ctx)` and do not attach any serial or virtio-console in release builds. (When using `krun_add_serial_console_default`, pass `-1` for unused FDs and pass a `dup()`'d FD because `libkrun` wraps the raw FD in a `std::fs::File` and closes it.)
4. **External kernel command line:** When `cmdline` is non-NULL in `krun_set_kernel()`, `libkrun` uses it verbatim instead of `DEFAULT_KERNEL_CMDLINE`. Do not call `krun_set_kernel_console()` unless `cmdline` already contains `console=` (otherwise `libkrun` unwraps `None` and panics).
5. **Passing inherited FDs for Zone 2B (`INV-2B-3`):** `krun_set_kernel()` and `krun_add_disk()` accept paths rather than raw integer FDs. When `lyse-trustd` passes pre-opened read-only FDs to `lyse-vmm`, `lyse-vmm` can pass `/proc/self/fd/<N>` on Linux or `/dev/fd/<N>` on macOS (`nix/seatbelt-vmm.sb` already permits `file-read-data` under `/dev/fd`).
6. **`krun_start_enter()` ownership:** On success `krun_start_enter(ctx)` never returns; it calls `_exit` / `exit` when the guest powers off or resets. Use `krun_has_feature(KRUN_FEATURE_BLK) == 1` and `krun_has_feature(KRUN_FEATURE_NET) == 0` in `Sandbox::prove()` to assert build-time flags.
