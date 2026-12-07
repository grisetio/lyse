# `engines/ebpf`: Zone 3 eBPF trace collector for lyse

`w-ebpf` is the Wave 2 dynamic trace collector for Zone 3 (detonation VM,
`docs/ARCHITECTURE.md` §5.7, §8.2 T4, §9.4). It attaches uprobes, kernel
probes, and raw syscall tracepoints with [`aya`](https://aya-rs.dev) `0.16.0`
(MIT OR Apache-2.0), runs one scripted trace to completion per request (NG-5),
and emits closed, `Evidenced`-capped events.

Two workspaces live here:

| Path | What | Toolchain |
|---|---|---|
| `engines/ebpf` | User space: `lyse-engine-ebpf` library and the `w-ebpf` binary | stable Rust 1.88+ (1.98+ with `aya-ebpf`) |
| `engines/ebpf/kern` | Kernel programs: `lyse-ebpf-kern`, `aya-ebpf` `0.3.0` | nightly + `rust-src` + `bpf-linker` |

The user-space workspace excludes `kern/`, and `kern/` has its own
`[workspace]` and `rust-toolchain.toml`.

## Protocol

`w-ebpf` reads closed `TraceRequest` frames on stdin and writes closed
`TraceResponse` frames on stdout (`src/wire.rs`). `lyse-proto` has no trace
messages yet, and its encoder is private, so this crate carries its own codec
in the same style: `<u32_le len><payload>`, little-endian scalars, one tag per
enum, and strict decoding (unknown tags, bad enums, non-0/1 booleans, counts
over the cap, and trailing bytes are rejected).

| Request | Responses |
|---|---|
| `Start { slice_sha256, plan }` | `Started { probes }`, then one `Event` per decoded record, then `Done(stats)`; or one `Error(TypedError)` |
| malformed frame | `Error(E_INVALID_REQUEST, 6)`, stream continues |
| length prefix above 64 KiB | `Error(E_SIZE_LIMIT_EXCEEDED, 7)`, then exit 1 (framing is lost) |

A `TracePlan` (`src/probe.rs`) holds numbers and closed enums only:

- **Uprobes** name a function by its lyse `entry_va` and its `file_offset` in
  the sample, both from T0/T1 facts. A plan never carries a symbol name, so
  no target-derived text reaches the attach path. The uprobe id is the attach
  cookie.
- **Kernel probes** come from the closed `KernelProbe` enum (`OpenAt`,
  `VfsRead`, `VfsWrite`, `Execve`, `Clone`, `Exit`, `Mmap`, `Mprotect`,
  `Ptrace`), mapped per architecture to kernel symbols inside the crate. Their
  capture rules are fixed by the crate, not by the plan.
- **Syscalls** use `raw_syscalls:sys_enter` and `sys_exit`.
- Limits: at most 64 probes, `max_events` up to 1,000,000, `max_secs` up to
  600. Kernel probes and syscalls need a nonzero `target_tgid`.

## Redaction (INV-RED-1 to INV-RED-7)

The kernel programs only copy bytes into a fixed 392-byte record
(`src/layout.rs`, shared with `kern/` through `#[path]`). User space decodes
the record field by field with bounds checks (`src/events.rs`, no `unsafe`,
no casts) and emits:

| Record field | Event field |
|---|---|
| kind, probe id, syscall number | closed `EventKind` (`SyscallEnter`, `SyscallExit`, `Uprobe`, `Uretprobe`, `Kprobe`, `Kretprobe`); unknown ids are rejected |
| registers, return value, IP, pid, tid, timestamp | numbers |
| captured payload (paths, buffers) | `str@<user_ptr>#<hash>` handle plus the full SHA-256 (`PayloadRef`) |
| task name (`comm`) | 6-byte domain-separated hash (`CommId`) |
| claim tier | `SubmittableClaimTier::Evidenced`; the decoder rejects `Verified` and `Human` bytes |

Captured bytes reach disk only when `--blob-dir` is given, as
`<blob-dir>/<sha256-hex>`, inside Zone 3. lyse dereferences them under
untrusted framing (§6.5).

`tests/leak.rs` plants a unique marker in payloads (narrow, UTF-16, and
repeated), the task name, the sample and object paths, malformed and unknown
records, and malformed frames, then checks decoded events, encoded frames,
debug output, and the binary's stdout and stderr in UTF-8 and UTF-16LE.

## Build and test on any host (default)

The default build has no live collector. It speaks the full protocol and
answers every `Start` with `E_TIER_UNAVAILABLE` (detail `1`). Unit, protocol,
and leak tests run against a scripted ring buffer:

```sh
cd engines/ebpf
CARGO_TARGET_DIR=../../target/engines cargo test
CARGO_TARGET_DIR=../../target/engines cargo clippy --all-targets -- -D warnings
```

## Build the kernel programs (`kern/`, nightly)

Requirements: nightly Rust with `rust-src`, and
[`bpf-linker`](https://github.com/aya-rs/bpf-linker)
(`cargo install bpf-linker`, or `nix shell nixpkgs#bpf-linker`).

```sh
cd engines/ebpf/kern
# Set the architecture of the kernel that will run the programs
# (x86_64 or aarch64); it selects the pt_regs fields.
AYA_BPF_TARGET_ARCH=x86_64 \
CARGO_TARGET_DIR=../../../target/engines-kern \
  cargo +nightly build -Z build-std=core --target bpfel-unknown-none --release
# Object: ../../../target/engines-kern/bpfel-unknown-none/release/lyse-ebpf-kern
```

The object exports `lyse_uprobe`, `lyse_uretprobe`, `lyse_kp_1` to
`lyse_kp_9`, `lyse_krp_1` to `lyse_krp_9`, `lyse_sys_enter`, `lyse_sys_exit`,
and the maps `EVENTS` (ring buffer), `CONFIG`, and `PROBES`.

## Build the live collector (`aya-ebpf` feature, Linux only)

```sh
cd engines/ebpf
CARGO_TARGET_DIR=../../target/engines cargo build --release --features aya-ebpf
```

`aya` is a Linux-only target dependency. Enabling `aya-ebpf` on any other OS
is a `compile_error!` by design; build without the feature there.

## Run (inside the Zone 3 Linux guest, as root or with `CAP_BPF` + `CAP_PERFMON`)

```sh
../../target/engines/release/w-ebpf --sample /path/to/sample \
    --object /path/to/lyse-ebpf-kern \
    [--slice <64-hex slice_sha256>] [--blob-dir /zone3/blobs]
```

Kernel requirements: BPF ring buffer (5.8+), attach cookies for uprobes
(5.15+), and BTF for the loader.

## Known gaps

- `lyse-proto` has no trace message types or Zone 3 event schema, so
  `src/wire.rs` defines them locally. The host needs matching decoders, or
  these types should move into `lyse-proto`.
- The BPF target's `core` has no 64-bit atomic add, so the kernel writes
  `seq = 0` and `w-ebpf` numbers events in ring-buffer order (total, because
  all programs share one ring).
- The tracing helpers the programs use are GPL-only, so the kernel object
  declares `license = "Dual MIT/GPL"`. The repository is FSL-1.1-ALv2; this
  declaration needs a licensing sign-off before release (INV-LIC).
- Kernel symbol names (`do_sys_openat2`, `kernel_clone`, ...) vary across
  kernel versions; a missing symbol fails the trace with
  `E_WORKER_FAILED` detail `3` (`ATTACH_FAILED`).
- Payload handles hash the captured bytes, which may be truncated at 256
  bytes; `PayloadRef.truncated` marks that case.
