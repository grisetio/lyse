# Provenance: `lyse-jail` (clean-room component #5)

ARCHITECTURE.md §8.3 lists "the guest seccomp-bpf filters" in `lyse-jail` as clean-room component #5. This file records what was written from public specifications, which references were used, and what was deliberately not consulted.

## Scope

Written for this project from the references below:

| File | Content |
|---|---|
| `src/bpf.rs` | Classic BPF instruction encoding, the seccomp filter compiler, the kernel-style verifier, and the disassembler |
| `src/emu.rs` | Classic BPF interpreter used to test compiled filters on any host |
| `src/syscalls.rs` | Syscall number tables for `aarch64-linux` and `x86_64-linux` |
| `src/profile.rs` | The `strict-rust` and `jvm-decompiler` policies and the exec gate |
| `src/probes.rs`, `src/selftest.rs` | The self-test plan and runner |
| `src/linux.rs` | `prctl`, `seccomp`, user notification supervisor, namespaces, rlimits, launcher |
| `src/elf.rs` | ELF64 header and program header reader |
| `src/cli.rs`, `src/config.rs`, `src/arch.rs`, `src/lib.rs`, `src/main.rs` | CLI, configuration, public API |

Not clean-room, used as ordinary permissive dependencies (INV-LIC-2):

| Crate | License | Use |
|---|---|---|
| `libc` | MIT OR Apache-2.0 | Raw syscalls and C types. Its `SYS_*` constants are used only in a Linux unit test that cross-checks `src/syscalls.rs`. |
| `landlock` 0.4 (Linux only) | MIT OR Apache-2.0 | Landlock ruleset creation, best-effort ABI handling up to ABI v10 |

No `bwrap`, no `hakoniwa`, and no GPL, LGPL, or MPL crate is a dependency.

## References used

All are public Linux kernel ABI documentation. Kernel UAPI headers are used only for constant values and struct layouts, which the `Linux-syscall-note` exception covers.

Manual pages (man-pages project):

- `seccomp(2)`: filter modes and flags (`SECCOMP_SET_MODE_FILTER`, `SECCOMP_FILTER_FLAG_TSYNC`, `SECCOMP_FILTER_FLAG_NEW_LISTENER`), `SECCOMP_GET_ACTION_AVAIL`, `SECCOMP_GET_NOTIF_SIZES`, return actions and their precedence, `struct seccomp_data`, the x32 caveat, and filter inheritance across `fork` and `execve`.
- `seccomp_unotify(2)`: `SECCOMP_RET_USER_NOTIF`, `SECCOMP_IOCTL_NOTIF_RECV` and `SECCOMP_IOCTL_NOTIF_SEND`, `SECCOMP_USER_NOTIF_FLAG_CONTINUE` and its argument-race caveat, and listener behavior when the supervisor goes away.
- `landlock(7)`: access rights, ABI versions, best-effort use, and the fact that mounts are denied inside a domain.
- `namespaces(7)`, `user_namespaces(7)`, `pid_namespaces(7)`, `mount_namespaces(7)`: `unshare(2)` flags, `uid_map`/`gid_map`/`setgroups`, PID 1 signal semantics, and mount propagation.
- `prctl(2)`: `PR_SET_NO_NEW_PRIVS`, `PR_SET_PDEATHSIG` (and when it is cleared), `PR_SET_NAME`.
- `setrlimit(2)`, `clone(2)`, `mmap(2)`, `mprotect(2)`, `personality(2)`, `execve(2)`, `unix(7)` (`SCM_RIGHTS`).

Kernel UAPI headers and tables:

- `include/uapi/asm-generic/unistd.h` (aarch64 syscall numbers, including the `__ARCH_WANT_RENAMEAT`, `__ARCH_WANT_NEW_STAT`, and `__ARCH_WANT_SET_GET_RLIMIT` entries that arm64 enables).
- `arch/x86/entry/syscalls/syscall_64.tbl` (x86_64 syscall numbers, `common` and `64` rows), `arch/x86/include/uapi/asm/unistd.h` (`__X32_SYSCALL_BIT`).
- `include/uapi/linux/seccomp.h`, `include/uapi/linux/filter.h`, `include/uapi/linux/bpf_common.h`, `include/uapi/linux/audit.h`, `include/uapi/linux/elf-em.h`.
- `include/uapi/asm-generic/mman-common.h`, `include/uapi/linux/sched.h`, `include/uapi/linux/prctl.h`, `arch/x86/include/uapi/asm/prctl.h`, `include/uapi/linux/personality.h`, `include/uapi/asm-generic/ioctl.h`, `include/uapi/asm-generic/ioctls.h`, `include/uapi/asm-generic/errno-base.h`, `include/uapi/asm-generic/errno.h`.

Kernel documentation:

- `Documentation/userspace-api/seccomp_filter.rst`
- `Documentation/networking/filter.rst` (classic BPF instruction set and semantics)
- `Documentation/userspace-api/landlock.rst`

Other public specifications:

- System V ABI, ELF header and program header layout (`PT_INTERP`, `PT_DYNAMIC`).

## Not consulted

No source code of another sandbox or seccomp implementation was read: not `libseccomp` (LGPL-2.1), `bubblewrap` (LGPL-2.0+), `hakoniwa` (LGPL-3.0), `firejail` (GPL-2.0), systemd's seccomp helpers (LGPL-2.1), `minijail`, `nsjail`, the Chromium sandbox, or the kernel's own implementation beyond the UAPI headers and documentation listed above.

## Kernel constraints and the decisions they force

### 1. A seccomp filter cannot allow "one more `execve`"

From `seccomp(2)`: a filter is a stateless function of `seccomp_data`; once installed it cannot be removed or changed; it is inherited by children and kept across `execve`. INV-2A-5 requires "no `execve` after start" for `strict-rust`. A filter that denies `execve` would also deny the `execve` that starts the worker, and a filter that allows it would allow it forever.

Matching on the address of the path argument does not help: after `execve`, the new image can place any string at that address. Matching on `seccomp_data.instruction_pointer` does not help either: `mremap` can move existing executable pages to a chosen address.

`lyse-jail` therefore provides two mechanisms:

- **In-process (library).** A worker linked against this crate calls `lyse_jail::lock_down_no_exec()` (or `apply_profile`) at the top of `main`. It sets `no_new_privs`, adds a Landlock layer that handles only `execute` and has no rules (nothing is executable), and installs the `strict-rust` filter with `SECCOMP_FILTER_FLAG_TSYNC`, so every thread is covered. This filter denies `execve` and `execveat` outright. Use it in `w-native`, `w-kuna`, and `w-verify`.
- **Launcher (binary), for targets that cannot be modified**, such as pooled `kuna` processes. The child installs two filters before its single `execve`:
  1. The *exec gate*: `execve`/`execveat` return `SECCOMP_RET_USER_NOTIF`, everything else `ALLOW`. It is installed with `SECCOMP_FILTER_FLAG_NEW_LISTENER`. The listener fd goes to the launcher parent over a `SOCK_CLOEXEC` socket pair with `SCM_RIGHTS`, before the second filter exists, and the child closes its copy before `execve`.
  2. The `strict-rust` profile in launcher mode, which allows `execve`/`execveat` and denies everything else that INV-2A-5 denies.

  The kernel evaluates all stacked filters and applies the action with the highest precedence (`KILL_PROCESS` > `KILL_THREAD` > `TRAP` > `ERRNO` > `USER_NOTIF` > `TRACE` > `LOG` > `ALLOW`). Every exec therefore reaches the supervisor, and every other denial stays a denial. The supervisor continues exactly one exec: the first one, from the child's own PID, on the native architecture. That exec is issued by launcher code before any target code runs. Every later exec notification, from any thread, is answered with `EPERM`. The decision does not depend on syscall arguments, so the argument-race warning for `SECCOMP_USER_NOTIF_FLAG_CONTINUE` does not apply. Landlock limits that one exec to the target binary. If the supervisor dies, the kernel fails gated syscalls with `ENOSYS`, so the gate fails closed, and `PR_SET_PDEATHSIG` kills the target as well. This needs Linux 5.5 or later; the launcher checks `SECCOMP_GET_ACTION_AVAIL` and refuses to start without it.

`jvm-decompiler` allows `execve` by specification. Landlock limits executable paths to the target plus the `--exec` paths: the JDK and the Ghidra `decompile` binary in the read-only image.

### 2. No executable mappings "after start"

The kernel's ELF loader maps the target's own segments inside `execve`, without going through `mmap`, so a filter installed before `execve` does not block them. A dynamic loader (`PT_INTERP`) would have to map shared libraries with `mmap(PROT_EXEC)`, which `strict-rust` denies. The launcher therefore reads the target's ELF header and refuses a dynamically linked `strict-rust` target with exit status 126. Statically linked and static-PIE binaries work. The pooled `kuna` binary must be built statically.

Related rules: `mmap` and `mprotect` are allowed only when `(prot & PROT_EXEC) == 0`. `pkey_mprotect` is denied. `personality` is denied because `READ_IMPLIES_EXEC` would turn `PROT_READ` into `PROT_EXEC`. `mremap` is allowed because it keeps existing protections. musl's `mmap()` wrapper reports a seccomp `EPERM` on an anonymous mapping as `ENOMEM`; the filter result is the same.

### 3. Architecture and ABI checks come first

`seccomp_data.nr` is only meaningful together with `seccomp_data.arch`. Every filter first compares `arch` with `AUDIT_ARCH_AARCH64` or `AUDIT_ARCH_X86_64` and returns `SECCOMP_RET_KILL_PROCESS` on a mismatch; this covers, for example, i386 `int 0x80` on x86_64. On x86_64, x32-ABI syscalls report `AUDIT_ARCH_X86_64` with `__X32_SYSCALL_BIT` set in `nr`. Any `nr >= 0x40000000` is killed too.

### 4. Argument checks on 64-bit values with a 32-bit machine

Classic BPF loads 32-bit words. `seccomp_data.args[i]` is 64 bits, little-endian on both ABIs, so a check is compiled as up to two masked comparisons: the low word at `16 + 8*i`, the high word at `20 + 8*i`. Allow rules compare all 64 bits, so stray high bits fail closed. Deny rules on arguments the kernel reads as `int` or `unsigned int`, such as `ioctl`'s `cmd` (`TIOCSTI`), mask only the low word, so setting high bits cannot dodge them.

### 5. `clone3` hides its flags behind a pointer

seccomp cannot dereference pointers. `strict-rust` returns `ENOSYS` for `clone3`, which makes glibc and musl fall back to `clone`. `clone` is then allowed only with `CLONE_VM | CLONE_SIGHAND | CLONE_THREAD` and no namespace flag, which means threads only. `jvm-decompiler` allows `clone3` because INV-2A-5 lists it. The residual risk is that a `clone3` call can request new namespaces. That gains nothing here, because `mount`, `unshare`, `setns`, and `socket` stay denied, and the seccomp filter, Landlock domain, and `no_new_privs` are all inherited by the child.

### 6. `no_new_privs`, threads, and Landlock ABI levels

An unprivileged process may install a filter only with `no_new_privs` set, and Landlock requires the same. The in-process API uses `SECCOMP_FILTER_FLAG_TSYNC`, which also sets `no_new_privs` on the synchronized threads, and asks Landlock for `all_threads` (ABI v8). On older kernels Landlock covers only the calling thread, but the synchronized seccomp filter still denies `execve` on every thread. Landlock runs in best-effort mode up to ABI v10. The launcher's full ruleset also handles TCP and UDP bind and connect with no rules, and scopes abstract UNIX sockets and signals to the sandbox (ABI v6). `--require-landlock` turns "not enforced" into an error. A `--ro`, `--rw`, or `--exec` path that does not exist is an error, not a silent skip. `--rw` paths are never executable.

### 7. Namespaces (`process-jailed-degraded`, §5.8)

- `CLONE_NEWPID` affects only children, so the launcher always forks. The target is PID 1 of the new namespace. A fresh `/proc` is mounted on a best-effort basis; that fails under some container runtimes that lock `/proc` submounts.
- The user namespace maps the caller's UID and GID to themselves. The target is not root inside the namespace, so it holds no capabilities after `execve`. When the launcher runs as root, as `lyse-guest` does in the microVM, it skips the user namespace and switches to `--uid`/`--gid` instead.
- Mount propagation is made private before anything is mounted.
- The network namespace is required unless the kernel has neither `AF_INET` nor network namespaces, which is the case in the Zone 2A and 2B guest kernels built without `CONFIG_INET` (INV-2A-2). The seccomp profiles deny `socket()` in every case.
- `PR_SET_PDEATHSIG` is set after the credential switch, because the switch clears it.

### 8. Resource limits

`RLIMIT_CORE` is always 0. `RLIMIT_AS`, `RLIMIT_NOFILE`, and `RLIMIT_FSIZE` get per-profile defaults; `RLIMIT_CPU` is set only when `--cpu-s` is given, with the hard limit one second above the soft limit so `SIGXCPU` arrives before `SIGKILL`. No limit is ever raised above the inherited hard limit.

## Verification

- Unit tests run on every host, including macOS. A differential test runs each compiled filter (2 profiles × 2 architectures × 2 modes × 2 violation actions) in the BPF interpreter for every syscall number up to 64 past the end of each table, with argument vectors that exercise every conditional rule. It requires the bytecode to agree with the reference semantics of the policy. Policy tests assert the INV-2A-5 rules directly.
- On Linux, a unit test compares every table entry for the native ABI with the `libc` crate's `SYS_*` constants. Before the first build, a one-off script compared all 251 entries of both tables with libc 0.2.191's glibc tables for both ABIs, including the aarch64 LP64-only entries. They all matched.
- `lyse-jail --self-test <profile>` issues the denied syscalls on the running kernel and also runs every probe without a filter as a control, to show that the probes discriminate.
- Results so far: macOS `aarch64-darwin` unit tests pass. On the `aarch64-linux` builder (Linux 6.18.37, Landlock ABI 7), the glibc build passes all unit tests, all integration tests, and both self-tests; only the `strict-rust` launcher end-to-end probe is skipped, because a glibc build is dynamically linked. The static musl build passes everything, including that end-to-end probe. An `x86_64-linux` cross build compiles the library, the binary, and every test target; running them on x86_64 is still to be done.

## Open items for Wave B

- Validate the `jvm-decompiler` allowlist against OpenJDK 25 and Ghidra 12.2 headless under `strace -f`, and tune it. `w-ghidra` should start the JVM with `-XX:+DisableAttachMechanism`, because the attach listener would need `socket(AF_UNIX)`.
- For a dynamically linked JDK under the launcher, the `--exec` set must also include the ELF interpreter (`ld-linux-*.so`), because Landlock checks `execute` on the interpreter as well.
- Run the test suite and both self-tests on an `x86_64-linux` host.
- `w-verify` emulator processes: `icicle-vm` JIT-compiles guest code, which needs `PROT_EXEC` mappings after start. `strict-rust` forbids those. Either run `icicle-vm` in an interpreter-only mode under `strict-rust`, or decide on a third profile for the emulator processes. That needs a recorded decision, because INV-2A-5 defines only two profiles.
