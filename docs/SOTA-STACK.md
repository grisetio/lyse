# lyse SOTA Dependency and Engine Reference

Verified against crates.io, GitHub, and PyPI on 2026-12-03. Normative boundaries, trust zones, and licensing gates live in [ARCHITECTURE.md](ARCHITECTURE.md). Every pinned dependency still requires a source-level license audit row in `licenses/audit.tsv` (INV-LIC-3).

## Wave 1: Host workspace crates (`Cargo.toml`)

| Crate | Verified version | License | Role | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `lexopt` | latest stable | MIT | `lyse-cli` arg parser | Keeps `lyse-cli` free of `clap`, `tokio`, and `serde` derive trees (<= 5 ms read gate). |
| `rusqlite` | latest stable | MIT | `lyse-cli`, `lyse-daemon`, `lyse-trust` | Link dynamically to system/nixpkgs SQLite; open published snapshots with `immutable=1`. |
| `ed25519-dalek` | `3.0.0` (2026-07-06) | BSD-3-Clause | `lyse-trustd` signer, `lyse-cli` verifier | Signing key lives only in `lyse-trustd`. |
| `libc` | latest stable | MIT OR Apache-2.0 | `lyse-proto` (`SCM_RIGHTS` FD passing) | Only external dependency needed by `lyse-proto` for FD passing. |
| `libkrun` | `1.19.8` (2026-11-06) | Apache-2.0 | `lyse-vmm` | Bind C API behind `Sandbox` trait (compare generated Rust crate in Step 2 spike). Must build without `libkrunfw` linkage and load external kernel via `krun_set_kernel()`. TSI explicitly disabled. |

## Wave 1: Linux guest workspace (`guest/Cargo.toml`)

| Crate / tool | Verified version | License | Role | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `object` | `0.41.0` (2026-11-10) | Apache-2.0 OR MIT | `w-native`, `w-verify` | ELF, PE, Mach-O, fat slices, `dyld_shared_cache` read; `object::write` available. |
| `gimli` | `0.34.0` (2026-06-25) | MIT OR Apache-2.0 | `w-native` | DWARF and `.eh_frame` parsing. |
| `macho-unwind-info` | `0.5.0` | MIT OR Apache-2.0 | `w-native` | Compact unwind tables for Mach-O function starts (replaces `framehop`). |
| `iced-x86` | `1.22.0` (2026-10-31) | MIT | `lyse-disasm` | Decoder-only features enabled; fast x86/x86-64 disassembly. |
| `yaxpeax-arm` | `0.5.0` | 0BSD | `lyse-disasm` | Pure-Rust ARM64 decoder behind `Decoder` trait. Verify PAC/SVE coverage. |
| `lancelot-flirt` | `0.10.2` | Apache-2.0 | `w-native` | FLIRT `.sig`/`.pat` matcher; signature banks ship as a separate data package built from distro `.a` archives. |
| `swift-demangler` | `0.2.0` (Vector35) | Apache-2.0 | `w-native` | Pure-Rust Swift demangling (avoids C++ feature in `symbolic-demangle`). |
| `rustc-demangle` / `cpp_demangle` | `0.1.28` / `0.6.0` | MIT OR Apache-2.0 | `w-native` | Display-only demanglers behind a trait; fall back to handle on error. |
| `auditable-info` | `0.10.1` | MIT OR Apache-2.0 | `w-native` | Rust binary provenance metadata. |
| `landlock` | `0.4.8` (2026-11-20) | MIT OR Apache-2.0 | `lyse-jail` | Linux ABI v10 support; use best-effort mode for older kernels. |
| `vsock` / `tokio-vsock` | `0.5.5` / `0.7.3` | Apache-2.0 | `lyse-guest` | Guest-side vsock IPC. |
| `icicle-vm` | `0.3.0` git HEAD (2026-12-01) | MIT OR Apache-2.0 | `w-verify` | Pure-Rust SLEIGH JIT emulator. Pin exact commit and bake SLEIGH specs into verifier image (hash into attestation). Pair with clean-room `object` segment loader + ABI/stub harness. |
| `proptest` | `1.12.0` | MIT OR Apache-2.0 | `w-verify` | Host-HMAC-seeded 1,024-case differential checks and counterexample shrinking. |
| `Noelo-Lab/kuna` | `v1.1013` (2026-12-02) | Apache-2.0 | `w-kuna` | Pinned CLI `--json` worker pool. Do not link unpublished `0.1.0` workspace crates. |
| Ghidra headless | `12.2` (2026-10-22) + JDK 25 | Apache-2.0 (JDK: GPL-2.0+CE) | `w-ghidra` (late Wave 1) | Drive with a small Java JSON-RPC script; drop PyGhidra/JPype. Disable Decompiler Parameter ID, Aggressive Instruction Finder, and heavy C++ exception analyzers. |
| Apple `container` | `1.7.1` (2026-11-06) | Apache-2.0 | Runtime fallback (macOS 26+) | Detect at runtime; never a Nix build input. |

## Wave 2: Format workers (`guest/formats/`), separate workspaces (`engines/`), and sidecars

| Component | Verified version | License | Target placement | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `oxc_*` + `oxc_sourcemap` | `0.161.0` / `11.0.0` | MIT / BSD-3-Clause | `formats/w-js` | In-process JS/TS AST and source-map queries; token-level redaction on AST. |
| `wakaru` | `1.17.0` (2026-11-18) | Apache-2.0 | `formats/w-js` | Rust CLI subprocess for unbundling; verify pinned source license per INV-LIC-3. |
| `webcrack` | `v2.16.0` | MIT | `formats/w-js` (static) | Static deobfuscation mode only; no evaluation of target JS outside Zone 3. |
| `apk-info` / `apksig` | `1.1.1` / `0.4.0` | Apache-2.0 / MIT | `formats/w-dex` | BadPack-robust APK/AXML/ARSC/signing block parsing. |
| `jadx` / `ddc` | `v1.5.7` / `v0.1.35` | Apache-2.0 / MIT | `formats/w-dex` | `jadx` is primary reference; `ddc` is secondary fast path. |
| `plist` / `dylex` / `ipsw` | `1.10.5` / `3.0.1` / `v3.1.758` | MIT | `formats/w-apple` | `ipsw` (Go subprocess) for ObjC/Swift class-dump; in-house SuperBlob reader replaces `apple-codesign`. |
| `ilspycmd` / `dotscope` | `11.2.0.10050` / `0.10.0` | MIT / Apache-2.0 | `formats/w-dotnet` | `ilspycmd` primary for C#; `dotscope` secondary fast metadata path. |
| `ristretto_classfile` / `Vineflower` | `0.35.0` / `1.12.0` | Apache-2.0 OR MIT / Apache-2.0 | `formats/w-jvm` | JVM class-file facts and decompilation. |
| `pycdc` (ejfkdev Rust port) | `0.8.4` (2026-11-29) | MIT | `formats/w-py` | Subprocess with timeout; clean-room PyInstaller CArchive/PYZ extractor. |
| `unstrip` | `2.2.0` | MIT OR Apache-2.0 | `formats/w-go` | Go pclntab/types/garble metadata (replaces archived `GoReSym`). |
| `wasm-tools` | `1.264.0` | Apache-2.0 WITH LLVM-exception | `formats/w-wasm` | Static WASM parsing and validation. |
| `yara-x` | `1.25.0` (2026-11-26) | BSD-3-Clause | `formats/w-yara` | Isolated because it embeds `wasmtime` (Cranelift). |
| `backhand` / `UEFITool` | `0.25.5` / `A76` | MIT OR Apache-2.0 / BSD-2-Clause | `formats/w-firmware` | Pure-Rust SquashFS and UEFI extraction. |
| `idalib` | `0.11.1+9.5.261026` | MIT OR Apache-2.0 | `engines/ida` | Separate workspace/lockfile; needs `IDADIR` + `libclang`. |
| `binaryninja` + Vector35 `warp` | `stable/6.0.10905` | Apache-2.0 bindings | `engines/binja` | Separate workspace/lockfile; MSRV 1.98.1 + `binaryninjacore`. |
| `LibAFL` | `0.16.1` | MIT OR Apache-2.0 | `engines/libafl` | Separate workspace/lockfile; MSRV 1.93.1 + custom Icicle executor. |
| `aya` | `0.16.0` | MIT OR Apache-2.0 | `engines/ebpf` | Separate nightly workspace + `bpf-linker`; Linux-only. |
| `objdiff-core` | `3.8.3` (2026-10-19) | MIT OR Apache-2.0 | Wave 2 `bytes` mode | ELF/COFF relocation-aware diffing. |
| `lldb-dap` | LLVM `23.1.7` | Apache-2.0 WITH LLVM-exception | Wave 2 Zone 3 (`lyse-trace-dap`) | One Rust DAP client covers macOS and Linux; drops GDB. |
| Firecracker / Lume | `v1.18.0` / `0.20.0` | Apache-2.0 / MIT | Wave 2 Zone 3 | Firecracker snapshots on Linux; Lume (telemetry off) for user-provisioned macOS Mach-O images. |
| `z3` / `angr` / `speakeasy` / `unblob` | nixpkgs `z3` / `10.0.8` / `2.1.0` / `26.11.26` | MIT / BSD-2 / MIT / MIT (GPL transitive) | `sidecars/` (optional) | Strict out-of-process workers under INV-LIC-6 (`z3` over SMT-LIB stdin/stdout, no FFI). |

## Banned, skipped, or dead items (do not re-introduce)

- **License / provenance bans:** `1-3-7/disrobe` (proprietary, restricts competing development), `unicorn-engine` (GPL-2.0-only, stale 15 months), `il2cpp_dumper` (crates.io MIT vs. GitHub GPL-3.0 mismatch), `Tart` (FSL-1.1), `bwrap` / `hakoniwa` / `Rizin` (LGPL), `dotnetdll` / `smali` (GPL-3.0).
- **Build / maintenance traps:** `lief` (downloads C++ libs over TLS during `build.rs`, breaks offline Nix), `z3` `gh-release` feature (downloads binaries at build time), `frida-rust` (lags core by 14 minor versions, hang bugs, `auto-download` breaks Nix), `libsla` / `sleigh-config` (redundant 4th SLEIGH stack), `binwalk` 3.1.0 (stalled since Oct 2024 on crates.io), `goblin` (redundant with `object`), `framehop` (live unwinder, use `gimli` + `macho-unwind-info`), `bolero` (redundant with `proptest`), `apple-codesign` / `fdt` (MPL-2.0, use clean-room SuperBlob / `vm-fdt`).
- **Dead crates:** `pdb` 0.8.0 (use `pdb2` in Wave 2 PE), `abxml`, `dex`, `pelite`, `mandiant/GoReSym`, `RetDec`, `bad64`.
