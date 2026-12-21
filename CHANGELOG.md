# Changelog

All notable changes to `lyse` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). `lyse` is pre-1.0 (`0.1.0`).

## [Unreleased]

## [0.1.0] - 2026-12-21

### Added

- **Three-zone microVM sandbox architecture:** Zone 1 host control plane (`lysed`, `lyse-trustd`, `lyse-vmm`), Zone 2A isolated analysis microVMs, and Zone 2B isolated verification microVMs using `libkrun` with an external minimal Linux kernel (zero `libkrunfw`), macOS Seatbelt confinement, and Linux `lyse-jail` (seccomp-bpf, Landlock, namespaces).
- **14-verb `lyse` CLI and plain-text workspace:** `open`, `status`, `view`, `q`, `query`, `diff`, `dossier`, `mem`, `claim`, `check`, `run`, `calc`, `solve`, and `eval` over a demand-materialized workspace (`idx/`, `fn/<addr>.c`, `fn/<addr>.asm`, SQLite `facts.db`).
- **Trusted attestation, redaction, and optional MCP shim:** `lyse-trustd` with Ed25519-signed verification attestations and append-only `claims.db`, `lyse-frame` and `lyse-render` for closed typed-token redaction, and `lyse-shim` exposing a single `lyse` stdio MCP tool supporting both single-command and 1 to 8 read-only batch (`commands`) invocations.
- **Core analysis and verification workers:** `w-native` (T0/T1 static indexing, disassembly, FLIRT library filtering), `w-kuna` (resident T2 fast pseudocode), `w-ghidra` (background T3 deep pseudocode), and `w-verify` (Zone 2B differential equivalence checking on `icicle-vm`), plus optional out-of-tree engines (`engines/binja`, `engines/ida`, `engines/ebpf`, `engines/libafl`) and the `sidecars/w-smt` SMT-LIB2 sidecar.
- **Format workers:** Dedicated parsers and extractors for Android `.apk`/DEX (`w-dex`), Apple `.ipa`/Mach-O (`w-apple`), JVM (`w-jvm`), .NET (`w-dotnet`), Go (`w-go`), WebAssembly (`w-wasm`), JavaScript bundles (`w-js`), Python archives (`w-py`), raw firmware (`w-firmware`), and YARA scanning (`w-yara`).
- **Static SLEIGH transform solver and crypto lifting:** Pure-static symbolic transform solving (`lyse solve`) and cryptographic routine recognition and annotation.
- **Reproducible Nix builds and guest images:** Flake packages for `aarch64-darwin`, `x86_64-linux`, and `aarch64-linux`, reproducible minimal guest images, closure policy checks, and offline build verification (`just offline-build`).
- **Security, performance, license, and evaluation gate suites:** `just perf`, `just leak`, `just forgery`, `just corpus`, `just license-audit`, `just eval-replay`, and `just surface-check`, plus resumable evaluation checkpointing (`lyse-bench eval --resume`).

[Unreleased]: https://github.com/grisetio/lyse/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/grisetio/lyse/releases/tag/v0.1.0
