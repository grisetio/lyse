# ADR-0001: Allow `Apache-2.0 WITH LLVM-exception` in INV-LIC-2

| | |
|---|---|
| Status | Accepted |
| Date | 2026-12-06 |
| Changes | `docs/ARCHITECTURE.md` section 2.2 (INV-LIC-2), `deny.toml` `[licenses] allow`, `scripts/license-audit.py` |

## Context

INV-LIC-2 allowed exactly eight SPDX identifiers for dependencies of both workspaces: `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `Unicode-3.0`, and `Zlib`.

`docs/SOTA-STACK.md` selects `icicle-vm` as the Wave 1 SLEIGH emulator for `w-verify`. `guest/crates/w-verify` pins it at `0.3.0`, git revision `ee87d6c09ea525b8fb3a18d1524dc0604bbe243a`. At that revision, `icicle-vm` depends on `icicle-jit` and `target-lexicon` with no feature gate, and `icicle-jit` depends on Cranelift and `wasmtime-jit-debug`. The resolved `guest/Cargo.lock` therefore contains 22 crates whose only declared license is `Apache-2.0 WITH LLVM-exception`:

- `cranelift`, `cranelift-assembler-x64`, `cranelift-assembler-x64-meta`, `cranelift-bforest`, `cranelift-bitset`, `cranelift-codegen`, `cranelift-codegen-meta`, `cranelift-codegen-shared`, `cranelift-control`, `cranelift-entity`, `cranelift-frontend`, `cranelift-isle`, `cranelift-jit`, `cranelift-module`, `cranelift-native`, `cranelift-srcgen` (all `0.136.7`)
- `regalloc2` `0.15.4`
- `target-lexicon` `0.13.6`
- `wasmtime-internal-core` `49.0.7`, `wasmtime-internal-jit-icache-coherence` `49.0.7`, `wasmtime-jit-debug` `34.0.2`, `wasmtime-versioned-export-macros` `34.0.2`

`cargo deny check licenses` rejected all 22, so the `guest/` workspace could not pass INV-LIC-2 with the engine the architecture already chose.

## Decision

Add `"Apache-2.0 WITH LLVM-exception"` as the ninth entry of the INV-LIC-2 allowlist, in `docs/ARCHITECTURE.md` section 2.2 and in `deny.toml` `[licenses] allow`. `scripts/license-audit.py` checks for the same nine entries.

The entry is the full expression with this one exception. It does not allow any other `WITH` exception, and it does not change INV-LIC-1: lyse's own crates stay `MIT OR Apache-2.0`.

## Rationale

- `Apache-2.0` is OSI-approved, and `LLVM-exception` is a standard SPDX exception. The exception only grants extra permissions, so the combined terms are OSI-compatible open source.
- It only adds permissions to `Apache-2.0`, which INV-LIC-2 already allows. The exception waives sections 4(a), 4(b), and 4(d) for portions of the software that end up embedded in object code by compiling source with it. For combinations with GPLv2 code, it also lets the licensee drop a section that a court finds incompatible with GPLv2. All other `Apache-2.0` obligations still apply. Lyse therefore takes on no obligation that `Apache-2.0` does not already impose.
- The project already accepts this license elsewhere. `docs/ARCHITECTURE.md` section 2.3 lists `clang` for `w-verify` as "Apache-2.0 with LLVM exception". `docs/SOTA-STACK.md` lists `wasm-tools` and `lldb-dap` as `Apache-2.0 WITH LLVM-exception`.
- The alternative, keeping eight identifiers, would mean dropping `icicle-vm` or forking it to remove its JIT. Both contradict the locked engine choice in `docs/SOTA-STACK.md`, and neither reduces the license obligations.

## Related: `icicle-emu` license clarification

The nine `icicle-emu` workspace crates in `guest/Cargo.lock` (`icicle-cpu`, `icicle-jit`, `icicle-linux`, `icicle-mem`, `icicle-vm`, `pcode`, `sleigh-compile`, `sleigh-parse`, `sleigh-runtime`) declare no `license` field. At the pinned revision, the repository root holds `LICENCE-MIT` (MIT) and `LICENCE-APACHE` (the Apache-2.0 terms, verbatim). `README.md` states that Icicle is dual-licensed under MIT or Apache-2.0.

`deny.toml` records this with one `[[licenses.clarify]]` entry per crate, with `expression = "MIT OR Apache-2.0"`. The entries pin both files by the XxHash32 values that cargo-deny checks. If either file changes, cargo-deny no longer applies the clarification and the crates fail as unlicensed. `licenses/audit.tsv` records the SHA-256 of both files and a manual review for each crate (INV-LIC-3). This is not an INV-LIC-2 exception, because `MIT OR Apache-2.0` was already allowed.

## Consequences

- Both `cargo deny check licenses bans sources` runs pass, for the root and `guest/` workspaces.
- Future dependencies under `Apache-2.0 WITH LLVM-exception` (for example, more Cranelift or Wasmtime crates) pass INV-LIC-2 without a new decision. INV-LIC-3 still requires an `audit.tsv` row for each one.
- Lyse binaries that link these crates must still carry the `Apache-2.0` license text and its notices, as they already do for plain `Apache-2.0` dependencies.
