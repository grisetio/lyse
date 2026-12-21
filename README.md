# lyse

Agent-native reverse engineering in Rust.

- Demand-materialized plain-text workspace (`idx/`, `fn/<addr>.c`, `fn/<addr>.asm`, SQLite `facts.db`).
- 14-verb Unix CLI with SQL querying, explicit coverage reporting, and an optional single-tool MCP shim (`lyse-shim`) with zero mega-catalog bloat.
- Non-blocking tiered engines (fast Rust static indexing and FLIRT signatures, resident `kuna`, background Ghidra).
- Append-only versioned claims overlay and out-of-band Ed25519-signed verification oracle (`lyse-trustd`, `w-verify`).
- Three-zone microVM sandboxing for Apple Silicon macOS and Linux.

## Supported Platforms and Prerequisites

- Hosts: Apple Silicon macOS (`aarch64-darwin`), Linux `x86_64` (`x86_64-linux`), and Linux ARM64 (`aarch64-linux`).
- Toolchain: Nix with flakes enabled.
- Optional: `direnv allow` to activate the flake development shell automatically via `.envrc`.
- Building Linux guest images from macOS requires an `aarch64-linux` Nix remote builder.

## Build and Quickstart

```sh
nix build .#lyse        # build host binaries (lyse, lysed, lyse-trustd, lyse-vmm, lyse-shim)
nix develop             # enter the pinned dev shell (or run `direnv allow`)
just check              # run full local validation (lint, build, test, deps, license audit)
```

## CLI Verbs

`lyse` exposes 14 verbs (`lyse <verb> --help` prints flags for one verb):

| Verb | Purpose |
| --- | --- |
| `open` | Ingest a binary and run T0/T1 static indexing and disassembly |
| `status` | Report workspace coverage, job status, and sibling workspaces |
| `view` | Inspect decompiled C, assembly, call-graph slices, indexes, claims, or attestations |
| `q` | Execute read-only SQL queries against `facts.db` |
| `query` | Run structured graph, constant, or suspicious-pattern queries |
| `diff` | Compare functions across two binary workspaces |
| `dossier` | Generate a function dossier, security audit summary, or workspace diff |
| `mem` | Read raw bytes or typed integers from mapped target addresses |
| `claim` | Record, retract, or transfer versioned claims (`name`, `sig`, `type`, `const`, `impl`, `note`) |
| `check` | Mechanically verify a claim (`bytes` or `equiv`) through `lyse-trustd` and `w-verify` |
| `run` | Execute a scripted trace with breakpoints and memory captures |
| `calc` | Run a sandboxed C17 snippet bound to target data with hex-only stdout |
| `solve` | Run pure-static SLEIGH transform solving on a function |
| `eval` | Run bounded Zone 2A micro-emulation on a function (requires `lysed --enable-eval`) |

## Verification and Gate Recipes

```sh
just fmt                # format Rust across all workspaces and Nix files
just lint-fast          # comment ban, actionlint, shellcheck, nixfmt --check, Python syntax, rustfmt --check
just comments           # run the code comment-ban check
just lint               # lint-fast plus clippy with -D warnings
just test               # run tests (concise output; pass --verbose to stream)
just check              # full local validation
just perf               # query plan and read latency gate
just leak               # unique-marker target-text redaction suite
just forgery            # attestation and claim-tier forgery suite
just corpus             # corpus conformance and boundary recall suite
just license-audit      # workspace, dependency, and artifact license checks
just eval-replay        # deterministic six-arm evaluation replay (no live model)
just offline-build      # offline Nix build verification
just surface-check      # fast CLI surface and tip checks
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): system architecture, invariants, security model, and residual risks.
- [CONTRIBUTING.md](CONTRIBUTING.md): local workflow, comment ban, dependency rules, and architecture change control.
- [SECURITY.md](SECURITY.md): private vulnerability reporting and in-scope security boundaries.
- [CHANGELOG.md](CHANGELOG.md): release history and unreleased changes.

## License

`lyse` is licensed under the Functional Source License, Version 1.1, ALv2 Future License (`FSL-1.1-ALv2`). `FSL-1.1-ALv2` is a source-available license, not an OSI-approved open-source license. Each released version converts to `Apache-2.0` on the second anniversary of the date it is made available. See [LICENSE](LICENSE) and [docs/adr/0003-fsl-1.1-alv2.md](docs/adr/0003-fsl-1.1-alv2.md).
