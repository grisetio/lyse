# Contributing to lyse

## Prerequisites

- Nix with flakes enabled.
- Optional: `direnv allow` (`.envrc` runs `use flake` to load the development shell).
- Supported host platforms: `aarch64-darwin` (Apple Silicon macOS), `x86_64-linux`, and `aarch64-linux`.
- Guest images build natively on Linux. On macOS, building Linux guest images requires an `aarch64-linux` Nix remote builder.

## Local Workflow and Checks

Run builds, formatting, linting, and tests through `Justfile` recipes. Every recipe works inside `nix develop` or from a plain shell (which wraps tool invocations in `nix develop`).

```sh
just fmt                 # format Rust across all Cargo workspaces and Nix files (nixfmt)
just comments            # enforce the code comment ban (scripts/check-comments.py)
just lint-fast           # comments, actionlint, shellcheck, nixfmt --check, Python syntax, rustfmt --check
just lint                # lint-fast plus cargo clippy --workspace --all-targets --locked -- -D warnings
just test                # concise test summary; prints full log and preserves exit code on failure
just test --verbose      # stream full test output
just check               # full local validation: lint-fast, build, test, clippy, check-deps, license-audit
just check --verbose     # full local validation with streamed test output
```

### Gate Suites

Run the relevant gate suites before opening a pull request that touches performance, redaction, trust, corpus handling, licensing, or evaluation:

```sh
just perf                # query plans and CLI read latency gate
just leak                # unique-marker target-text redaction suite (INV-RED-7)
just forgery             # attestation and tier forgery suite (INV-AUTH-1..3, INV-ATT-2..4)
just corpus              # corpus conformance, boundary recall, and T0/T2 timing
just license-audit       # workspace, dependency, and artifact license checks
just eval-replay         # deterministic six-arm eval replay without live models
just offline-build       # fixed-output fetch followed by offline Nix package builds
just surface-check       # fast CLI surface and tip checks (requires eval-build)
```

## Code Comments

Comments in code are banned and enforced locally (`just comments`) and in CI. The check exempts only line-1 `#!` shebangs and explicit test fixtures. Encode invariants in types, names, lints, tests, and recipes, and put historical rationale in commit messages.

## Dependencies and Licensing

- **Workspace crates (`INV-LIC-1`):** Root and `guest/` workspace crates are licensed under `FSL-1.1-ALv2` via root [LICENSE](LICENSE) and remain `publish = false`. See [docs/adr/0003-fsl-1.1-alv2.md](docs/adr/0003-fsl-1.1-alv2.md).
- **External Cargo dependencies (`INV-LIC-2`, `INV-LIC-3`):** Every external crate must pass `cargo deny` against [deny.toml](deny.toml) and have a manually reviewed row in [licenses/audit.tsv](licenses/audit.tsv). Run `just license-audit --generate` to add rows for new dependencies, verify each upstream repository license, and mark the row reviewed.
- **Non-Cargo artifacts (`INV-LIC-5`):** External binaries, kernels, and toolchains must be pinned with hashes and OSI-approved or public-domain licenses in [licenses/artifacts.toml](licenses/artifacts.toml).
- **CLI dependency boundary (`INV-CLI-1`):** `lyse-cli` maintains a locked dependency tree in `tests/perf/lyse-cli.deps` (`tests/perf/lyse-cli.x86_64.deps` on `x86_64`). Any change to `lyse-cli` dependencies requires review and `just cli-deps-bless`.

## Architecture Change Control

Changing any numbered `INV-*` invariant, locked design decision, or gate threshold requires adding an ADR under [docs/adr/](docs/adr/) and updating [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) in the same commit.
