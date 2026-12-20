# Repository Guidelines

- **Task runner:** Drive builds, formatting, linting, comment checks, and tests through `Justfile` (`just check`, `just fmt`, `just lint-fast`, `just test --verbose`).
- **Workspace boundary:** Root `Cargo.toml` is host-only (macOS and Linux). `guest/Cargo.toml` is Linux-only static musl and excluded from root. Keep Linux-only crates out of the root workspace.
- **Trust boundary:** Zone 1 host crates never parse untrusted target bytes. Keep target parsing, decompilation, and emulation in Zone 2A or Zone 2B workers, and route target-derived text through handles and `lyse-frame`.
- **Change control:** Changing any numbered `INV-*` invariant or locked decision requires an ADR in [docs/adr/](docs/adr/) and an update to [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) in the same commit.
- **Supply-chain review:** Never mark rows in [licenses/audit.tsv](licenses/audit.tsv) as reviewed without verifying upstream repository licenses. Clean-room components listed in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#83-clean-room-components) (§8.3) must maintain `PROVENANCE.md` and copy no GPL or source-available code.
- **Evaluation integrity:** Do not modify [tests/eval/holdout.lock](tests/eval/holdout.lock) or tune prompts, toolboxes, or thresholds against holdout suites.
