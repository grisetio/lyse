# `w-smt`: Optional SMT-LIB2 Sidecar (`INV-LIC-6`)

`w-smt` is an optional, standalone out-of-process worker that answers bounded `QF_BV` bitvector equivalence and path-feasibility queries by talking to `z3` (`z3 -in -smt2 -memory:<mb>`) strictly over stdin/stdout pipes.

## Invariants

- **INV-LIC-6 isolation:** Standalone Cargo workspace excluded from root `Cargo.toml` and `guest/Cargo.toml`, absent from all default guest images, and built with only `std` + `lyse-proto`. Never links the `z3` Rust FFI crate and never enables `gh-release`.
- **Closed schema & redaction (`INV-RED-1`, `INV-RED-2`, `INV-RED-5`):** Variables are numeric IDs (`v0`, `v1`, ...). Responses carry only closed status/reason enums and numeric `u64` bitvector assignments. Solver stderr is drained and discarded; failures return `lyse_proto::wire::TypedError`.
- **Resource bounds:** Enforces input script byte cap, stdout byte cap, `-memory:<mb>` cap, and wall-clock timeout with child kill and reap.
- **Epistemic ceiling (`INV-3-1`, `INV-AUTH-1`):** Every verdict carries `SubmittableClaimTier::Evidenced` and cannot represent `Verified` or `Human`.

## Build & Test

```sh
cd sidecars/w-smt
CARGO_TARGET_DIR=/Users/kgriset/lyse/target/sidecars cargo test
CARGO_TARGET_DIR=/Users/kgriset/lyse/target/sidecars cargo clippy --all-targets -- -D warnings

# With live nixpkgs z3 on PATH:
nix shell nixpkgs#z3 --command bash -c \
  'cd sidecars/w-smt && CARGO_TARGET_DIR=/Users/kgriset/lyse/target/sidecars cargo test'
```
