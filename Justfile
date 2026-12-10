# lyse task runner (ARCHITECTURE.md 9.5).
#
# Gate suites: perf, leak, forgery, corpus, license-audit, offline-build, bench, eval-replay.
# Helpers:     build, test, lint, check-deps, cli-deps, check, eval-build.
#
# Every recipe works from a plain shell or from inside `nix develop`. Outside
# the dev shell, tool commands are wrapped in `nix develop <flake> --command`.
# LYSE_FLAKE overrides the flake reference (default: this repository).
#
# Recipes print a short summary on success and full diagnostics on failure.
# Full logs of wrapped commands are kept in target/just/<label>.log.

set shell := ["bash", "-euo", "pipefail", "-c"]

root := justfile_directory()
logs := root / "target" / "just"
flake := env("LYSE_FLAKE", root)
dev := if env("LYSE_DEVSHELL", "") == "1" { "" } else { "nix develop " + quote(flake) + " --command" }
just := quote(just_executable()) + " --justfile " + quote(justfile())

# List recipes.
default:
    @{{ just }} --list --unsorted

# ---------------------------------------------------------------------------
# Gate suites (ARCHITECTURE.md 9.5)
# ---------------------------------------------------------------------------

# G-READ performance gate: query plans, then hyperfine on `lyse` (3.9).
perf *args:
    #!/usr/bin/env bash
    set -euo pipefail
    {{ dev }} python3 -I scripts/perf-gate.py plan
    {{ just }} _run build-perf "cargo build --release --locked -p lyse-cli -p lyse-bench"
    {{ dev }} python3 -I scripts/perf-gate.py gate --synth {{ args }}

# Unique-marker leak suite (INV-RED-7, 6.6).
leak *args:
    #!/usr/bin/env bash
    set -euo pipefail
    {{ just }} _need-bench leak "Step 4"
    {{ just }} _run build-bench "cargo build --release --locked -p lyse-bench -p lyse-cli"
    {{ just }} _run build-w-native "cargo build --manifest-path guest/Cargo.toml --release --locked -p w-native"
    {{ dev }} target/release/lyse-bench leak --corpus tests/corpus/manifest.toml --suite tests/leak --w-native guest/target/release/w-native {{ args }}

# Attestation and tier forgery suite (INV-AUTH-1..3, INV-ATT-2..4).
forgery *args:
    #!/usr/bin/env bash
    set -euo pipefail
    {{ just }} _need-bench forgery "Step 6"
    {{ just }} _run build-bench "cargo build --release --locked -p lyse-bench -p lyse-cli"
    {{ dev }} target/release/lyse-bench forgery --suite tests/forgery {{ args }}

# Corpus conformance: build the test corpus (.#corpus), then INV-CAP-1, boundary recall, T0/T2 timing (9.5).
corpus *args:
    #!/usr/bin/env bash
    set -euo pipefail
    {{ just }} _need-bench corpus "Step 3"
    corpus_dir=$(nix build --no-link --print-out-paths {{ quote(flake) }}#corpus)
    echo "corpus: $corpus_dir"
    {{ just }} _run build-bench "cargo build --release --locked -p lyse-bench -p lyse-cli"
    {{ just }} _run build-w-native "cargo build --manifest-path guest/Cargo.toml --release --locked -p w-native"
    {{ dev }} target/release/lyse-bench corpus --manifest tests/corpus/manifest.toml --corpus-dir "$corpus_dir" --w-native guest/target/release/w-native {{ args }}

# License audit: INV-LIC-1, -2, -3, -5, -7 (flags: --generate, --check-closure, --strict, --offline, --only).
license-audit *args:
    @{{ dev }} python3 -I scripts/license-audit.py {{ args }}

# INV-NIX-1: fetch fixed-output inputs, then build every package offline (flags: --rebuild, --system).
offline-build *args:
    @{{ dev }} python3 -I scripts/offline-build.py --flake {{ quote(flake) }} {{ args }}

# lyse-bench evaluation: lyse vs plain CLI vs REA on function reconstruction (Step 7).
bench *args:
    #!/usr/bin/env bash
    set -euo pipefail
    {{ just }} _need-bench eval "Step 7"
    {{ just }} _run build-bench "cargo build --release --locked -p lyse-bench -p lyse-cli"
    {{ dev }} target/release/lyse-bench eval {{ args }}

# Eval stack with test-only features into target/eval and guest/target/eval (never target/release, which perf and leak use).
eval-build:
    #!/usr/bin/env bash
    set -euo pipefail
    {{ just }} _run eval-build-host "cargo build --release --locked --target-dir target/eval -p lyse-daemon --features lyse-daemon/local-guest-test -p lyse-trust --features lyse-trust/local-verify-test -p lyse-cli -p lyse-shim -p lyse-bench"
    {{ just }} _run eval-build-guest "cargo build --manifest-path guest/Cargo.toml --release --locked --target-dir guest/target/eval -p w-native -p w-kuna -p w-verify -p w-dex -p w-apple -p lyse-guest"
    # Transfer pair of tests/eval/suites/dev.toml, built like lyse-bench's builtin targets.
    shared=$([[ "{{ os() }}" == macos ]] && echo -dynamiclib || echo -shared)
    mkdir -p target/eval/fixtures
    for v in v1 v2; do
        {{ just }} _run "eval-fixture-$v" "cc -O2 -w $shared -fPIC tests/eval/src/transfer-mix/$v.c -o target/eval/fixtures/transfer-mix-$v"
    done

# Deterministic eval replay of the dev suite, six arms x 3 seeds: recorded claude and codex streams (tests/eval/replay), real oracles, no model or backend.
eval-replay *args:
    #!/usr/bin/env bash
    set -euo pipefail
    {{ just }} _need-bench eval "Step 7"
    {{ just }} eval-build
    if [[ -z "${LYSE_EVAL_CORPUS_DIR:-}" ]]; then
        export LYSE_EVAL_CORPUS_DIR="$(nix build --no-link --print-out-paths {{ quote(flake) }}#corpus)/bin"
    fi
    export LYSE_REPO={{ quote(root) }}
    suite=tests/eval/suites/dev.toml
    arms=()
    for a in lyse lyse-shim plain-cli zword-cli zword-mcp ghidra-mcp; do arms+=(--arm "$a=$LYSE_REPO/scripts/eval-arms/replay.sh"); done
    # External-dataset tasks only run when $LYSE_EVAL_EXT_DIR holds the datasets (tests/eval/README.md).
    tasks=()
    if [[ ! -d "${LYSE_EVAL_EXT_DIR:-}" ]]; then
        unset LYSE_EVAL_EXT_DIR
        for t in $({{ dev }} python3 -I tests/eval/gen.py tasks --in-repo "$suite"); do tasks+=(--task "$t"); done
        echo "eval-replay: LYSE_EVAL_EXT_DIR unset; replaying the $(( ${#tasks[@]} / 2 )) in-repo tasks only" >&2
    fi
    out=target/eval/replay
    rm -rf "$out"
    # Exit 1 is the Step 7 gate verdict, meaningless on synthetic usage; the fixture check below decides.
    status=0
    {{ dev }} target/eval/release/lyse-bench eval --driver replay --split dev --suite "$suite" --seeds 3 \
        "${arms[@]}" ${tasks[@]+"${tasks[@]}"} --out "$out" {{ args }} || status=$?
    if [[ $status -gt 1 ]]; then echo "FAIL eval-replay: lyse-bench exited $status" >&2; exit "$status"; fi
    {{ dev }} python3 -I tests/eval/gen.py replay-check "$out"

# Tier 0 surface check in seconds, no model: status/dossier size ceilings, calc tip compiles, --data and mem wiring (needs eval-build).
surface-check:
    @{{ dev }} python3 -I scripts/surface-check.py

# Tier 1 fast live eval on spark-a2 plus transcript profile (scripts/eval-fast.sh --help).
eval-fast *args:
    scripts/eval-fast.sh {{ args }}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Build the host workspace, and the guest workspace on Linux hosts.
build:
    #!/usr/bin/env bash
    set -euo pipefail
    {{ just }} _run build-root "cargo build --workspace --locked"
    if [[ "{{ os() }}" == linux ]]; then
        {{ just }} _run build-guest "cargo build --manifest-path guest/Cargo.toml --workspace --locked"
    else
        echo "skip build-guest: guest/ is Linux-only; on macOS it builds inside the guest images (nix build .#<image>)"
    fi

# Test the host workspace (INV-WS-1), and the guest workspace on Linux hosts.
test:
    #!/usr/bin/env bash
    set -euo pipefail
    {{ just }} _run test-root "cargo test --workspace --locked"
    if [[ "{{ os() }}" == linux ]]; then
        {{ just }} _run test-guest "cargo test --manifest-path guest/Cargo.toml --workspace --locked"
    else
        echo "skip test-guest: guest/ is Linux-only; run on a Linux host or through the aarch64-linux builder"
    fi

# rustfmt and clippy (warnings are errors) on the host workspace.
lint:
    @{{ just }} _run fmt "cargo fmt --all --check"
    @{{ just }} _run clippy "cargo clippy --workspace --all-targets --locked -- -D warnings"

# cargo deny licenses, bans, sources for both workspaces, plus the lyse-cli boundary.
check-deps:
    #!/usr/bin/env bash
    set -euo pipefail
    for ws in Cargo.toml guest/Cargo.toml; do
        label="deny-$( [[ $ws == Cargo.toml ]] && echo root || echo guest )"
        {{ just }} _run "$label" "cargo deny --manifest-path $ws --config deny.toml --locked check --show-stats licenses bans sources"
    done
    {{ just }} cli-deps

# INV-CLI-1: lyse-cli's normal dependency tree equals tests/perf/lyse-cli.deps
# (or tests/perf/lyse-cli.x86_64.deps on x86_64, where curve25519-dalek enables
# its x86_64 AVX2 proc-macro backend).
cli-deps:
    #!/usr/bin/env bash
    set -uo pipefail
    expected="tests/perf/lyse-cli.deps"
    if [[ "{{ arch() }}" == x86_64 && -f tests/perf/lyse-cli.x86_64.deps ]]; then
        expected="tests/perf/lyse-cli.x86_64.deps"
    fi
    if ! out=$({{ dev }} cargo tree -p lyse-cli -e normal --prefix none --locked 2>&1); then
        printf '%s\n' "$out"; echo "FAIL cli-deps: cargo tree failed" >&2; exit 1
    fi
    tree=$(printf '%s\n' "$out" | sed -E 's/ \(\/[^)]*\)//; s/ \(\*\)$//' | sort -u)
    forbidden=$(printf '%s\n' "$tree" | grep -E '^(clap|tokio|serde|serde_derive|object|gimli|goblin|iced-x86|yaxpeax-[A-Za-z0-9_-]+) ' || true)
    if [[ -n "$forbidden" ]]; then
        printf '%s\n' "$tree"; echo; echo "FAIL cli-deps: forbidden crates in lyse-cli's tree (INV-CLI-1):" >&2
        printf '%s\n' "$forbidden" | sed 's/^/  /' >&2; exit 1
    fi
    if [[ ! -f "$expected" ]]; then
        printf '%s\n' "$tree"; echo "FAIL cli-deps: $expected is missing; review the tree above, then run \`just cli-deps-bless\`" >&2; exit 1
    fi
    if ! d=$(diff -u "$expected" <(printf '%s\n' "$tree")); then
        printf '%s\n' "$d"; echo "FAIL cli-deps: lyse-cli's dependency tree changed (INV-CLI-1)" >&2; exit 1
    fi
    echo "ok   cli-deps ($(printf '%s\n' "$tree" | wc -l | tr -d ' ') crates, matches $expected)"

# Record lyse-cli's current dependency tree in tests/perf/lyse-cli.deps (review the diff before committing).
cli-deps-bless:
    #!/usr/bin/env bash
    set -euo pipefail
    out="tests/perf/lyse-cli.deps"
    if [[ "{{ arch() }}" == x86_64 ]]; then
        out="tests/perf/lyse-cli.x86_64.deps"
    fi
    {{ dev }} cargo tree -p lyse-cli -e normal --prefix none --locked | sed -E 's/ \(\/[^)]*\)//; s/ \(\*\)$//' | sort -u > "$out"
    echo "wrote $out"

# Everything a Step 1 pull request must pass locally.
check: build test lint check-deps license-audit

# ---------------------------------------------------------------------------
# Internal
# ---------------------------------------------------------------------------

# Run a command (in the dev shell), log it, and print one line or the full log.
[private]
_run label cmd:
    #!/usr/bin/env bash
    set -uo pipefail
    mkdir -p {{ quote(logs) }}
    log={{ quote(logs) }}/{{ quote(label) }}.log
    start=$SECONDS
    {{ dev }} bash -c {{ quote(cmd) }} >"$log" 2>&1
    status=$?
    if [[ $status -eq 0 ]]; then
        echo "ok   {{ label }} ($((SECONDS - start))s)"
    else
        cat "$log"
        echo "FAIL {{ label }} (exit $status; log: $log)" >&2
        exit $status
    fi

# Fail clearly when the lyse-bench runner for a suite does not exist yet.
[private]
_need-bench suite step:
    #!/usr/bin/env bash
    if [[ ! -f crates/lyse-bench/Cargo.toml ]]; then
        echo "FAIL {{ suite }}: crates/lyse-bench does not exist yet; the {{ suite }} suite lands in {{ step }} (ARCHITECTURE.md 9.5)" >&2
        exit 1
    fi
