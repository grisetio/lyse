set shell := ["bash", "-euo", "pipefail", "-c"]

root := justfile_directory()
logs := root / "target" / "just"
flake := env("LYSE_FLAKE", root)
dev := if env("LYSE_DEVSHELL", "") == "1" { "" } else { "nix develop " + quote(flake) + " --command" }
just := quote(just_executable()) + " --justfile " + quote(justfile())

[doc("List recipes")]
default:
    @{{ just }} --list --unsorted

[doc("Format every tracked Rust and Nix file")]
fmt:
    @{{ dev }} bash -c {{ quote("set -euo pipefail; git ls-files -z -- '*.rs' | xargs -0 -P 4 -n 32 rustfmt --edition 2024; git ls-files -z -- '*.nix' | xargs -0 nixfmt") }}

[doc("Fast checks without compiling: comments, actionlint, shellcheck, nixfmt, Python syntax, rustfmt")]
lint-fast: comments actionlint shellcheck nixfmt-check py-syntax rustfmt-check

[doc("lint-fast plus clippy with warnings as errors")]
lint: lint-fast clippy

[doc("Build the host workspace, plus the guest workspace on Linux")]
[script("bash")]
build:
    set -euo pipefail
    {{ just }} _run build-root "cargo build --workspace --locked"
    if [[ "{{ os() }}" == linux ]]; then
        {{ just }} _run build-guest "cargo build --manifest-path guest/Cargo.toml --workspace --locked"
    else
        echo "skip build-guest: guest/ is Linux-only; on macOS it builds inside the guest images (nix build .#<image>)"
    fi

[doc("Test the host workspace (INV-WS-1), plus the guest workspace on Linux; --verbose streams output")]
[arg("verbose", long, value="true")]
[script("bash")]
test verbose="false":
    set -euo pipefail
    {{ just }} _run test-root "cargo test --workspace --locked" {{ quote(verbose) }}
    if [[ "{{ os() }}" == linux ]]; then
        {{ just }} _run test-guest "cargo test --manifest-path guest/Cargo.toml --workspace --locked" {{ quote(verbose) }}
    else
        echo "skip test-guest: guest/ is Linux-only; run on a Linux host or through the aarch64-linux builder"
    fi

[doc("Everything a pull request must pass locally; --verbose streams test output")]
[arg("verbose", long, value="true")]
check verbose="false": lint-fast build (test verbose) clippy check-deps license-audit

[doc("Check that no source file carries comments")]
comments:
    @{{ just }} _run comments "python3 -I scripts/check-comments.py"

[doc("Lint the GitHub Actions workflow")]
actionlint:
    @{{ just }} _run actionlint "actionlint .github/workflows/ci.yml"

[doc("shellcheck every tracked shell script")]
shellcheck:
    @{{ just }} _run shellcheck {{ quote("git ls-files -z -- '*.sh' ':!:scripts/eval-arms/lib/common.sh' | xargs -0 shellcheck -s bash -x -P scripts/eval-arms || rc=$?; shellcheck -s bash -e SC2034 scripts/eval-arms/lib/common.sh || rc=$?; exit \"${rc:-0}\"") }}

[doc("Check that every tracked Nix file is nixfmt-formatted")]
nixfmt-check:
    @{{ just }} _run nixfmt-check {{ quote("git ls-files -z -- '*.nix' | xargs -0 nixfmt --check") }}

[doc("Parse every tracked Python file")]
py-syntax:
    @{{ just }} _run py-syntax {{ quote("git ls-files -z -- '*.py' | xargs -0 python3 -I -c 'import ast, sys; [ast.parse(open(p, \"rb\").read(), p) for p in sys.argv[1:]]'") }}

[doc("Check rustfmt on every tracked Rust file")]
rustfmt-check:
    @{{ just }} _run rustfmt-check {{ quote("git ls-files -z -- '*.rs' | xargs -0 -P 4 -n 32 rustfmt --edition 2024 --check") }}

[doc("clippy on the host workspace with warnings as errors")]
clippy:
    @{{ just }} _run clippy "cargo clippy --workspace --all-targets --locked -- -D warnings"

[doc("G-READ performance gate: query plans, then hyperfine on lyse (ARCHITECTURE.md 3.9)")]
[script("bash")]
perf *args:
    set -euo pipefail
    {{ dev }} python3 -I scripts/perf-gate.py plan
    {{ just }} _run build-perf "cargo build --release --locked -p lyse-cli -p lyse-bench"
    {{ dev }} python3 -I scripts/perf-gate.py gate --synth {{ args }}

[doc("Unique-marker leak suite (INV-RED-7, ARCHITECTURE.md 6.6)")]
[script("bash")]
leak *args:
    set -euo pipefail
    {{ just }} _run build-bench "cargo build --release --locked --target-dir target -p lyse-bench -p lyse-cli"
    {{ just }} _run build-leak-workers "cargo build --manifest-path guest/Cargo.toml --release --locked --target-dir guest/target -p w-native -p w-kuna -p w-ghidra"
    {{ dev }} target/release/lyse-bench leak --corpus tests/corpus/manifest.toml --suite tests/leak \
        --w-native guest/target/release/w-native --w-kuna guest/target/release/w-kuna \
        --w-ghidra guest/target/release/w-ghidra --lyse-cli target/release/lyse {{ args }}

[doc("Attestation and tier forgery suite (INV-AUTH-1..3, INV-ATT-2..4)")]
[script("bash")]
forgery *args:
    set -euo pipefail
    {{ just }} _run build-bench "cargo build --release --locked -p lyse-bench -p lyse-cli"
    {{ dev }} target/release/lyse-bench forgery --suite tests/forgery {{ args }}

[doc("Corpus conformance on .#corpus: INV-CAP-1, boundary recall, T0/T2 timing (ARCHITECTURE.md 9.5)")]
[script("bash")]
corpus *args:
    set -euo pipefail
    corpus_dir=$(nix build --no-link --print-out-paths {{ quote(flake) }}#corpus)
    echo "corpus: $corpus_dir"
    {{ just }} _run build-bench "cargo build --release --locked -p lyse-bench -p lyse-cli"
    {{ just }} _run build-w-native "cargo build --manifest-path guest/Cargo.toml --release --locked --target-dir guest/target -p w-native"
    {{ dev }} target/release/lyse-bench corpus --manifest tests/corpus/manifest.toml --corpus-dir "$corpus_dir" --w-native guest/target/release/w-native {{ args }}

[doc("License audit INV-LIC-1, -2, -3, -5, -7 (flags: --generate, --check-closure, --strict, --offline, --only)")]
license-audit *args:
    @{{ dev }} python3 -I scripts/license-audit.py {{ args }}

[doc("INV-NIX-1: fetch fixed-output inputs, then build every package offline (flags: --rebuild, --system)")]
offline-build *args:
    @{{ dev }} python3 -I scripts/offline-build.py --flake {{ quote(flake) }} {{ args }}

[doc("lyse-bench evaluation: lyse vs plain CLI vs REA on function reconstruction")]
[script("bash")]
bench *args:
    set -euo pipefail
    {{ just }} _run build-bench "cargo build --release --locked -p lyse-bench -p lyse-cli"
    {{ dev }} target/release/lyse-bench eval {{ args }}

[doc("Eval stack: host binaries with test-only features into target/eval, never target/release; guest binaries into guest/target")]
[script("bash")]
eval-build:
    set -euo pipefail
    {{ just }} _run eval-build-host "cargo build --release --locked --target-dir target/eval -p lyse-daemon --features lyse-daemon/local-guest-test -p lyse-trust --features lyse-trust/local-verify-test -p lyse-cli -p lyse-shim -p lyse-bench"
    {{ just }} _run eval-build-guest "cargo build --manifest-path guest/Cargo.toml --release --locked --target-dir guest/target -p w-native -p w-kuna -p w-verify -p w-dex -p w-apple -p lyse-guest"
    if [[ -d guest/target/eval/release ]]; then
        echo "warning: guest/target/eval/release is left over from an older eval-build, and live evals prefer it to guest/target/release; delete guest/target/eval" >&2
    fi
    shared=$([[ "{{ os() }}" == macos ]] && echo -dynamiclib || echo -shared)
    mkdir -p target/eval/fixtures
    for v in v1 v2; do
        {{ just }} _run "eval-fixture-$v" "cc -O2 -w $shared -fPIC tests/eval/src/transfer-mix/$v.c -o target/eval/fixtures/transfer-mix-$v"
    done

[doc("Deterministic replay of the dev eval suite: six arms x 3 seeds from tests/eval/replay, real oracles, no model or backend")]
[script("bash")]
eval-replay *args:
    set -euo pipefail
    {{ just }} eval-build
    if [[ -z "${LYSE_EVAL_CORPUS_DIR:-}" ]]; then
        export LYSE_EVAL_CORPUS_DIR="$(nix build --no-link --print-out-paths {{ quote(flake) }}#corpus)/bin"
    fi
    export LYSE_REPO={{ quote(root) }}
    suite=tests/eval/suites/dev.toml
    arms=()
    for a in lyse lyse-shim plain-cli zword-cli zword-mcp ghidra-mcp; do arms+=(--arm "$a=$LYSE_REPO/scripts/eval-arms/replay.sh"); done
    tasks=()
    if [[ ! -d "${LYSE_EVAL_EXT_DIR:-}" ]]; then
        unset LYSE_EVAL_EXT_DIR
        for t in $({{ dev }} python3 -I tests/eval/gen.py tasks --in-repo "$suite"); do tasks+=(--task "$t"); done
        echo "eval-replay: LYSE_EVAL_EXT_DIR unset; replaying the $(( ${#tasks[@]} / 2 )) in-repo tasks only" >&2
    fi
    out=target/eval/replay
    rm -rf "$out"
    status=0
    {{ dev }} target/eval/release/lyse-bench eval --driver replay --split dev --suite "$suite" --seeds 3 --jobs 4 \
        --w-verify "$LYSE_REPO/guest/target/release/w-verify" --w-native "$LYSE_REPO/guest/target/release/w-native" \
        "${arms[@]}" ${tasks[@]+"${tasks[@]}"} --out "$out" {{ args }} || status=$?
    if [[ $status -gt 1 ]]; then echo "FAIL eval-replay: lyse-bench exited $status" >&2; exit "$status"; fi
    {{ dev }} python3 -I tests/eval/gen.py replay-check "$out"

[doc("Tier 0 surface check in seconds, no model: size ceilings, calc tip, --data and mem wiring (needs eval-build)")]
surface-check:
    @{{ dev }} python3 -I scripts/surface-check.py

[doc("Run live evaluation suite and transcript profile (scripts/eval-fast.sh --help)")]
eval-fast *args:
    scripts/eval-fast.sh {{ args }}

[doc("cargo deny licenses, bans, and sources for both workspaces, plus the lyse-cli boundary")]
[script("bash")]
check-deps:
    set -euo pipefail
    for ws in Cargo.toml guest/Cargo.toml; do
        label="deny-$( [[ $ws == Cargo.toml ]] && echo root || echo guest )"
        {{ just }} _run "$label" "cargo deny --manifest-path $ws --config deny.toml --locked check --show-stats licenses bans sources"
    done
    {{ just }} cli-deps

[doc("INV-CLI-1: lyse-cli's normal dependency tree equals tests/perf/lyse-cli.deps (lyse-cli.x86_64.deps on x86_64)")]
[script("bash")]
cli-deps:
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

[doc("Record lyse-cli's current dependency tree in tests/perf/lyse-cli.deps; review the diff before committing")]
[script("bash")]
cli-deps-bless:
    set -euo pipefail
    out="tests/perf/lyse-cli.deps"
    if [[ "{{ arch() }}" == x86_64 ]]; then
        out="tests/perf/lyse-cli.x86_64.deps"
    fi
    {{ dev }} cargo tree -p lyse-cli -e normal --prefix none --locked | sed -E 's/ \(\/[^)]*\)//; s/ \(\*\)$//' | sort -u > "$out"
    echo "wrote $out"

[private]
[script("bash")]
_run label cmd verbose="false":
    set -uo pipefail
    mkdir -p {{ quote(logs) }}
    log={{ quote(logs) }}/{{ quote(label) }}.log
    start=$SECONDS
    if [[ {{ quote(verbose) }} == true ]]; then
        {{ dev }} bash -euo pipefail -c {{ quote(cmd) }} 2>&1 | tee "$log"
        status=${PIPESTATUS[0]}
    else
        {{ dev }} bash -euo pipefail -c {{ quote(cmd) }} >"$log" 2>&1
        status=$?
    fi
    if [[ $status -eq 0 ]]; then
        echo "ok   {{ label }} ($((SECONDS - start))s)"
    else
        [[ {{ quote(verbose) }} == true ]] || cat "$log"
        echo "FAIL {{ label }} (exit $status; log: $log)" >&2
        exit "$status"
    fi
