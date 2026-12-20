#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
eval-fast: Tier 1 live eval (low effort, protocol v2, no calibration, 20 turns,
250k tokens, 480 s wall), then a per-attempt transcript profile.

usage: scripts/eval-fast.sh [options]      (or: just eval-fast [options])

  --model <M>        model to evaluate (required unless LYSE_EVAL_MODEL is set)
  --task <id>        task to run (repeatable). Default with --task: --seeds 3 --jobs 3.
                     Without --task: all tasks, --seeds 1 --jobs 5.
  --arm <a>          lyse-shim | lyse | both          (default lyse-shim)
  --seeds <n>        repetitions per task             (override the default above)
  --jobs <n>         attempts run at once             (override the default above)
  --suite <path>     suite TOML                       (default tests/eval/suites/fast-canary.toml)
  --out <dir>        output directory                 (default .work/eval-fast/<timestamp>)
  --compare <dir>    baseline run for eval-fast-report.py --compare
  --skip-build       skip `just eval-build` and the fast-canary fixture build
  --skip-surface     skip scripts/surface-check.py
  -h, --help         show this help

Set ANTHROPIC_AUTH_TOKEN and optionally ANTHROPIC_BASE_URL to use a direct endpoint.
Otherwise set LYSE_LATCH_CAP to an HTTP capability. The eval driver discovers the
reverse proxy with latch status and requests a lease with latch request.
EOF
}

die() { echo "eval-fast: $*" >&2; exit 2; }

tasks=() arm=lyse-shim seeds="" jobs="" suite="" out="" compare="" skip_build=0 skip_surface=0
model=${LYSE_EVAL_MODEL:-}
orig_args=("$@")
while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --model) [[ $# -ge 2 ]] || die "--model needs a value"; model=$2; shift 2 ;;
        --model=*) model=${1#*=}; shift ;;
        --task) [[ $# -ge 2 ]] || die "--task needs an id"; tasks+=("$2"); shift 2 ;;
        --task=*) tasks+=("${1#*=}"); shift ;;
        --arm) [[ $# -ge 2 ]] || die "--arm needs a value"; arm=$2; shift 2 ;;
        --arm=*) arm=${1#*=}; shift ;;
        --seeds) [[ $# -ge 2 ]] || die "--seeds needs a number"; seeds=$2; shift 2 ;;
        --seeds=*) seeds=${1#*=}; shift ;;
        --jobs|-j) [[ $# -ge 2 ]] || die "--jobs needs a number"; jobs=$2; shift 2 ;;
        --jobs=*) jobs=${1#*=}; shift ;;
        --suite) [[ $# -ge 2 ]] || die "--suite needs a path"; suite=$2; shift 2 ;;
        --suite=*) suite=${1#*=}; shift ;;
        --out) [[ $# -ge 2 ]] || die "--out needs a directory"; out=$2; shift 2 ;;
        --out=*) out=${1#*=}; shift ;;
        --compare) [[ $# -ge 2 ]] || die "--compare needs a directory"; compare=$2; shift 2 ;;
        --compare=*) compare=${1#*=}; shift ;;
        --skip-build) skip_build=1; shift ;;
        --skip-surface) skip_surface=1; shift ;;
        *) die "unknown option '$1' (see --help)" ;;
    esac
done

case "$arm" in lyse-shim|lyse|both) ;; *) die "--arm must be lyse-shim, lyse or both, not '$arm'" ;; esac
for n in "$seeds" "$jobs"; do
    [[ -z "$n" || "$n" =~ ^[1-9][0-9]*$ ]] || die "--seeds and --jobs take a positive integer, not '$n'"
done

[[ "$model" =~ [^[:space:]] ]] || die "set LYSE_EVAL_MODEL or pass --model <M>"
if [[ -n "${ANTHROPIC_AUTH_TOKEN:-}" ]]; then
    unset LYSE_LATCH_CAP
elif [[ "${LYSE_LATCH_CAP:-}" =~ [^[:space:]] ]]; then
    command -v latch >/dev/null || die "LYSE_LATCH_CAP requires latch on PATH"
    unset ANTHROPIC_BASE_URL
else
    die "set ANTHROPIC_AUTH_TOKEN or LYSE_LATCH_CAP"
fi
unset ANTHROPIC_API_KEY

LYSE_REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
export LYSE_REPO
cd "$LYSE_REPO"

if [[ "${LYSE_DEVSHELL:-}" != 1 ]] && command -v nix >/dev/null; then
    exec nix develop "${LYSE_FLAKE:-$LYSE_REPO}" --command bash "$LYSE_REPO/scripts/eval-fast.sh" ${orig_args[@]+"${orig_args[@]}"}
fi

if [[ ${#tasks[@]} -gt 0 ]]; then
    seeds=${seeds:-3} jobs=${jobs:-3}
else
    seeds=${seeds:-1} jobs=${jobs:-5}
fi
suite=${suite:-tests/eval/suites/fast-canary.toml}
out=${out:-.work/eval-fast/$(date +%Y%m%d-%H%M%S)}
[[ -f "$suite" ]] || die "suite $suite not found"
[[ -z "$compare" || -f "$compare/attempts.jsonl" ]] || die "--compare $compare has no attempts.jsonl"
[[ ! -e "$out" ]] || die "output $out already exists"
export PYTHONPATH="$LYSE_REPO/scripts/eval-benchmarks${PYTHONPATH:+:$PYTHONPATH}"

export ANTHROPIC_MODEL="$model" ANTHROPIC_DEFAULT_OPUS_MODEL="$model" \
    ANTHROPIC_DEFAULT_SONNET_MODEL="$model" ANTHROPIC_DEFAULT_HAIKU_MODEL="$model" \
    ANTHROPIC_DEFAULT_FABLE_MODEL="$model" \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 LYSE_CLAUDE_EFFORT=low
unset CLAUDE_CODE_SESSION_ID CLAUDE_CODE_CHILD_SESSION CLAUDE_CODE_CHILD_NOTES_DIR \
    CLAUDE_CODE_MESSAGING_SOCKET CLAUDE_CODE_MESSAGING_TOKEN CLAUDE_CODE_SESSION_ATTENDED \
    CLAUDE_CODE_ENTRYPOINT

t0=$SECONDS
step() { printf '\n== eval-fast [%3ds] %s\n' $((SECONDS - t0)) "$*" >&2; }

if [[ $skip_build -eq 0 ]]; then
    step "just eval-build"
    LYSE_DEVSHELL=1 just --justfile "$LYSE_REPO/Justfile" eval-build
fi

missing=$(python3 -I - "$suite" <<'EOF'
import os, sys, tomllib
suite = tomllib.load(open(sys.argv[1], "rb"))
for t in suite.get("task", []):
    for p in (t.get("binary", ""), t.get("binary_v2", "")):
        if p and ":" not in p and not os.path.exists(p):
            print(p)
EOF
)
if [[ -n "$missing" ]]; then
    builder="tests/eval/$(basename "$suite" .toml | tr - _)/build.py"
    if [[ $skip_build -eq 1 || ! -f "$builder" ]]; then
        die "suite targets missing (${missing//$'\n'/, }); build them with ${builder}"
    fi
    step "python3 -I $builder build"
    python3 -I "$builder" build
fi

if [[ $skip_surface -eq 0 ]]; then
    step "surface check (Tier 0)"
    python3 -I scripts/surface-check.py
fi

arms=()
[[ "$arm" == lyse-shim || "$arm" == both ]] && arms+=(--arm "lyse-shim=$LYSE_REPO/scripts/eval-arms/lyse-shim.sh")
[[ "$arm" == lyse || "$arm" == both ]] && arms+=(--arm "lyse=$LYSE_REPO/scripts/eval-arms/lyse.sh")
task_args=()
for t in ${tasks[@]+"${tasks[@]}"}; do task_args+=(--task "$t"); done

mkdir -p "$(dirname "$out")"
step "lyse-bench eval: ${#tasks[@]} task filter(s), arm $arm, $seeds seed(s), $jobs job(s) -> $out"
status=0
./target/eval/release/lyse-bench eval --driver claude --model "$model" --split dev --suite "$suite" \
    --protocol v2 --no-calibrate --max-turns 20 --max-tokens 250000 --wall-ms 480000 \
    --seeds "$seeds" --jobs "$jobs" "${arms[@]}" ${task_args[@]+"${task_args[@]}"} --out "$out" || status=$?
if [[ $status -gt 1 || ! -f "$out/attempts.jsonl" ]]; then
    die "lyse-bench exited $status without $out/attempts.jsonl"
fi

step "report"
python3 -I scripts/eval-fast-report.py "$out" ${compare:+--compare "$compare"}
echo "eval-fast: $out ($((SECONDS - t0)) s)" >&2
