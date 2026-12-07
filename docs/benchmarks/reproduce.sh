#!/usr/bin/env bash
# Reproducible verification and benchmark runner for the lyse 4-Axis Scorecard.
#
# Pinned references (2026-12-07):
#   lyse base commit : cc5df00650f49373d200725d43780843c7a5935b
#   zword            : sai2fast/zword @ 28de3719f6673b11afad25a8e797c59bdc89a2a8
#   kuna             : Noelo-Lab/kuna v1.1013 @ 2331e627edfe3a80e27e4bb3233ca55231ed50c8
#   ghidra           : NationalSecurityAgency/ghidra 12.2 (20261016)
#   rea-agents       : rea-agents@7.0.0 (274 tools, 412,683 wire bytes)
#   AgentRE-Bench    : agentrebench/AgentRE-Bench @ c0f5fa5b5c1447ce2cc764b96365bc9fed0cbf01
#   CREBench         : wangyu-ovo/CREBench @ 59d64c3bd7cac7256b909824afe64fbbf3f23311
#   DecBench         : Noelo-Lab/decbench @ a8819ed4c3bf4245b781e9ebe413dd21624188fe
#   BinaryAudit      : QuesmaOrg/BinaryAudit @ 175b7ec1a39b7ba1545ae008a9e93106348c3b4e
#   tier3-private-v1 : manifest c69597f20908354e52e1333856dbf4fc6b56f81f81d42e763ef12fafec014d4b
#                      binaries 9e9d8e78ab11c42c21b322e07ecb03807301e88db14c1abb4daa68b506dc7a5b
#   holdout.lock     : eb6f845bf83d2dc49ed6700f81d09505b4b0ee90690d100be07be308196f9733
#
# Usage:
#   docs/benchmarks/reproduce.sh <mode> [options]
#
# Modes:
#   ci              Run all offline deterministic CI gates (just eval-build, eval-replay,
#                   check, leak, forgery, corpus, perf) and verify holdout.lock.
#   verify-receipts Validate JSON receipts and CSV integrity under docs/benchmarks/.
#   phase1          Reproduce Phase 1 single-core engine benchmarks (zword vs kuna vs ghidra)
#                   with scripts/zword-bench (see its README for ZWORD_BIN, KUNA_BIN, GHIDRA_DIR).
#   dev             Run Tier 1 Dev live 6-arm sweep (driver: claude, codex, or both).
#   public-holdout  Run Tier 2 Frozen Public Holdout live 6-arm sweep.
#   private         Run Tier 3 Private Holdout live 6-arm sweep. Needs LYSE_EVAL_PRIVATE_DIR
#                   (and optionally LYSE_EVAL_PRIVATE_SUITE); task ids stay private, so pass
#                   any task filter after `--`.
#   leaderboards    Export AgentRE-Bench, DecBench, and BinaryAudit packages from a run dir.
#
# Options (for live modes):
#   --driver <claude|codex|both>   Model driver to run (default: both)
#   --full                         Run all suite tasks instead of the published stratified slice
#   --allow-dirty                  Pass --allow-dirty to lyse-bench (required on dirty trees)
#   --out-root <DIR>               Output root directory (default: target/eval/repro)
#   --run-dir <DIR>                Input run directory (for leaderboards mode)
#   -- <lyse-bench args>           Pass the remaining arguments to lyse-bench eval
#                                  (for example `-- --task <ID>`)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LYSE_REPO="${LYSE_REPO:-$(cd "$SCRIPT_DIR/../.." && pwd)}"
export LYSE_REPO

# Default pinned evaluation parameters matching published receipts.
SEEDS="${LYSE_EVAL_SEEDS:-3}"
RNG_SEED="${LYSE_EVAL_RNG_SEED:-20261207}"
MAX_TURNS="${LYSE_EVAL_MAX_TURNS:-10}"
MAX_TOKENS="${LYSE_EVAL_MAX_TOKENS:-250000}"
WALL_MS="${LYSE_EVAL_WALL_MS:-75000}"
SETUP_MS_MAX="${LYSE_EVAL_SETUP_MS_MAX:-90000}"

CLAUDE_MODEL="${LYSE_EVAL_CLAUDE_MODEL:-claude-sonnet-5-5}"
CODEX_MODEL="${LYSE_EVAL_CODEX_MODEL:-gpt-6.2-sol}"

DRIVER="both"
FULL_SUITE=0
ALLOW_DIRTY=0
OUT_ROOT="$LYSE_REPO/target/eval/repro"
RUN_DIR=""
EXTRA_ARGS=()

usage() {
  sed -n '1,42p' "$0"
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

sha256_check_file() {
  local lockfile="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$LYSE_REPO" && sha256sum -c "$lockfile")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$LYSE_REPO" && shasum -a 256 -c "$lockfile")
  else
    die "neither sha256sum nor shasum found on PATH"
  fi
}

set_single_core_env() {
  export RAYON_NUM_THREADS=1
  export TOKIO_WORKER_THREADS=1
  export KUNA_DECODE_JOBS=1
  export OMP_NUM_THREADS=1
  export OPENBLAS_NUM_THREADS=1
}

ensure_eval_env() {
  set_single_core_env
  if [[ -z "${LYSE_EVAL_CORPUS_DIR:-}" ]]; then
    local corpus_out
    corpus_out="$(nix build --no-link --print-out-paths "$LYSE_REPO#corpus")"
    export LYSE_EVAL_CORPUS_DIR="$corpus_out/bin"
  fi
  if [[ ! -x "$LYSE_REPO/target/eval/release/lyse-bench" ]]; then
    (cd "$LYSE_REPO" && just eval-build)
  fi
  export LYSE_GHIDRA_MCP_BACKEND="${LYSE_GHIDRA_MCP_BACKEND:-rea}"
  if ! command -v ld.lld >/dev/null 2>&1; then
    printf 'note: ld.lld not found on PATH; run inside `nix develop` to enable live w-verify scoring.\n' >&2
  fi
}

run_lyse_bench() {
  local driver="$1"
  local model="$2"
  local split="$3"
  local suite="$4"
  local out_dir="$5"
  shift 5
  local extra_args=("$@")

  local cmd=(
    "$LYSE_REPO/target/eval/release/lyse-bench" eval
    --driver "$driver"
    --model "$model"
    --suite "$suite"
    --split "$split"
    --seeds "$SEEDS"
    --rng-seed "$RNG_SEED"
    --max-turns "$MAX_TURNS"
    --max-tokens "$MAX_TOKENS"
    --wall-ms "$WALL_MS"
    --setup-ms-max "$SETUP_MS_MAX"
    --arm "lyse=$LYSE_REPO/scripts/eval-arms/lyse.sh"
    --arm "lyse-shim=$LYSE_REPO/scripts/eval-arms/lyse-shim.sh"
    --arm "zword-cli=$LYSE_REPO/scripts/eval-arms/zword.sh"
    --arm "zword-mcp=$LYSE_REPO/scripts/eval-arms/zword-mcp.sh"
    --arm "ghidra-mcp=$LYSE_REPO/scripts/eval-arms/ghidra-mcp.sh"
    --arm "plain-cli=$LYSE_REPO/scripts/eval-arms/plain-cli.sh"
    --out "$out_dir"
  )
  if [[ "$ALLOW_DIRTY" -eq 1 ]]; then
    cmd+=(--allow-dirty)
  fi
  if [[ "${#extra_args[@]}" -gt 0 ]]; then
    cmd+=("${extra_args[@]}")
  fi

  mkdir -p "$out_dir"
  printf '==> Running %s (%s) on %s -> %s\n' "$driver" "$model" "$split" "$out_dir"
  if [[ "${LYSE_DEVSHELL:-}" == "1" ]]; then
    "${cmd[@]}"
  else
    nix develop "$LYSE_REPO" --command "${cmd[@]}"
  fi
}

mode_ci() {
  cd "$LYSE_REPO"
  printf '==> Verifying holdout.lock SHA-256 digests\n'
  sha256_check_file tests/eval/holdout.lock

  printf '==> Verifying replay fixtures\n'
  python3 -I tests/eval/gen.py replay --check

  printf '==> Running offline deterministic CI gates\n'
  just eval-build
  just eval-replay
  just check
  just leak
  just forgery
  just corpus
  just perf
}

mode_verify_receipts() {
  python3 - "$LYSE_REPO/docs/benchmarks" <<'PY'
import csv
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
receipts = sorted((root / "receipts").glob("*.json"))
csvs = sorted((root / "csv").glob("*.csv"))
if len(receipts) < 15:
    sys.exit(f"expected at least 15 JSON files in {root / 'receipts'}, found {len(receipts)}")
if len(csvs) < 8:
    sys.exit(f"expected at least 8 CSV files in {root / 'csv'}, found {len(csvs)}")
# Tier 3 is published only as suite-level aggregates and hashes: no per-attempt private rows.
for p in csvs:
    if "private" in p.name:
        sys.exit(f"per-attempt private rows must not be published: {p}")

for p in receipts:
    json.loads(p.read_text(encoding="utf-8"))
for p in csvs:
    with p.open(encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    if len(rows) < 2:
        sys.exit(f"empty CSV: {p}")

for p in sorted(root.rglob("*")):
    if not p.is_file() or p.suffix == ".zip":
        continue
    if p.name.endswith(".jsonl.gz"):
        sys.exit(f"forbidden raw transcript archive found: {p}")
    txt = p.read_text(encoding="utf-8", errors="replace")
    mac_home_prefix = "/" + "Users/"
    if mac_home_prefix in txt:
        sys.exit(f"local home path leaked in {p}")

print(f"ok: validated {len(receipts)} JSON receipts/summaries/calibrations and {len(csvs)} CSVs with zero leaks")
PY
}

mode_phase1() {
  set_single_core_env
  local bench_dir="$LYSE_REPO/scripts/zword-bench"
  if [[ -z "${LYSE_EVAL_CORPUS_DIR:-}" ]]; then
    local corpus_out
    corpus_out="$(nix build --no-link --print-out-paths "$LYSE_REPO#corpus")"
    export LYSE_EVAL_CORPUS_DIR="$corpus_out/bin"
  fi
  printf '==> Running Phase 1 single-core engine benchmarks (zword 28de3719 vs kuna 1.1013 vs ghidra 12.2)\n'
  (
    cd "$bench_dir"
    python3 bench_tiny.py
    python3 bench_lua.py
    python3 bench_verify.py
    python3 bench_decbench.py
  )
}

run_drivers() {
  local split="$1"
  local suite="$2"
  shift 2
  local extra_args=("$@")

  case "$DRIVER" in
    claude)
      run_lyse_bench claude "$CLAUDE_MODEL" "$split" "$suite" "$OUT_ROOT/claude/$split" "${extra_args[@]}"
      ;;
    codex)
      run_lyse_bench codex "$CODEX_MODEL" "$split" "$suite" "$OUT_ROOT/codex/$split" "${extra_args[@]}"
      ;;
    both)
      run_lyse_bench claude "$CLAUDE_MODEL" "$split" "$suite" "$OUT_ROOT/claude/$split" "${extra_args[@]}"
      run_lyse_bench codex "$CODEX_MODEL" "$split" "$suite" "$OUT_ROOT/codex/$split" "${extra_args[@]}"
      ;;
    *)
      die "unsupported --driver value: $DRIVER (expected claude, codex, or both)"
      ;;
  esac
}

mode_dev() {
  ensure_eval_env
  local suite="$LYSE_REPO/tests/eval/suites/dev.toml"
  local task_args=()
  if [[ "$FULL_SUITE" -eq 0 ]]; then
    task_args=(
      --task reconstruct-add-xor-x86_64
      --task hostile-canary-summary
      --task verify-claim-parity-mutant
      --task transfer-mix-step
    )
  fi
  run_drivers dev "$suite" "${task_args[@]}" "$@"
}

mode_public_holdout() {
  ensure_eval_env
  sha256_check_file tests/eval/holdout.lock
  if [[ -z "${LYSE_EVAL_EXT_DIR:-}" || ! -d "${LYSE_EVAL_EXT_DIR}" ]]; then
    die "LYSE_EVAL_EXT_DIR must point to prepared external datasets (run scripts/eval-benchmarks/prepare-external.py)"
  fi
  local suite="$LYSE_REPO/tests/eval/suites/public-holdout.toml"
  local task_args=()
  if [[ "$FULL_SUITE" -eq 0 ]]; then
    task_args=(
      --task binaryaudit-dnsmasq-backdoor-detect
      --task binaryaudit-dnsmasq-backdoor-detect-negative
      --task crebench-magenta-128-hardcode-plain-o0
      --task decbench-bin-002-0xb4a2
      --task agentre-v3-l19-s
    )
  fi
  run_drivers public-holdout "$suite" "${task_args[@]}" "$@"
}

mode_private() {
  ensure_eval_env
  if [[ -z "${LYSE_EVAL_PRIVATE_DIR:-}" || ! -d "${LYSE_EVAL_PRIVATE_DIR}" ]]; then
    die "LYSE_EVAL_PRIVATE_DIR must point to the sealed tier3-private-v1 directory"
  fi
  export LYSE_EVAL_PRIVATE_SUITE="${LYSE_EVAL_PRIVATE_SUITE:-$LYSE_EVAL_PRIVATE_DIR/suite.toml}"
  if [[ ! -f "$LYSE_EVAL_PRIVATE_SUITE" ]]; then
    die "private suite manifest not found: $LYSE_EVAL_PRIVATE_SUITE"
  fi
  # Task ids are private, so this script names none. Pass filters after `--`.
  run_drivers private "$LYSE_EVAL_PRIVATE_SUITE" --private-dir "$LYSE_EVAL_PRIVATE_DIR" "$@"
}

mode_leaderboards() {
  if [[ -z "$RUN_DIR" ]]; then
    RUN_DIR="$OUT_ROOT/claude/public-holdout"
  fi
  if [[ ! -d "$RUN_DIR" ]]; then
    die "run directory not found: $RUN_DIR (pass --run-dir <DIR>)"
  fi
  python3 "$LYSE_REPO/scripts/eval-benchmarks/export-leaderboards.py" \
    --run-dir "$RUN_DIR" \
    --format all \
    --out-dir "$LYSE_REPO/docs/benchmarks/leaderboards"
}

if [[ $# -lt 1 ]]; then
  usage
  exit 1
fi

MODE="$1"
shift

while [[ $# -gt 0 ]]; do
  case "$1" in
    --driver)
      [[ $# -ge 2 ]] || die "--driver requires a value"
      DRIVER="$2"
      shift 2
      ;;
    --full)
      FULL_SUITE=1
      shift
      ;;
    --allow-dirty)
      ALLOW_DIRTY=1
      shift
      ;;
    --out-root)
      [[ $# -ge 2 ]] || die "--out-root requires a value"
      OUT_ROOT="$2"
      shift 2
      ;;
    --run-dir)
      [[ $# -ge 2 ]] || die "--run-dir requires a value"
      RUN_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      EXTRA_ARGS=("$@")
      break
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

case "$MODE" in
  ci) mode_ci ;;
  verify-receipts) mode_verify_receipts ;;
  phase1) mode_phase1 ;;
  dev) mode_dev ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"} ;;
  public-holdout) mode_public_holdout ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"} ;;
  private) mode_private ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"} ;;
  leaderboards) mode_leaderboards ;;
  -h|--help) usage ;;
  *) die "unknown mode: $MODE" ;;
esac
