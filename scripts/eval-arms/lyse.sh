#!/usr/bin/env bash
# Eval arm "lyse": the agent gets only the lyse CLI, through a wrapper in
# $LYSE_EVAL_RUN_DIR/.arm-bin/lyse that pins LYSE_STATE, LYSE_WS,
# LYSE_TRUST_PUB and LYSE_SOCK from the LyseStack that lyse-bench started.
# Usage: lyse.sh setup|teardown. Contract: scripts/eval-arms/README.md.
set -euo pipefail

ARM='lyse'
# shellcheck source-path=SCRIPTDIR source=lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

setup() {
  arm_setup_begin
  need_env LYSE_BIN LYSE_STATE LYSE_TRUST_PUB
  [[ -x "$LYSE_BIN" ]] || die "LYSE_BIN $LYSE_BIN is not executable"
  local ws
  ws=$(lyse_workspace)
  local pins=("LYSE_STATE=$LYSE_STATE" "LYSE_WS=$ws" "LYSE_TRUST_PUB=$LYSE_TRUST_PUB")
  [[ -n "${LYSE_SOCK:-}" ]] && pins+=("LYSE_SOCK=$LYSE_SOCK")
  wrap "$BOX/lyse" "$LYSE_BIN" "${pins[@]}"
  local env_args=() kv
  for kv in "${SINGLE_CORE_ENV[@]}"; do env_args+=(--env "$kv"); done
  emit_manifest --arm "$ARM" --tool-mode cli \
    --template "$PROMPTS/lyse.txt" --template "$PROMPTS/shared-task.txt" \
    --var "LYSE=$BOX/lyse" \
    --path-prepend "$BOX" --allowed "Bash($BOX/lyse:*)" --allowed "Bash(lyse:*)" "${env_args[@]}" \
    --version "lyse=$(version_of "$LYSE_BIN" --version)"
}

arm_main "$@"
