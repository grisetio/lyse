#!/usr/bin/env bash
# Eval arm "lyse-shim": the same LyseStack as the lyse arm, exposed as the
# single MCP tool lyse(command) by lyse-shim over stdio. The difference from
# the lyse arm isolates CLI versus MCP framing and the catalog cost.
# Usage: lyse-shim.sh setup|teardown. Contract: scripts/eval-arms/README.md.
set -euo pipefail

ARM='lyse-shim'
# shellcheck source-path=SCRIPTDIR source=lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

setup() {
  arm_setup_begin
  need_env LYSE_BIN LYSE_SHIM_BIN LYSE_STATE LYSE_TRUST_PUB
  [[ -x "$LYSE_BIN" ]] || die "LYSE_BIN $LYSE_BIN is not executable"
  [[ -x "$LYSE_SHIM_BIN" ]] || die "LYSE_SHIM_BIN $LYSE_SHIM_BIN is not executable"
  local ws
  ws=$(lyse_workspace)
  local server_env=("${SINGLE_CORE_ENV[@]}" "LYSE_STATE=$LYSE_STATE" "LYSE_WS=$ws" "LYSE_TRUST_PUB=$LYSE_TRUST_PUB")
  [[ -n "${LYSE_SOCK:-}" ]] && server_env+=("LYSE_SOCK=$LYSE_SOCK")
  local env_args=() kv
  for kv in "${server_env[@]}"; do env_args+=(--env "$kv"); done
  local cmd=(${PIN[@]+"${PIN[@]}"} "$LYSE_SHIM_BIN" --lyse-bin "$LYSE_BIN" --timeout-secs 180)

  python3 -I "$ARMLIB" mcp-config --name lyse "${env_args[@]}" -- "${cmd[@]}" >"$RUN/mcp.json"
  local catalog
  catalog=$(python3 -I "$ARMLIB" probe-stdio --timeout 60 --log "$LOGS/lyse-shim-probe.log" \
    --catalog-out "$RUN/mcp-catalog.json" "${env_args[@]}" -- "${cmd[@]}") \
    || die "lyse-shim did not answer tools/list"
  local single_env=()
  for kv in "${SINGLE_CORE_ENV[@]}"; do single_env+=(--env "$kv"); done
  emit_manifest --arm "$ARM" --tool-mode mcp \
    --template "$PROMPTS/lyse-shim.txt" --template "$PROMPTS/shared-task.txt" \
    --mcp-config "$RUN/mcp.json" --allowed "mcp__lyse__lyse" "${single_env[@]}" \
    --version "lyse=$(version_of "$LYSE_BIN" --version)" \
    --version "lyse-shim=$(version_of "$LYSE_SHIM_BIN" --version)" \
    --version "catalog=$(catalog_summary "$catalog")"
}

arm_main "$@"
