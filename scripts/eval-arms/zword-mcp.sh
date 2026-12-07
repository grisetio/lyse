#!/usr/bin/env bash
# Eval arm "zword-mcp": the agent gets only the tools of a stdio zword-mcp
# server over the run's own store, with an import root that holds nothing but
# a staged copy of the target. setup stages the target, runs
# `zword prepare --wait` into the same store (timed as setup_ms), writes
# mcp.json, and checks that the server answers tools/list.
# LYSE_ZWORD_MCP_TOOLS selects the catalog: all (default), core, or compact.
# Usage: zword-mcp.sh setup|teardown. Contract: scripts/eval-arms/README.md.
set -euo pipefail

ARM='zword-mcp'
# shellcheck source-path=SCRIPTDIR source=lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

setup() {
  arm_setup_begin
  local zword zmcp tools=${LYSE_ZWORD_MCP_TOOLS:-all}
  case "$tools" in all | core | compact) ;; *) die "LYSE_ZWORD_MCP_TOOLS must be all, core or compact (got $tools)" ;; esac
  zmcp=$(find_zword_tool LYSE_ZWORD_MCP_BIN zword-mcp) \
    || die "zword-mcp not found (set LYSE_ZWORD_MCP_BIN, or build .work/zword-eval-vision/zword-target/release/zword-mcp)"
  zword=$(find_zword_tool LYSE_ZWORD_BIN zword) \
    || die "zword not found (set LYSE_ZWORD_BIN); setup needs it for zword prepare"
  local staged
  staged=$(stage_binary)
  zword_prepare "$zword" "$staged"

  local server_env=("${SINGLE_CORE_ENV[@]}" "ZWORD_STATE_DIR=$RUN/zstate") env_args=() kv
  for kv in "${server_env[@]}"; do env_args+=(--env "$kv"); done
  local cmd=(${PIN[@]+"${PIN[@]}"} "$zmcp" --store "$RUN/zs" --import-root "$RUN/in"
    --jobs 1 --workers 1 --sweep-jobs 1 --jobs-per-binary 1 --tools "$tools")
  python3 -I "$ARMLIB" mcp-config --name zword "${env_args[@]}" -- "${cmd[@]}" >"$RUN/mcp.json"
  local catalog
  catalog=$(python3 -I "$ARMLIB" probe-stdio --timeout 120 --log "$LOGS/zword-mcp-probe.log" \
    --catalog-out "$RUN/mcp-catalog.json" "${env_args[@]}" -- "${cmd[@]}") \
    || die "zword-mcp did not answer tools/list"

  local single_env=()
  for kv in "${SINGLE_CORE_ENV[@]}"; do single_env+=(--env "$kv"); done
  emit_manifest --arm "$ARM" --tool-mode mcp --binary "$staged" \
    --template "$PROMPTS/zword-mcp.txt" --template "$PROMPTS/shared-task.txt" \
    --mcp-config "$RUN/mcp.json" --allowed "mcp__zword__*" "${single_env[@]}" \
    --version "zword=$(version_of "$zword" --version)" \
    --version "zword-mcp=$(version_of "$zmcp" --version)" \
    --version "zword-mcp.tools=$tools" \
    --version "catalog=$(catalog_summary "$catalog")"
}

arm_main "$@"
