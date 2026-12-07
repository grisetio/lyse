#!/usr/bin/env bash
# Eval arm "ghidra-mcp": the agent gets only the tools of a Ghidra MCP server
# named `ghidra`. Two pinned open-source backends (LYSE_GHIDRA_MCP_BACKEND):
#
#   ghidramcp  LaurieWired/GhidraMCP 2.0 (Apache-2.0, 30 tools) in headless mode
#              on GHIDRA_INSTALL_DIR via PyGhidra. setup starts the server in the
#              background on a loopback Streamable HTTP port, imports and
#              auto-analyzes the target into $RUN/ghidra-proj, and waits until a
#              program call succeeds, so JVM start and analysis are setup_ms.
#   rea        morluto/rea (rea-agents 7.0.0, MIT, 274 tools) over stdio, the
#              mega-catalog baseline. GHIDRA_MCP_CMD is its launch command.
#
# Default: ghidramcp, or rea when GHIDRA_MCP_CMD is set.
# Usage: ghidra-mcp.sh setup|teardown. Contract: scripts/eval-arms/README.md.
set -euo pipefail

ARM='ghidra-mcp'
# shellcheck source-path=SCRIPTDIR source=lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

GHIDRAMCP_COMMIT=1e980252087b2479a21b9ca6d82d5829538651a7
GHIDRAMCP_LAUNCH=(uvx --from "ghidra-mcp[headless] @ git+https://github.com/LaurieWired/GhidraMCP@$GHIDRAMCP_COMMIT" ghidra-mcp)
REA_LAUNCH=(npx -y rea-agents@7.0.0 mcp)

ghidra_version() {
  local props="$GHIDRA_INSTALL_DIR/Ghidra/application.properties"
  [[ -f "$props" ]] && sed -n 's/^application\.version=//p' "$props" | head -n1 || echo unknown
}

setup_ghidramcp() {
  need_env GHIDRA_INSTALL_DIR
  [[ -d "$GHIDRA_INSTALL_DIR" ]] || die "GHIDRA_INSTALL_DIR $GHIDRA_INSTALL_DIR is not a directory"
  local launch=("${GHIDRAMCP_LAUNCH[@]}")
  if [[ -n "${LYSE_GHIDRA_MCP_LAUNCH:-}" ]]; then
    read -r -a launch <<<"$LYSE_GHIDRA_MCP_LAUNCH"
  fi
  command -v "${launch[0]}" >/dev/null 2>&1 || die "${launch[0]} not found (needed to launch GhidraMCP; set LYSE_GHIDRA_MCP_LAUNCH)"
  if [[ -n "${GHIDRA_MCP_EXTENSION_JAR:-}" && ! -f "$GHIDRA_MCP_EXTENSION_JAR" ]]; then
    die "GHIDRA_MCP_EXTENSION_JAR $GHIDRA_MCP_EXTENSION_JAR is not a file"
  fi
  local staged port url
  staged=$(stage_binary)
  port=$(python3 -I "$ARMLIB" free-port)
  url="http://127.0.0.1:$port/mcp"
  local server_env=("${SINGLE_CORE_ENV[@]}" "JAVA_TOOL_OPTIONS=$JVM_SINGLE_CORE" "GHIDRA_INSTALL_DIR=$GHIDRA_INSTALL_DIR")
  [[ -n "${GHIDRA_MCP_EXTENSION_JAR:-}" ]] && server_env+=("GHIDRA_MCP_EXTENSION_JAR=$GHIDRA_MCP_EXTENSION_JAR")
  spawn_bg ghidra-mcp env "${server_env[@]}" "${launch[@]}" \
    --headless --binary "$staged" --project "$RUN/ghidra-proj" --project-name target --save \
    --ghidra-install-dir "$GHIDRA_INSTALL_DIR" --ready-timeout 30 \
    --transport streamable-http --mcp-host 127.0.0.1 --mcp-port "$port"
  local pgid=$BG_PGID catalog
  catalog=$(python3 -I "$ARMLIB" probe-http --url "$url" --ready-call get_program_info --pid "$pgid" \
    --timeout "${LYSE_EVAL_SETUP_TIMEOUT:-1800}" --catalog-out "$RUN/mcp-catalog.json") \
    || { tail -n 40 "$LOGS/ghidra-mcp.log" >&2 || true; die "GhidraMCP did not become ready"; }
  python3 -I "$ARMLIB" mcp-config --name ghidra --url "$url" >"$RUN/mcp.json"
  MANIFEST_ARGS=(--binary "$staged" --pgid "$pgid"
    --var "GHIDRA_STATE=The target is already imported and auto-analyzed in Ghidra and is the current program."
    --version "ghidra=$(ghidra_version)"
    --version "ghidra-mcp=LaurieWired/GhidraMCP@$GHIDRAMCP_COMMIT"
    --version "catalog=$(catalog_summary "$catalog")")
}

setup_rea() {
  local launch=("${REA_LAUNCH[@]}")
  if [[ -n "${GHIDRA_MCP_CMD:-}" ]]; then
    read -r -a launch <<<"$GHIDRA_MCP_CMD"
  fi
  command -v "${launch[0]}" >/dev/null 2>&1 || die "${launch[0]} not found (needed to launch REA; set GHIDRA_MCP_CMD)"
  local staged
  staged=$(stage_binary)
  local server_env=("${SINGLE_CORE_ENV[@]}" "JAVA_TOOL_OPTIONS=$JVM_SINGLE_CORE") v
  [[ -n "${GHIDRA_INSTALL_DIR:-}" ]] && server_env+=("GHIDRA_INSTALL_DIR=$GHIDRA_INSTALL_DIR")
  for v in $(compgen -e | grep '^REA_' || true); do server_env+=("$v=${!v}"); done
  local env_args=() kv
  for kv in "${server_env[@]}"; do env_args+=(--env "$kv"); done
  local cmd=(${PIN[@]+"${PIN[@]}"} "${launch[@]}")
  python3 -I "$ARMLIB" mcp-config --name ghidra "${env_args[@]}" -- "${cmd[@]}" >"$RUN/mcp.json"
  local catalog
  catalog=$(python3 -I "$ARMLIB" probe-stdio --timeout "${LYSE_EVAL_SETUP_TIMEOUT:-600}" \
    --log "$LOGS/rea-probe.log" --catalog-out "$RUN/mcp-catalog.json" "${env_args[@]}" -- "${cmd[@]}") \
    || die "REA did not answer tools/list"
  MANIFEST_ARGS=(--binary "$staged"
    --var "GHIDRA_STATE=Open the target with the server's tools; it is at the path given below."
    --version "ghidra-mcp=${launch[*]}"
    --version "catalog=$(catalog_summary "$catalog")")
  [[ -n "${GHIDRA_INSTALL_DIR:-}" ]] && MANIFEST_ARGS+=(--version "ghidra=$(ghidra_version)")
  return 0
}

setup() {
  arm_setup_begin
  local backend=${LYSE_GHIDRA_MCP_BACKEND:-}
  if [[ -z "$backend" ]]; then
    if [[ -n "${GHIDRA_MCP_CMD:-}" ]]; then backend=rea; else backend=ghidramcp; fi
  fi
  MANIFEST_ARGS=()
  case "$backend" in
    ghidramcp) setup_ghidramcp ;;
    rea) setup_rea ;;
    *) die "LYSE_GHIDRA_MCP_BACKEND must be ghidramcp or rea (got $backend)" ;;
  esac
  local single_env=() kv
  for kv in "${SINGLE_CORE_ENV[@]}"; do single_env+=(--env "$kv"); done
  emit_manifest --arm "$ARM" --tool-mode mcp \
    --template "$PROMPTS/ghidra-mcp.txt" --template "$PROMPTS/shared-task.txt" \
    --mcp-config "$RUN/mcp.json" --allowed "mcp__ghidra__*" "${single_env[@]}" \
    --version "backend=$backend" "${MANIFEST_ARGS[@]}"
}

arm_main "$@"
