#!/usr/bin/env bash
# Eval arm stand-in for `lyse-bench eval --driver replay` only: emits the
# manifest of the arm named by $LYSE_EVAL_ARM (lyse, lyse-shim, zword-cli,
# zword-mcp, ghidra-mcp, plain-cli) from the real prompt templates, with the
# same tool mode, allowlist and single-core environment, but starts no backend.
# The recorded stream in tests/eval/replay stands in for the agent, so CI
# replays every arm with no daemon, Ghidra, zword or model. A live driver must
# use the arm's own script; this one writes an empty MCP config on purpose.
# Usage: replay.sh setup|teardown. Contract: scripts/eval-arms/README.md.
set -euo pipefail

ARM="${LYSE_EVAL_ARM:-}"
# shellcheck source-path=SCRIPTDIR source=lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

# Fixed toolbox so the replayed plain-cli prompt does not depend on the host.
REPLAY_TOOLBOX='objdump readelf nm strings python3 xxd hexdump c++filt'

setup() {
  arm_setup_begin
  local env_args=() kv
  for kv in "${SINGLE_CORE_ENV[@]}"; do env_args+=(--env "$kv"); done
  local common=(--version "recorded=tests/eval/replay")
  case "$ARM" in
    lyse)
      emit_manifest --arm lyse --tool-mode cli \
        --template "$PROMPTS/lyse.txt" --template "$PROMPTS/shared-task.txt" \
        --var "LYSE=$BOX/lyse" --path-prepend "$BOX" \
        --allowed "Bash($BOX/lyse:*)" --allowed "Bash(lyse:*)" "${env_args[@]}" "${common[@]}"
      ;;
    zword-cli)
      emit_manifest --arm zword-cli --tool-mode cli \
        --template "$PROMPTS/zword-cli.txt" --template "$PROMPTS/shared-task.txt" \
        --var "ZWORD=$BOX/zword" --path-prepend "$BOX" \
        --allowed "Bash($BOX/zword:*)" --allowed "Bash(zword:*)" "${env_args[@]}" "${common[@]}"
      ;;
    plain-cli)
      local allowed=() t
      for t in $REPLAY_TOOLBOX; do allowed+=(--allowed "Bash($BOX/$t:*)" --allowed "Bash($t:*)"); done
      emit_manifest --arm plain-cli --tool-mode cli \
        --template "$PROMPTS/plain-cli.txt" --template "$PROMPTS/shared-task.txt" \
        --var "TOOLS=$REPLAY_TOOLBOX" --var "BOX=$BOX" --path-prepend "$BOX" \
        "${allowed[@]}" "${env_args[@]}" "${common[@]}" --version "toolbox=$REPLAY_TOOLBOX"
      ;;
    lyse-shim | zword-mcp | ghidra-mcp)
      local server template extra=()
      case "$ARM" in
        lyse-shim) server=lyse template=lyse-shim.txt ;;
        zword-mcp) server=zword template=zword-mcp.txt ;;
        ghidra-mcp)
          server=ghidra template=ghidra-mcp.txt
          extra=(--var "GHIDRA_STATE=The target is already imported and auto-analyzed in Ghidra and is the current program.")
          ;;
      esac
      printf '{"mcpServers": {}}\n' >"$RUN/mcp.json"
      local allow_tool="mcp__${server}__*"
      [[ "$ARM" == lyse-shim ]] && allow_tool=mcp__lyse__lyse
      emit_manifest --arm "$ARM" --tool-mode mcp \
        --template "$PROMPTS/$template" --template "$PROMPTS/shared-task.txt" \
        ${extra[@]+"${extra[@]}"} --mcp-config "$RUN/mcp.json" --allowed "$allow_tool" \
        "${env_args[@]}" "${common[@]}"
      ;;
    *) die "LYSE_EVAL_ARM must name one of the six arms (got '${ARM}')" ;;
  esac
}

arm_main "$@"
