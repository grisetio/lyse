#!/usr/bin/env bash
# Eval arm "plain-cli": conventional binary tools only (objdump, readelf or
# otool, nm, strings, radare2, python3, xxd, hexdump, c++filt), each behind a
# single-core wrapper in $LYSE_EVAL_RUN_DIR/.arm-bin.
# Usage: plain-cli.sh setup|teardown. Contract: scripts/eval-arms/README.md.
set -euo pipefail

ARM='plain-cli'
# shellcheck source-path=SCRIPTDIR source=lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

CANDIDATES=(objdump llvm-objdump readelf llvm-readelf otool nm llvm-nm strings r2 radare2 python3 xxd hexdump c++filt)

setup() {
  arm_setup_begin
  local t p tools=() allowed=() versions=()
  for t in "${CANDIDATES[@]}"; do
    p=$(command -v "$t" || true)
    [[ -n "$p" && "$p" != "$BOX/$t" ]] || continue
    # Resolve to an absolute path outside the box so the wrapper never recurses.
    wrap "$BOX/$t" "$p"
    tools+=("$t")
    allowed+=("Bash($BOX/$t:*)" "Bash($t:*)")
  done
  [[ ${#tools[@]} -gt 0 ]] || die "no binary tools found on PATH (${CANDIDATES[*]})"
  for t in objdump readelf nm r2 python3; do
    [[ -x "$BOX/$t" ]] || continue
    case "$t" in
      r2) versions+=("r2=$(version_of "$BOX/r2" -v)") ;;
      *) versions+=("$t=$(version_of "$BOX/$t" --version)") ;;
    esac
  done
  local env_args=() kv
  for kv in "${SINGLE_CORE_ENV[@]}"; do env_args+=(--env "$kv"); done
  local allowed_args=() a
  for a in "${allowed[@]}"; do allowed_args+=(--allowed "$a"); done
  local version_args=(--version "toolbox=${tools[*]}") v
  for v in ${versions[@]+"${versions[@]}"}; do version_args+=(--version "$v"); done
  emit_manifest --arm "$ARM" --tool-mode cli \
    --template "$PROMPTS/plain-cli.txt" --template "$PROMPTS/shared-task.txt" \
    --var "TOOLS=${tools[*]}" --var "BOX=$BOX" \
    --path-prepend "$BOX" "${allowed_args[@]}" "${env_args[@]}" \
    ${version_args[@]+"${version_args[@]}"}
}

arm_main "$@"
