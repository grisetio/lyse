#!/usr/bin/env bash
# lyse-bench eval --mode live, arm "lyse": the agent gets only bounded lyse
# verbs (view, q, mem, status, claim, check) over a published LYSE_STATE of
# the task binary. Contract: scripts/eval-arms/README.md.
set -euo pipefail

ARM=lyse
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=${LYSE_REPO:-$(cd "$HERE/../.." && pwd)}
TASK_JSON=$(cat)
: "${LYSE_EVAL_BINARY:?LYSE_EVAL_BINARY is not set}"
: "${LYSE_EVAL_FN:?LYSE_EVAL_FN is not set}"
: "${LYSE_EVAL_ARITY:?LYSE_EVAL_ARITY is not set}"
WORK=$(pwd)
BOX="$WORK/.arm-bin"
mkdir -p "$BOX"

die() { echo "eval-arm $ARM: $*" >&2; echo "tokens=0" >&2; exit 1; }
first_exe() { for p in "$@"; do [[ -n "$p" && -x "$p" ]] && { echo "$p"; return 0; }; done; return 1; }

# ---- arm setup: publish the task binary and wrap the lyse CLI ----------------
LYSE=$(first_exe "${LYSE_BIN:-}" "$REPO/target/release/lyse" "$REPO/target/debug/lyse" "$(command -v lyse || true)") \
  || die "lyse CLI not found (set LYSE_BIN or build target/release/lyse)"
BENCH=$(first_exe "${LYSE_BENCH:-}" "$REPO/target/release/lyse-bench" "$REPO/target/debug/lyse-bench") \
  || die "lyse-bench not found (set LYSE_BENCH)"

if [[ -n "${LYSE_STATE:-}" && -n "${LYSE_WS:-}" ]]; then
  STATE=$LYSE_STATE WS=$LYSE_WS           # opened by the caller (for example through lysed)
elif [[ "${LYSE_EVAL_OPEN:-}" == lysed ]]; then
  STATE=${LYSE_STATE:?LYSE_EVAL_OPEN=lysed needs LYSE_STATE}
  LYSE_STATE=$STATE "$LYSE" open "$LYSE_EVAL_BINARY" --wait --timeout 300 >&2 || die "lyse open failed"
  WS=$(LYSE_STATE=$STATE "$LYSE" status | sed -n 's/^workspace=//p' | awk 'NR==1{print}')
  [[ -n "$WS" ]] || die "lyse status reported no workspace after open"
else
  # No lysed: w-native T0+T1 facts (and w-kuna T2 when available) published by lyse-bench.
  STATE="$WORK/.lyse-state"
  KUNA_ARGS=()
  if [[ -n "${LYSE_W_KUNA:-}" && -n "${LYSE_KUNA:-}" ]]; then
    KUNA_ARGS=(--w-kuna "$LYSE_W_KUNA" --kuna-bin "$LYSE_KUNA")
  fi
  WS=$("$BENCH" eval-state --sample "$LYSE_EVAL_BINARY" --state "$STATE" \
         ${LYSE_W_NATIVE:+--w-native "$LYSE_W_NATIVE"} ${KUNA_ARGS[@]+"${KUNA_ARGS[@]}"} | awk 'NR==1{print}') \
    || die "eval-state failed"
fi
cat > "$BOX/lyse" <<SH
#!/bin/sh
LYSE_STATE='$STATE' LYSE_WS='$WS' exec '$LYSE' "\$@"
SH
chmod +x "$BOX/lyse"
TOOL="$BOX/lyse"
ALLOWED=("Bash($TOOL:*)")
SIGNATURE=$(printf '%s' "$TASK_JSON" | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("signature",""))' 2>/dev/null || true)

PROMPT=$(cat <<EOF
You are reverse engineering one function of a compiled binary using ONLY the lyse CLI.

The binary is already open in lyse. Run lyse exactly as: $TOOL <verb> ...
Useful commands (all output is bounded and target text appears only as handles):
  $TOOL status                          workspace, coverage, capabilities
  $TOOL view idx/functions.tsv          function table (entry_va, size, origin, name, hash)
  $TOOL view idx/imports.tsv            imports; also idx/strings.tsv, idx/xrefs.tsv, idx/calls.tsv
  $TOOL view 0xVA --asm                 disassembly of the function at 0xVA
  $TOOL view 0xVA --c                   pseudocode when available (may report a miss)
  $TOOL q 'SELECT entry_va, size FROM fn'   read-only SQL over facts (tables: fn, seg, call, xref, str, imp)
  $TOOL mem 0xVA 64                     hex bytes at an address
Do not use any other command or tool.

Task: reconstruct the exported function "$LYSE_EVAL_FN" ($LYSE_EVAL_ARITY argument(s)) as C.
Its signature is: ${SIGNATURE:-uint64_t $LYSE_EVAL_FN(...)}
Assume #include <stdint.h>. The result must be semantically equivalent on all inputs.
Reply with only the C function definition in one \`\`\`c fenced block, using exactly that signature.
EOF
)

# ---- driver (identical in lyse.sh, plain-cli.sh, rea.sh) --------------------------------
driver() {
  local d=${LYSE_EVAL_DRIVER:-}
  if [[ -z "$d" ]]; then
    if command -v claude >/dev/null 2>&1; then d=claude
    elif command -v codex >/dev/null 2>&1; then d=codex
    else die "no driver: set LYSE_EVAL_DRIVER or install claude or codex"; fi
  fi
  local out="$WORK/.driver.out" err="$WORK/.driver.err"
  case "$d" in
    claude)
      printf '%s' "$PROMPT" | PATH="$BOX:$PATH" claude -p --output-format json \
          --tools Bash --setting-sources project --strict-mcp-config \
          --permission-mode default --max-turns "${LYSE_EVAL_MAX_TURNS:-40}" \
          ${LYSE_EVAL_MODEL:+--model "$LYSE_EVAL_MODEL"} \
          --allowedTools "${ALLOWED[@]}" >"$out" 2>"$err" || true
      python3 -I - "$out" claude <<'PY'
import json, os, sys
raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
try:
    doc = json.loads(raw)
except ValueError:
    doc = {}
    for l in reversed(raw.splitlines()):
        if not l.startswith("{"):
            continue
        try:
            doc = json.loads(l)
            break
        except ValueError:
            continue
u = doc.get("usage") or {}
n = int(u.get("input_tokens") or 0) + int(u.get("output_tokens") or 0)
if os.environ.get("LYSE_EVAL_TOKENS") == "all":
    n += int(u.get("cache_creation_input_tokens") or 0) + int(u.get("cache_read_input_tokens") or 0)
sys.stdout.write(str(doc.get("result") or ""))
sys.stderr.write("tokens=%d\n" % n)
PY
      ;;
    codex)
      printf '%s' "$PROMPT" | PATH="$BOX:$PATH" codex exec --json --skip-git-repo-check \
          --ephemeral --sandbox read-only -C "$WORK" \
          ${LYSE_EVAL_MODEL:+--model "$LYSE_EVAL_MODEL"} - >"$out" 2>"$err" || true
      python3 -I - "$out" codex <<'PY'
import json, os, sys
text, n = "", 0
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    try:
        ev = json.loads(line)
    except ValueError:
        continue
    item = ev.get("item") or {}
    if ev.get("type") == "item.completed" and item.get("type") == "agent_message":
        text = item.get("text") or text
    u = ev.get("usage") if ev.get("type") == "turn.completed" else None
    if u:
        n += int(u.get("input_tokens") or 0) + int(u.get("output_tokens") or 0)
        if os.environ.get("LYSE_EVAL_TOKENS") == "all":
            n += int(u.get("cached_input_tokens") or 0)
sys.stdout.write(text)
sys.stderr.write("tokens=%d\n" % n)
PY
      ;;
    print)
      # Dry check of the arm setup: show the prompt, answer nothing.
      printf '%s\n' "$PROMPT" >&2
      echo "tokens=0" >&2
      ;;
    *)
      # Custom driver: prompt on stdin, answer on stdout, optional tokens=<n> on stderr.
      printf '%s' "$PROMPT" | PATH="$BOX:$PATH" LYSE_EVAL_ALLOWED="${ALLOWED[*]}" sh -c "$d"
      ;;
  esac
}

# Keep only the C function: the first fenced block that names it, else the raw answer.
extract_c() {
  python3 -I -c '
import re, sys
fn, text = sys.argv[1], sys.stdin.read()
blocks = re.findall(r"```[a-zA-Z0-9+]*\n(.*?)```", text, re.S)
pick = next((b for b in blocks if fn in b), blocks[0] if blocks else text)
sys.stdout.write(pick.strip() + "\n" if pick.strip() else "")
' "$LYSE_EVAL_FN"
}

driver | extract_c
