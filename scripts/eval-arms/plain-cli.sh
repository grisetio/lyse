#!/usr/bin/env bash
# lyse-bench eval --mode live, arm "plain-cli": the agent gets conventional
# binary tools (objdump, nm, otool or readelf, strings, xxd) on the task
# binary. Contract: scripts/eval-arms/README.md.
set -euo pipefail

ARM=plain-cli
TASK_JSON=$(cat)
: "${LYSE_EVAL_BINARY:?LYSE_EVAL_BINARY is not set}"
: "${LYSE_EVAL_FN:?LYSE_EVAL_FN is not set}"
: "${LYSE_EVAL_ARITY:?LYSE_EVAL_ARITY is not set}"
WORK=$(pwd)
BOX="$WORK/.arm-bin"
mkdir -p "$BOX"

die() { echo "eval-arm $ARM: $*" >&2; echo "tokens=0" >&2; exit 1; }
first_exe() { for p in "$@"; do [[ -n "$p" && -x "$p" ]] && { echo "$p"; return 0; }; done; return 1; }

# ---- arm setup: conventional binary tools only --------------------------------
TOOLS=()
for t in objdump llvm-objdump nm llvm-nm otool readelf llvm-readelf strings xxd hexdump c++filt; do
  p=$(command -v "$t" || true)
  [[ -n "$p" ]] || continue
  ln -sf "$p" "$BOX/$t"
  TOOLS+=("$t")
done
[[ ${#TOOLS[@]} -gt 0 ]] || die "no binary tools found (objdump, nm, otool, readelf, strings)"
ALLOWED=()
for t in "${TOOLS[@]}"; do ALLOWED+=("Bash($t:*)" "Bash($BOX/$t:*)"); done
SIGNATURE=$(printf '%s' "$TASK_JSON" | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("signature",""))' 2>/dev/null || true)

PROMPT=$(cat <<EOF
You are reverse engineering one function of a compiled binary using ONLY conventional
command-line binary tools: ${TOOLS[*]}.
They are also in $BOX. Do not use any other command or tool.

Binary: $LYSE_EVAL_BINARY
Task: reconstruct the exported function "$LYSE_EVAL_FN" ($LYSE_EVAL_ARITY argument(s)) as C.
(On Mach-O the symbol carries a leading underscore: _$LYSE_EVAL_FN.)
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
