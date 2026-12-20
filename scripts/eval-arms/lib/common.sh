EVAL_ARMS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PROMPTS="$EVAL_ARMS_DIR/prompts"
ARMLIB="$EVAL_ARMS_DIR/lib/armlib.py"
REPO=${LYSE_REPO:-$(cd "$EVAL_ARMS_DIR/../.." && pwd)}

SINGLE_CORE_ENV=(
  RAYON_NUM_THREADS=1
  TOKIO_WORKER_THREADS=1
  OMP_NUM_THREADS=1
  OPENBLAS_NUM_THREADS=1
  KUNA_DECODE_JOBS=1
)
JVM_SINGLE_CORE="-XX:ActiveProcessorCount=1 -XX:ParallelGCThreads=1 -XX:ConcGCThreads=1 -XX:CICompilerCount=2"

die() { echo "eval-arm ${ARM:-?}: $*" >&2; exit 1; }
note() { echo "eval-arm ${ARM:-?}: $*" >&2; }

need_env() {
  local v
  for v in "$@"; do
    [[ -n "${!v:-}" ]] || die "$v is not set"
  done
}

first_exe() {
  local p
  for p in "$@"; do
    [[ -n "$p" && -x "$p" && ! -d "$p" ]] && { echo "$p"; return 0; }
  done
  return 1
}

shq() { printf "'%s'" "${1//\'/\'\\\'\'}"; }

PIN=()
if [[ -n "${LYSE_EVAL_CPU:-}" && "$(uname -s)" == Linux ]] && command -v taskset >/dev/null 2>&1; then
  PIN=(taskset -c "$LYSE_EVAL_CPU")
fi

arm_setup_begin() {
  need_env LYSE_EVAL_RUN_DIR LYSE_EVAL_BINARY LYSE_EVAL_TASK_JSON
  [[ -d "$LYSE_EVAL_RUN_DIR" ]] || die "LYSE_EVAL_RUN_DIR $LYSE_EVAL_RUN_DIR is not a directory"
  [[ -f "$LYSE_EVAL_BINARY" ]] || die "LYSE_EVAL_BINARY $LYSE_EVAL_BINARY is not a file"
  RUN=$(cd "$LYSE_EVAL_RUN_DIR" && pwd)
  BOX="$RUN/.arm-bin"
  LOGS="$RUN/logs"
  PIDS="$RUN/.pids"
  mkdir -p "$BOX" "$LOGS" "$PIDS"
  exec 3>&1 1>&2
}

wrap() {
  local path=$1 target=$2 kv
  shift 2
  {
    echo '#!/bin/sh'
    for kv in "${SINGLE_CORE_ENV[@]}" "$@"; do
      echo "export ${kv%%=*}=$(shq "${kv#*=}")"
    done
    printf 'exec'
    for kv in ${PIN[@]+"${PIN[@]}"} "$target"; do printf ' %s' "$(shq "$kv")"; done
    echo ' "$@"'
  } >"$path"
  chmod 0755 "$path"
}

version_of() {
  local out
  out=$("$@" 2>&1 </dev/null | awk 'NF{print; exit}') || true
  printf '%s' "${out:-unknown}"
}

spawn_bg() {
  local name=$1
  shift
  ${PIN[@]+"${PIN[@]}"} python3 -I -c 'import os, sys; os.setsid(); os.execvp(sys.argv[1], sys.argv[1:])' "$@" \
    </dev/null >>"$LOGS/$name.log" 2>&1 3>&- &
  local pid=$!
  echo "$pid" >"$PIDS/$name.pgid"
  BG_PGID=$pid
}

arm_teardown() {
  need_env LYSE_EVAL_RUN_DIR
  local dir="$LYSE_EVAL_RUN_DIR/.pids" f pgid i
  [[ -d "$dir" ]] || return 0
  for f in "$dir"/*.pgid; do
    [[ -f "$f" ]] || continue
    pgid=$(tr -cd '0-9' <"$f")
    if [[ -n "$pgid" ]] && kill -0 -- "-$pgid" 2>/dev/null; then
      kill -TERM -- "-$pgid" 2>/dev/null || true
      for ((i = 0; i < 50; i++)); do
        kill -0 -- "-$pgid" 2>/dev/null || break
        sleep 0.1
      done
      kill -KILL -- "-$pgid" 2>/dev/null || true
    fi
    rm -f "$f"
  done
  return 0
}

stage_binary() {
  local dest_dir="$RUN/in" dest
  mkdir -p "$dest_dir"
  dest="$dest_dir/$(basename "$LYSE_EVAL_BINARY")"
  if [[ ! -f "$dest" ]]; then
    cp -f "$LYSE_EVAL_BINARY" "$dest"
  fi
  chmod a-w "$dest" 2>/dev/null || true
  printf '%s' "$dest"
}

lyse_workspace() {
  if [[ -n "${LYSE_WS:-}" ]]; then
    printf '%s' "$LYSE_WS"
    return 0
  fi
  "$LYSE_BIN" open "$LYSE_EVAL_BINARY" --wait --timeout "${LYSE_EVAL_SETUP_TIMEOUT:-1800}" >&2 \
    || die "lyse open failed"
  local entries=() e
  if [[ -d "$LYSE_STATE/ws" ]]; then
    while IFS= read -r e; do entries+=("$e"); done < <(find "$LYSE_STATE/ws" -mindepth 1 -maxdepth 1 -exec basename {} \; | sort)
  fi
  [[ ${#entries[@]} -eq 1 ]] || die "expected exactly one workspace under $LYSE_STATE/ws, found ${#entries[@]}"
  printf '%s' "${entries[0]}"
}

emit_manifest() {
  python3 -I "$ARMLIB" manifest "$@" >&3
}

arm_exit() {
  local rc=$?
  [[ $rc -eq 0 ]] || arm_teardown
  exit "$rc"
}

arm_main() {
  case "${1:-}" in
    setup)
      trap arm_exit EXIT
      setup
      ;;
    teardown) arm_teardown ;;
    *) die "usage: $(basename "$0") setup|teardown" ;;
  esac
}

catalog_summary() {
  python3 -I -c 'import json, sys; d = json.loads(sys.argv[1]); print("%d tools, %d bytes" % (d["tools"], d["bytes"]))' "$1"
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

find_zword_tool() {
  local var=$1 name=$2
  first_exe "${!var:-}" "$REPO/.work/zword-eval-vision/zword-target/release/$name" "$(command -v "$name" || true)"
}

zword_prepare() {
  local zword=$1 target=$2
  mkdir -p "$RUN/zs" "$RUN/zstate"
  chmod 0700 "$RUN/zs" "$RUN/zstate"
  env "${SINGLE_CORE_ENV[@]}" ZWORD_STATE_DIR="$RUN/zstate" ${PIN[@]+"${PIN[@]}"} \
    "$zword" prepare "$target" --wait --store "$RUN/zs" >"$LOGS/zword-prepare.json" 2>"$LOGS/zword-prepare.log" \
    || {
      cat "$LOGS/zword-prepare.log" >&2
      [[ -s "$LOGS/zword-prepare.json" ]] && cat "$LOGS/zword-prepare.json" >&2
      die "zword prepare failed"
    }
}
