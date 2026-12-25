# Eval arms for `lyse-bench eval`

Six arm scripts for the paired multi-arm evaluation (ARCHITECTURE.md 9.5). Each
arm gives an LLM coding agent a different toolbox over the same target, with
the same task wording, budget, model and driver. `lyse-bench` runs the driver
(`claude`, `codex`, `replay` or `print`), measures time and tokens, and scores
the answer with mechanical oracles. The scripts only set up the toolbox and
render the prompt; they never call a model and never report time or tokens.

| Arm | Script | Mode | What the agent may use |
|---|---|---|---|
| `lyse` | `lyse.sh` | cli | the `lyse` CLI, all 14 verbs, over a live `lysed` + `lyse-trustd` + `w-verify` stack (`LyseStack`) |
| `lyse-shim` | `lyse-shim.sh` | mcp | the single MCP tool `lyse` (`command` or `commands`) from `lyse-shim`, over the same stack |
| `zword-cli` | `zword.sh` | cli | the `zword` CLI over a prepared store |
| `zword-mcp` | `zword-mcp.sh` | mcp | the tools of `zword-mcp` over a prepared store |
| `ghidra-mcp` | `ghidra-mcp.sh` | mcp | a headless Ghidra MCP server: LaurieWired/GhidraMCP 2.0, or morluto/rea as the mega-catalog baseline |
| `plain-cli` | `plain-cli.sh` | cli | `objdump`, `llvm-objdump`, `readelf`, `otool`, `nm`, `strings`, `r2`/`radare2`, `python3`, `xxd`, `hexdump`, `c++filt` (whichever are installed) |

`lyse` is compared with the baselines `zword-cli`, `zword-mcp`, `ghidra-mcp` and
`plain-cli`. `lyse-shim` is a lyse variant: it is reported, not gated, and its
difference from `lyse` isolates CLI versus MCP framing and catalog cost.

`replay.sh` serves `--driver replay` only: it emits the manifest of the arm
named by `LYSE_EVAL_ARM` (same templates, tool mode, allowlist and environment)
without starting a backend, so `just eval-replay` covers all six arms in CI.

## Run

```sh
just eval-build      # host: target/eval, test-only features; guest: guest/target/release
export LYSE_REPO=$PWD LYSE_EVAL_CORPUS_DIR="$(nix build --no-link --print-out-paths .#corpus)/bin"
target/eval/release/lyse-bench eval --driver claude --model <id> --split dev --seeds 3 \
  --suite tests/eval/suites/dev.toml \
  --arm lyse="$PWD/scripts/eval-arms/lyse.sh" --arm lyse-shim="$PWD/scripts/eval-arms/lyse-shim.sh" \
  --arm zword-cli="$PWD/scripts/eval-arms/zword.sh" --arm zword-mcp="$PWD/scripts/eval-arms/zword-mcp.sh" \
  --arm ghidra-mcp="$PWD/scripts/eval-arms/ghidra-mcp.sh" --arm plain-cli="$PWD/scripts/eval-arms/plain-cli.sh"
just eval-replay     # the same pipeline on recorded streams, no LLM or backend (CI)
```

## Contract

`lyse-bench` calls `<arm>.sh setup` before an attempt and `<arm>.sh teardown`
after it, with the attempt's run directory in `LYSE_EVAL_RUN_DIR`.

Environment from `lyse-bench`:

| Variable | Meaning |
|---|---|
| `LYSE_EVAL_ARM`, `LYSE_EVAL_TASK`, `LYSE_EVAL_TASK_KIND` | arm name, task id, task kind |
| `LYSE_EVAL_RUN_DIR` | the attempt's run directory; the arm writes only here |
| `LYSE_EVAL_BINARY` | the resolved target file |
| `LYSE_EVAL_FN`, `LYSE_EVAL_ARITY` | the task's function and arity (may be empty and 0) |
| `LYSE_EVAL_TASK_JSON` | path to a file with the suite's `[[task]]` entry as one JSON object (the same bytes arrive on `setup`'s stdin; inline JSON is accepted too); its `prompt` is the task wording |
| `LYSE_STATE`, `LYSE_WS`, `LYSE_TRUST_PUB`, `LYSE_SOCK`, `LYSE_BIN`, `LYSE_SHIM_BIN` | `lyse` and `lyse-shim` only: the `LyseStack` and the binaries from `target/eval` |
| `LYSE_EVAL_CPU` | optional: on Linux, the core every backend is pinned to with `taskset -c` |
| `LYSE_EVAL_NOTES` | optional: a file with the arm's own Session-1 answers, for transfer Session 2 (every arm gets it, for parity) |
| `LYSE_EVAL_SETUP_TIMEOUT` | optional: seconds a backend may take to become ready (default 1800) |

`setup` prints exactly one JSON object, the `ArmManifest`, on stdout. Every
diagnostic goes to stderr; backend logs go to `$LYSE_EVAL_RUN_DIR/logs/`.

```json
{
  "arm": "lyse",
  "tool_mode": "cli",
  "path_prepend": ["/abs/run/.arm-bin"],
  "allowed_tools": ["Bash(/abs/run/.arm-bin/lyse:*)", "Bash(lyse:*)"],
  "mcp_config": null,
  "prompt": "full rendered prompt text...",
  "prompt_template_sha256": "...",
  "backend_pgids": [],
  "env": {"RAYON_NUM_THREADS": "1", "...": "..."},
  "versions": {"lyse": "lyse 0.1.0"}
}
```

| Field | Meaning |
|---|---|
| `tool_mode` | `cli`: the driver gets only its shell tool, restricted to `allowed_tools`. `mcp`: the driver gets only the MCP server in `mcp_config`, built-in tools off. |
| `path_prepend` | directories put first on the driver's `PATH` (the arm's wrappers) |
| `allowed_tools` | the driver allowlist: `Bash(<cmd>:*)` patterns, or `mcp__<server>__<tool>` names and globs |
| `mcp_config` | absolute path of an `{"mcpServers": {...}}` file, or `null` |
| `prompt` | the rendered prompt: the arm block, then the shared task block |
| `prompt_template_sha256` | SHA-256 of the arm template's bytes followed by `shared-task.txt`'s bytes, as rendered |
| `backend_pgids` | process groups of backends that `setup` left running; `lyse-bench` samples their RSS and CPU |
| `env` | variables `lyse-bench` sets for the driver, so the tools the agent starts inherit them |
| `versions` | tool versions and the measured MCP catalog (`"catalog": "N tools, B bytes"`) for the receipt |

`setup` exits non-zero on any failure, and then stops whatever it started, so a
failed setup leaves no process behind (`lyse-bench` records `setup_failed`).
`setup_ms` is the wall time of `setup`, so index builds and Ghidra's import and
analysis count as setup, never as task time. `teardown` stops every process
group recorded in `$LYSE_EVAL_RUN_DIR/.pids/*.pgid` (TERM, then KILL after 5 s).
It is idempotent and succeeds when there is nothing to stop.

Run directory layout: `.arm-bin/` (wrappers), `mcp.json`, `mcp-catalog.json`
(the server's `tools/list`), `zs/` and `zstate/` (zword store and state), `in/`
(staged target for MCP servers), `ghidra-proj/`, `logs/`, `.pids/`. When
`lyse-bench` reuses a run directory for transfer Session 2, the zword store and
the Ghidra project are reused, which is the warm state of those arms.

Codex has no per-command allowlist. There, `PATH` and the prompt set the
toolbox, and the receipt says so.

## Prompts

`prompts/shared-task.txt` frames every task the same way for every arm: the
target path, "analyze statically", the task wording from the suite, and the
answer instruction. `prompts/<arm>.txt` only describes the arm's toolbox. The
task wording lives in the suite (`tests/eval/suites/*.toml`, `prompt`), is the
same for every arm, and never names a tool or a benchmark-specific hint.

Placeholders are `{{NAME}}`; an unknown placeholder fails setup. The shared
block has `BINARY`, `NOTES_BLOCK` and `TASK_PROMPT`; arm blocks add `LYSE`,
`ZWORD`, `TOOLS`, `BOX` or `GHIDRA_STATE`. Rendering is in `lib/armlib.py`.

The templates are frozen with the public holdout: `tests/eval/holdout.lock` pins
their SHA-256, and changing one requires a new lock (see `tests/eval/README.md`).

## Single-core pinning

Every arm runs its backend on one core, so speed and memory compare like for like:

- All wrappers, MCP server entries and background backends get
  `RAYON_NUM_THREADS=1 TOKIO_WORKER_THREADS=1 OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 KUNA_DECODE_JOBS=1`,
  and the manifest's `env` repeats them for the driver.
- On Linux, with `LYSE_EVAL_CPU` set and `taskset` installed, every wrapper and
  backend runs under `taskset -c $LYSE_EVAL_CPU`. macOS cannot pin; `lyse-bench`
  records `pinned_cpu = none` and reports macOS timings separately.
- Per backend: `LyseStack` starts `lysed --workers 1 --max-live-vms 1`;
  `zword-mcp --jobs 1 --workers 1 --sweep-jobs 1 --jobs-per-binary 1`; the zword
  wrapper adds `--workers 1` to the subcommands that take it (`sweep-run`,
  `sweep-export`, `dex-sweep-run`, `kernel-sweep`; `zword prepare` has no worker
  option and runs single-threaded with the environment above); Ghidra's JVM gets
  `JAVA_TOOL_OPTIONS=-XX:ActiveProcessorCount=1 -XX:ParallelGCThreads=1 -XX:ConcGCThreads=1 -XX:CICompilerCount=2`.

## MCP schema calibration

An MCP arm pays for its tool catalog on every request. `setup` of each MCP arm
runs `initialize` and `tools/list` against the server it configured, writes the
catalog to `mcp-catalog.json`, and records its size in `versions.catalog`. The
token cost is measured by `lyse-bench`, not estimated: once per (arm, seed) it
makes a calibration call with the same driver, model and tool config and the
prompt `Reply with OK.`, and charges the first-request input difference against
the no-tools call as `usage.catalog`.

Reference sizes (`claude` with eager tool loading):

| Server | Tools | `tools/list` bytes | Turn-1 tokens over no tools |
|---|---:|---:|---:|
| `lyse-shim` | 1 | 1,168 | not measured at current schema (earlier 396-byte 1-tool probe cost 458) |
| LaurieWired/GhidraMCP 2.0 | 30 | 6,107 | 3,307 |
| `zword-mcp --tools compact` | 22 | 33,981 | 14,074 |
| `zword-mcp --tools core` | 32 | 107,199 | 39,915 |
| `zword-mcp --tools all` (default) | 166 | 341,859 | 125,276 |
| morluto/rea 7.0.0 | 274 | 433,065 | 158,214 |

Codex loads MCP schemas lazily, so its first request does not show the catalog;
its cost appears in the summed input tokens of the whole attempt.

## Splits

Suites live in `tests/eval/` (see its README): `dev` for iteration,
`public-holdout` frozen and locked (runs need a clean tree, a matching
`holdout.lock` and at least 3 seeds), and `private`, read from
`$LYSE_EVAL_PRIVATE_SUITE` and checked against `private-commitments.tsv`.
Prompts and toolboxes are tuned on `dev` only.

## Arm settings

| Variable | Arm | Default | Meaning |
|---|---|---|---|
| `LYSE_ZWORD_BIN` | zword-cli, zword-mcp | `.work/zword-eval-vision/zword-target/release/zword`, then `PATH` | the zword CLI |
| `LYSE_ZWORD_MCP_BIN` | zword-mcp | `.work/zword-eval-vision/zword-target/release/zword-mcp`, then `PATH` | the MCP server |
| `LYSE_ZWORD_MCP_TOOLS` | zword-mcp | `all` | catalog: `all`, `core` or `compact` |
| `LYSE_EVAL_CACHE_DIR` | zword-cli | `target/eval/cache` | cache of zword's per-subcommand flags, keyed by the binary's SHA-256 |
| `LYSE_GHIDRA_MCP_BACKEND` | ghidra-mcp | `ghidramcp`, or `rea` when `GHIDRA_MCP_CMD` is set | which server |
| `GHIDRA_INSTALL_DIR` | ghidra-mcp | none (required for `ghidramcp`) | Ghidra 12.1.4 install (nixpkgs `ghidra`, `lib/ghidra`) |
| `GHIDRA_MCP_EXTENSION_JAR` | ghidra-mcp | the extension installed in Ghidra | GhidraMCP.jar for headless mode |
| `LYSE_GHIDRA_MCP_LAUNCH` | ghidra-mcp | `uvx --from "ghidra-mcp[headless] @ git+https://github.com/LaurieWired/GhidraMCP@1e980252…" ghidra-mcp` | launcher (split on spaces) |
| `GHIDRA_MCP_CMD` | ghidra-mcp | `npx -y rea-agents@7.0.0 mcp` | REA launch command (split on spaces); `REA_*` variables are passed through |

`ghidramcp` runs the server in the background on a loopback Streamable HTTP port
with `--headless --binary <run>/in/<target> --project <run>/ghidra-proj --save`,
and `setup` waits until `get_program_info` succeeds, so import and analysis are
done before the task starts. `rea` is a stdio server the driver starts; it
imports the target through its own tools, so that work is task time.

The zword wrapper rejects `--store` (the store is fixed) and disables `debug`
and `patch-write`, matching `zword-mcp`'s defaults (debugger off, no patch
output directory). `plain-cli` wraps whichever tools are installed; run it in a
shell that has GNU binutils and radare2 so the toolbox matches across hosts.
`versions.toolbox` records what the arm had.

## Checks

```sh
bash -n scripts/eval-arms/*.sh
nix shell nixpkgs#shellcheck -c shellcheck -S warning scripts/eval-arms/*.sh
# Setup without lyse-bench (prints the ArmManifest):
d=$(mktemp -d); LYSE_EVAL_RUN_DIR=$d LYSE_EVAL_BINARY=/path/to/target \
  LYSE_EVAL_TASK_JSON='{"id":"t","kind":"reconstruct-fn","prompt":"Reconstruct add_xor as C."}' \
  scripts/eval-arms/plain-cli.sh setup | python3 -m json.tool
LYSE_EVAL_RUN_DIR=$d scripts/eval-arms/plain-cli.sh teardown
```
