# Live arms for `lyse-bench eval --mode live`

Three driver scripts for the Step 7 function-reconstruction evaluation
(ARCHITECTURE.md 9.5). Each one hands a task binary to an LLM coding CLI with a
different toolset and returns the agent's C reconstruction.

| Script | Arm | What the agent may run |
|---|---|---|
| `lyse.sh` | `lyse` | Only the `lyse` CLI (`status`, `view`, `q`, `mem`, `claim`, `check`) over a published `LYSE_STATE` of the binary |
| `plain-cli.sh` | `plain-cli` | Conventional binary tools found on the host: `objdump`, `llvm-objdump`, `nm`, `otool`, `readelf`, `strings`, `xxd`, `hexdump`, `c++filt` |
| `rea.sh` | `rea` | A reverse-engineering assistant: a decompiler pre-analysis of the function (`kuna`, else radare2 `pdf`/`pdc`, else `objdump`) in the prompt, plus the same tools, the decompiler, and `python3` for scripted inspection. No lyse handles, overlay, or checks. |

## Run

Build first (`just bench` does this), then pass each script with an absolute
path, because `lyse-bench` runs the arm command inside a scratch directory:

```sh
nix develop --command cargo build --release --locked -p lyse-bench -p lyse-cli
target/release/lyse-bench eval --mode live \
  --arm lyse="$PWD/scripts/eval-arms/lyse.sh" \
  --arm plain-cli="$PWD/scripts/eval-arms/plain-cli.sh" \
  --arm rea="$PWD/scripts/eval-arms/rea.sh" \
  --out target/eval-live.json
```

`just bench --mode live --arm lyse=... --arm plain-cli=... --arm rea=...` works the same way.

## Contract

This is the contract of `live_attempt` in `crates/lyse-bench/src/eval.rs`.

- The working directory is the task's scratch directory. Each script keeps its
  own files there (`.arm-bin/`, `.lyse-state/`, `.driver.out`, `.driver.err`).
- stdin holds one JSON object: `task`, `arm`, `binary`, `function`, `arity`, `signature`.
- The environment holds `LYSE_EVAL_ARM`, `LYSE_EVAL_TASK`, `LYSE_EVAL_BINARY`
  (the compiled task, a `.dylib` on macOS or a shared object elsewhere),
  `LYSE_EVAL_FN`, and `LYSE_EVAL_ARITY`.
- stdout carries the candidate C function. Each script keeps only the first fenced
  code block that names the function. It prints nothing when the agent gave no answer.
- stderr ends with `tokens=<n>`. Diagnostics go to stderr too.

`lyse-bench` measures wall-clock latency itself and scores the candidate with the
reference runner, and with `w-verify` when the toolchain is present.

## Drivers

`LYSE_EVAL_DRIVER` selects the LLM CLI. When it is unset, the scripts use `claude`
if it is on `PATH`, else `codex`.

| Value | Invocation | Tokens reported |
|---|---|---|
| `claude` | `claude -p --output-format json --tools Bash --allowedTools <arm allowlist> --setting-sources project --strict-mcp-config --permission-mode default --max-turns N`, prompt on stdin | `usage.input_tokens + usage.output_tokens` |
| `codex` | `codex exec --json --skip-git-repo-check --ephemeral --sandbox read-only -C <task dir> -`, prompt on stdin | sum of `input_tokens + output_tokens` over `turn.completed` events |
| `print` | none; prints the prompt to stderr | `0` (checks the arm setup without spending tokens) |
| any other string | run with `sh -c`; prompt on stdin, answer on stdout, optional `tokens=<n>` on stderr; `LYSE_EVAL_ALLOWED` holds the allowlist | whatever the command reports |

How each driver keeps the toolset:

- `claude`: only the Bash tool exists, and only the arm's commands are
  allowed. In print mode a command outside the allowlist is denied. User
  settings and MCP servers are not loaded, so a user allowlist cannot widen
  the toolset.
- `codex`: there is no per-command allowlist. The scripts put the arm's toolbox
  first on `PATH` and name the allowed commands in the prompt, and the sandbox is
  read-only. The toolset is therefore set by the prompt, not enforced.

Other knobs:

| Variable | Default | Meaning |
|---|---|---|
| `LYSE_EVAL_MODEL` | CLI default | `--model` for `claude` or `codex` |
| `LYSE_EVAL_MAX_TURNS` | `40` | `claude --max-turns` |
| `LYSE_EVAL_TOKENS` | unset | `all` also counts cached prompt tokens (`cache_creation_input_tokens + cache_read_input_tokens` for claude, `cached_input_tokens` for codex) |

With the default count, prompt tokens served from the cache are not counted.
In a trial `claude` run of the lyse arm, `input_tokens` was 8 and the cached
prompt was about 21,800 tokens. Use `LYSE_EVAL_TOKENS=all` when the comparison
should include them. The same setting must apply to all three arms.

## The lyse arm

`lyse.sh` gives the agent a wrapper at `.arm-bin/lyse` that pins `LYSE_STATE`
and `LYSE_WS` and runs the real CLI. The state comes from one of three sources:

1. `LYSE_STATE` and `LYSE_WS` already set by the caller (for example a workspace
   that `lyse open` published through `lysed`): used as they are.
2. `LYSE_EVAL_OPEN=lysed` with `LYSE_STATE` set: the script runs
   `lyse open <binary> --wait`, then reads the workspace from `lyse status`.
3. Otherwise (no `lysed` yet): `lyse-bench eval-state --sample <binary> --state .lyse-state`
   runs `w-native` T0+T1 and publishes `facts.db`, `fn/`, `idx/`, and `MANIFEST`
   through the leak suite's publisher. When `LYSE_W_KUNA` and `LYSE_KUNA` are set,
   it also publishes `w-kuna` T2 pseudocode for `lyse view 0xVA --c`.

| Variable | Default |
|---|---|
| `LYSE_BIN` | `target/release/lyse`, then `target/debug/lyse`, then `PATH` |
| `LYSE_BENCH` | `target/release/lyse-bench`, then `target/debug/lyse-bench` |
| `LYSE_W_NATIVE` | found by `lyse-bench` (target dirs, then `PATH`) |
| `LYSE_W_KUNA`, `LYSE_KUNA` | unset: no T2 pseudocode |
| `LYSE_REPO` | the repository that holds this directory |

`lyse check` needs `lyse-trustd`. Without it, `check` fails with a typed error
and the agent has to judge equivalence on its own, just like the baselines.

## The rea arm

`LYSE_KUNA` (else `/usr/bin/kuna`, else `kuna` on `PATH`) selects the decompiler.
Without `kuna`, the script uses radare2 (`r2`) when it is installed, and plain
`objdump` disassembly otherwise. The prompt names the engine that was used.

## Checks

```sh
bash -n scripts/eval-arms/*.sh
nix shell nixpkgs#shellcheck -c shellcheck -S warning scripts/eval-arms/*.sh
# Arm setup without an LLM call (the script writes into its working directory):
(cd "$(mktemp -d)" && echo '{}' | LYSE_EVAL_DRIVER=print \
  LYSE_EVAL_BINARY=/path/to/task.dylib LYSE_EVAL_FN=add_xor LYSE_EVAL_ARITY=2 \
  "$OLDPWD/scripts/eval-arms/plain-cli.sh")
```
