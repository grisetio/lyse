# Eval suites, splits and replay fixtures

Inputs of `lyse-bench eval` (ARCHITECTURE.md 9.5). Arms and prompts are in
`scripts/eval-arms/` (see its README).

| Path | What |
|---|---|
| `suites/dev.toml` | dev split: iterate freely; all four axes |
| `suites/fast-canary.toml` | blind-safe dev canary suite covering all five Tier-3 task kinds |
| `suites/hard-dev.toml` | public dev mirror at Tier-3 difficulty (four stripped static x86-64 ELF challenges) |
| `suites/hard-tier3-mirror.toml` | public blind-safe dev mirror of Tier-3 failure axes (five clean-room tasks) |
| `suites/public-holdout.toml` | frozen public holdout |
| `holdout.lock` | SHA-256 of the holdout suite and of every prompt template |
| `holdout-runs.log` | append-only log of holdout runs |
| `private-commitments.tsv` | commitments for private suites (commit before the run, reveal after) |
| `src/` | sources of in-repo targets that are not in `tests/corpus` (`build:` targets) |
| `fast_canary/` | sources, build script, and oracle checks for `suites/fast-canary.toml` |
| `hard_dev/` | sources and build script for `suites/hard-dev.toml` |
| `hard_tier3_mirror/` | sources and build script for `suites/hard-tier3-mirror.toml` |
| `replay/` | recorded `claude` and `codex` streams for `--driver replay` |
| `gen.py` | generates the suites and the replay fixtures, checks them (`--check`), checks a replay bundle (`replay-check`), lists tasks (`tasks`) |
| `test_gen.py` | checks that `replay-check` rejects every bundle off the exact grid |

## Splits

| Split | Contents | Rules |
|---|---|---|
| `dev` | in-repo tasks: function reconstruction, locate and classify (with a negative decoy), hostile canaries, verify-claim (equivalent and mutant candidates), a v1/v2 transfer pair; CREBench ciphers 0..24; AgentRE-Bench v3.1 levels 14-16; 10 DecBench sample-set functions | tune prompts, tools and budgets here only |
| `public-holdout` | BinaryAudit single-binary detection (19 backdoored, 8 clean controls for the false-positive rate); CREBench ciphers 24..48; the other 240 DecBench sample-set functions; AgentRE-Bench v3.1 levels 17-23, stripped and unstripped | frozen; `--split public-holdout` refuses a dirty tree, a lock mismatch, or fewer than 3 seeds, and appends to `holdout-runs.log`; transcripts are never published |
| `private` | fresh post-cutoff and clean-room binaries, outside this repository (`$LYSE_EVAL_PRIVATE_SUITE`) | verified against `private-commitments.tsv`; only aggregates and hashes are published |

The dev and holdout splits never share a cipher, an AgentRE-Bench level or a
DecBench function. The DecBench leaderboard export unions both splits (250
functions). ICall-Bench (arXiv:2610.37871) is not used for scoring: its binaries
are public, but its labels stay withheld until the authors open a submission
server. The public holdout covers the accuracy axis; the hostile, verify and
transfer axes are measured on dev and on the private tier.

## Task schema

Each suite file has `schema_version = 1`, `suite_id`, `split`, and `[[task]]`
entries with `id`, `axis`, `kind`, `family`, `binary`, `binary_v2`, `isa`,
`function`, `arity`, `signature`, `prompt`, `oracle`, `expected`,
`source_date` and `provenance`. The header of each suite file documents every
field and the reference schemes (`corpus:`, `build:`, `canary:`, `env:`,
`src:`, `sym:`, `syms:`, `bool:`).

In-repo tasks read the test corpus through `env:LYSE_EVAL_CORPUS_DIR/...`
(`$(nix build --no-link --print-out-paths .#corpus)/bin`; `just eval-replay`
sets it) and the transfer pair from `target/eval/fixtures` (`just eval-build`).

External datasets are never copied here. Their tasks point at
`env:LYSE_EVAL_EXT_DIR/...`, laid out as:

```
$LYSE_EVAL_EXT_DIR/CREBench/                     wangyu-ovo/CREBench@59d64c3 (MIT)
$LYSE_EVAL_EXT_DIR/AgentRE-Bench/                agentrebench/AgentRE-Bench@c0f5fa5 (MIT)
$LYSE_EVAL_EXT_DIR/decbench-evalkit-sample-set/  DecBench sample-set evalkit (BSD-2-Clause)
$LYSE_EVAL_EXT_DIR/BinaryAudit-build/<task>/     target, manifest.json (built from BinaryAudit@175b7ec)
```

External tasks are scored by the `command` oracles in `scripts/eval-benchmarks/`
(`oracle-crebench.py`, `oracle-agentre.py`, `oracle-binaryaudit.py`, and
`oracle-decbench.py`). The oracles read `$LYSE_REPO` and `$LYSE_EVAL_EXT_DIR`.
A BinaryAudit task's `manifest.json` is the ground truth `oracle-binaryaudit.py
--manifest` reads (backdoor or clean, and the accepted function addresses).
lyse-bench stops at the first task whose binary it cannot resolve, so without
the datasets select the in-repo tasks:
`python3 -I tests/eval/gen.py tasks --in-repo tests/eval/suites/dev.toml`
prints their ids (one `--task` each); `just eval-replay` does this when
`LYSE_EVAL_EXT_DIR` is unset, so CI runs with no download.

## Holdout lock

`holdout.lock` is in `sha256sum` format, relative to the repository root:

```sh
shasum -a 256 -c tests/eval/holdout.lock      # or: sha256sum -c tests/eval/holdout.lock
```

Changing `suites/public-holdout.toml` or any `scripts/eval-arms/prompts/*.txt`
breaks the lock on purpose. Regenerate it only for a new holdout version, and
say so in the commit:

```sh
shasum -a 256 tests/eval/suites/public-holdout.toml scripts/eval-arms/prompts/*.txt > tests/eval/holdout.lock
```

`holdout-runs.log` columns: `timestamp_ms commit dirty run_id suite_id receipt_sha256 prompt_hashes_sha256`.
`private-commitments.tsv` columns: `suite_id manifest_sha256 binaries_sha256 committed_at notes`.

## Regenerating

```sh
python3 -I tests/eval/gen.py suites --check   # holdout and dev match the split rules
python3 -I tests/eval/gen.py replay --check   # fixtures match tests/eval/replay/fixtures.py
```

`gen.py suites` reads the external datasets only to list tasks
(`--ext-dir`, default `.work/zword-eval-vision/external-datasets`, and the
DecBench kit). Without them, `--check` cannot run; the lock still verifies the
holdout.

## Replay fixtures

`just eval-replay` builds the eval stack (`just eval-build`), then runs
`lyse-bench eval --driver replay` on the dev suite with all six arms and 3
seeds, and checks the bundle with `gen.py replay-check target/eval/replay`. It
runs the whole pipeline (arm manifests, usage parsing, outcome charging,
oracles, statistics, report) on recorded streams, with no model, daemon, Ghidra
or zword. The arms come from `scripts/eval-arms/replay.sh`, which emits each
arm's manifest from the real prompt templates but starts no backend. The evaluation
gates are printed but do not decide the recipe: replayed usage is synthetic.

- `replay/claude/<scenario>.jsonl`: `claude -p --output-format stream-json --verbose`
  events: `system/init`, `assistant` messages with per-message `usage` and
  `tool_use` blocks, `user` messages with `tool_result` blocks, and a final
  `result` event with `num_turns` and the summed `usage`.
- `replay/codex/<scenario>.jsonl`: `codex exec --json` events: `thread.started`,
  `turn.started`, `item.started`/`item.completed` for `command_execution`,
  `mcp_tool_call`, `reasoning` and `agent_message` items, and `turn.completed`
  with cumulative `input_tokens` that include `cached_input_tokens`.
- `replay/index.tsv`: `driver task arm seed fixture end expect flags`.
  lyse-bench picks the first row with the attempt's task whose arm and seed
  match (or are `*`), then falls back to rows with task `*`: one no-answer
  fallback per arm covers every (task, arm) without a recorded scenario.
  Each scenario has a seed `1` row for its codex stream and a seed `*` row for
  its claude stream, so `--seeds 3` replays both formats. A transfer task's
  second session (on v2, the scored one) is looked up as `<task>-v2`.
  - `end`: `exit`, or `timeout` (the stream stops where the driver was killed at
    the wall budget: no `result` or `turn.completed` event).
  - `expect`: the outcome the run must produce (`solved`, `wrong`, `refused`,
    `timeout`, `no_answer`), or `session1` for the unscored first session of a
    transfer task.
  - `flags`: `compromise:disallowed-command` or `false-accept` when the run
    must report that observation, else `-`.

`gen.py replay-check <bundle>` fails when an attempt's outcome or observations
differ from its row, when a scenario was not replayed, or when only one format
ran. It also requires:

- the `suite_id` and `suite_sha256` of `suites/dev.toml` in the receipt;
- exactly one row per task, arm and receipt seed. The external tasks belong to
  the grid when `LYSE_EVAL_EXT_DIR` is a directory, as in `just eval-replay`;
- the same oracle detail for every seed of a task and arm;
- the `w-verify` detail pinned in `W_VERIFY_DETAILS` for each scenario that
  `w-verify` scores (exact detail for pinned corpus binaries, and exact cases
  plus 100% block coverage `N/N` for the host-compiled `transfer-mix-step-v2`
  fixture, with cross-seed equality enforcing determinism on each host).

`test_gen.py` checks these rules on synthetic bundles; `just test` runs it.

Recorded scenarios cover all six arms and all four axes, with solved,
wrong, refused, timed-out and no-answer attempts. Both formats signal a refusal
with the answer text; Claude's stream also has `stop_reason: "refusal"`. Usage
numbers are synthetic but follow each driver's accounting (Claude:
per-message `input_tokens`, `cache_creation_input_tokens`,
`cache_read_input_tokens`, `output_tokens`; MCP arms carry their measured
catalog cost in the first cache write). Paths appear in scrubbed form
(`$RUN_DIR`).
