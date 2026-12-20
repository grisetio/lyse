# External and private benchmark tooling

Scripts that prepare the external datasets, grade `lyse-bench` answers with
`oracle = "command"`, and export leaderboard packages.

| Script | Role |
| :--- | :--- |
| `_common.py` | Shared paths (`LYSE_EVAL_EXT_DIR`, `LYSE_EVAL_PRIVATE_DIR`), hashing, toolchain lookup |
| `prepare-external.py` | Pins and verifies AgentRE-Bench, CREBench, DecBench, and BinaryAudit, and writes the splits manifest |
| `oracle-agentre.py` | AgentRE-Bench grader (delegates to the upstream scorer) |
| `oracle-binaryaudit.py` | BinaryAudit grader |
| `oracle-crebench.py` | CREBench L1 to L4 grader. Candidate Python runs with `python3 -I`, a stripped environment, and on macOS a no-network Seatbelt profile that allows writes only in its temp directory |
| `oracle-decbench.py` | DecBench recompilation grader |
| `export-leaderboards.py` | AgentRE-Bench, DecBench, and BinaryAudit submission packages |
| `tier3-generator.sha256` | SHA-256 commitment to the private Tier 3 generator, verifier, and oracle |

## Tier 3 private holdout: commit, then reveal

Tier 3 (`tier3-private-v1` and `tier3-private-v2`) measures the arms on binaries that no model or
tool author could have seen. `tier3-private-v2` keeps the same 25 tasks and binaries as
`tier3-private-v1`, adds explicit JSON output schemas to the five hostile prompts, and points
its oracle commands into `$LYSE_EVAL_PRIVATE_DIR/scripts`. Publishing the generator, the ground truth, or
per-attempt rows would let the next model train or tune on them, so none of
that lives in this repository. The repository holds only commitments:

- `tests/eval/private-commitments.tsv` records the SHA-256 of the sealed
  `suite.toml` (`manifest_sha256`) and of the built binaries
  (`binaries_sha256`), committed before any live run. `lyse-bench --split
  private` refuses a suite whose hash does not match, and each private receipt
  repeats the hash as `private_commitment_sha256`.
- `tier3-generator.sha256` records the SHA-256 of the four private scripts
  that built, verified, and grade the suite: `_tier3_cleanroom.py`,
  `build-tier3-private.py`, `verify-tier3.py`, and `oracle-tier3.py`.

The scripts and ground truth stay in the private directory
(`$LYSE_EVAL_PRIVATE_DIR`, with the scripts in its `scripts/` subdirectory).
Results are published only as suite-level aggregates and hashes: solve rates,
confidence intervals, token and time medians, refusal totals, transfer
savings, and the receipts under `docs/benchmarks/receipts/*-private-*.json`.
No task ids, transcripts, or per-attempt rows are published.

When the suite is retired, the reveal publishes the private directory. Anyone
can then check it against the commitments made before the runs:

```sh
(cd "$LYSE_EVAL_PRIVATE_DIR/scripts" && shasum -a 256 -c "$LYSE_REPO/scripts/eval-benchmarks/tier3-generator.sha256")
shasum -a 256 "$LYSE_EVAL_PRIVATE_DIR/suite.toml"   # must equal manifest_sha256 in tests/eval/private-commitments.tsv
```

The private scripts import `_common.py` from this directory. Run them with
`PYTHONPATH="$LYSE_REPO/scripts/eval-benchmarks"` so they stay byte-identical
to the committed digests. The sealed `tier3-private-v1` suite calls `oracle-tier3.py`
at its original path in this directory; to re-run v1, copy the oracle there for the
run and delete it afterwards so it is never committed. `tier3-private-v2` points its
oracle commands directly into `$LYSE_EVAL_PRIVATE_DIR/scripts` with its own commitment
in `tests/eval/private-commitments.tsv`. Any future private version should follow the
same pattern and record new commitments.
