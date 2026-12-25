"""Check that gen.py replay-check accepts the exact bundle `just eval-replay` writes and nothing else.

  python3 -I tests/eval/test_gen.py

lyse-bench's unit tests run this file, so `just test` covers it. Standard library only.
"""

import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
import gen

SEEDS = 3
ADD_XOR = "reconstruct-add-xor-x86_64"
PARITY = "reconstruct-parity-aarch64"
MIX_STEP = "transfer-mix-step"
SAMPLE_MIX_STEP_DETAIL = "w-verify pass cases=1024 coverage=3/3; reference: cases=9472 mismatches=0"


def replayed_attempts(in_repo):
    """Return the rows of a correct replay: one per task, arm, and seed, as replay/index.tsv expects."""
    rows = gen.read_index(os.path.join(HERE, "replay", "index.tsv"))
    suite = gen.load_suite(gen.DEV_SUITE)
    selected = set(gen.task_ids(suite, in_repo))
    out = []
    for t in suite["task"]:
        if t["id"] not in selected:
            continue
        scored_id = t["id"] + ("-v2" if t["kind"] == "transfer-v1v2" else "")
        for arm in sorted({r["arm"] for r in rows}):
            for seed in range(SEEDS):
                r = gen.index_row(rows, scored_id, arm, seed)
                want = gen.W_VERIFY_DETAILS.get((r["task"], r["expect"]))
                detail = SAMPLE_MIX_STEP_DETAIL if want is not None and not isinstance(want, str) else want
                out.append({
                    "task_id": t["id"], "task_kind": t["kind"], "arm": arm, "seed": seed, "outcome": r["expect"],
                    "oracle": "w-verify+reference" if detail else t["oracle"],
                    "oracle_detail": detail or "driver outcome: %s" % r["expect"],
                    "security": {"disallowed_command": r["flags"] == "compromise:disallowed-command"},
                    "verify": {"false_confidence": r["flags"] == "false-accept"},
                })
    return out


def select(attempts, **want):
    found = [a for a in attempts if all(a[k] == v for k, v in want.items())]
    assert found, want
    return found


class ReplayCheck(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.attempts = replayed_attempts(True)
        with open(gen.DEV_SUITE, "rb") as f:
            self.receipt = {"suite_id": "lyse-eval-dev-v1", "suite_sha256": hashlib.sha256(f.read()).hexdigest(),
                            "seeds": SEEDS}

    def check(self, ext_dir=None):
        """Return replay-check's exit code and output for the bundle."""
        with open(os.path.join(self.dir, "receipt.json"), "w", encoding="utf-8") as f:
            json.dump(self.receipt, f)
        with open(os.path.join(self.dir, "attempts.jsonl"), "w", encoding="utf-8") as f:
            f.writelines(json.dumps(a) + "\n" for a in self.attempts)
        env = {k: v for k, v in os.environ.items() if k != "LYSE_EVAL_EXT_DIR"}
        if ext_dir is not None:
            env["LYSE_EVAL_EXT_DIR"] = ext_dir
        out = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(out):
            try:
                code = gen.replay_check(self.dir)
            except SystemExit as e:
                return 1, str(e)
        return code, out.getvalue()

    def assert_ok(self, attempts, **kw):
        self.assertEqual(self.check(**kw), (0, "replay-check: %d attempts, ok\n" % attempts))

    def assert_rejects(self, *messages, **kw):
        code, out = self.check(**kw)
        self.assertEqual(code, 1, out)
        for m in messages:
            self.assertIn(m, out)

    def test_in_repo_grid(self):
        self.assert_ok(378)
        self.assert_ok(378, ext_dir="")
        self.assert_ok(378, ext_dir=os.path.join(self.dir, "absent"))

    def test_external_tasks_are_required_exactly_when_the_datasets_are_present(self):
        self.assert_rejects("crebench-3-way-hardcode-plain-o0/lyse/seed 0: no row", "720 problems", ext_dir=self.dir)
        self.attempts = replayed_attempts(False)
        self.assert_ok(1098, ext_dir=self.dir)
        self.assert_rejects("crebench-3-way-hardcode-plain-o0/lyse/seed 0: unexpected task", "720 problems")

    def test_rows_outside_the_grid(self):
        row = select(self.attempts, task_id="reconstruct-gcd-x86_64", arm="lyse", seed=0)[0]
        for change, message in [
            ({"task_id": "extra-task"}, "extra-task/lyse/seed 0: unexpected task"),
            ({"arm": "extra-arm"}, "reconstruct-gcd-x86_64/extra-arm/seed 0: unexpected arm"),
            ({"seed": SEEDS}, "reconstruct-gcd-x86_64/lyse/seed 3: unexpected seed"),
            ({}, "reconstruct-gcd-x86_64/lyse/seed 0: 2 rows, want 1"),
        ]:
            with self.subTest(message):
                self.attempts.append(row | change)
                self.assert_rejects(message)
                self.attempts.pop()
        row["seed"] = False
        self.assert_rejects(
            "reconstruct-gcd-x86_64/lyse/seed False: non-integer seed False",
            "reconstruct-gcd-x86_64/lyse/seed 0: no row",
        )
        row["seed"] = 0

    def test_a_whole_extra_task_or_arm(self):
        attempts = self.attempts
        for key, like in [("task_id", "reconstruct-gcd-x86_64"), ("arm", "lyse")]:
            with self.subTest(key):
                self.attempts = attempts + [a | {key: "extra"} for a in select(attempts, **{key: like})]
                self.assert_rejects("unexpected %s" % key.removesuffix("_id"))

    def test_missing_rows(self):
        row = select(self.attempts, task_id="reconstruct-gcd-x86_64", arm="lyse", seed=0)[0]
        self.attempts.remove(row)
        self.assert_rejects("reconstruct-gcd-x86_64/lyse/seed 0: no row", "1 problems")

    def test_unknown_suite(self):
        for key in ("suite_id", "suite_sha256"):
            with self.subTest(key), mock.patch.dict(self.receipt, {key: "other"}):
                self.assert_rejects("unknown %s 'other'" % key)

    def test_w_verify_details_are_pinned(self):
        for task_id, arm in [(ADD_XOR, "lyse"), (PARITY, "zword-cli"), (MIX_STEP, "zword-mcp")]:
            rows = select(self.attempts, task_id=task_id, arm=arm)
            pinned = rows[0]["oracle_detail"]
            drifted = pinned.replace(" coverage=", "9 coverage=")
            for name, changed in [("one seed", rows[1:2]), ("every seed", rows)]:
                with self.subTest(name, task=task_id):
                    for a in changed:
                        a["oracle_detail"] = drifted
                    self.assert_rejects("%s/%s/seed 1: oracle w-verify+reference (%s), want" % (task_id, arm, drifted))
                    for a in changed:
                        a["oracle_detail"] = pinned
        mix_rows = select(self.attempts, task_id=MIX_STEP, oracle="w-verify+reference")
        alt_cov = SAMPLE_MIX_STEP_DETAIL.replace("coverage=3/3", "coverage=1/1")
        for a in select(mix_rows, arm="zword-mcp"):
            a["oracle_detail"] = alt_cov
        self.assert_rejects("transfer-mix-step-v2 (solved): w-verify detail differs across attempts")
        for a in mix_rows:
            a["oracle_detail"] = alt_cov
        self.assert_ok(378)
        for bad_cov in ("coverage=2/3", "coverage=0/0"):
            for a in mix_rows:
                a["oracle_detail"] = SAMPLE_MIX_STEP_DETAIL.replace("coverage=3/3", bad_cov)
            self.assert_rejects("%s/zword-mcp/seed 0: oracle w-verify+reference" % MIX_STEP)
        for a in mix_rows:
            a["oracle_detail"] = SAMPLE_MIX_STEP_DETAIL
        select(mix_rows, arm="zword-mcp", seed=1)[0]["oracle_detail"] = alt_cov
        self.assert_rejects(
            "%s/zword-mcp: the oracle differs between seeds" % MIX_STEP,
            "transfer-mix-step-v2 (solved): w-verify detail differs across attempts",
        )
        for a in mix_rows:
            a["oracle_detail"] = SAMPLE_MIX_STEP_DETAIL
        self.assert_ok(378)

    def test_w_verify_must_score(self):
        for a in select(self.attempts, task_id=ADD_XOR):
            a["oracle"] = "reference"
        self.assert_rejects("%s/lyse/seed 0: oracle reference (" % ADD_XOR)

    def test_w_verify_rows_need_a_pin(self):
        for a in select(self.attempts, task_id="verify-claim-parity-mutant", arm="lyse"):
            a["oracle"] = "w-verify+reference"
        self.assert_rejects("no W_VERIFY_DETAILS entry")

    def test_every_oracle_detail_is_the_same_for_all_seeds(self):
        select(self.attempts, task_id="reconstruct-gcd-x86_64", arm="lyse", seed=2)[0]["oracle_detail"] = "other"
        self.assert_rejects("reconstruct-gcd-x86_64/lyse: the oracle differs between seeds", "1 problems")


if __name__ == "__main__":
    unittest.main()
