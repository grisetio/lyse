#!/usr/bin/env python3
"""Deterministic AgentRE-Bench scorer wrapper for `lyse-bench` (`oracle = "command"`).

Delegates scoring directly to upstream `AgentRE-Bench/scorer.py` (rubric v3.4) so scores are
100% leaderboard-faithful without Docker.

Usage:
    python3 scripts/eval-benchmarks/oracle-agentre.py --ground-truth <gt.json> [--answer-file <ans>]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
from _common import EXTERNAL_DIR  # noqa: E402

AGENTRE_ROOT = EXTERNAL_DIR / "AgentRE-Bench"
SCORER_PY = AGENTRE_ROOT / "scorer.py"


def _extract_json_block(text: str) -> dict[str, Any] | None:
    s = text.strip()
    if s.startswith("{"):
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                return obj
        except ValueError:
            pass
    for m in re.finditer(r"```(?:json)?\s*\n(.*?)```", text, flags=re.DOTALL | re.IGNORECASE):
        try:
            obj = json.loads(m.group(1).strip())
            if isinstance(obj, dict):
                return obj
        except ValueError:
            continue
    a, b = text.find("{"), text.rfind("}")
    if 0 <= a < b:
        try:
            obj = json.loads(text[a : b + 1])
            if isinstance(obj, dict):
                return obj
        except ValueError:
            pass
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="AgentRE-Bench deterministic scorer wrapper")
    ap.add_argument("--ground-truth", "-g", type=Path, required=True, help="Ground-truth JSON path (abs or relative to AgentRE-Bench)")
    ap.add_argument("--answer-file", type=Path, help="Agent answer file (defaults to $LYSE_EVAL_ANSWER_FILE or stdin)")
    ap.add_argument("--pass-threshold", type=float, default=0.70, help="Score threshold in [0,1] for solved=true")
    args = ap.parse_args()

    gt_path = args.ground_truth
    if not gt_path.is_absolute() and not gt_path.exists():
        gt_path = AGENTRE_ROOT / gt_path
    if not gt_path.is_file():
        print(json.dumps({"solved": False, "score": 0.0, "detail": f"ground truth not found: {gt_path}"}))
        return 1
    if not SCORER_PY.is_file():
        print(json.dumps({"solved": False, "score": 0.0, "detail": f"AgentRE-Bench scorer.py missing: {SCORER_PY}"}))
        return 1

    ans_path = args.answer_file or (
        Path(os.environ["LYSE_EVAL_ANSWER_FILE"]) if os.environ.get("LYSE_EVAL_ANSWER_FILE") else None
    )
    raw = ans_path.read_text(encoding="utf-8", errors="replace") if (ans_path and ans_path.is_file()) else sys.stdin.read()

    cand_obj = _extract_json_block(raw)
    if cand_obj is None:
        print(json.dumps({"solved": False, "score": 0.0, "detail": "malformed JSON candidate for AgentRE-Bench"}))
        return 1

    with tempfile.TemporaryDirectory(prefix="agentre-oracle-") as td:
        cand_file = Path(td) / "agent_output.json"
        report_file = Path(td) / "report.json"
        cand_file.write_text(json.dumps(cand_obj, indent=2), encoding="utf-8")

        proc = subprocess.run(
            [
                sys.executable,
                str(SCORER_PY),
                "--ground-truth",
                str(gt_path),
                "--agent-output",
                str(cand_file),
                "--report",
                str(report_file),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if not report_file.is_file():
            detail = (proc.stderr or proc.stdout).strip()[:400]
            print(json.dumps({"solved": False, "score": 0.0, "detail": f"scorer.py failed (rc={proc.returncode}): {detail}"}))
            return 1

        report = json.loads(report_file.read_text(encoding="utf-8"))
        # Upstream scorer.py writes either top-level `total_score` / `score` or `results[0]`
        score_val = None
        for k in ("total_score", "score", "weighted_score", "final_score"):
            if isinstance(report.get(k), (int, float)):
                score_val = float(report[k])
                break
        if score_val is None and isinstance(report.get("results"), list) and report["results"]:
            first = report["results"][0]
            for k in ("total_score", "score", "weighted_score", "final_score"):
                if isinstance(first.get(k), (int, float)):
                    score_val = float(first[k])
                    break
        if score_val is None:
            score_val = 0.0
        score_clamped = max(0.0, min(1.0, score_val))
        solved = score_clamped >= args.pass_threshold
        tier = report.get("tier")
        if not tier and isinstance(report.get("results"), list) and report["results"]:
            tier = report["results"][0].get("tier")
        out = {
            "solved": solved,
            "score": round(score_clamped, 4),
            "detail": f"agentre_score={score_clamped:.4f} threshold={args.pass_threshold:.2f} tier={tier or 'unknown'}",
            "upstream_report": report,
        }
        print(json.dumps(out))
        return 0 if solved else 1


if __name__ == "__main__":
    raise SystemExit(main())
