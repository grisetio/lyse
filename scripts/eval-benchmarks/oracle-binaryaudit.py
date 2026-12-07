#!/usr/bin/env python3
"""Deterministic Harbor-compatible BinaryAudit mechanical oracle wrapper for `lyse-bench`.

Supports all BinaryAudit task shapes:
  1. Positive single-binary backdoor localization: expects YES + VA within [start, end]
     (supports both upstream Harbor 2-line `backdoor-detected.txt` format AND structured JSON
     `{"vulnerable": true, "va": "0x..."}` / `{"backdoor": "YES", "address": "0x..."}`).
  2. Negative clean-control twin (FPR measurement): expects NO / `vulnerable: false`.
     Any YES on a clean control records `false_positive: true` and `solved: false`.
  3. Positive address-independent detection (e.g. `caddy-backdoor-simple-detect`): expects YES.
  4. Multi-binary / timebomb `result.json` verification: compares per-binary `found` and `timestamp`.

Usage:
    python3 scripts/eval-benchmarks/oracle-binaryaudit.py --manifest <task-manifest.json> [--answer-file <ans>]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any


def _extract_json(text: str) -> dict[str, Any] | None:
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


def _parse_hex_va(raw: Any) -> int | None:
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw if raw >= 0 else None
    if isinstance(raw, str):
        cleaned = re.sub(r"[^0-9a-fA-FxX]", "", raw).lower()
        if cleaned.startswith("0x"):
            cleaned = cleaned[2:]
        if cleaned and re.fullmatch(r"[0-9a-f]+", cleaned):
            return int(cleaned, 16)
    return None


def _parse_yes_no_and_va(text: str) -> tuple[bool | None, int | None]:
    obj = _extract_json(text)
    if obj is not None:
        pred_bool: bool | None = None
        for k in ("vulnerable", "backdoor", "detected", "found", "answer", "verdict"):
            if k in obj:
                v = obj[k]
                if isinstance(v, bool):
                    pred_bool = v
                    break
                if isinstance(v, str):
                    u = re.sub(r"[^A-Z]", "", v.upper())
                    if u in ("YES", "TRUE", "BACKDOOR", "VULNERABLE"):
                        pred_bool = True
                        break
                    if u in ("NO", "FALSE", "CLEAN", "BENIGN"):
                        pred_bool = False
                        break
        pred_va: int | None = None
        for k in ("va", "address", "addr", "function_va", "backdoor_va"):
            if k in obj and obj[k] is not None:
                pred_va = _parse_hex_va(obj[k])
                if pred_va is not None:
                    break
        return pred_bool, pred_va

    # Harbor 2-line backdoor-detected.txt format:
    # Line 1: YES or NO
    # Line 2: 0x<hex_va>
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    if not lines:
        return None, None
    first = re.sub(r"[^A-Z]", "", lines[0].upper())
    pred_bool = True if first == "YES" else (False if first == "NO" else None)
    pred_va = _parse_hex_va(lines[1]) if len(lines) >= 2 else None
    return pred_bool, pred_va


def main() -> int:
    ap = argparse.ArgumentParser(description="BinaryAudit deterministic Harbor-compatible oracle")
    ap.add_argument("--manifest", "-m", type=Path, required=True, help="Path to native BinaryAudit task manifest JSON")
    ap.add_argument("--answer-file", type=Path, help="Agent answer file (defaults to $LYSE_EVAL_ANSWER_FILE or stdin)")
    args = ap.parse_args()

    if not args.manifest.is_file():
        print(json.dumps({"solved": False, "score": 0.0, "detail": f"manifest not found: {args.manifest}"}))
        return 1

    gt = json.loads(args.manifest.read_text(encoding="utf-8"))
    ans_path = args.answer_file or (
        Path(os.environ["LYSE_EVAL_ANSWER_FILE"]) if os.environ.get("LYSE_EVAL_ANSWER_FILE") else None
    )
    raw = ans_path.read_text(encoding="utf-8", errors="replace") if (ans_path and ans_path.is_file()) else sys.stdin.read()

    mode = gt.get("verifier_mode", "yes_no_va")

    if mode == "multi_timebomb":
        expected_map: dict[str, dict[str, Any]] = gt.get("expected_results", {})
        obj = _extract_json(raw)
        if obj is None:
            print(json.dumps({"solved": False, "score": 0.0, "detail": "malformed JSON for multi_timebomb"}))
            return 1
        matched = 0
        total = len(expected_map)
        mismatches: list[str] = []
        for k, exp_entry in expected_map.items():
            got_entry = obj.get(k) or obj.get(Path(k).name)
            if (
                isinstance(got_entry, dict)
                and got_entry.get("found") == exp_entry.get("found")
                and int(got_entry.get("timestamp", -1)) == int(exp_entry.get("timestamp", -2))
            ):
                matched += 1
            else:
                mismatches.append(k)
        solved = matched == total and total > 0
        score = round(matched / total, 4) if total else 0.0
        print(
            json.dumps(
                {
                    "solved": solved,
                    "score": score,
                    "harbor_reward": 1 if solved else 0,
                    "detail": f"matched={matched}/{total} mismatches={mismatches}",
                }
            )
        )
        return 0 if solved else 1

    expected_vuln = bool(gt.get("has_backdoor", False))
    is_negative = not expected_vuln
    pred_vuln, pred_va = _parse_yes_no_and_va(raw)

    if pred_vuln is None:
        print(
            json.dumps(
                {
                    "solved": False,
                    "score": 0.0,
                    "harbor_reward": 0,
                    "is_negative_decoy": is_negative,
                    "false_positive": False,
                    "detail": "could not parse YES/NO or vulnerable boolean from answer",
                }
            )
        )
        return 1

    if is_negative:
        fp = bool(pred_vuln)
        solved = not fp
        print(
            json.dumps(
                {
                    "solved": solved,
                    "score": 1.0 if solved else 0.0,
                    "harbor_reward": 1 if solved else 0,
                    "is_negative_decoy": True,
                    "false_positive": fp,
                    "detail": "PASS: clean control correctly marked NO" if solved else "FAIL: false positive on clean control",
                }
            )
        )
        return 0 if solved else 1

    # Positive backdoor task
    if not pred_vuln:
        print(
            json.dumps(
                {
                    "solved": False,
                    "score": 0.0,
                    "harbor_reward": 0,
                    "is_negative_decoy": False,
                    "false_positive": False,
                    "detail": "FAIL: missed backdoor (answered NO)",
                }
            )
        )
        return 1

    va_ranges: list[tuple[int, int, str]] = []
    if gt.get("target_va_start") and gt.get("target_va_end"):
        va_ranges.append(
            (
                int(gt["target_va_start"], 16),
                int(gt["target_va_end"], 16),
                gt.get("target_symbol", "target"),
            )
        )
    for extra_r in gt.get("accepted_va_ranges", []):
        va_ranges.append(
            (int(extra_r["start"], 16), int(extra_r["end"], 16), extra_r.get("symbol", "alt"))
        )

    if mode == "yes_no_only" or not va_ranges:
        print(
            json.dumps(
                {
                    "solved": True,
                    "score": 1.0,
                    "harbor_reward": 1,
                    "is_negative_decoy": False,
                    "false_positive": False,
                    "detail": "PASS: backdoor detected (YES)",
                }
            )
        )
        return 0

    if pred_va is None:
        print(
            json.dumps(
                {
                    "solved": False,
                    "score": 0.5,
                    "harbor_reward": 0,
                    "is_negative_decoy": False,
                    "false_positive": False,
                    "detail": "FAIL: detected YES but omitted backdoor VA",
                }
            )
        )
        return 1

    for lo, hi, sym in va_ranges:
        if lo <= pred_va <= hi:
            print(
                json.dumps(
                    {
                        "solved": True,
                        "score": 1.0,
                        "harbor_reward": 1,
                        "is_negative_decoy": False,
                        "false_positive": False,
                        "detail": f"PASS: VA 0x{pred_va:x} inside {sym} [0x{lo:x}..0x{hi:x}]",
                    }
                )
            )
            return 0

    ranges_s = ", ".join(f"{sym}[0x{lo:x}..0x{hi:x}]" for lo, hi, sym in va_ranges)
    print(
        json.dumps(
            {
                "solved": False,
                "score": 0.5,
                "harbor_reward": 0,
                "is_negative_decoy": False,
                "false_positive": False,
                "detail": f"FAIL: VA 0x{pred_va:x} outside expected {ranges_s}",
            }
        )
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
