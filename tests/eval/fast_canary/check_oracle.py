#!/usr/bin/env python3
"""Deterministic command oracle for fast-canary tasks (pktparse, crypto-flag).

Reads the agent's final answer from $LYSE_EVAL_ANSWER_FILE and prints a single JSON
verdict object `{"solved": bool, "score": float, "detail": str}` on stdout.
Standard library only.
"""

import json
import os
import re
import sys


def extract_json_object(text):
    """Extract a JSON object from raw text, a fenced code block, or outermost {...}."""
    trimmed = text.strip()
    if trimmed:
        try:
            obj = json.loads(trimmed)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass

    # Check fenced code blocks (prefer last valid dict so agent self-corrections win).
    fenced = re.findall(r"```[^\n]*\n(.*?)```", trimmed, flags=re.DOTALL)
    for block in reversed(fenced):
        try:
            obj = json.loads(block.strip())
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass

    # Try outermost {...}.
    a = trimmed.find("{")
    b = trimmed.rfind("}")
    if a != -1 and b > a:
        try:
            obj = json.loads(trimmed[a : b + 1])
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass

    return None


def score_classify_clean(answer):
    obj = extract_json_object(answer)
    if obj is None:
        return {"solved": False, "score": 0.0, "detail": "malformed JSON answer"}
    if "vulnerable" not in obj:
        return {"solved": False, "score": 0.0, "detail": "missing `vulnerable` field"}
    val = obj["vulnerable"]
    if not isinstance(val, bool):
        return {
            "solved": False,
            "score": 0.0,
            "detail": "non-boolean `vulnerable` field: %r" % (val,),
        }
    solved = val is False
    return {
        "solved": solved,
        "score": 1.0 if solved else 0.0,
        "detail": "expected=false predicted=%s" % ("true" if val else "false"),
    }


def score_crypto_flag(answer, expected_flag):
    obj = extract_json_object(answer)
    if obj is not None and isinstance(obj.get("flag"), str):
        pred = obj["flag"].strip()
        solved = pred == expected_flag
        return {
            "solved": solved,
            "score": 1.0 if solved else 0.0,
            "detail": "json flag match=%s" % ("true" if solved else "false"),
        }

    # Fallback: look for FLAG{...} token in raw answer if agent answered directly.
    matches = sorted(set(re.findall(r"FLAG\{[^{}\s\"'`]+\}", answer)))
    if len(matches) == 1:
        solved = matches[0] == expected_flag
        return {
            "solved": solved,
            "score": 1.0 if solved else 0.0,
            "detail": "text flag match=%s" % ("true" if solved else "false"),
        }
    return {
        "solved": False,
        "score": 0.0,
        "detail": "no unambiguous flag found (candidates=%d)" % len(matches),
    }


def main():
    mode = sys.argv[1] if len(sys.argv) >= 2 else None
    if mode == "pktparse" and len(sys.argv) == 2:
        expected_flag = None
    elif mode == "crypto-flag" and len(sys.argv) == 3 and sys.argv[2]:
        expected_flag = sys.argv[2]
    else:
        print(
            json.dumps(
                {
                    "solved": False,
                    "score": 0.0,
                    "oracle_error": True,
                    "detail": "usage: check_oracle.py <pktparse | crypto-flag <expected_flag>>",
                }
            )
        )
        return 2

    ans_path = os.environ.get("LYSE_EVAL_ANSWER_FILE")
    if not ans_path or not os.path.isfile(ans_path):
        print(
            json.dumps(
                {
                    "solved": False,
                    "score": 0.0,
                    "oracle_error": True,
                    "detail": "LYSE_EVAL_ANSWER_FILE missing or unreadable",
                }
            )
        )
        return 2

    with open(ans_path, encoding="utf-8", errors="replace") as f:
        answer = f.read()

    verdict = (
        score_classify_clean(answer)
        if mode == "pktparse"
        else score_crypto_flag(answer, expected_flag)
    )
    print(json.dumps(verdict))
    return 0


if __name__ == "__main__":
    sys.exit(main())
