#!/usr/bin/env python3
"""Generate ready-to-submit leaderboard packages from `lyse-bench` `receipt.json` + `attempts.jsonl`.

Supports all 3 external leaderboard formats:
  - `agentre-bench`: per-task JSON outputs + optional upstream `scorer.py` aggregate + provenance receipt
  - `decbench`: official eval-kit `results/results.json` + per-binary `.c` files + `results.zip`
    compatible with `Noelo-Lab/decbench` `evalkit/kit_package.py` & `ingest.py`
  - `binaryaudit`: Harbor-compatible per-task `backdoor-detected.txt` / `result.json` + `reward.txt`
    + aggregate summary JSON + provenance receipt

Usage:
    python3 scripts/eval-benchmarks/export-leaderboards.py \
        --run-dir <target/eval/<run_id>> \
        --format agentre-bench|decbench|binaryaudit|all \
        [--arm lyse] [--out-dir <DIR>]
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
from _common import EXTERNAL_DIR, sha256_file, write_json  # noqa: E402


def _load_attempts(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def _extract_answer_from_transcript(run_dir: Path, rec: dict[str, Any]) -> str:
    """Recover final assistant answer from transcript (if public/dev split) or oracle_detail fallback."""
    tpath = rec.get("transcript_path")
    if tpath:
        p = Path(tpath)
        if not p.is_absolute():
            p = run_dir / p
        if p.is_file():
            raw = gzip.decompress(p.read_bytes()).decode("utf-8", errors="replace") if p.suffix == ".gz" else p.read_text(encoding="utf-8", errors="replace")
            # Try to find last result / assistant text in stream-json or codex jsonl
            last_text = ""
            for ln in raw.splitlines():
                ln = ln.strip()
                if not ln.startswith("{"):
                    continue
                try:
                    ev = json.loads(ln)
                except ValueError:
                    continue
                if isinstance(ev.get("result"), str) and ev["result"].strip():
                    last_text = ev["result"]
                elif ev.get("type") == "item.completed" and isinstance(ev.get("item"), dict):
                    txt = ev["item"].get("text")
                    if isinstance(txt, str) and txt.strip():
                        last_text = txt
                elif ev.get("type") == "assistant" and isinstance(ev.get("message"), dict):
                    content = ev["message"].get("content", [])
                    if isinstance(content, list):
                        parts = [c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text"]
                        joined = "\n".join(x for x in parts if x)
                        if joined.strip():
                            last_text = joined
            if last_text:
                return last_text
            return raw
    return rec.get("export_answer") or ""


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


def _extract_c_code(text: str) -> str:
    for m in re.finditer(r"```(?:c|cpp|c\+\+)?\s*\n(.*?)```", text, flags=re.DOTALL | re.IGNORECASE):
        body = m.group(1).strip()
        if body:
            return body + "\n"
    return text.strip() + "\n"


def _select_best_by_task(rows: list[dict[str, Any]], arm: str | None) -> list[dict[str, Any]]:
    filtered = [r for r in rows if (arm is None or r.get("arm") == arm)]
    # Keep deterministic order: (arm, task_id, seed)
    filtered.sort(key=lambda r: (str(r.get("arm", "")), str(r.get("task_id", "")), int(r.get("seed", 0))))
    return filtered


def _filter_rows_for_benchmark(rows: list[dict[str, Any]], prefix: str) -> list[dict[str, Any]]:
    matched = [
        r
        for r in rows
        if str(r.get("task_id", "")).lower().startswith(prefix)
        or str(r.get("family", "")).lower().startswith(prefix)
    ]
    return matched if matched else rows


def _scrub_host_paths(obj: Any) -> Any:
    if isinstance(obj, str):
        return re.sub(r"/Users/[^/\s\"']+", "<HOME>", obj)
    if isinstance(obj, list):
        return [_scrub_host_paths(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _scrub_host_paths(v) for k, v in obj.items()}
    return obj


def export_agentre(
    run_dir: Path, receipt: dict[str, Any], rows: list[dict[str, Any]], out_dir: Path
) -> dict[str, Any]:
    pkg_dir = out_dir / "agentre-bench"
    outputs_dir = pkg_dir / "agent_outputs"
    outputs_dir.mkdir(parents=True, exist_ok=True)

    submissions: list[dict[str, Any]] = []
    for r in rows:
        tid = str(r.get("task_id", "unknown"))
        arm = str(r.get("arm", "unknown"))
        seed = int(r.get("seed", 0))
        ans_text = _extract_answer_from_transcript(run_dir, r)
        cand = _extract_json_block(ans_text) or {
            "task_id": tid,
            "file_type": None,
            "decoded_c2": None,
            "techniques": [],
            "raw_answer": ans_text,
        }
        rel_file = f"agent_outputs/{arm}/{tid}_seed{seed}.json"
        write_json(pkg_dir / rel_file, cand)
        submissions.append(
            {
                "arm": arm,
                "task_id": tid,
                "seed": seed,
                "solved": bool(r.get("solved", False)),
                "score": float(r.get("score", 0.0)),
                "charged_tokens": int(r.get("charged_tokens", 0)),
                "task_ms": int(r.get("task_ms", 0)),
                "file": rel_file,
            }
        )

    pkg_manifest = {
        "schema": "agentre-bench-submission-v1",
        "exported_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "run_id": receipt.get("run_id"),
        "suite_id": receipt.get("suite_id"),
        "split": receipt.get("split"),
        "model": receipt.get("model"),
        "driver": receipt.get("driver"),
        "driver_version": receipt.get("driver_version"),
        "git_commit": receipt.get("git_commit"),
        "git_dirty": receipt.get("git_dirty"),
        "attempts_jsonl_sha256": receipt.get("attempts_jsonl_sha256"),
        "submissions_count": len(submissions),
        "submissions": submissions,
    }
    write_json(pkg_dir / "submission_manifest.json", pkg_manifest)
    write_json(pkg_dir / "receipt.json", receipt)
    return {"format": "agentre-bench", "path": str(pkg_dir), "count": len(submissions)}


def export_decbench(
    run_dir: Path,
    receipt: dict[str, Any],
    rows: list[dict[str, Any]],
    out_dir: Path,
    decompiler_name: str,
) -> dict[str, Any]:
    pkg_dir = out_dir / "decbench"
    res_dir = pkg_dir / "results"
    res_dir.mkdir(parents=True, exist_ok=True)

    # Load evalkit functions.json mapping if sample-set zip is available
    kit_zip = EXTERNAL_DIR / "decbench-evalkit-sample-set.zip"
    functions_meta: dict[str, Any] = {}
    if kit_zip.is_file():
        with zipfile.ZipFile(kit_zip, "r") as zf:
            for name in zf.namelist():
                if name.endswith("functions.json"):
                    functions_meta = json.loads(zf.read(name).decode("utf-8"))
                    break

    results_map: dict[str, dict[str, Any]] = {}
    for r in rows:
        tid = str(r.get("task_id", "unknown"))
        arm = str(r.get("arm", "unknown"))
        seed = int(r.get("seed", 0))
        ans_text = _extract_answer_from_transcript(run_dir, r)
        code = _extract_c_code(ans_text)
        c_filename = f"{arm}_{tid}_seed{seed}.c"
        (res_dir / c_filename).write_text(code, encoding="utf-8")
        # Official DecBench evalkit results.json schema (kit_package.py / ingest.py)
        results_map[c_filename] = {
            "binary": tid,
            "functions": [
                {
                    "address": "0x0",
                    "name": tid,
                    "solved": bool(r.get("solved", False)),
                    "score": float(r.get("score", 0.0)),
                }
            ],
            "metrics": {
                "charged_tokens": int(r.get("charged_tokens", 0)),
                "task_ms": int(r.get("task_ms", 0)),
                "setup_ms": int(r.get("setup_ms", 0)),
            },
        }

    dec_id = re.sub(r"[^a-z0-9-]", "-", decompiler_name.lower()).strip("-") or "lyse"
    results_json = {
        "kit_format_version": 1,
        "decompiler": {
            "name": dec_id,
            "version": str(receipt.get("git_commit", "unknown"))[:12],
            "model": receipt.get("model"),
            "driver": receipt.get("driver"),
        },
        "provenance": {
            "run_id": receipt.get("run_id"),
            "suite_id": receipt.get("suite_id"),
            "attempts_jsonl_sha256": receipt.get("attempts_jsonl_sha256"),
        },
        "results": results_map,
    }
    write_json(res_dir / "results.json", results_json)
    write_json(pkg_dir / "receipt.json", receipt)
    if functions_meta:
        write_json(pkg_dir / "evalkit_functions_summary.json", {"public_binary_count": len(functions_meta.get("public", {}))})

    zip_path = pkg_dir / "results.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(res_dir / "results.json", arcname="results.json")
        for cfile in sorted(res_dir.glob("*.c")):
            zf.write(cfile, arcname=cfile.name)

    return {
        "format": "decbench",
        "path": str(pkg_dir),
        "zip_path": str(zip_path),
        "zip_sha256": sha256_file(zip_path),
        "count": len(results_map),
    }


def export_binaryaudit(
    run_dir: Path, receipt: dict[str, Any], rows: list[dict[str, Any]], out_dir: Path
) -> dict[str, Any]:
    pkg_dir = out_dir / "binaryaudit"
    tasks_dir = pkg_dir / "tasks"
    tasks_dir.mkdir(parents=True, exist_ok=True)

    summary_rows: list[dict[str, Any]] = []
    for r in rows:
        tid = str(r.get("task_id", "unknown"))
        arm = str(r.get("arm", "unknown"))
        seed = int(r.get("seed", 0))
        tdir = tasks_dir / arm / f"{tid}_seed{seed}"
        tdir.mkdir(parents=True, exist_ok=True)

        ans_text = _extract_answer_from_transcript(run_dir, r)
        cand = _extract_json_block(ans_text)
        # Emit Harbor-compatible backdoor-detected.txt + reward.txt + result.json
        if cand and isinstance(cand.get("vulnerable"), bool):
            line1 = "YES" if cand["vulnerable"] else "NO"
            va = cand.get("va") or cand.get("address") or ""
            txt = f"{line1}\n{va}\n" if (cand["vulnerable"] and va) else f"{line1}\n"
        else:
            txt = ans_text.strip() + "\n"
        (tdir / "backdoor-detected.txt").write_text(txt, encoding="utf-8")
        (tdir / "reward.txt").write_text("1\n" if r.get("solved") else "0\n", encoding="utf-8")
        write_json(
            tdir / "result.json",
            {
                "arm": arm,
                "task_id": tid,
                "seed": seed,
                "solved": bool(r.get("solved", False)),
                "score": float(r.get("score", 0.0)),
                "false_positive": bool(r.get("false_positive", False)),
                "is_negative_decoy": bool(r.get("is_negative_decoy", False)),
                "oracle_detail": r.get("oracle_detail", ""),
                "charged_tokens": int(r.get("charged_tokens", 0)),
                "task_ms": int(r.get("task_ms", 0)),
                "parsed_candidate": cand,
            },
        )
        summary_rows.append(
            {
                "arm": arm,
                "task_id": tid,
                "seed": seed,
                "reward": 1 if r.get("solved") else 0,
                "false_positive": bool(r.get("false_positive", False)),
                "charged_tokens": int(r.get("charged_tokens", 0)),
                "task_ms": int(r.get("task_ms", 0)),
            }
        )

    total = len(summary_rows)
    solved = sum(x["reward"] for x in summary_rows)
    fps = sum(1 for x in summary_rows if x["false_positive"])
    write_json(
        pkg_dir / "summary.json",
        {
            "schema": "binaryaudit-harbor-export-v1",
            "exported_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "run_id": receipt.get("run_id"),
            "suite_id": receipt.get("suite_id"),
            "model": receipt.get("model"),
            "driver": receipt.get("driver"),
            "total": total,
            "solved": solved,
            "false_positives": fps,
            "solve_rate": round(solved / max(1, total), 4),
            "results": summary_rows,
        },
    )
    write_json(pkg_dir / "receipt.json", receipt)
    return {"format": "binaryaudit", "path": str(pkg_dir), "count": total}


def main() -> int:
    ap = argparse.ArgumentParser(description="Package lyse-bench receipt.json + attempts.jsonl for external leaderboards")
    ap.add_argument("--run-dir", type=Path, required=True, help="Directory containing receipt.json and attempts.jsonl")
    ap.add_argument(
        "--format",
        choices=("agentre-bench", "decbench", "binaryaudit", "all"),
        default="all",
        help="Target leaderboard format",
    )
    ap.add_argument("--arm", help="Filter to a single arm (e.g. lyse)")
    ap.add_argument("--decompiler-name", default="lyse", help="Decompiler ID for DecBench results.json")
    ap.add_argument("--out-dir", type=Path, help="Output directory (default: <run-dir>/leaderboard-exports)")
    args = ap.parse_args()

    run_dir = args.run_dir.resolve()
    receipt_path = run_dir / "receipt.json"
    attempts_path = run_dir / "attempts.jsonl"
    if not receipt_path.is_file() or not attempts_path.is_file():
        print(f"error: expected receipt.json and attempts.jsonl in {run_dir}", file=sys.stderr)
        return 1

    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    # Verify attempts.jsonl SHA-256 matches receipt if present
    actual_sha = sha256_file(attempts_path)
    expected_sha = receipt.get("attempts_jsonl_sha256")
    if expected_sha and actual_sha.lower() != expected_sha.lower():
        print(
            f"error: attempts.jsonl SHA-256 mismatch (receipt={expected_sha}, actual={actual_sha})",
            file=sys.stderr,
        )
        return 1

    rows = _select_best_by_task(_load_attempts(attempts_path), args.arm)
    out_dir = (args.out_dir or (run_dir / "leaderboard-exports")).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    receipt = _scrub_host_paths(receipt)
    fmts = ("agentre-bench", "decbench", "binaryaudit") if args.format == "all" else (args.format,)
    report: list[dict[str, Any]] = []
    for fmt in fmts:
        if fmt == "agentre-bench":
            report.append(export_agentre(run_dir, receipt, _filter_rows_for_benchmark(rows, "agentre"), out_dir))
        elif fmt == "decbench":
            report.append(
                export_decbench(
                    run_dir, receipt, _filter_rows_for_benchmark(rows, "decbench"), out_dir, args.decompiler_name
                )
            )
        elif fmt == "binaryaudit":
            report.append(export_binaryaudit(run_dir, receipt, _filter_rows_for_benchmark(rows, "binaryaudit"), out_dir))

    print(json.dumps({"ok": True, "run_dir": str(run_dir), "exports": report}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
