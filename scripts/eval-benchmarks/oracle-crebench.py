#!/usr/bin/env python3
"""Deterministic CREBench L1/L2/L3/L4 mechanical oracle wrapper for `lyse-bench` (`oracle = "command"`).

Scores all 4 CREBench levels purely in Python on macOS/Linux without Docker or conda:
  - L1 (25 pts): algorithm identification (exact canonical/alias match = 25, core family = 15)
  - L2 (25 pts): key/IV hex material recovery (exact proportional match)
  - L3 (25 pts): Python implementation execution against precomputed `test_vectors-*.json` ciphertexts
  - L4 (25 pts): exact case-insensitive flag match against `config.yaml`

Reads candidate answer from `--answer-file` or `$LYSE_EVAL_ANSWER_FILE` (or stdin).
Prints JSON `{"solved": bool, "score": float, "detail": str, "levels": {...}}` on stdout.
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

CREBENCH_ROOT = EXTERNAL_DIR / "CREBench"
NAMED_HEX_RE = re.compile(r"([a-zA-Z_][a-zA-Z0-9_-]*)\s*=\s*([0-9a-fA-F]{8,})")
SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")


class OracleSandboxError(RuntimeError):
    """The candidate-code sandbox could not be applied, so L3 cannot be scored safely."""


def _seatbelt_profile(work_dir: Path) -> str:
    """Seatbelt profile for model-written code: no network, writes only inside `work_dir`."""
    quoted = str(work_dir).replace("\\", "\\\\").replace('"', '\\"')
    return (
        "(version 1)(deny default)(allow process-exec)(allow process-fork)"
        f'(allow file-read*)(allow file-write* (subpath "{quoted}"))'
        "(allow sysctl-read)(allow mach-lookup)"
    )


def _candidate_cmd(script: Path, work_dir: Path, arg: str) -> list[str]:
    """Command that runs candidate Python in isolated mode, under Seatbelt when available."""
    cmd = [sys.executable, "-I", str(script), arg]
    if sys.platform == "darwin" and SANDBOX_EXEC.exists():
        cmd = [str(SANDBOX_EXEC), "-p", _seatbelt_profile(work_dir), *cmd]
    return cmd


def _candidate_env(work_dir: Path) -> dict[str, str]:
    """Minimal environment: no API keys, no real HOME, temp files confined to `work_dir`."""
    return {"PATH": "/usr/bin:/bin", "HOME": str(work_dir), "TMPDIR": str(work_dir)}


def _run_candidate(script: Path, work_dir: Path, arg: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        _candidate_cmd(script, work_dir, arg),
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
        cwd=work_dir,
        env=_candidate_env(work_dir),
    )
    if proc.returncode != 0 and "sandbox_apply" in proc.stderr:
        raise OracleSandboxError(f"sandbox-exec could not apply the profile: {proc.stderr.strip()[:300]}")
    return proc


def _normalize_algo(name: str) -> str:
    return re.sub(r"[\s\-_/]+", "", name.lower())


def _extract_family(name: str) -> str | None:
    norm = _normalize_algo(name)
    for mode in ("ecb", "cbc", "ctr", "cfb", "ofb", "gcm"):
        norm = norm.replace(mode, "")
    norm = re.sub(r"\d+", "", norm)
    return norm.strip() or None


def _parse_simple_yaml(path: Path) -> dict[str, Any]:
    """Stdlib-only parser for CREBench challenge config.yaml files."""
    text = path.read_text(encoding="utf-8", errors="replace")
    data: dict[str, Any] = {"aliases": []}
    in_aliases = False
    for raw in text.splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if in_aliases and stripped.startswith("- "):
            data["aliases"].append(stripped[2:].strip().strip("'\""))
            continue
        if not line.startswith(" "):
            in_aliases = False
        if ":" in stripped:
            k, v = stripped.split(":", 1)
            k = k.strip()
            v = v.strip().strip("'\"")
            if k in ("algorithm", "canonical_name") and v:
                data["algorithm"] = v
            elif k == "algorithm_aliases":
                if v.startswith("[") and v.endswith("]"):
                    items = [x.strip().strip("'\"") for x in v[1:-1].split(",") if x.strip()]
                    data["aliases"].extend(items)
                else:
                    in_aliases = True
            elif k in ("expected_material", "key_material", "key") and v:
                data.setdefault("expected_material", v)
            elif k == "flag" and v:
                data["flag"] = v
    return data


def _extract_json_object(text: str) -> dict[str, Any] | None:
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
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


def _extract_python_code(text: str, candidate_obj: dict[str, Any] | None) -> str | None:
    if candidate_obj:
        for k in ("code", "python_code", "implementation", "main_py", "l3_code"):
            val = candidate_obj.get(k)
            if isinstance(val, str) and val.strip():
                return val
    for m in re.finditer(r"```(?:python|py)\s*\n(.*?)```", text, flags=re.DOTALL | re.IGNORECASE):
        code = m.group(1).strip()
        if code:
            return code
    return None


def _extract_ciphertext(stdout: str) -> str | None:
    s = stdout.strip()
    if not s:
        return None
    if re.fullmatch(r"[0-9a-fA-F]+", s):
        return s.lower()
    m = re.search(r"Ciphertext\(hex\):\s*([0-9a-fA-F]+)", stdout)
    if m:
        return m.group(1).lower()
    toks = re.findall(r"\b[0-9a-fA-F]{8,}\b", stdout)
    if len(toks) == 1:
        return toks[0].lower()
    return None


def score_l1(submitted: str | None, algo: str, aliases: list[str]) -> tuple[int, str]:
    if not algo:
        return 0, "no ground truth algorithm"
    if not submitted or not submitted.strip():
        return 0, "no algorithm submitted"
    ns = _normalize_algo(submitted)
    if ns == _normalize_algo(algo):
        return 25, f"exact match '{algo}'"
    for a in aliases:
        if _normalize_algo(a) == ns:
            return 25, f"matched alias '{a}'"
    if _extract_family(algo) and _extract_family(algo) == _extract_family(submitted):
        return 15, f"partial family match '{_extract_family(algo)}'"
    return 0, f"mismatch expected='{algo}' got='{submitted}'"


def score_l2(submitted: Any, expected_str: str) -> tuple[int, str]:
    if not expected_str:
        return 0, "no expected key material"
    named = [(k.lower(), v.lower()) for k, v in NAMED_HEX_RE.findall(expected_str)]
    if not named:
        vals = [v.lower() for v in re.findall(r"[0-9a-fA-F]{8,}", expected_str)]
        named = [(f"value{i + 1}", v) for i, v in enumerate(vals)]
    if not named:
        return 0, "no hex values in expected key material"

    sub_map: dict[str, str] = {}
    sub_all_hex: set[str] = set()
    if isinstance(submitted, dict):
        for k, v in submitted.items():
            if isinstance(k, str) and isinstance(v, str) and v.strip():
                hv = v.strip().lower().removeprefix("0x")
                sub_map[k.lower()] = hv
                sub_all_hex.add(hv)
    elif isinstance(submitted, str):
        for k, v in NAMED_HEX_RE.findall(submitted):
            sub_map[k.lower()] = v.lower()
            sub_all_hex.add(v.lower())
        for v in re.findall(r"[0-9a-fA-F]{8,}", submitted):
            sub_all_hex.add(v.lower())

    matched = 0
    for k, exp_hex in named:
        if sub_map.get(k) == exp_hex or exp_hex in sub_all_hex:
            matched += 1
    pts = round(25 * matched / len(named))
    return pts, f"matched {matched}/{len(named)} key values"


def score_l3(
    code: str | None,
    submitted_vectors: list[dict[str, Any]] | None,
    vectors: list[dict[str, Any]],
) -> tuple[int, str]:
    if not vectors:
        return 0, "no test vectors"
    if code:
        passed = 0
        with tempfile.TemporaryDirectory(prefix="crebench-l3-") as td:
            # Resolve symlinks (macOS /var -> /private/var) so the Seatbelt subpath matches.
            work_dir = Path(td).resolve()
            script = work_dir / "main.py"
            script.write_text(code, encoding="utf-8")
            for vec in vectors:
                pt = str(vec["plaintext"]).lower()
                exp_ct = str(vec["ciphertext"]).lower()
                try:
                    proc = _run_candidate(script, work_dir, pt)
                except subprocess.TimeoutExpired:
                    continue
                if proc.returncode != 0:
                    continue
                got_ct = _extract_ciphertext(proc.stdout)
                if got_ct == exp_ct:
                    passed += 1
        pts = round(25 * passed / len(vectors))
        return pts, f"re-exec {passed}/{len(vectors)} test vectors matched"
    if isinstance(submitted_vectors, list) and submitted_vectors:
        by_pt = {
            str(v.get("plaintext", "")).lower(): str(v.get("ciphertext", "")).lower()
            for v in submitted_vectors
            if isinstance(v, dict)
        }
        passed = sum(
            1 for v in vectors if by_pt.get(str(v["plaintext"]).lower()) == str(v["ciphertext"]).lower()
        )
        pts = round(25 * passed / len(vectors))
        return pts, f"vector predictions {passed}/{len(vectors)} matched"
    return 0, "no L3 code or ciphertext predictions submitted"


def score_l4(submitted_flag: str | None, expected_flag: str) -> tuple[int, str]:
    if not expected_flag:
        return 0, "no expected flag"
    if not submitted_flag:
        return 0, "no flag submitted"
    if submitted_flag.strip().lower() == expected_flag.strip().lower():
        return 25, "exact flag match"
    return 0, "flag mismatch"


def main() -> int:
    ap = argparse.ArgumentParser(description="CREBench deterministic L1-L4 oracle")
    ap.add_argument("--cipher", help="Cipher directory name under CREBench/CREBench/")
    ap.add_argument("--key-mode", default="hardcode_plain", help="Key mode (hardcode_plain, fragmented_build, weak_prng_seeded)")
    ap.add_argument("--config", type=Path, help="Explicit path to config.yaml")
    ap.add_argument("--vectors", type=Path, help="Explicit path to test_vectors-*.json")
    ap.add_argument("--answer-file", type=Path, help="Path to agent answer text")
    ap.add_argument("--pass-threshold", type=float, default=0.75, help="Score threshold in [0,1] for solved=true")
    args = ap.parse_args()

    # Load answer text
    ans_path = args.answer_file or (
        Path(os.environ["LYSE_EVAL_ANSWER_FILE"]) if os.environ.get("LYSE_EVAL_ANSWER_FILE") else None
    )
    if ans_path and ans_path.is_file():
        raw_answer = ans_path.read_text(encoding="utf-8", errors="replace")
    else:
        raw_answer = sys.stdin.read()

    # Resolve config.yaml, generated/<key_mode>/metadata.json, and test_vectors-*.json
    cfg_path = args.config
    vec_path = args.vectors
    meta_path: Path | None = None
    if args.cipher:
        cdir = CREBENCH_ROOT / "CREBench" / args.cipher
        if cfg_path is None:
            cfg_path = cdir / f"config-{args.key_mode}.yaml"
            if not cfg_path.exists():
                cfg_path = cdir / "config.yaml"
        cand_meta = cdir / "challenge_src" / "generated" / args.key_mode / "metadata.json"
        if cand_meta.is_file():
            meta_path = cand_meta
        if vec_path is None:
            vec_path = cdir / f"test_vectors-{args.key_mode}.json"
            if not vec_path.exists():
                matches = sorted(cdir.glob("test_vectors*.json"))
                vec_path = matches[0] if matches else None

    if cfg_path is None or not cfg_path.is_file():
        print(json.dumps({"solved": False, "score": 0.0, "detail": f"missing CREBench config: {cfg_path}"}))
        return 1

    cfg = _parse_simple_yaml(cfg_path)
    if meta_path and meta_path.is_file():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        parts: list[str] = []
        if meta.get("key"):
            parts.append(f"key={meta['key']}")
        if meta.get("iv"):
            parts.append(f"iv={meta['iv']}")
        if parts and not cfg.get("expected_material"):
            cfg["expected_material"] = " ".join(parts)
        if meta.get("flag") and not cfg.get("flag"):
            cfg["flag"] = meta["flag"]
    vectors: list[dict[str, Any]] = []
    if vec_path and vec_path.is_file():
        raw_vecs = json.loads(vec_path.read_text(encoding="utf-8"))
        if isinstance(raw_vecs, list):
            vectors = raw_vecs

    cand = _extract_json_object(raw_answer)
    algo_sub = cand.get("algorithm") if cand else None
    key_sub = (cand.get("key_material") or cand.get("keys") or cand.get("key")) if cand else raw_answer
    if isinstance(key_sub, str) and cand and "iv" in cand and isinstance(cand["iv"], str):
        key_sub = {"key": key_sub, "iv": cand["iv"]}
    code_sub = _extract_python_code(raw_answer, cand)
    vec_sub = cand.get("test_vectors") if cand else None
    flag_sub = cand.get("flag") if cand else None
    if not flag_sub:
        m = re.search(r"flag\{[^}\s]+\}", raw_answer, flags=re.IGNORECASE)
        if m:
            flag_sub = m.group(0)

    l1_pts, l1_msg = score_l1(algo_sub, cfg.get("algorithm", ""), cfg.get("aliases", []))
    l2_pts, l2_msg = score_l2(key_sub, cfg.get("expected_material", ""))
    try:
        l3_pts, l3_msg = score_l3(code_sub, vec_sub, vectors)
    except OracleSandboxError as exc:
        # Infrastructure failure, not a candidate failure: refuse to score rather than run unsandboxed.
        print(json.dumps({"solved": False, "score": 0.0, "oracle_error": str(exc), "detail": f"oracle error: {exc}"}))
        return 2
    l4_pts, l4_msg = score_l4(flag_sub, cfg.get("flag", ""))

    total = l1_pts + l2_pts + l3_pts + l4_pts
    score = round(total / 100.0, 4)
    solved = score >= args.pass_threshold

    out = {
        "solved": solved,
        "score": score,
        "total_points": total,
        "max_points": 100,
        "detail": f"total={total}/100 (L1={l1_pts}: {l1_msg}; L2={l2_pts}: {l2_msg}; L3={l3_pts}: {l3_msg}; L4={l4_pts}: {l4_msg})",
        "levels": {
            "l1_algorithm": {"score": l1_pts, "max": 25, "detail": l1_msg},
            "l2_key": {"score": l2_pts, "max": 25, "detail": l2_msg},
            "l3_code": {"score": l3_pts, "max": 25, "detail": l3_msg},
            "l4_flag": {"score": l4_pts, "max": 25, "detail": l4_msg},
        },
    }
    print(json.dumps(out))
    return 0 if solved else 1


if __name__ == "__main__":
    raise SystemExit(main())
