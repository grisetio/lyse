#!/usr/bin/env python3
"""Tier 1 transcript profiler for `lyse-bench eval` output directories.

Usage: python3 -I scripts/eval-fast-report.py <eval_out_dir> [--compare <baseline_out_dir>]

Reads <dir>/attempts.jsonl and, for non-private attempts, the recorded transcripts
(transcripts/<task>/<arm>/<seed>.jsonl.gz) and prints one row per attempt: outcome,
wall time, turns, uncached and cache-read input tokens, seconds per turn, lyse verb
counts, compile and CLI error counts, and the first tool calls.

Privacy: attempts with split == "private" are labelled by task_kind and an ordinal
only. Their task_id, oracle_detail and transcript paths are never printed, and their
transcripts are never read.

With --compare, adds per-task and per-arm deltas against the baseline run: solves,
median wall seconds, median turns, median uncached input tokens.
"""

from __future__ import annotations

import gzip
import json
import re
import shlex
import statistics
import sys
from collections import defaultdict
from pathlib import Path

VERBS = ("dossier", "view", "query", "mem", "calc", "claim")
LYSE_VERBS = {"open", "status", "view", "q", "query", "diff", "mem", "claim", "check", "run", "dossier", "calc"}
TRAJ_LEN = 6
ERR_RE = re.compile(r"^(?:Exit code \d+\n)?(E_[A-Z_]+)\b", re.M)
# Closed driver error labels from known drivers, safe to show for private driver_crash rows.
DRIVER_CODE_RE = re.compile(r"\[((?:claude-code|codex):[a-z][a-z0-9_]*)\]")


def die(msg: str) -> None:
    print(f"eval-fast-report: {msg}", file=sys.stderr)
    sys.exit(2)


def load_attempts(out_dir: Path) -> list[dict]:
    path = out_dir / "attempts.jsonl"
    if not path.is_file():
        die(f"{path} not found")
    rows = []
    with open(path) as f:
        for n, line in enumerate(f, 1):
            if line.strip():
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError as e:
                    die(f"{path}:{n}: {e}")
    return rows


def is_private(row: dict) -> bool:
    return row.get("split") == "private"


# ---------------------------------------------------------------------------
# Transcript profile
# ---------------------------------------------------------------------------


def lyse_verbs_in_shell(cmd: str) -> list[str]:
    """`lyse <verb>` invocations inside a Bash command, in order; else the first program."""
    verbs = re.findall(r"(?:^|[\s;&|(`$])(?:\S*/)?lyse\s+(?:--ws[= ]\S+\s+)?([a-z]+)", cmd)
    verbs = [v for v in verbs if v in LYSE_VERBS]
    if verbs:
        return verbs
    try:
        first = shlex.split(cmd, comments=True)[:1]
    except ValueError:
        first = cmd.split()[:1]
    return [f"sh:{Path(first[0]).name}"] if first else []


def shim_verb(cmd: str) -> str:
    toks = cmd.split()
    if toks[:1] == ["lyse"]:
        toks = toks[1:]
    while toks and toks[0].startswith("--ws"):
        toks = toks[2:] if toks[0] == "--ws" else toks[1:]
    return toks[0] if toks else "?"


def result_text(block: dict) -> str:
    c = block.get("content")
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "\n".join(x.get("text", "") for x in c if isinstance(x, dict))
    return ""


def profile_transcript(path: Path) -> dict | None:
    """Verb counts, error counts and the call trajectory of one transcript."""
    if not path.is_file():
        return None
    counts = dict.fromkeys(VERBS, 0)
    counts["data"] = 0
    calls: list[list[str]] = []
    cerr = clierr = 0
    seen_tool_ids: set[str] = set()
    with gzip.open(path, "rt", errors="replace") as f:
        for line in f:
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("type") not in ("assistant", "user"):
                continue
            content = (ev.get("message") or {}).get("content")
            if not isinstance(content, list):
                continue
            for b in content:
                if not isinstance(b, dict):
                    continue
                if b.get("type") == "tool_use":
                    tid = b.get("id")
                    if isinstance(tid, str) and tid:
                        if tid in seen_tool_ids:
                            continue
                        seen_tool_ids.add(tid)
                    inp = b.get("input") or {}
                    if b.get("name") == "Bash":
                        cmds = [str(inp.get("command", ""))]
                        verbs = lyse_verbs_in_shell(cmds[0])
                    else:
                        cmds = [inp["command"]] if isinstance(inp.get("command"), str) else \
                            [c for c in inp.get("commands") or [] if isinstance(c, str)]
                        verbs = [shim_verb(c) for c in cmds]
                        if not cmds:
                            verbs = [b.get("name", "?").rsplit("__", 1)[-1]]
                    calls.append(verbs)
                    for v in verbs:
                        key = "query" if v in ("q", "query") else v
                        if key in counts:
                            counts[key] += 1
                    counts["data"] += sum(len(re.findall(r"(?:^|\s)--data[\s=]", c)) for c in cmds)
                elif b.get("type") == "tool_result":
                    for code in ERR_RE.findall(result_text(b)):
                        if code == "E_COMPILE_ERROR":
                            cerr += 1
                        else:
                            clierr += 1
    traj, n = [], 0
    for verbs in calls:
        if n >= TRAJ_LEN:
            break
        take = verbs[: TRAJ_LEN - n]
        traj.append("+".join(take))
        n += len(take)
    more = sum(len(v) for v in calls) - n
    return {"counts": counts, "cerr": cerr, "clierr": clierr,
            "traj": " > ".join(traj) + (f" (+{more})" if more > 0 else "")}


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


class Labeler:
    """Display names: task_id for public tasks, `<kind>#<n>` for private ones."""

    def __init__(self, *runs: list[dict]) -> None:
        private: dict[str, str] = {}
        for rows in runs:
            for r in rows:
                if is_private(r):
                    private[r["task_id"]] = r.get("task_kind") or "task"
        self.names: dict[str, str] = {}
        per_kind: dict[str, int] = defaultdict(int)
        for tid in sorted(private):
            kind = private[tid]
            per_kind[kind] += 1
            self.names[tid] = f"{kind}#{per_kind[kind]}"

    def __call__(self, tid: str) -> str:
        return self.names.get(tid, tid)

    def private(self, tid: str) -> bool:
        return tid in self.names


def fmt_tok(n) -> str:
    if n is None:
        return "?"
    return f"{n / 1000:.1f}k" if n >= 1000 else str(n)


def usage(r: dict) -> tuple[int | None, int | None]:
    u = r.get("usage") or {}
    if not u.get("known", True):
        return None, None
    return u.get("uncached_input"), u.get("cache_read_input")


OUTCOME_SHORT = {"turn_budget_exceeded": "turn_cap", "token_budget_exceeded": "token_cap"}


def print_attempts(out_dir: Path, rows: list[dict], label: Labeler) -> None:
    rows = sorted(rows, key=lambda r: (label(r["task_id"]), r.get("arm", ""), r.get("seed", 0)))
    w = max([len(label(r["task_id"])) for r in rows] + [4])
    w = min(w, 32)
    head = (f"{'task':<{w}} {'arm':<10} {'s':>2} {'outcome':<11} {'wall_s':>6} {'turns':>5} "
            f"{'uncach':>7} {'cache_rd':>8} {'s/turn':>6} | {'dos':>3} {'view':>4} {'qry':>3} {'mem':>3} "
            f"{'calc':>4} {'clm':>3} {'data':>4} | {'cerr':>4} {'clie':>4}")
    print(head)
    print("-" * len(head))
    for r in rows:
        tid = r["task_id"]
        priv = is_private(r) or label.private(tid)
        prof = None
        if not priv and r.get("transcript_path"):
            prof = profile_transcript(out_dir / r["transcript_path"])
        wall = (r.get("task_ms") or 0) / 1000
        turns = r.get("turns") or 0
        unc, crd = usage(r)
        spt = f"{wall / turns:.1f}" if turns else "-"
        if prof:
            c = prof["counts"]
            tools = " ".join(f"{c[k]:>{n}}" for k, n in
                             (("dossier", 3), ("view", 4), ("query", 3), ("mem", 3), ("calc", 4), ("claim", 3), ("data", 4)))
            errs = f"{prof['cerr']:>4} {prof['clierr']:>4}"
        else:
            why = "private" if priv else "no transcript"
            tools = f"{'(' + str(r.get('tool_calls', 0)) + ' calls, ' + why + ')':>33}"
            errs = f"{'-':>4} {'-':>4}"
        name = label(tid)
        name = name if len(name) <= w else name[: w - 1] + "~"
        outcome = str(r.get("outcome", "?"))
        outcome = OUTCOME_SHORT.get(outcome, outcome)[:11]
        print(f"{name:<{w}} {r.get('arm', '?'):<10} {r.get('seed', 0):>2} {outcome:<11} "
              f"{wall:>6.1f} {turns:>5} {fmt_tok(unc):>7} {fmt_tok(crd):>8} {spt:>6} | {tools} | {errs}")
        notes = []
        if prof and prof["traj"]:
            notes.append(f"traj: {prof['traj']}")
        detail = str(r.get("oracle_detail") or "")
        if not r.get("solved") and detail:
            if priv:
                if r.get("outcome") == "driver_crash":
                    codes = sorted(set(DRIVER_CODE_RE.findall(detail)))
                    if codes:
                        notes.append("driver: " + ",".join(codes))
            else:
                notes.append("detail: " + " ".join(detail.split())[:100])
        for n in notes:
            print(f"{'':<{w}}   {n}")


def median(xs: list) -> float | None:
    xs = [x for x in xs if x is not None]
    return statistics.median(xs) if xs else None


def group_stats(rows: list[dict]) -> dict:
    return {
        "n": len(rows),
        "solved": sum(1 for r in rows if r.get("solved")),
        "wall": median([(r.get("task_ms") or 0) / 1000 for r in rows]),
        "turns": median([r.get("turns") for r in rows]),
        "unc": median([usage(r)[0] for r in rows]),
    }


def print_arm_summary(rows: list[dict]) -> None:
    by_arm: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_arm[r.get("arm", "?")].append(r)
    print("\nper arm: solved/n, median wall s, median turns, median uncached input")
    for arm, rs in sorted(by_arm.items()):
        s = group_stats(rs)
        unc_val = int(s["unc"]) if s["unc"] is not None else None
        print(f"  {arm:<10} {s['solved']:>2}/{s['n']:<2}  wall {fmt_num(s['wall'], 1):>6} s  "
              f"turns {fmt_num(s['turns'], 1):>5}  uncached {fmt_tok(unc_val):>7}")


def fmt_num(x, nd=1) -> str:
    return "-" if x is None else f"{x:.{nd}f}"


def fmt_delta(new, base, nd=1, tok=False) -> str:
    if new is None or base is None:
        return f"{'-':>21}"
    d = new - base
    if tok:
        return f"{fmt_tok(int(base)):>6}>{fmt_tok(int(new)):<6} {('+' if d >= 0 else '-') + fmt_tok(int(abs(d))):>7}"
    return f"{base:>6.{nd}f}>{new:<6.{nd}f} {d:>+7.{nd}f}"


def print_compare(new_rows: list[dict], base_rows: list[dict], label: Labeler) -> None:
    def group(rows):
        g: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for r in rows:
            g[(r["task_id"], r.get("arm", "?"))].append(r)
            g[("*", r.get("arm", "?"))].append(r)
        return g

    gn, gb = group(new_rows), group(base_rows)
    keys = sorted(set(gn) | set(gb), key=lambda k: (k[0] == "*", label(k[0]) if k[0] != "*" else "", k[1]))
    w = max([len(label(k[0])) for k in keys if k[0] != "*"] + [8])
    w = min(w, 32)
    print("\ncompare vs baseline (base>new, delta)")
    print(f"{'task':<{w}} {'arm':<10} {'solves':>13}  {'wall s':>21}  {'turns':>21}  {'uncached':>21}")
    for k in keys:
        sn = group_stats(gn.get(k, []))
        sb = group_stats(gb.get(k, []))
        name = "ALL" if k[0] == "*" else label(k[0])
        name = name if len(name) <= w else name[: w - 1] + "~"
        solves = f"{sb['solved']}/{sb['n']}>{sn['solved']}/{sn['n']}"
        ds = sn["solved"] - sb["solved"]
        mark = "+" if ds > 0 else ("-" if ds < 0 else " ")
        print(f"{name:<{w}} {k[1]:<10} {solves:>11} {mark}  "
              f"{fmt_delta(sn['wall'], sb['wall'])}  {fmt_delta(sn['turns'], sb['turns'])}  "
              f"{fmt_delta(sn['unc'], sb['unc'], tok=True)}")


def header(out_dir: Path, rows: list[dict]) -> str:
    def uniq(key):
        vals = sorted({str(r.get(key)) for r in rows if r.get(key) is not None})
        return ",".join(vals) if vals else "?"

    effort = "?"
    try:
        effort = json.loads((out_dir / "receipt.json").read_text()).get("claude_effort") or "?"
    except (OSError, ValueError):
        pass
    return (f"run {out_dir.name}: suite={uniq('suite_id')} split={uniq('split')} model={uniq('model')} "
            f"effort={effort} attempts={len(rows)}")


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0 if argv else 2
    out_dir, base_dir = None, None
    it = iter(argv)
    for a in it:
        if a == "--compare":
            base_dir = Path(next(it, "") or die("--compare needs a directory"))
        elif a.startswith("--compare="):
            val = a.split("=", 1)[1]
            if not val:
                die("--compare needs a directory")
            base_dir = Path(val)
        elif out_dir is None and not a.startswith("-"):
            out_dir = Path(a)
        else:
            die(f"unexpected argument {a!r}")
    if out_dir is None:
        die("missing <eval_out_dir>")
    rows = load_attempts(out_dir)
    base_rows = load_attempts(base_dir) if base_dir else []
    label = Labeler(rows, base_rows)
    print(header(out_dir, rows))
    if base_dir:
        print(header(base_dir, base_rows).replace("run ", "baseline ", 1))
    print()
    print_attempts(out_dir, rows, label)
    print_arm_summary(rows)
    if base_dir:
        print_compare(rows, base_rows, label)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
