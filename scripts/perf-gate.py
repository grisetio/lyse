#!/usr/bin/env python3
"""lyse performance gates (`just perf`), ARCHITECTURE.md 3.9.

Subcommands

  plan   Check tests/perf/queries.sql without the lyse binary. Builds a
         synthetic facts.db and claims.db that follow the fixture contract in
         the header of queries.sql (or uses --facts/--claims), then for every
         statement: it must prepare, it must not scan a table without an index
         (EXPLAIN QUERY PLAN) unless marked `-- plan: scan-ok`, and its
         in-process SQLite time is reported.

  gate   G-READ: run `lyse q` for every statement plus `view`, `mem`,
         `status`, and `run` under hyperfine (-N --warmup 20 --runs 200) and
         require the median of each to be at most 5 ms. Every run must exit
         with the expected code, so a fast error path cannot pass the gate.
         Needs the lyse binary and published state: --state DIR and --ws
         PREFIX, or --synth to create them with `lyse-bench perf-synth`.

The verdict is enforced on the reference hosts of tests/perf/hosts.toml (or
with --enforce). On other machines the numbers are reported only.

Exit status: 0 pass, 1 gate failure, 2 usage or setup error.
Standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import random
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
QUERIES = REPO / "tests" / "perf" / "queries.sql"
HOSTS = REPO / "tests" / "perf" / "hosts.toml"

# Fixture contract, mirrored from the header of tests/perf/queries.sql.
SLICE_SHA256 = "48e9ed03e050e36cf2838c94b2febacffa95c016c2a285d7c53d1ba5fe4e79ca"
FN_BASE, FN_STRIDE, FN_COUNT = 0x100004000, 0x80, 20000
STR_BASE, STR_STRIDE, STR_COUNT = 0x100800000, 0x40, 50000
IMP_BASE, STUB_BASE, IMP_COUNT = 0x100900000, 0x100700000, 2000
PROBE_FN = FN_BASE + FN_STRIDE * 1232  # 0x10002A800

REFERENCE_DDL = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value) WITHOUT ROWID;
CREATE TABLE seg(va INTEGER PRIMARY KEY, size INTEGER, file_off INTEGER, file_size INTEGER,
                 perm TEXT, kind TEXT, slice_off INTEGER, name TEXT);
CREATE TABLE fn(entry_va INTEGER PRIMARY KEY, size INTEGER, name TEXT, lib INTEGER,
                n_blocks INTEGER, fn_hash_ver INTEGER, fn_hash BLOB,
                c_need_gen INTEGER, asm_need_gen INTEGER, engine TEXT);
CREATE INDEX fn_lib ON fn(lib, entry_va);
CREATE TABLE call(caller_va INTEGER, site_va INTEGER, callee_va INTEGER, kind TEXT);
CREATE INDEX call_callee ON call(callee_va, site_va);
CREATE INDEX call_caller ON call(caller_va, site_va);
CREATE TABLE xref(from_va INTEGER, to_va INTEGER, fn_va INTEGER, kind TEXT);
CREATE INDEX xref_to ON xref(to_va, from_va);
CREATE INDEX xref_fn ON xref(fn_va, from_va);
CREATE TABLE str(va INTEGER PRIMARY KEY, file_off INTEGER, len INTEGER, enc TEXT, handle TEXT);
CREATE INDEX str_handle ON str(handle);
CREATE TABLE imp(slot_va INTEGER PRIMARY KEY, stub_va INTEGER, lib TEXT, sym TEXT,
                 ordinal INTEGER, file_off INTEGER, len INTEGER);
CREATE INDEX imp_sym ON imp(sym);
CREATE TABLE type(id INTEGER PRIMARY KEY, kind TEXT, size INTEGER, name TEXT);
CREATE INDEX type_name ON type(name);
"""

REFERENCE_CLAIMS_DDL = """
CREATE TABLE claim(id INTEGER PRIMARY KEY, slice_sha256 TEXT, binary_sha256 TEXT, slice_id TEXT,
                   entry_va INTEGER, kind TEXT, value TEXT, tier TEXT, rev INTEGER,
                   retracted INTEGER, contradicted INTEGER);
CREATE INDEX claim_subject ON claim(slice_sha256, entry_va, kind);
CREATE INDEX claim_kind ON claim(slice_sha256, kind, entry_va);
CREATE TABLE "check"(id INTEGER PRIMARY KEY, claim_id INTEGER, mode TEXT, verdict TEXT, att_id TEXT);
CREATE INDEX check_claim ON "check"(claim_id);
"""


@dataclass
class Query:
    name: str
    sql: str
    scan_ok: bool = False
    why: str = ""


def parse_queries(path: Path) -> list[Query]:
    queries: list[Query] = []
    cur: Query | None = None
    body: list[str] = []
    for lineno, line in enumerate(path.read_text().splitlines(), 1):
        m = re.match(r"^--\s*name:\s*(\S+)\s*$", line)
        if m:
            if cur is not None:
                raise SystemExit(f"{path}:{lineno}: `-- name:` before the previous statement ended with ';'")
            cur, body = Query(m.group(1), ""), []
            continue
        if cur is None:
            continue
        if line.startswith("--"):
            pm = re.match(r"^--\s*plan:\s*(.+)$", line)
            if pm and "scan-ok" in pm.group(1):
                cur.scan_ok = True
            wm = re.match(r"^--\s*why:\s*(.+)$", line)
            if wm:
                cur.why = wm.group(1).strip()
            continue
        body.append(line)
        if line.rstrip().endswith(";"):
            cur.sql = " ".join(" ".join(body).split()).rstrip(";").strip()
            queries.append(cur)
            cur = None
    if cur is not None:
        raise SystemExit(f"{path}: statement {cur.name!r} does not end with ';'")
    names = [q.name for q in queries]
    dupes = {n for n in names if names.count(n) > 1}
    if dupes:
        raise SystemExit(f"{path}: duplicate query names: {sorted(dupes)}")
    return queries


# ---------------------------------------------------------------------------
# Synthetic snapshot (plan subcommand)
# ---------------------------------------------------------------------------


def handle(kind: str, loc: int, seed: str) -> str:
    import hashlib

    return f"{kind}@{loc:x}#{hashlib.sha256(seed.encode()).hexdigest()[:16]}"


def build_reference(dirpath: Path) -> tuple[Path, Path]:
    rng = random.Random(1)
    facts, claims = dirpath / "facts.db", dirpath / "claims.db"
    db = sqlite3.connect(facts)
    db.executescript("PRAGMA journal_mode=DELETE;" + REFERENCE_DDL)
    db.executemany("INSERT INTO meta VALUES (?, ?)", [("gen", 42), ("slice_sha256", SLICE_SHA256), ("isa", "aarch64")])
    db.executemany(
        "INSERT INTO seg VALUES (?,?,?,?,?,?,?,?)",
        [
            (0x100000000, 0x700000, 0, 0x700000, "r-x", "text", 0, "sym@0#text"),
            (0x100700000, 0x100000, 0x700000, 0x100000, "r-x", "stubs", 0, "sym@0#stubs"),
            (0x100800000, 0x100000, 0x800000, 0x100000, "r--", "cstring", 0, "sym@0#cstr"),
            (0x100900000, 0x10000, 0x900000, 0x10000, "rw-", "got", 0, "sym@0#got"),
            (0x100910000, 0x40000, 0, 0, "rw-", "bss", 0, "sym@0#bss"),
        ],
    )
    fns = [FN_BASE + FN_STRIDE * i for i in range(FN_COUNT)]
    db.executemany(
        "INSERT INTO fn VALUES (?,?,?,?,?,?,?,?,?,?)",
        [(va, FN_STRIDE, handle("sym", va, str(va)), 1 if i % 5 == 0 else 0, 4, 1, os.urandom(32), 40, 40, "lyse-disasm")
         for i, va in enumerate(fns)],
    )
    stubs = [STUB_BASE + 12 * i for i in range(IMP_COUNT)]
    calls = []
    for va in fns:
        for k in range(8):
            target = rng.choice(fns) if rng.random() < 0.8 else rng.choice(stubs)
            calls.append((va, va + 4 * (k + 1), target, "call"))
    # Make the probe function a popular callee.
    calls += [(rng.choice(fns), 0, PROBE_FN, "call") for _ in range(40)]
    db.executemany("INSERT INTO call VALUES (?,?,?,?)", calls)
    strs = [STR_BASE + STR_STRIDE * i for i in range(STR_COUNT)]
    db.executemany("INSERT INTO str VALUES (?,?,?,?,?)",
                   [(va, va - 0x100000000, 24, "ascii", handle("str", va, str(va))) for va in strs])
    xrefs = []
    for va in fns:
        for k in range(5):
            xrefs.append((va + 0x40 + 4 * k, rng.choice(strs), va, "data"))
    xrefs += [(rng.choice(fns) + 0x60, STR_BASE + 0x1000, PROBE_FN, "data") for _ in range(20)]
    db.executemany("INSERT INTO xref VALUES (?,?,?,?)", xrefs)
    db.executemany("INSERT INTO imp VALUES (?,?,?,?,?,?,?)",
                   [(IMP_BASE + 8 * i, STUB_BASE + 12 * i, "sym@0#libsystem", handle("sym", i, f"imp{i}"), i, 0, 8)
                    for i in range(IMP_COUNT)])
    db.executemany("INSERT INTO type VALUES (?,?,?,?)",
                   [(i, "struct", 8 * (i % 64 + 1), handle("sym", i, f"type{i}")) for i in range(5000)])
    db.commit()
    db.execute("ANALYZE")
    db.commit()
    db.close()

    cdb = sqlite3.connect(claims)
    cdb.executescript("PRAGMA journal_mode=DELETE;" + REFERENCE_CLAIMS_DDL)
    rows, checks, cid = [], [], 0
    for i, va in enumerate(fns):
        if i % 4:
            continue
        for kind in ("name", "sig", "note"):
            cid += 1
            rows.append((cid, SLICE_SHA256, SLICE_SHA256, "-", va, kind, f"v{cid}", "Guess", 1, 0, 0))
            if kind == "sig":
                checks.append((cid, cid, "mech", "pass", None))
    cdb.executemany("INSERT INTO claim VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
    cdb.executemany('INSERT INTO "check" VALUES (?,?,?,?,?)', checks)
    cdb.commit()
    cdb.execute("ANALYZE")
    cdb.commit()
    cdb.close()
    return facts, claims


def open_snapshots(facts: Path, claims: Path) -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{facts}?mode=ro&immutable=1", uri=True)
    con.execute("ATTACH DATABASE ? AS claims", (f"file:{claims}?mode=ro&immutable=1",))
    return con


def plan_problems(con: sqlite3.Connection, q: Query) -> tuple[list[str], list[str]]:
    rows = con.execute(f"EXPLAIN QUERY PLAN {q.sql}").fetchall()
    detail = [r[3] for r in rows]
    problems = []
    for d in detail:
        # "SCAN t" or "SCAN t AS a" is a full table scan. "SCAN t USING INDEX"
        # walks an index in order; with LIMIT this is what ORDER BY needs.
        # "SCAN up" (a CTE) and "SCAN CONSTANT ROW" are fine.
        m = re.match(r"^SCAN (\S+)(?: AS \S+)?$", d)
        if m and m.group(1) not in ("up", "CONSTANT"):
            problems.append(f"full table scan: {d}")
    return problems if not q.scan_ok else [], detail


def cmd_plan(args) -> int:
    queries = parse_queries(Path(args.queries))
    tmp = None
    if args.facts:
        facts, claims = Path(args.facts), Path(args.claims)
    else:
        tmp = tempfile.TemporaryDirectory(prefix="lyse-perf-plan-")
        t0 = time.perf_counter()
        facts, claims = build_reference(Path(tmp.name))
        print(f"perf plan: synthetic snapshot built in {time.perf_counter() - t0:.1f}s "
              f"(sqlite {sqlite3.sqlite_version}, {FN_COUNT} fn)")
    con = open_snapshots(facts, claims)
    failures = []
    report = []
    for q in queries:
        try:
            problems, detail = plan_problems(con, q)
        except sqlite3.Error as exc:
            failures.append((q, [f"does not prepare: {exc}"], []))
            continue
        runs = []
        nrows = 0
        for _ in range(args.repeat):
            t0 = time.perf_counter()
            nrows = len(con.execute(q.sql).fetchall())
            runs.append((time.perf_counter() - t0) * 1000)
        runs.sort()
        med = runs[len(runs) // 2]
        report.append((q.name, nrows, med))
        if nrows == 0 and not args.facts:
            problems.append("returns no rows on the synthetic snapshot (probe constants out of sync?)")
        if problems:
            failures.append((q, problems, detail))
    con.close()
    if tmp:
        tmp.cleanup()
    print(f"perf plan: {'FAIL' if failures else 'PASS'} ({len(queries)} statements in {args.queries})")
    for name, nrows, med in report:
        print(f"  {name:<22} {nrows:>5} rows  {med:7.3f} ms in-process")
    for q, problems, detail in failures:
        print(f"\n=== {q.name} ===\n  {q.sql}")
        for p in problems:
            print(f"  error: {p}")
        for d in detail:
            print(f"  plan:  {d}")
    return 1 if failures else 0


# ---------------------------------------------------------------------------
# Host matching
# ---------------------------------------------------------------------------


def current_cpu() -> str:
    if sys.platform == "darwin":
        cp = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True)
        return cp.stdout.strip()
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith(("model name", "cpu model")):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def current_system() -> str:
    machine = platform.machine().lower().replace("arm64", "aarch64").replace("amd64", "x86_64")
    return f"{machine}-{'darwin' if sys.platform == 'darwin' else 'linux'}"


def load_hosts() -> dict:
    with open(HOSTS, "rb") as f:
        return tomllib.load(f)


def match_host(hosts: dict) -> dict | None:
    system, cpu = current_system(), current_cpu()
    for h in hosts.get("host", []):
        if h.get("status") == "reference" and h.get("nix_system") == system and h.get("cpu") == cpu:
            return h
    return None


# ---------------------------------------------------------------------------
# gate subcommand
# ---------------------------------------------------------------------------


@dataclass
class Bench:
    label: str
    argv: list[str]
    expect_exit: int = 0
    result: dict = field(default_factory=dict)


def read_commands(lyse: str, ws: str, queries: list[Query]) -> list[Bench]:
    base = [lyse, "--ws", ws]
    benches = [Bench(f"q:{q.name}", base + ["q", q.sql]) for q in queries]
    benches += [
        Bench("view --asm", base + ["view", f"0x{PROBE_FN:x}", "--asm"]),
        Bench("mem", base + ["mem", f"0x{PROBE_FN:x}", "64"]),
        Bench("status", base + ["status"]),
        # Wave 1: `lyse run` returns exit code 4 without the daemon (3.9).
        Bench("run (unsupported)", base + ["run", "noop"], expect_exit=4),
    ]
    return benches


def summarize(r: dict) -> dict:
    """Wall-clock median, mean, max (seconds) and exit codes from one hyperfine
    result. Handles the hyperfine 2.x schema (`summary.time_wall_clock`,
    per-measurement `exit_code`) and the 1.x schema (`median`, `exit_codes`)."""
    if "summary" in r:
        wall = r["summary"]["time_wall_clock"]
        codes = [m.get("exit_code") for m in r.get("measurements", [])]
        return {"median": wall["median"], "mean": wall["mean"], "max": wall["max"], "exit_codes": codes}
    return {"median": r["median"], "mean": r["mean"], "max": r["max"], "exit_codes": r.get("exit_codes") or []}


def run_hyperfine(b: Bench, hf_args: list[str], env: dict, outdir: Path) -> str | None:
    export = outdir / (re.sub(r"[^A-Za-z0-9_.-]", "_", b.label) + ".json")
    cmd = ["hyperfine", *hf_args, "--ignore-failure", "--style", "none",
           "--export-json", str(export), "--command-name", b.label, shlex.join(b.argv)]
    cp = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if cp.returncode != 0:
        return f"hyperfine failed:\n{cp.stdout}{cp.stderr}"
    b.result = summarize(json.loads(export.read_text())["results"][0])
    codes = set(b.result["exit_codes"])
    if codes != {b.expect_exit}:
        probe = subprocess.run(b.argv, capture_output=True, text=True, env=env)
        return (f"exit codes {sorted(codes)}, expected {b.expect_exit}\n"
                f"  command: {shlex.join(b.argv)}\n  stdout: {probe.stdout[-2000:]}\n  stderr: {probe.stderr[-2000:]}")
    return None


def cmd_gate(args) -> int:
    hosts = load_hosts()
    gate = hosts["gates"]["G-READ"]
    limit = float(gate["p50_ms_max"])
    hf_args = list(gate["hyperfine"])
    if args.runs:
        hf_args = ["-N", "--warmup", str(min(20, args.runs)), "--runs", str(args.runs)]
    for tool in ("hyperfine",):
        if not shutil.which(tool):
            print(f"perf gate: `{tool}` not in PATH (run inside `nix develop` or use `just perf`)", file=sys.stderr)
            return 2
    lyse = args.lyse
    if not (Path(lyse).is_file() and os.access(lyse, os.X_OK)):
        print(f"perf gate: lyse binary not found at {lyse}; build it with `cargo build --release -p lyse-cli`",
              file=sys.stderr)
        return 2
    state, ws = args.state, args.ws
    if args.synth:
        bench = args.lyse_bench
        if not (Path(bench).is_file() and os.access(bench, os.X_OK)):
            print(f"perf gate: --synth needs {bench} (`cargo build --release -p lyse-bench`); "
                  f"it must implement `lyse-bench perf-synth --out DIR` per tests/perf/queries.sql", file=sys.stderr)
            return 2
        state = state or str(REPO / "target" / "perf" / "state")
        cp = subprocess.run([bench, "perf-synth", "--out", state], capture_output=True, text=True)
        if cp.returncode != 0:
            print(f"perf gate: lyse-bench perf-synth failed:\n{cp.stdout}{cp.stderr}", file=sys.stderr)
            return 2
        ws = ws or SLICE_SHA256[:12]
    if not state or not ws:
        print("perf gate: need --state and --ws, or --synth", file=sys.stderr)
        return 2

    queries = parse_queries(Path(args.queries))
    env = dict(os.environ, LYSE_STATE=state)
    outdir = Path(args.out)
    outdir.mkdir(parents=True, exist_ok=True)
    benches = read_commands(lyse, ws, queries)
    errors = []
    for b in benches:
        err = run_hyperfine(b, hf_args, env, outdir)
        if err:
            errors.append((b, err))

    ref = match_host(hosts)
    enforce = args.enforce or ref is not None
    over = [b for b in benches if b.result and b.result["median"] * 1000 > limit]
    failed = bool(errors) or (enforce and bool(over))
    host_note = (f"reference host {ref['id']}" if ref
                 else f"not a reference host ({current_system()}, {current_cpu()}): "
                      f"{'enforced by --enforce' if args.enforce else 'report only'}")
    print(f"perf G-READ: {'FAIL' if failed else 'PASS'} (p50 <= {limit:g} ms; {host_note})")
    for b in benches:
        if not b.result:
            continue
        med = b.result["median"] * 1000
        mark = "  " if med <= limit else "!!"
        print(f"  {mark} {b.label:<26} p50 {med:6.2f} ms  mean {b.result['mean'] * 1000:6.2f} ms  "
              f"max {b.result['max'] * 1000:6.2f} ms")
    print(f"  hyperfine JSON: {outdir}")
    for b, err in errors:
        print(f"\n=== {b.label} ===\n  {err}")
    if over and enforce:
        print(f"\n{len(over)} command(s) above {limit:g} ms p50: {', '.join(b.label for b in over)}")
    return 1 if failed else 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="perf-gate", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan", help="check queries.sql against a synthetic snapshot (no lyse binary needed)")
    p.add_argument("--queries", default=str(QUERIES))
    p.add_argument("--facts", help="use this facts.db instead of the synthetic one")
    p.add_argument("--claims", help="claims.db to attach as `claims` (with --facts)")
    p.add_argument("--repeat", type=int, default=21, help="in-process timing repetitions")
    g = sub.add_parser("gate", help="G-READ hyperfine gate against the lyse binary")
    g.add_argument("--queries", default=str(QUERIES))
    g.add_argument("--lyse", default=str(REPO / "target" / "release" / "lyse"))
    g.add_argument("--lyse-bench", default=str(REPO / "target" / "release" / "lyse-bench"))
    g.add_argument("--state", help="LYSE_STATE directory with published snapshots")
    g.add_argument("--ws", help="workspace selector (slice_sha256 prefix)")
    g.add_argument("--synth", action="store_true", help="create the state with `lyse-bench perf-synth`")
    g.add_argument("--out", default=str(REPO / "target" / "perf" / "hyperfine"))
    g.add_argument("--runs", type=int, help="override --runs (smoke tests only; not a gate result)")
    g.add_argument("--enforce", action="store_true", help="enforce the threshold on a non-reference host")
    args = ap.parse_args(argv)
    if args.cmd == "plan":
        if bool(args.facts) != bool(args.claims):
            ap.error("--facts and --claims go together")
        return cmd_plan(args)
    return cmd_gate(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
