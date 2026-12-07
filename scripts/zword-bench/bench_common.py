#!/usr/bin/env python3
"""Shared utilities for Phase 1.3 zword vs kuna vs ghidra single-core benchmarks."""

import json
import os
import re
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Repository root (scripts/zword-bench -> repo).
LYSE_REPO = Path(os.environ.get("LYSE_REPO") or HERE.parents[1]).resolve()
# Pinned inputs shipped with these scripts: corpus ground-truth symbols and the DecBench sample.
DATA_DIR = HERE / "data"
# Where suite JSON/CSV results and per-run Ghidra scratch files are written.
OUT_DIR = Path(os.environ.get("OUT_DIR") or LYSE_REPO / "target" / "zword-bench").resolve()


def _resolve_corpus_bin():
    """`$LYSE_EVAL_CORPUS_DIR`, else the `bin/` of `nix build .#corpus` (same as reproduce.sh)."""
    env = os.environ.get("LYSE_EVAL_CORPUS_DIR")
    if env:
        return Path(env)
    out = subprocess.run(
        ["nix", "build", "--no-link", "--print-out-paths", f"{LYSE_REPO}#corpus"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip().splitlines()[-1]
    return Path(out) / "bin"


def _resolve_tool(env_var, name):
    """Explicit `$ENV_VAR`, else the first `name` on PATH (bare name if absent, so errors name it)."""
    return Path(os.environ.get(env_var) or shutil.which(name) or name)


CORPUS_BIN = _resolve_corpus_bin()

# Engines under test. Phase 1 used zword 28de3719 and kuna v1.1013 (2331e627) release builds.
ZWORD_BIN = _resolve_tool("ZWORD_BIN", "zword")
KUNA_BIN = _resolve_tool("KUNA_BIN", "kuna")
# Compiled SLEIGH specs for kuna. Optional: a nix/kuna.nix build finds `specs/` next to its binary,
# but that build ships only x86 and AARCH64, and the DecBench ARM32 rows need ARM specs too.
KUNA_SPECS = os.environ.get("KUNA_SPECS")

# DecBench sample-set evalkit (prepared by scripts/eval-benchmarks/prepare-external.py).
DECBENCH_KIT = Path(
    os.environ.get("DECBENCH_KIT")
    or Path(os.environ.get("LYSE_EVAL_EXT_DIR") or OUT_DIR / "external-datasets") / "decbench-evalkit-sample-set"
)

# Ghidra 12.2 install root (the directory holding `Ghidra/` and `support/`) and a JDK 25 home.
GHIDRA_DIR = Path(os.environ["GHIDRA_DIR"]) if os.environ.get("GHIDRA_DIR") else None
JDK_HOME = Path(os.environ.get("JDK_HOME") or os.environ.get("JAVA_HOME") or "")
# BenchDecompile.java ships here; LysePreAnalysis.java is w-ghidra's own analyzer filter.
GHIDRA_SCRIPTS = f"{HERE / 'ghidra-scripts'};{LYSE_REPO / 'guest/crates/w-ghidra/java'}"

# JVM flags of Ghidra's headless launcher, pinned to one core (Phase 1 `headless-1core.args`).
GHIDRA_JVM_ARGS = [
    "-Djava.system.class.loader=ghidra.GhidraClassLoader",
    "-Dfile.encoding=UTF8",
    "-Duser.country=US",
    "-Duser.language=en",
    "-Duser.variant=",
    "-Dsun.java2d.opengl=false",
    "-Djdk.tls.client.protocols=TLSv1.2,TLSv1.3",
    "-Dcpu.core.limit=",
    "-Dcpu.core.override=",
    "-Dfont.size.override=",
    "-Dpython.console.encoding=UTF-8",
    "-Xshare:off",
    "-XX:+UseCompactObjectHeaders",
    "-Djavax.xml.accessExternalDTD=",
    "-Djavax.xml.accessExternalSchema=",
    "-Djavax.xml.accessExternalStylesheet=",
    "--enable-native-access=ALL-UNNAMED",
    "--sun-misc-unsafe-memory-access=allow",
    "-Declipse.filelock.disable=true",
    "-Dapple.laf.useScreenMenuBar=false",
    "-Dapple.awt.application.appearance=system",
    "-Xmx2G",
    "-XX:ActiveProcessorCount=1",
    "-XX:ParallelGCThreads=1",
    "-XX:CICompilerCount=2",
    "-Djava.awt.headless=true",
    "-XX:-UsePerfData",
]


def ghidra_args_file():
    """Write the headless `@argfile` for `$GHIDRA_DIR` into OUT_DIR and return its path."""
    if GHIDRA_DIR is None or not (GHIDRA_DIR / "Ghidra").is_dir():
        raise SystemExit("set GHIDRA_DIR to a Ghidra 12.2 install root (the directory that holds Ghidra/)")
    if not (JDK_HOME / "bin/java").exists():
        raise SystemExit("set JDK_HOME (or JAVA_HOME) to a JDK 25 home for Ghidra 12.2")
    utility_jar = GHIDRA_DIR / "Ghidra/Framework/Utility/lib/Utility.jar"
    lines = GHIDRA_JVM_ARGS + ["-cp", str(utility_jar), "ghidra.Ghidra", "ghidra.app.util.headless.AnalyzeHeadless"]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    path = OUT_DIR / "headless-1core.args"
    path.write_text("\n".join(lines) + "\n")
    return path


SINGLE_CORE_ENV = {
    "RAYON_NUM_THREADS": "1",
    "TOKIO_WORKER_THREADS": "1",
    "KUNA_DECODE_JOBS": "1",
    "OMP_NUM_THREADS": "1",
    "OPENBLAS_NUM_THREADS": "1",
}
if KUNA_SPECS:
    SINGLE_CORE_ENV["KUNA_SPECS"] = KUNA_SPECS

OUT_DIR.mkdir(parents=True, exist_ok=True)

TIME_RSS_RE = re.compile(r"^\s*(\d+)\s+maximum resident set size", re.M)
TIME_FOOTPRINT_RE = re.compile(r"^\s*(\d+)\s+peak memory footprint", re.M)
TIME_REAL_RE = re.compile(r"^\s*([0-9.]+)\s+real\s+([0-9.]+)\s+user\s+([0-9.]+)\s+sys", re.M)


def run_timed(cmd, env=None, timeout=300, cwd=None):
    """Run a command under /usr/bin/time -l, returning timing, RSS, stdout, stderr, exit code."""
    merged_env = os.environ.copy()
    merged_env.update(SINGLE_CORE_ENV)
    if env:
        merged_env.update(env)

    full_cmd = ["/usr/bin/time", "-l"] + [str(c) for c in cmd]
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            full_cmd,
            capture_output=True,
            text=True,
            env=merged_env,
            timeout=timeout,
            cwd=cwd,
        )
        wall_ms = (time.perf_counter() - t0) * 1000.0
        stderr = proc.stderr
        rss_m = TIME_RSS_RE.search(stderr)
        fp_m = TIME_FOOTPRINT_RE.search(stderr)
        real_m = TIME_REAL_RE.search(stderr)
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "wall_ms": round(wall_ms, 3),
            "time_real_s": float(real_m.group(1)) if real_m else None,
            "time_user_s": float(real_m.group(2)) if real_m else None,
            "time_sys_s": float(real_m.group(3)) if real_m else None,
            "peak_rss_bytes": int(rss_m.group(1)) if rss_m else None,
            "peak_rss_mib": round(int(rss_m.group(1)) / (1024 * 1024), 2) if rss_m else None,
            "peak_footprint_bytes": int(fp_m.group(1)) if fp_m else None,
            "peak_footprint_mib": round(int(fp_m.group(1)) / (1024 * 1024), 2) if fp_m else None,
            "stdout": proc.stdout,
            "stderr": stderr,
            "timed_out": False,
        }
    except subprocess.TimeoutExpired as e:
        wall_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "ok": False,
            "returncode": -1,
            "wall_ms": round(wall_ms, 3),
            "time_real_s": None,
            "time_user_s": None,
            "time_sys_s": None,
            "peak_rss_bytes": None,
            "peak_rss_mib": None,
            "peak_footprint_bytes": None,
            "peak_footprint_mib": None,
            "stdout": (e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")),
            "stderr": (e.stderr.decode(errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")),
            "timed_out": True,
        }


def run_ghidra(binary_path, mode, mode_args, out_json, timeout=300):
    """Run Ghidra 12.2 headless single-core with LysePreAnalysis + BenchDecompile."""
    proj_dir = Path(tempfile.mkdtemp(prefix="lyse_ghidra_"))
    try:
        for sub in ("project", "home", "tmp", "config", "cache", "log"):
            (proj_dir / sub).mkdir(parents=True, exist_ok=True)
        out_path = Path(out_json)
        if out_path.exists():
            out_path.unlink()
        env = {
            "JAVA_HOME": str(JDK_HOME),
            "HOME": str(proj_dir / "home"),
            "TMPDIR": str(proj_dir / "tmp"),
            "XDG_CONFIG_HOME": str(proj_dir / "config"),
            "XDG_CACHE_HOME": str(proj_dir / "cache"),
        }
        cmd = [
            str(JDK_HOME / "bin/java"),
            f"@{ghidra_args_file()}",
            str(proj_dir / "project"),
            "bench",
            "-import",
            str(binary_path),
            "-scriptPath",
            GHIDRA_SCRIPTS,
            "-preScript",
            "LysePreAnalysis.java",
            "-postScript",
            "BenchDecompile.java",
            mode,
            *[str(a) for a in mode_args],
            "-readOnly",
            "-deleteProject",
            "-max-cpu",
            "1",
            "-log",
            str(proj_dir / "log/app.log"),
            "-scriptlog",
            str(proj_dir / "log/script.log"),
        ]
        t_start_epoch_ms = time.time() * 1000.0
        res = run_timed(cmd, env=env, timeout=timeout)
        ready_m = re.search(r"BENCH_READY\s+(\d+)\s+(\d+)\s+(0x[0-9a-fA-F]+)\s+open_ms=(\d+)", res["stdout"])
        if ready_m:
            ready_epoch_ms = int(ready_m.group(1))
            res["cold_ready_ms"] = round(max(0.0, ready_epoch_ms - t_start_epoch_ms), 2)
            res["ghidra_total_funcs"] = int(ready_m.group(2))
            res["ghidra_image_base"] = ready_m.group(3)
            res["ghidra_open_ms"] = int(ready_m.group(4))
        else:
            res["cold_ready_ms"] = None
            res["ghidra_total_funcs"] = None
            res["ghidra_image_base"] = None
            res["ghidra_open_ms"] = None
        if out_path.exists():
            res["parsed"] = json.loads(out_path.read_text())
        else:
            res["parsed"] = None
        return res
    finally:
        shutil.rmtree(proj_dir, ignore_errors=True)


def summarize(values):
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return {"n": 0, "min": None, "median": None, "mean": None, "p95": None, "max": None}
    n = len(vals)
    p95_idx = min(n - 1, max(0, int((n - 1) * 0.95)))
    return {
        "n": n,
        "min": round(vals[0], 3),
        "median": round(statistics.median(vals), 3),
        "mean": round(statistics.mean(vals), 3),
        "p95": round(vals[p95_idx], 3),
        "max": round(vals[-1], 3),
    }


def analyze_c_metrics(code):
    """Compute structural quality indicators on decompiled C pseudocode."""
    if not code or not code.strip():
        return {
            "lines": 0,
            "chars": 0,
            "gotos": 0,
            "labels": 0,
            "casts": 0,
            "unknowns": 0,
            "dat_placeholders": 0,
            "warnings": 0,
            "unaff_or_in": 0,
        }
    lines = [ln for ln in code.splitlines() if ln.strip()]
    gotos = len(re.findall(r"\bgoto\b", code))
    labels = len(re.findall(r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*:\s*$", code, re.M))
    # Exclude default: / case labels
    labels -= len(re.findall(r"^\s*default\s*:\s*$", code, re.M))
    casts = len(re.findall(r"\(\s*(?:unsigned\s+|signed\s+|const\s+|struct\s+)?[A-Za-z_][A-Za-z0-9_]*(?:\s*\*+)*\s*\)", code))
    unknowns = len(re.findall(r"\b(?:unknown|undefined\d*|unk_[0-9a-fA-F]+|UNK)\b", code))
    dat_placeholders = len(re.findall(r"\bDAT_[0-9a-fA-F]+\b", code))
    warnings = len(re.findall(r"WARNING:|TODO|FIXME|UNIMPLEMENTED|/* partial", code, re.I))
    unaff_or_in = len(re.findall(r"\b(?:unaff_|in_|extraout_|CONCAT\d+|SUB\d+|ZEXT\d+|SEXT\d+)", code))
    return {
        "lines": len(lines),
        "chars": len(code),
        "gotos": gotos,
        "labels": max(0, labels),
        "casts": casts,
        "unknowns": unknowns,
        "dat_placeholders": dat_placeholders,
        "warnings": warnings,
        "unaff_or_in": unaff_or_in,
    }
