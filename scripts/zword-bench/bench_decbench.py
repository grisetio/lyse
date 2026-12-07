#!/usr/bin/env python3
"""Suite 4: DecBench 25-function sample (20 ELF64-x86-64 O0/O2-noinline/O2 + 5 ELF32-ARM).
STATIC ANALYSIS ONLY — DecBench binaries are NEVER executed.
"""

import csv
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from bench_common import (
    DATA_DIR,
    DECBENCH_KIT,
    OUT_DIR,
    KUNA_BIN,
    ZWORD_BIN,
    analyze_c_metrics,
    run_ghidra,
    run_timed,
    summarize,
)

DECBENCH_BIN_DIR = DECBENCH_KIT / "binaries"

C_TYPEDEF_HEADER = r"""
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
typedef uint8_t  byte;
typedef uint8_t  uchar;
typedef uint16_t ushort;
typedef uint32_t uint;
typedef uint64_t ulong;
typedef uint8_t  undefined;
typedef uint8_t  undefined1;
typedef uint16_t undefined2;
typedef uint32_t undefined4;
typedef uint64_t undefined8;
typedef int64_t  longlong;
typedef uint64_t ulonglong;
typedef uint64_t u64;
typedef uint32_t u32;
typedef uint16_t u16;
typedef uint8_t  u8;
typedef int64_t  i64;
typedef int32_t  i32;
typedef int16_t  i16;
typedef int8_t   i8;
typedef uint8_t  bool8;
typedef void     *code;
typedef float    float32;
typedef double   float64;
"""


def check_c_parseable(code):
    """Check if emitted C pseudocode parses cleanly with clang -fsyntax-only (minimal typedefs only)."""
    if not code or not code.strip():
        return {"raw_compiles": False, "syntax_errors": 1, "first_error": "empty"}
    cleaned = re.sub(r"\b(?:__cdecl|__stdcall|__fastcall|processEntry)\b", "", code)
    tmp = Path(tempfile.mkdtemp(prefix="decbench_cc_"))
    try:
        cfile = tmp / "fn.c"
        cfile.write_text(C_TYPEDEF_HEADER + "\n" + cleaned + "\n")
        r = subprocess.run(
            ["clang", "-std=gnu11", "-fsyntax-only", "-Wno-everything", str(cfile)],
            capture_output=True, text=True, timeout=15,
        )
        errs = [l for l in r.stderr.splitlines() if "error:" in l]
        return {
            "raw_compiles": r.returncode == 0,
            "syntax_errors": len(errs),
            "first_error": errs[0][:160] if errs else "",
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_zword_decbench(bin_path, va, assume_entry=False):
    tmp = Path(tempfile.mkdtemp(prefix="zw_db_"))
    try:
        cmd = [ZWORD_BIN, "decompile", "--store", tmp / "s"]
        if assume_entry:
            cmd.append("--assume-entry")
        else:
            cmd.extend(["--budget-ms", "30000"])
        cmd.extend([bin_path, va])
        r = run_timed(cmd, timeout=90)
        code, status, err = "", "failed", None
        if r["stdout"].strip():
            try:
                d = json.loads(r["stdout"])
                code = d.get("pseudocode") or ""
                status = d.get("status") or ("ok" if code else "failed")
                err = d.get("error") or d.get("message")
            except Exception as e:
                err = f"json_error: {e}"
        if not code and not err:
            err = r["stderr"].splitlines()[0][:120] if r["stderr"] else f"rc={r['returncode']}"
        return {
            "ok": bool(code.strip()),
            "status": status,
            "error": err,
            "code": code,
            "wall_ms": r["wall_ms"],
            "peak_rss_mib": r["peak_rss_mib"],
            "peak_footprint_mib": r["peak_footprint_mib"],
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_kuna_decbench(bin_path, va, fmt):
    cmd = [
        KUNA_BIN, "decompile", bin_path, va,
        "--addr", "--json",
        "--omit", "aliases,ranges,line_mappings,types",
        "--max-fn-seconds", "30",
    ]
    r = run_timed(cmd, timeout=90)
    code, err = "", None
    if r["stdout"].strip():
        try:
            d = json.loads(r["stdout"])
            if d.get("functions"):
                f0 = d["functions"][0]
                code = f0.get("code") or ""
                err = f0.get("error")
            else:
                err = d.get("error")
        except Exception as e:
            err = f"json_error: {e}"
    # If ELF32-ARM and failed on even address, retry with --isa thumb
    if not code and fmt == "ELF32-ARM":
        r2 = run_timed([
            KUNA_BIN, "decompile", bin_path, "--isa", "thumb", va,
            "--addr", "--json",
            "--omit", "aliases,ranges,line_mappings,types",
            "--max-fn-seconds", "30",
        ], timeout=90)
        if r2["stdout"].strip():
            try:
                d2 = json.loads(r2["stdout"])
                if d2.get("functions") and d2["functions"][0].get("code"):
                    code = d2["functions"][0]["code"]
                    err = d2["functions"][0].get("error")
                    r = r2
            except Exception:
                pass
    return {
        "ok": bool(code.strip()) and not err,
        "status": "ok" if (code.strip() and not err) else "failed",
        "error": err or (r["stderr"].splitlines()[0][:120] if not code and r["stderr"] else None),
        "code": code,
        "wall_ms": r["wall_ms"],
        "peak_rss_mib": r["peak_rss_mib"],
        "peak_footprint_mib": r["peak_footprint_mib"],
    }


def run_ghidra_decbench(bin_path, va, idx):
    out_gh = OUT_DIR / f"tmp_gh_db_{idx}.json"
    r = run_ghidra(bin_path, "targets", [va, out_gh, "30", "rebase"], out_gh, timeout=180)
    code, err, fn_ms = "", None, None
    ok = False
    if r.get("parsed") and r["parsed"].get("results"):
        it = r["parsed"]["results"][0]
        ok = bool(it.get("ok") and it.get("code"))
        code = it.get("code") or ""
        err = it.get("error")
        fn_ms = it.get("ms")
    else:
        err = f"ghidra_failed_rc_{r['returncode']}"
    if out_gh.exists():
        out_gh.unlink()
    return {
        "ok": ok,
        "status": "ok" if ok else "failed",
        "error": err,
        "code": code,
        "wall_ms": r["wall_ms"],
        "cold_ready_ms": r["cold_ready_ms"],
        "warm_fn_ms": fn_ms,
        "peak_rss_mib": r["peak_rss_mib"],
        "peak_footprint_mib": r["peak_footprint_mib"],
    }


def main():
    selected = json.loads((DATA_DIR / "decbench_selected.json").read_text())
    rows = []
    codes = {}

    for i, item in enumerate(selected):
        bname = item["binary"]
        bin_path = DECBENCH_BIN_DIR / bname
        va = item["va"]
        fmt = item["format"]
        opt = item["opt"]
        proj = item["project"]
        print(f"\n[{i+1:2d}/{len(selected)}] {bname} ({fmt} {opt}) {proj}/{item['orig_binary']} @ {va}", flush=True)

        zw_def = run_zword_decbench(bin_path, va, assume_entry=False)
        zw_ae = run_zword_decbench(bin_path, va, assume_entry=True)
        ku = run_kuna_decbench(bin_path, va, fmt)
        gh = run_ghidra_decbench(bin_path, va, i)

        key = f"{bname}@{va}"
        codes[key] = {
            "meta": item,
            "zword_default": zw_def["code"],
            "zword_assume_entry": zw_ae["code"],
            "kuna": ku["code"],
            "ghidra": gh["code"],
        }

        for eng_name, res in [
            ("zword_default", zw_def),
            ("zword_assume", zw_ae),
            ("kuna", ku),
            ("ghidra", gh),
        ]:
            m = analyze_c_metrics(res["code"])
            cc = check_c_parseable(res["code"])
            row = {
                "idx": i + 1,
                "binary": bname,
                "format": fmt,
                "opt": opt,
                "project": proj,
                "orig_binary": item["orig_binary"],
                "va": va,
                "engine": eng_name,
                "ok": res["ok"],
                "status": res["status"],
                "error": res.get("error") or "",
                "wall_ms": res["wall_ms"],
                "cold_ready_ms": res.get("cold_ready_ms"),
                "warm_fn_ms": res.get("warm_fn_ms"),
                "peak_rss_mib": res["peak_rss_mib"],
                "peak_footprint_mib": res["peak_footprint_mib"],
                "raw_compiles": cc["raw_compiles"],
                "syntax_errors": cc["syntax_errors"],
                "first_compile_error": cc["first_error"],
                **m,
            }
            rows.append(row)
            print(
                f"  {eng_name:13s}: ok={str(res['ok']):5s} ({res['status']:8s}) "
                f"wall={res['wall_ms']:7.1f}ms rss={str(res['peak_rss_mib']):>6s}MiB "
                f"lines={m['lines']:3d} gotos={m['gotos']:2d} unk={m['unknowns']:2d} "
                f"cc={str(cc['raw_compiles']):5s}",
                flush=True,
            )

    # Aggregate summary
    summary = {}
    for subset_name, pred in [
        ("all_25", lambda r: True),
        ("elf64_x86_64_20", lambda r: r["format"] == "ELF64-x86-64"),
        ("elf32_arm_5", lambda r: r["format"] == "ELF32-ARM"),
    ]:
        summary[subset_name] = {}
        for eng in ("zword_default", "zword_assume", "kuna", "ghidra"):
            sub = [r for r in rows if pred(r) and r["engine"] == eng]
            ok_sub = [r for r in sub if r["ok"]]
            summary[subset_name][eng] = {
                "total": len(sub),
                "ok": len(ok_sub),
                "complete": sum(1 for r in sub if r["status"] == "complete"),
                "partial": sum(1 for r in sub if r["status"] == "partial"),
                "raw_compiles": sum(1 for r in ok_sub if r["raw_compiles"]),
                "wall_ms": summarize([r["wall_ms"] for r in sub]),
                "warm_fn_ms": summarize([r["warm_fn_ms"] for r in ok_sub if r["warm_fn_ms"] is not None]),
                "peak_rss_mib": summarize([r["peak_rss_mib"] for r in sub]),
                "total_lines": sum(r["lines"] for r in ok_sub),
                "total_gotos": sum(r["gotos"] for r in ok_sub),
                "total_labels": sum(r["labels"] for r in ok_sub),
                "total_unknowns": sum(r["unknowns"] for r in ok_sub),
                "total_dat": sum(r["dat_placeholders"] for r in ok_sub),
                "total_unaff_or_in": sum(r["unaff_or_in"] for r in ok_sub),
                "median_lines": summarize([r["lines"] for r in ok_sub])["median"],
            }

    (OUT_DIR / "suite4_decbench.json").write_text(json.dumps({"summary": summary, "rows": rows}, indent=2))
    (OUT_DIR / "suite4_decbench_code.json").write_text(json.dumps(codes, indent=2))
    with open(OUT_DIR / "suite4_decbench.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print("\n=== DECBENCH SUMMARY ===", flush=True)
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
