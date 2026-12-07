#!/usr/bin/env python3
"""Suite 1: tiny corpus fixture across 6 format/ISA targets (+ macho-universal-tiny)."""

import base64
import csv
import json
import shutil
import tempfile
from pathlib import Path

from bench_common import (
    DATA_DIR,
    OUT_DIR,
    CORPUS_BIN,
    KUNA_BIN,
    ZWORD_BIN,
    run_ghidra,
    run_timed,
    summarize,
)

TINY_TARGETS = [
    "elf-x86_64-tiny-debug",
    "elf-aarch64-tiny-debug",
    "macho-x86_64-tiny-debug",
    "macho-arm64-tiny-debug",
    "macho-arm64e-tiny-debug",
    "pe-x86_64-tiny-debug",
]


def parse_zword_sweep_tsv(tsv_path):
    rows = []
    if not tsv_path.exists():
        return rows
    for line in tsv_path.read_text().splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        va = parts[0]
        status = parts[1] if len(parts) > 1 else ""
        code = base64.b64decode(parts[2]).decode("utf-8", errors="replace") if len(parts) > 2 and parts[2] else ""
        meta = json.loads(parts[3]) if len(parts) > 3 and parts[3] else {}
        rows.append({"va": va, "status": status, "code": code, "meta": meta})
    return rows


def bench_zword_tiny(target_id, bin_path, switch_va):
    # Cold sweep + 1 warmup + 5 timed fresh-store sweeps
    sweep_runs = []
    parsed_rows = None
    for i in range(6):
        tmp = Path(tempfile.mkdtemp(prefix="zw_tiny_"))
        try:
            tsv = tmp / "out.tsv"
            r = run_timed([
                ZWORD_BIN, "sweep-export",
                "--store", tmp / "store",
                "--workers", "1",
                "--output", tsv,
                bin_path,
            ])
            if i == 0:
                parsed_rows = parse_zword_sweep_tsv(tsv)
            sweep_runs.append({
                "run": i,
                "ok": r["ok"],
                "wall_ms": r["wall_ms"],
                "peak_rss_mib": r["peak_rss_mib"],
                "peak_footprint_mib": r["peak_footprint_mib"],
                "returncode": r["returncode"],
            })
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    # Single-function on-demand latency on tiny_switch:
    # (a) cold store default, (b) cold store --assume-entry, (c) warm store
    fn_cold_default = []
    fn_cold_assume = []
    for i in range(6):
        tmp = Path(tempfile.mkdtemp(prefix="zw_fn_"))
        try:
            r = run_timed([ZWORD_BIN, "decompile", "--store", tmp / "s1", bin_path, switch_va])
            fn_cold_default.append(r["wall_ms"] if r["ok"] else None)
            r2 = run_timed([ZWORD_BIN, "decompile", "--store", tmp / "s2", "--assume-entry", bin_path, switch_va])
            fn_cold_assume.append(r2["wall_ms"] if r2["ok"] else None)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    fn_warm = []
    warm_rss = []
    tmp_warm = Path(tempfile.mkdtemp(prefix="zw_warm_"))
    try:
        # Prepare store once
        prep = run_timed([ZWORD_BIN, "prepare", "--store", tmp_warm / "s", "--wait", bin_path])
        # Warmup + 5 measured
        for i in range(6):
            r = run_timed([ZWORD_BIN, "decompile", "--store", tmp_warm / "s", bin_path, switch_va])
            if i > 0:
                fn_warm.append(r["wall_ms"] if r["ok"] else None)
                warm_rss.append(r["peak_rss_mib"])
    finally:
        shutil.rmtree(tmp_warm, ignore_errors=True)

    rows = parsed_rows or []
    ok_rows = [x for x in rows if x["code"].strip()]
    complete_rows = [x for x in rows if x["status"] == "complete"]
    partial_rows = [x for x in rows if x["status"] == "partial"]
    failed_rows = [x for x in rows if x["status"] in ("failed", "unsupported")]

    return {
        "engine": "zword",
        "target": target_id,
        "sweep_cold_ms": sweep_runs[0]["wall_ms"],
        "sweep_stats": summarize([r["wall_ms"] for r in sweep_runs[1:] if r["ok"]]),
        "sweep_peak_rss_mib": max((r["peak_rss_mib"] or 0) for r in sweep_runs),
        "sweep_peak_footprint_mib": max((r["peak_footprint_mib"] or 0) for r in sweep_runs),
        "prepare_wait_ms": prep["wall_ms"],
        "prepare_rss_mib": prep["peak_rss_mib"],
        "fn_cold_default_stats": summarize(fn_cold_default[1:]),
        "fn_cold_assume_stats": summarize(fn_cold_assume[1:]),
        "fn_warm_stats": summarize(fn_warm),
        "fn_warm_rss_mib": max((x or 0) for x in warm_rss) if warm_rss else None,
        "recovered_funcs": len(rows),
        "decompiled_ok": len(ok_rows),
        "complete": len(complete_rows),
        "partial": len(partial_rows),
        "failed": len(failed_rows),
        "recovered_vas": [x["va"].lower() for x in rows],
        "sweep_runs": sweep_runs,
    }


def bench_kuna_tiny(target_id, bin_path, switch_va):
    sweep_runs = []
    parsed_doc = None
    for i in range(6):
        r = run_timed([
            KUNA_BIN, "decompile-all", bin_path,
            "--json", "--jobs", "1",
            "--omit", "aliases,ranges,line_mappings,types",
            "--max-fn-seconds", "30",
        ])
        if i == 0 and r["stdout"].strip():
            try:
                parsed_doc = json.loads(r["stdout"])
            except Exception:
                parsed_doc = {"parse_error": r["stdout"][:400], "stderr": r["stderr"][:400]}
        sweep_runs.append({
            "run": i,
            "ok": r["ok"],
            "wall_ms": r["wall_ms"],
            "peak_rss_mib": r["peak_rss_mib"],
            "peak_footprint_mib": r["peak_footprint_mib"],
            "returncode": r["returncode"],
        })

    # Single-function on-demand latency on tiny_switch (matching w-kuna exact args)
    fn_runs = []
    fn_rss = []
    fn_ok_cnt = 0
    for i in range(6):
        r = run_timed([
            KUNA_BIN, "decompile", bin_path, switch_va,
            "--addr", "--json",
            "--omit", "aliases,ranges,line_mappings,types",
            "--max-fn-seconds", "30",
        ])
        doc_ok = False
        if r["stdout"].strip():
            try:
                d = json.loads(r["stdout"])
                if d.get("functions") and d["functions"][0].get("code"):
                    doc_ok = True
            except Exception:
                pass
        if i > 0:
            fn_runs.append(r["wall_ms"] if doc_ok else None)
            fn_rss.append(r["peak_rss_mib"])
            if doc_ok:
                fn_ok_cnt += 1

    funcs = parsed_doc.get("functions", []) if isinstance(parsed_doc, dict) else []
    ok_funcs = [f for f in funcs if f.get("code") and not f.get("error")]
    err_funcs = [f for f in funcs if f.get("error") or not f.get("code")]

    return {
        "engine": "kuna",
        "target": target_id,
        "sweep_cold_ms": sweep_runs[0]["wall_ms"],
        "sweep_stats": summarize([r["wall_ms"] for r in sweep_runs[1:] if r["ok"]]),
        "sweep_peak_rss_mib": max((r["peak_rss_mib"] or 0) for r in sweep_runs),
        "sweep_peak_footprint_mib": max((r["peak_footprint_mib"] or 0) for r in sweep_runs),
        "fn_cold_stats": summarize(fn_runs),
        "fn_ok_runs": fn_ok_cnt,
        "fn_peak_rss_mib": max((x or 0) for x in fn_rss) if fn_rss else None,
        "recovered_funcs": len(funcs),
        "decompiled_ok": len(ok_funcs),
        "failed": len(err_funcs),
        "run_error": parsed_doc.get("error") if isinstance(parsed_doc, dict) else None,
        "recovered_vas": [f.get("address_hex", "").lower() for f in funcs],
        "sweep_runs": sweep_runs,
    }


def bench_ghidra_tiny(target_id, bin_path, switch_va):
    sweep_runs = []
    parsed_doc = None
    out_json = OUT_DIR / f"tmp_ghidra_{target_id}.json"
    # Cold run + 2 repeated runs (Ghidra takes ~15-20s each)
    for i in range(3):
        r = run_ghidra(bin_path, "sweep", [out_json, "30"], out_json, timeout=180)
        if i == 0:
            parsed_doc = r["parsed"]
        sweep_runs.append({
            "run": i,
            "ok": r["ok"],
            "wall_ms": r["wall_ms"],
            "cold_ready_ms": r["cold_ready_ms"],
            "ghidra_open_ms": r["ghidra_open_ms"],
            "peak_rss_mib": r["peak_rss_mib"],
            "peak_footprint_mib": r["peak_footprint_mib"],
            "returncode": r["returncode"],
        })
    if out_json.exists():
        out_json.unlink()

    funcs = parsed_doc.get("results", []) if isinstance(parsed_doc, dict) else []
    ok_funcs = [f for f in funcs if f.get("ok") and f.get("code")]
    fn_latencies = [f["ms"] for f in ok_funcs]
    switch_ms = None
    for f in ok_funcs:
        if "tiny_switch" in (f.get("name") or "") or f.get("va", "").lower() == switch_va.lower():
            switch_ms = f["ms"]
            break

    return {
        "engine": "ghidra",
        "target": target_id,
        "sweep_cold_ms": sweep_runs[0]["wall_ms"],
        "cold_ready_ms": sweep_runs[0]["cold_ready_ms"],
        "sweep_stats": summarize([r["wall_ms"] for r in sweep_runs[1:] if r["ok"]]),
        "sweep_peak_rss_mib": max((r["peak_rss_mib"] or 0) for r in sweep_runs),
        "sweep_peak_footprint_mib": max((r["peak_footprint_mib"] or 0) for r in sweep_runs),
        "warm_fn_all_stats": summarize(fn_latencies),
        "warm_fn_switch_ms": switch_ms,
        "recovered_funcs": len(funcs),
        "decompiled_ok": len(ok_funcs),
        "failed": len(funcs) - len(ok_funcs),
        "recovered_vas": [f.get("va", "").lower() for f in funcs],
        "sweep_runs": sweep_runs,
    }


def probe_universal():
    """Check how each engine handles macho-universal-tiny container."""
    uni = CORPUS_BIN / "macho-universal-tiny"
    res = {}
    tmp = Path(tempfile.mkdtemp(prefix="zw_uni_"))
    try:
        r_zw = run_timed([ZWORD_BIN, "inspect", uni])
        res["zword_inspect_ok"] = r_zw["ok"]
        res["zword_inspect_ms"] = r_zw["wall_ms"]
        res["zword_inspect_snippet"] = r_zw["stdout"][:300]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    r_ku = run_timed([KUNA_BIN, "functions", uni, "--json"])
    res["kuna_default_ok"] = r_ku["ok"]
    res["kuna_default_ms"] = r_ku["wall_ms"]
    r_ku_arm = run_timed([KUNA_BIN, "decompile-all", uni, "--slice", "arm64", "--json", "--jobs", "1"])
    res["kuna_slice_arm64_ok"] = r_ku_arm["ok"]
    res["kuna_slice_arm64_ms"] = r_ku_arm["wall_ms"]
    if r_ku_arm["stdout"].strip():
        try:
            d = json.loads(r_ku_arm["stdout"])
            res["kuna_slice_arm64_funcs"] = len(d.get("functions", []))
        except Exception:
            res["kuna_slice_arm64_funcs"] = None

    return res


def main():
    syms = json.loads((DATA_DIR / "corpus_symbols.json").read_text())
    all_results = []
    csv_rows = []

    for tid in TINY_TARGETS:
        bin_path = CORPUS_BIN / tid
        gt_funcs = [f for f in syms[tid] if f["name"] != "__mh_execute_header"]
        gt_vas = {int(f["va"], 16) for f in gt_funcs}
        switch_sym = next((f for f in gt_funcs if "tiny_switch" in f["name"]), gt_funcs[0])
        switch_va = switch_sym["va"]
        print(f"\n=== {tid} (GT={len(gt_funcs)} funcs, switch={switch_va}) ===", flush=True)

        zw = bench_zword_tiny(tid, bin_path, switch_va)
        ku = bench_kuna_tiny(tid, bin_path, switch_va)
        gh = bench_ghidra_tiny(tid, bin_path, switch_va)

        for entry in (zw, ku, gh):
            rec_vas = set()
            for v in entry.get("recovered_vas", []):
                try:
                    rec_vas.add(int(v, 16))
                except Exception:
                    pass
            gt_hits = len(gt_vas & rec_vas)
            entry["gt_funcs"] = len(gt_funcs)
            entry["gt_hits"] = gt_hits
            entry["gt_recall"] = round(gt_hits / len(gt_funcs), 4) if gt_funcs else 0.0
            all_results.append(entry)
            print(
                f"  {entry['engine']:6s}: sweep_cold={entry['sweep_cold_ms']:8.1f}ms "
                f"med={str(entry['sweep_stats']['median']):>8s}ms "
                f"rss={entry['sweep_peak_rss_mib']:6.1f}MiB "
                f"rec={entry['recovered_funcs']:2d} ok={entry['decompiled_ok']:2d} "
                f"gt_hits={gt_hits}/{len(gt_funcs)}",
                flush=True,
            )
            csv_rows.append({
                "target": tid,
                "engine": entry["engine"],
                "gt_funcs": len(gt_funcs),
                "recovered_funcs": entry["recovered_funcs"],
                "decompiled_ok": entry["decompiled_ok"],
                "gt_hits": gt_hits,
                "gt_recall": entry["gt_recall"],
                "sweep_cold_ms": entry["sweep_cold_ms"],
                "sweep_median_ms": entry["sweep_stats"]["median"],
                "sweep_p95_ms": entry["sweep_stats"]["p95"],
                "sweep_min_ms": entry["sweep_stats"]["min"],
                "sweep_max_ms": entry["sweep_stats"]["max"],
                "sweep_peak_rss_mib": entry["sweep_peak_rss_mib"],
                "sweep_peak_footprint_mib": entry["sweep_peak_footprint_mib"],
                "fn_switch_cold_ms": (
                    entry.get("fn_cold_default_stats", {}).get("median")
                    if entry["engine"] == "zword"
                    else entry.get("fn_cold_stats", {}).get("median")
                    if entry["engine"] == "kuna"
                    else entry.get("cold_ready_ms")
                ),
                "fn_switch_fast_ms": (
                    entry.get("fn_warm_stats", {}).get("median")
                    if entry["engine"] == "zword"
                    else entry.get("fn_cold_stats", {}).get("median")
                    if entry["engine"] == "kuna"
                    else entry.get("warm_fn_switch_ms")
                ),
            })

    uni = probe_universal()
    out = {"targets": all_results, "universal_probe": uni}
    (OUT_DIR / "suite1_tiny.json").write_text(json.dumps(out, indent=2))
    with open(OUT_DIR / "suite1_tiny.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(csv_rows[0].keys()))
        w.writeheader()
        w.writerows(csv_rows)
    print("\nSaved suite1_tiny.json and suite1_tiny.csv", flush=True)


if __name__ == "__main__":
    main()
