#!/usr/bin/env python3
"""Suite 2: Lua 5.4.8 (debug + stripped) across ELF x86-64, ELF aarch64, Mach-O arm64."""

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

LUA_PAIRS = [
    ("elf-x86_64", "elf-x86_64-lua-debug", "elf-x86_64-lua-stripped"),
    ("elf-aarch64", "elf-aarch64-lua-debug", "elf-aarch64-lua-stripped"),
    ("macho-arm64", "macho-arm64-lua-debug", "macho-arm64-lua-stripped"),
]

# 25 canonical Lua 5.4.8 functions spanning tiny helpers, medium logic, and large VM/parser loops.
TARGET_LUA_NAMES = [
    "lua_checkstack",
    "lua_xmove",
    "lua_absindex",
    "lua_pushlstring",
    "lua_tonumberx",
    "lua_rawgeti",
    "lua_setfield",
    "lua_pcallk",
    "lua_next",
    "luaC_step",
    "luaD_call",
    "luaD_rawrunprotected",
    "luaF_close",
    "luaG_typeerror",
    "luaH_getint",
    "luaH_newkey",
    "luaK_code",
    "luaK_infix",
    "luaL_loadbufferx",
    "luaS_newlstr",
    "luaT_gettm",
    "luaU_undump",
    "luaV_execute",
    "luaY_parser",
    "main",
]


def resolve_lua_sample_vas(syms_list):
    """Map canonical names (handling Mach-O leading '_') to VAs."""
    by_name = {}
    for entry in syms_list:
        n = entry["name"]
        by_name[n] = entry["va"]
        if n.startswith("_"):
            by_name[n[1:]] = entry["va"]
    resolved = []
    for name in TARGET_LUA_NAMES:
        if name in by_name:
            resolved.append({"name": name, "va": by_name[name]})
    # Pad up to 25 if any name was inlined/missing
    if len(resolved) < 25:
        seen = {x["va"] for x in resolved}
        step = max(1, len(syms_list) // 30)
        for entry in syms_list[::step]:
            if entry["name"] in ("__mh_execute_header", "_start", "_start_c"):
                continue
            if entry["va"] not in seen:
                resolved.append({"name": entry["name"], "va": entry["va"]})
                seen.add(entry["va"])
                if len(resolved) == 25:
                    break
    return resolved[:25]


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
        has_code = len(parts) > 2 and bool(parts[2])
        rows.append({"va": va, "status": status, "has_code": has_code})
    return rows


def bench_t0_index(target_id, bin_path, gt_vas):
    """Measure cold T0/index latency, peak RSS, and function recovery."""
    res = {"target": target_id, "gt_funcs": len(gt_vas)}

    # 1) zword prepare --wait (cold + 3 repeats)
    zw_runs = []
    zw_nostr_runs = []
    for i in range(4):
        tmp = Path(tempfile.mkdtemp(prefix="zw_t0_"))
        try:
            r = run_timed([ZWORD_BIN, "prepare", "--store", tmp / "s", "--wait", bin_path])
            zw_runs.append(r)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    for i in range(3):
        tmp = Path(tempfile.mkdtemp(prefix="zw_t0ns_"))
        try:
            r = run_timed([ZWORD_BIN, "prepare", "--store", tmp / "s", "--wait", "--no-strings", bin_path])
            zw_nostr_runs.append(r)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    # Extract zword recovered function count via functions command on one store
    tmp_fc = Path(tempfile.mkdtemp(prefix="zw_fc_"))
    zw_rec_vas = set()
    try:
        r_p = run_timed([ZWORD_BIN, "prepare", "--store", tmp_fc / "s", "--wait", "--no-strings", bin_path])
        bid = None
        if r_p["stdout"].strip():
            try:
                bid = json.loads(r_p["stdout"]).get("binary_id")
            except Exception:
                pass
        if bid:
            offset = 0
            while True:
                rf = run_timed([
                    ZWORD_BIN, "functions", bid, "--store", tmp_fc / "s",
                    "--offset", str(offset), "--limit", "500",
                ])
                if not rf["ok"] or not rf["stdout"].strip():
                    break
                doc = json.loads(rf["stdout"])
                items = doc.get("functions") or doc.get("items") or doc.get("rows") or []
                for it in items:
                    addr = it.get("address") or it.get("entry")
                    if isinstance(addr, str) and addr.startswith("0x"):
                        zw_rec_vas.add(int(addr, 16))
                if len(items) < 500:
                    break
                offset += len(items)
    finally:
        shutil.rmtree(tmp_fc, ignore_errors=True)

    res["zword"] = {
        "prepare_cold_ms": zw_runs[0]["wall_ms"],
        "prepare_stats": summarize([r["wall_ms"] for r in zw_runs[1:] if r["ok"]]),
        "prepare_peak_rss_mib": max((r["peak_rss_mib"] or 0) for r in zw_runs),
        "prepare_nostr_stats": summarize([r["wall_ms"] for r in zw_nostr_runs if r["ok"]]),
        "recovered_funcs": len(zw_rec_vas),
        "gt_hits": len(gt_vas & zw_rec_vas),
        "gt_recall": round(len(gt_vas & zw_rec_vas) / len(gt_vas), 4) if gt_vas else 0.0,
    }

    # 2) kuna functions --json --jobs 1 (cold + 3 repeats)
    ku_runs = []
    ku_rec_vas = set()
    for i in range(4):
        r = run_timed([KUNA_BIN, "functions", bin_path, "--json", "--jobs", "1"])
        ku_runs.append(r)
        if i == 0 and r["stdout"].strip():
            try:
                doc = json.loads(r["stdout"])
                for f in doc.get("functions", []):
                    a = f.get("address")
                    if isinstance(a, int):
                        ku_rec_vas.add(a)
                    elif isinstance(f.get("address_hex"), str):
                        ku_rec_vas.add(int(f["address_hex"], 16))
            except Exception:
                pass
    res["kuna"] = {
        "functions_cold_ms": ku_runs[0]["wall_ms"],
        "functions_stats": summarize([r["wall_ms"] for r in ku_runs[1:] if r["ok"]]),
        "functions_peak_rss_mib": max((r["peak_rss_mib"] or 0) for r in ku_runs),
        "recovered_funcs": len(ku_rec_vas),
        "gt_hits": len(gt_vas & ku_rec_vas),
        "gt_recall": round(len(gt_vas & ku_rec_vas) / len(gt_vas), 4) if gt_vas else 0.0,
    }

    return res


def bench_ondemand_25(target_id, bin_path, sample_funcs):
    """Measure single-function on-demand latency across 25 sampled Lua functions."""
    print(f"  [on-demand 25 funcs] {target_id}...", flush=True)
    results = {"target": target_id, "sample_count": len(sample_funcs)}

    # 1) zword warm store (prepare once, then decompile each of 25 functions)
    tmp_w = Path(tempfile.mkdtemp(prefix="zw_lua_w_"))
    zw_warm_rows = []
    try:
        prep = run_timed([ZWORD_BIN, "prepare", "--store", tmp_w / "s", "--wait", bin_path])
        # Warmup on first function
        run_timed([ZWORD_BIN, "decompile", "--store", tmp_w / "s", bin_path, sample_funcs[0]["va"]])
        # Now measure all 25 functions (first-time decompile of each on warm store, plus cached second call on first 10)
        for sf in sample_funcs:
            r = run_timed([ZWORD_BIN, "decompile", "--store", tmp_w / "s", bin_path, sf["va"]])
            ok = False
            status = None
            if r["ok"] and r["stdout"].strip():
                try:
                    d = json.loads(r["stdout"])
                    status = d.get("status")
                    ok = bool(d.get("pseudocode"))
                except Exception:
                    pass
            zw_warm_rows.append({
                "name": sf["name"], "va": sf["va"], "ok": ok, "status": status,
                "wall_ms": r["wall_ms"], "peak_rss_mib": r["peak_rss_mib"],
            })
        # Also measure cached re-read on warm store (5 functions)
        zw_cached_ms = []
        for sf in sample_funcs[:10]:
            r = run_timed([ZWORD_BIN, "decompile", "--store", tmp_w / "s", bin_path, sf["va"]])
            if r["ok"]:
                zw_cached_ms.append(r["wall_ms"])
    finally:
        shutil.rmtree(tmp_w, ignore_errors=True)

    # 2) zword cold store --assume-entry (fresh store per function, no whole-binary index, matching w-kuna's contract)
    zw_cold_assume_rows = []
    for sf in sample_funcs:
        tmp_c = Path(tempfile.mkdtemp(prefix="zw_lua_ca_"))
        try:
            r = run_timed([
                ZWORD_BIN, "decompile", "--store", tmp_c / "s",
                "--assume-entry", bin_path, sf["va"],
            ])
            ok = False
            status = None
            if r["ok"] and r["stdout"].strip():
                try:
                    d = json.loads(r["stdout"])
                    status = d.get("status")
                    ok = bool(d.get("pseudocode"))
                except Exception:
                    pass
            zw_cold_assume_rows.append({
                "name": sf["name"], "va": sf["va"], "ok": ok, "status": status,
                "wall_ms": r["wall_ms"], "peak_rss_mib": r["peak_rss_mib"],
            })
        finally:
            shutil.rmtree(tmp_c, ignore_errors=True)

    # 3) zword cold store default (first 5 sampled functions, full cold start + index + decompile)
    zw_cold_default_rows = []
    for sf in sample_funcs[:5]:
        tmp_cd = Path(tempfile.mkdtemp(prefix="zw_lua_cd_"))
        try:
            r = run_timed([
                ZWORD_BIN, "decompile", "--store", tmp_cd / "s",
                "--budget-ms", "30000", bin_path, sf["va"],
            ])
            ok = False
            status = None
            if r["ok"] and r["stdout"].strip():
                try:
                    d = json.loads(r["stdout"])
                    status = d.get("status")
                    ok = bool(d.get("pseudocode"))
                except Exception:
                    pass
            zw_cold_default_rows.append({
                "name": sf["name"], "va": sf["va"], "ok": ok, "status": status,
                "wall_ms": r["wall_ms"], "peak_rss_mib": r["peak_rss_mib"],
            })
        finally:
            shutil.rmtree(tmp_cd, ignore_errors=True)

    # 4) kuna cold per-function subprocess (exact w-kuna contract) across all 25 functions
    ku_rows = []
    for sf in sample_funcs:
        r = run_timed([
            KUNA_BIN, "decompile", bin_path, sf["va"],
            "--addr", "--json",
            "--omit", "aliases,ranges,line_mappings,types",
            "--max-fn-seconds", "30",
        ], timeout=60)
        ok = False
        err = None
        if r["stdout"].strip():
            try:
                d = json.loads(r["stdout"])
                if d.get("functions"):
                    f0 = d["functions"][0]
                    ok = bool(f0.get("code")) and not f0.get("error")
                    err = f0.get("error")
                else:
                    err = d.get("error")
            except Exception:
                err = "json_parse_error"
        ku_rows.append({
            "name": sf["name"], "va": sf["va"], "ok": ok, "error": err,
            "wall_ms": r["wall_ms"], "peak_rss_mib": r["peak_rss_mib"],
            "peak_footprint_mib": r["peak_footprint_mib"],
        })

    # 5) ghidra warm-session targets (exact w-ghidra model) across all 25 functions
    out_gh = OUT_DIR / f"tmp_gh_lua25_{target_id}.json"
    vas_csv = ",".join(sf["va"] for sf in sample_funcs)
    r_gh = run_ghidra(bin_path, "targets", [vas_csv, out_gh, "30"], out_gh, timeout=300)
    gh_rows = []
    if r_gh.get("parsed"):
        for sf, item in zip(sample_funcs, r_gh["parsed"].get("results", [])):
            gh_rows.append({
                "name": sf["name"],
                "va": sf["va"],
                "ok": item.get("ok", False),
                "ms": item.get("ms"),
                "error": item.get("error"),
            })
    if out_gh.exists():
        out_gh.unlink()

    results["zword_warm"] = {
        "prepare_ms": prep["wall_ms"],
        "ok_count": sum(1 for x in zw_warm_rows if x["ok"]),
        "stats": summarize([x["wall_ms"] for x in zw_warm_rows if x["ok"]]),
        "cached_re_read_stats": summarize(zw_cached_ms),
        "peak_rss_mib": max((x["peak_rss_mib"] or 0) for x in zw_warm_rows),
        "rows": zw_warm_rows,
    }
    results["zword_cold_assume"] = {
        "ok_count": sum(1 for x in zw_cold_assume_rows if x["ok"]),
        "stats": summarize([x["wall_ms"] for x in zw_cold_assume_rows if x["ok"]]),
        "peak_rss_mib": max((x["peak_rss_mib"] or 0) for x in zw_cold_assume_rows),
        "rows": zw_cold_assume_rows,
    }
    results["zword_cold_default_5"] = {
        "ok_count": sum(1 for x in zw_cold_default_rows if x["ok"]),
        "stats": summarize([x["wall_ms"] for x in zw_cold_default_rows if x["ok"]]),
        "peak_rss_mib": max((x["peak_rss_mib"] or 0) for x in zw_cold_default_rows),
        "rows": zw_cold_default_rows,
    }
    results["kuna_cold"] = {
        "ok_count": sum(1 for x in ku_rows if x["ok"]),
        "stats": summarize([x["wall_ms"] for x in ku_rows if x["ok"]]),
        "peak_rss_mib": max((x["peak_rss_mib"] or 0) for x in ku_rows),
        "rows": ku_rows,
    }
    results["ghidra_session"] = {
        "total_wall_ms": r_gh["wall_ms"],
        "cold_ready_ms": r_gh["cold_ready_ms"],
        "ghidra_total_funcs": r_gh["ghidra_total_funcs"],
        "peak_rss_mib": r_gh["peak_rss_mib"],
        "peak_footprint_mib": r_gh["peak_footprint_mib"],
        "ok_count": sum(1 for x in gh_rows if x["ok"]),
        "warm_fn_stats": summarize([x["ms"] for x in gh_rows if x["ok"]]),
        "rows": gh_rows,
    }

    print(
        f"    zword warm med={results['zword_warm']['stats']['median']}ms (p95={results['zword_warm']['stats']['p95']}ms, ok={results['zword_warm']['ok_count']}/25, rss={results['zword_warm']['peak_rss_mib']}MiB)\n"
        f"    zword cold --assume-entry med={results['zword_cold_assume']['stats']['median']}ms (p95={results['zword_cold_assume']['stats']['p95']}ms, ok={results['zword_cold_assume']['ok_count']}/25, rss={results['zword_cold_assume']['peak_rss_mib']}MiB)\n"
        f"    kuna cold med={results['kuna_cold']['stats']['median']}ms (p95={results['kuna_cold']['stats']['p95']}ms, ok={results['kuna_cold']['ok_count']}/25, rss={results['kuna_cold']['peak_rss_mib']}MiB)\n"
        f"    ghidra cold_ready={results['ghidra_session']['cold_ready_ms']}ms warm_fn med={results['ghidra_session']['warm_fn_stats']['median']}ms (p95={results['ghidra_session']['warm_fn_stats']['p95']}ms, ok={results['ghidra_session']['ok_count']}/25, rss={results['ghidra_session']['peak_rss_mib']}MiB)",
        flush=True,
    )
    return results


def bench_lua_sweep(target_id, bin_path, gt_vas):
    """Whole-binary single-core sweep of Lua across zword, kuna, ghidra."""
    print(f"  [whole-binary sweep] {target_id}...", flush=True)
    out = {"target": target_id, "gt_funcs": len(gt_vas)}

    # zword sweep-export --workers 1 (cold + 2 repeats)
    zw_runs = []
    zw_rows = None
    for i in range(3):
        tmp = Path(tempfile.mkdtemp(prefix="zw_lsw_"))
        try:
            tsv = tmp / "out.tsv"
            r = run_timed([
                ZWORD_BIN, "sweep-export", "--store", tmp / "s",
                "--workers", "1", "--output", tsv, bin_path,
            ], timeout=300)
            if i == 0:
                zw_rows = parse_zword_sweep_tsv(tsv)
            zw_runs.append({
                "run": i, "ok": r["ok"], "wall_ms": r["wall_ms"],
                "peak_rss_mib": r["peak_rss_mib"], "peak_footprint_mib": r["peak_footprint_mib"],
            })
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    zw_rows = zw_rows or []
    zw_vas = {int(x["va"], 16) for x in zw_rows if x["va"].startswith("0x")}
    out["zword"] = {
        "cold_ms": zw_runs[0]["wall_ms"],
        "stats": summarize([r["wall_ms"] for r in zw_runs[1:] if r["ok"]]),
        "peak_rss_mib": max((r["peak_rss_mib"] or 0) for r in zw_runs),
        "peak_footprint_mib": max((r["peak_footprint_mib"] or 0) for r in zw_runs),
        "recovered_funcs": len(zw_rows),
        "decompiled_ok": sum(1 for x in zw_rows if x["has_code"]),
        "complete": sum(1 for x in zw_rows if x["status"] == "complete"),
        "partial": sum(1 for x in zw_rows if x["status"] == "partial"),
        "failed": sum(1 for x in zw_rows if x["status"] in ("failed", "unsupported")),
        "gt_hits": len(gt_vas & zw_vas),
        "gt_recall": round(len(gt_vas & zw_vas) / len(gt_vas), 4) if gt_vas else 0.0,
        "runs": zw_runs,
    }

    # kuna decompile-all --jobs 1 (cold + 1 repeat)
    ku_runs = []
    ku_doc = None
    for i in range(2):
        r = run_timed([
            KUNA_BIN, "decompile-all", bin_path, "--json", "--jobs", "1",
            "--omit", "aliases,ranges,line_mappings,types", "--max-fn-seconds", "30",
        ], timeout=600)
        if i == 0 and r["stdout"].strip():
            try:
                ku_doc = json.loads(r["stdout"])
            except Exception:
                ku_doc = None
        ku_runs.append({
            "run": i, "ok": r["ok"], "wall_ms": r["wall_ms"],
            "peak_rss_mib": r["peak_rss_mib"], "peak_footprint_mib": r["peak_footprint_mib"],
            "timed_out": r["timed_out"],
        })
    ku_funcs = ku_doc.get("functions", []) if isinstance(ku_doc, dict) else []
    ku_vas = {f["address"] for f in ku_funcs if isinstance(f.get("address"), int)}
    out["kuna"] = {
        "cold_ms": ku_runs[0]["wall_ms"],
        "stats": summarize([r["wall_ms"] for r in ku_runs if r["ok"]]),
        "peak_rss_mib": max((r["peak_rss_mib"] or 0) for r in ku_runs),
        "peak_footprint_mib": max((r["peak_footprint_mib"] or 0) for r in ku_runs),
        "recovered_funcs": len(ku_funcs),
        "decompiled_ok": sum(1 for f in ku_funcs if f.get("code") and not f.get("error")),
        "failed": sum(1 for f in ku_funcs if f.get("error") or not f.get("code")),
        "gt_hits": len(gt_vas & ku_vas),
        "gt_recall": round(len(gt_vas & ku_vas) / len(gt_vas), 4) if gt_vas else 0.0,
        "runs": ku_runs,
    }

    # ghidra sweep (single cold run, 600s timeout)
    out_gh = OUT_DIR / f"tmp_gh_luasw_{target_id}.json"
    r_gh = run_ghidra(bin_path, "sweep", [out_gh, "30"], out_gh, timeout=600)
    gh_funcs = r_gh["parsed"].get("results", []) if r_gh.get("parsed") else []
    gh_vas = {int(f["va"], 16) for f in gh_funcs if isinstance(f.get("va"), str) and f["va"].startswith("0x")}
    # Account for PIE rebase in Ghidra if needed
    gh_base = int(r_gh["ghidra_image_base"], 16) if r_gh.get("ghidra_image_base") else 0
    gh_hits = max(len(gt_vas & gh_vas), len(gt_vas & {v - gh_base for v in gh_vas if v >= gh_base}))
    if out_gh.exists():
        out_gh.unlink()
    out["ghidra"] = {
        "cold_ms": r_gh["wall_ms"],
        "cold_ready_ms": r_gh["cold_ready_ms"],
        "peak_rss_mib": r_gh["peak_rss_mib"],
        "peak_footprint_mib": r_gh["peak_footprint_mib"],
        "timed_out": r_gh["timed_out"],
        "recovered_funcs": len(gh_funcs),
        "decompiled_ok": sum(1 for f in gh_funcs if f.get("ok") and f.get("code")),
        "failed": sum(1 for f in gh_funcs if not (f.get("ok") and f.get("code"))),
        "gt_hits": gh_hits,
        "gt_recall": round(gh_hits / len(gt_vas), 4) if gt_vas else 0.0,
        "warm_fn_stats": summarize([f["ms"] for f in gh_funcs if f.get("ok")]),
    }

    print(
        f"    SWEEP zword={out['zword']['cold_ms']:.0f}ms ({out['zword']['peak_rss_mib']}MiB, {out['zword']['decompiled_ok']}/{out['zword']['recovered_funcs']}, recall={out['zword']['gt_recall']})\n"
        f"    SWEEP kuna ={out['kuna']['cold_ms']:.0f}ms ({out['kuna']['peak_rss_mib']}MiB, {out['kuna']['decompiled_ok']}/{out['kuna']['recovered_funcs']}, recall={out['kuna']['gt_recall']})\n"
        f"    SWEEP ghidra={out['ghidra']['cold_ms']:.0f}ms ({out['ghidra']['peak_rss_mib']}MiB, {out['ghidra']['decompiled_ok']}/{out['ghidra']['recovered_funcs']}, recall={out['ghidra']['gt_recall']})",
        flush=True,
    )
    return out


def main():
    syms = json.loads((DATA_DIR / "corpus_symbols.json").read_text())
    t0_results = []
    ondemand_results = []
    sweep_results = []

    for arch_key, dbg_id, str_id in LUA_PAIRS:
        gt_syms = [f for f in syms[dbg_id] if f["name"] != "__mh_execute_header"]
        gt_vas = {int(f["va"], 16) for f in gt_syms}
        sample_funcs = resolve_lua_sample_vas(gt_syms)
        print(f"\n=== LUA {arch_key} (GT={len(gt_vas)} funcs, sampled={len(sample_funcs)}) ===", flush=True)

        # T0 index on both debug and stripped
        t0_results.append(bench_t0_index(dbg_id, CORPUS_BIN / dbg_id, gt_vas))
        t0_results.append(bench_t0_index(str_id, CORPUS_BIN / str_id, gt_vas))

        # On-demand 25 functions on stripped (all 3 arches) + debug (elf-x86_64)
        ondemand_results.append(bench_ondemand_25(str_id, CORPUS_BIN / str_id, sample_funcs))
        if arch_key == "elf-x86_64":
            ondemand_results.append(bench_ondemand_25(dbg_id, CORPUS_BIN / dbg_id, sample_funcs))

        # Whole-binary sweep on stripped (all 3 arches) + debug (elf-x86_64)
        sweep_results.append(bench_lua_sweep(str_id, CORPUS_BIN / str_id, gt_vas))
        if arch_key == "elf-x86_64":
            sweep_results.append(bench_lua_sweep(dbg_id, CORPUS_BIN / dbg_id, gt_vas))

    out = {
        "t0_index": t0_results,
        "ondemand_25": ondemand_results,
        "sweeps": sweep_results,
    }
    (OUT_DIR / "suite2_lua.json").write_text(json.dumps(out, indent=2))

    # Write flat CSVs for on-demand and sweeps
    od_rows = []
    for item in ondemand_results:
        tid = item["target"]
        for mode, key in [
            ("zword_warm", "zword_warm"),
            ("zword_cold_assume", "zword_cold_assume"),
            ("kuna_cold", "kuna_cold"),
        ]:
            st = item[key]["stats"]
            od_rows.append({
                "target": tid, "engine_mode": mode,
                "ok_count": item[key]["ok_count"], "total": item["sample_count"],
                "min_ms": st["min"], "median_ms": st["median"], "mean_ms": st["mean"],
                "p95_ms": st["p95"], "max_ms": st["max"],
                "peak_rss_mib": item[key]["peak_rss_mib"],
            })
        gh = item["ghidra_session"]
        st = gh["warm_fn_stats"]
        od_rows.append({
            "target": tid, "engine_mode": "ghidra_warm_session",
            "ok_count": gh["ok_count"], "total": item["sample_count"],
            "min_ms": st["min"], "median_ms": st["median"], "mean_ms": st["mean"],
            "p95_ms": st["p95"], "max_ms": st["max"],
            "peak_rss_mib": gh["peak_rss_mib"],
        })
    with open(OUT_DIR / "suite2_lua_ondemand.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(od_rows[0].keys()))
        w.writeheader()
        w.writerows(od_rows)

    sw_rows = []
    for item in sweep_results:
        tid = item["target"]
        for eng in ("zword", "kuna", "ghidra"):
            e = item[eng]
            sw_rows.append({
                "target": tid, "engine": eng, "gt_funcs": item["gt_funcs"],
                "recovered_funcs": e["recovered_funcs"], "decompiled_ok": e["decompiled_ok"],
                "failed": e["failed"], "gt_hits": e["gt_hits"], "gt_recall": e["gt_recall"],
                "cold_ms": e["cold_ms"], "peak_rss_mib": e["peak_rss_mib"],
                "peak_footprint_mib": e["peak_footprint_mib"],
            })
    with open(OUT_DIR / "suite2_lua_sweep.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(sw_rows[0].keys()))
        w.writeheader()
        w.writerows(sw_rows)

    print("\nSaved suite2_lua.json, suite2_lua_ondemand.csv, suite2_lua_sweep.csv", flush=True)


if __name__ == "__main__":
    main()
