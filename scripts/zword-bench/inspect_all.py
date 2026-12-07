#!/usr/bin/env python3
"""Forensic inspection of Suites 1-4 results for the Phase 1.3 benchmark report."""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from bench_common import CORPUS_BIN, DATA_DIR, KUNA_BIN, OUT_DIR, ZWORD_BIN, run_ghidra, run_timed

# 1. Suite 4 full summary + compile error classification
db = json.loads((OUT_DIR / "suite4_decbench.json").read_text())
db_code = json.loads((OUT_DIR / "suite4_decbench_code.json").read_text())

print("=== SUITE 4 DECBENCH SUMMARY ===")
print(json.dumps(db["summary"], indent=2))

print("\n=== SUITE 4 ELF64-x86-64 (20 funcs) BY ENGINE & ERROR TYPE ===")
for eng in ["zword_default", "zword_assume", "kuna", "ghidra"]:
    sub = [r for r in db["rows"] if r["format"] == "ELF64-x86-64" and r["engine"] == eng]
    ok_n = sum(1 for r in sub if r["ok"])
    cc_n = sum(1 for r in sub if r["raw_compiles"])
    errs = [r["first_compile_error"] for r in sub if r["ok"] and not r["raw_compiles"]]
    non_c = [e for e in errs if "expected" in e or "invalid" in e or "redefinition" in e or "incomplete" in e]
    undecl = [e for e in errs if e not in non_c]
    print(f"  {eng:14s}: ok={ok_n}/20 raw_cc={cc_n}/20 undecl_sym={len(undecl)} syntax_or_type={len(non_c)}")
    for r in sub:
        if r["ok"] and not r["raw_compiles"]:
            print(f"    {r['binary']} ({r['opt']:11s} {r['project']:16s}): {r['first_compile_error']}")

print("\n=== SUITE 4 ELF64-x86-64 BY OPT LEVEL ===")
for opt in ["O0", "O2-noinline", "O2"]:
    print(f"  OPT={opt}:")
    for eng in ["zword_default", "kuna", "ghidra"]:
        sub = [r for r in db["rows"] if r["format"] == "ELF64-x86-64" and r["opt"] == opt and r["engine"] == eng]
        ok_sub = [r for r in sub if r["ok"]]
        lines = sum(r["lines"] for r in ok_sub)
        gotos = sum(r["gotos"] for r in ok_sub)
        unks = sum(r["unknowns"] for r in ok_sub)
        dats = sum(r["dat_placeholders"] for r in ok_sub)
        unaff = sum(r["unaff_or_in"] for r in ok_sub)
        part = sum(1 for r in ok_sub if r["status"] == "partial")
        print(f"    {eng:14s}: ok={len(ok_sub)}/{len(sub)} partial={part} lines={lines:4d} gotos={gotos:2d} unk={unks:3d} DAT={dats:3d} unaff={unaff:2d}")

# 2. Check Suite 2 Lua sweep complete/partial/failed breakdown
s2 = json.loads((OUT_DIR / "suite2_lua.json").read_text())
print("\n=== SUITE 2 LUA SWEEP STATUS BREAKDOWN ===")
for sw in s2["sweeps"]:
    zw = sw["zword"]
    ku = sw["kuna"]
    gh = sw["ghidra"]
    print(
        f"  {sw['target']:26s} | zword: {zw['cold_ms']:.0f}ms ({zw['peak_rss_mib']}MiB) "
        f"complete={zw['complete']} partial={zw['partial']} failed={zw['failed']} total={zw['recovered_funcs']} recall={zw['gt_recall']} | "
        f"kuna: {ku['cold_ms']:.0f}ms ({ku['peak_rss_mib']}MiB) ok={ku['decompiled_ok']}/{ku['recovered_funcs']} fail={ku['failed']} recall={ku['gt_recall']} | "
        f"ghidra: {gh['cold_ms']:.0f}ms ({gh['peak_rss_mib']}MiB) ok={gh['decompiled_ok']}/{gh['recovered_funcs']} fail={gh['failed']} recall={gh['gt_recall']}"
    )

# 3. Inspect luaV_execute on elf-x86_64-lua-stripped across all 3 engines
syms = json.loads((DATA_DIR / "corpus_symbols.json").read_text())
luav_va = next(f["va"] for f in syms["elf-x86_64-lua-debug"] if f["name"] == "luaV_execute")
bin_lua = CORPUS_BIN / "elf-x86_64-lua-stripped"
print(f"\n=== luaV_execute INSPECTION (elf-x86_64-lua-stripped @ {luav_va}) ===")
tmp = Path(tempfile.mkdtemp(prefix="inspect_luav_"))
try:
    rz = run_timed([ZWORD_BIN, "decompile", "--store", tmp / "s", "--budget-ms", "30000", bin_lua, luav_va])
    dz = json.loads(rz["stdout"])
    zc = dz.get("pseudocode") or ""
    print(f"  zword: status={dz.get('status')} analysis={dz.get('analysis_status')} complete_text={dz.get('complete_text')} lines={len(zc.splitlines())} chars={len(zc)} decomp_meta={dz.get('decompilation')}")
    print("  zword head:", "\n    ".join(zc.splitlines()[:12]))

    rk = run_timed([KUNA_BIN, "decompile", bin_lua, luav_va, "--addr", "--json", "--omit", "aliases,ranges,line_mappings,types", "--max-fn-seconds", "30"])
    dk = json.loads(rk["stdout"])
    kf0 = dk["functions"][0]
    kc = kf0.get("code") or ""
    print(f"  kuna : size={kf0.get('size')} err={kf0.get('error')} warnings={len(kf0.get('warnings', []))} gotos={kf0.get('unstructured_gotos')} lines={len(kc.splitlines())} chars={len(kc)}")

    out_gh = tmp / "gh.json"
    rg = run_ghidra(bin_lua, "targets", [luav_va, out_gh, "30"], out_gh, timeout=180)
    gf0 = rg["parsed"]["results"][0]
    gc = gf0.get("code") or ""
    print(f"  ghidra: ok={gf0.get('ok')} ms={gf0.get('ms')} err={gf0.get('error')} lines={len(gc.splitlines())} chars={len(gc)}")
    print("  ghidra head:", "\n    ".join(gc.splitlines()[:12]))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

# 4. Verify rotl13 with zword rotate macros
print("\n=== VERIFY ROTL13 WITH ZWORD ROTATE HELPERS ===")
vcode = json.loads((OUT_DIR / "suite3_verify_code.json").read_text())
rot_shim = """
#include <stdint.h>
#include <stdio.h>
static inline uint64_t __rotate_left64(uint64_t x, unsigned int r) { r &= 63u; return r ? ((x << r) | (x >> (64u - r))) : x; }
static inline uint64_t __rotate_right64(uint64_t x, unsigned int r) { r &= 63u; return r ? ((x >> r) | (x << (64u - r))) : x; }
"""
for tid in ["elf-x86_64-verify", "elf-aarch64-verify"]:
    code = vcode[tid]["zword"]["rotl13"]
    tmp = Path(tempfile.mkdtemp(prefix="rot_"))
    try:
        src = rot_shim + code + """
int main(void) {
    uint64_t s = 0x123456789abcdef0ULL;
    for (int i = 0; i < 1000; i++) {
        uint64_t a = s; s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        uint64_t expect = (a << 13) | (a >> 51);
        if (rotl13(a) != expect) return 1;
    }
    printf("PASS 1000/1000\\n");
    return 0;
}
"""
        (tmp / "t.c").write_text(src)
        cc = subprocess.run(["clang", "-O1", str(tmp / "t.c"), "-o", str(tmp / "t")], capture_output=True, text=True)
        run = subprocess.run([str(tmp / "t")], capture_output=True, text=True) if cc.returncode == 0 else None
        print(f"  {tid} zword rotl13 + rotate macros: cc={cc.returncode} out={run.stdout.strip() if run else cc.stderr[:120]}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
