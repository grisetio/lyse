#!/usr/bin/env python3
"""Suite 3: Functional compile & re-execution fidelity on elf-x86_64-verify & elf-aarch64-verify."""

import csv
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from bench_common import (
    DATA_DIR,
    OUT_DIR,
    CORPUS_BIN,
    KUNA_BIN,
    ZWORD_BIN,
    analyze_c_metrics,
    run_ghidra,
    run_timed,
)

VERIFY_TARGETS = ["elf-x86_64-verify", "elf-aarch64-verify"]
VERIFY_FUNCS = [
    ("add_xor", 2),
    ("rotl13", 1),
    ("sat_mul", 2),
    ("parity", 1),
    ("gcd", 2),
    ("fnv1a", 1),
    ("branchy", 2),
    ("collatz", 1),
    ("const_table", 1),
]

SHIM_HEADER = r"""
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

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

#define CONCAT44(hi, lo) ((((uint64_t)(uint32_t)(hi)) << 32) | (uint64_t)(uint32_t)(lo))
#define ZEXT48(x) ((uint64_t)(uint32_t)(x))
#define SEXT48(x) ((int64_t)(int32_t)(x))
#define SUB84(x, off) ((uint32_t)((uint64_t)(x) >> ((off) * 8)))
#define SUB81(x, off) ((uint8_t)((uint64_t)(x) >> ((off) * 8)))

const uint64_t verify_const_table[16] = {
    0x243f6a8885a308d3ULL, 0x13198a2e03707344ULL,
    0xa4093822299f31d0ULL, 0x082efa98ec4e6c89ULL,
    0x452821e638d01377ULL, 0xbe5466cf34e90c6cULL,
    0xc0ac29b7c97c50ddULL, 0x3f84d5b5b5470917ULL,
    0x9216d5d98979fb1bULL, 0xd1310ba698dfb5acULL,
    0x2ffd72dbd01adfb7ULL, 0xb8e1afed6a267e96ULL,
    0xba7c9045f12c7f99ULL, 0x24a19947b3916cf7ULL,
    0x0801f2e2858efc16ULL, 0x636920d871574e69ULL,
};

// Reference ground truth from tests/corpus/src/verify/verify.c
static uint64_t ref_add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33ULL; }
static uint64_t ref_rotl13(uint64_t a) { return (a << 13) | (a >> 51); }
static uint64_t ref_sat_mul(uint64_t a, uint64_t b) {
    uint64_t x = (a & 0xffffULL) * (b & 0xffffULL);
    return x > 100000ULL ? 100000ULL : x;
}
static uint64_t ref_parity(uint64_t a) {
    uint64_t p = 0;
    while (a) { p ^= a & 1ULL; a >>= 1; }
    return p;
}
static uint64_t ref_gcd(uint64_t a, uint64_t b) {
    while (b) { uint64_t t = a % b; a = b; b = t; }
    return a;
}
static uint64_t ref_fnv1a(uint64_t a) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (int i = 0; i < 8; i++) { h ^= (a >> (8 * i)) & 0xffULL; h *= 0x100000001b3ULL; }
    return h;
}
static uint64_t ref_branchy(uint64_t a, uint64_t b) {
    if (a < b) return b - a;
    if (a == b) return 7ULL;
    return (a ^ b) & 0xffULL;
}
static uint64_t ref_collatz(uint64_t a) {
    uint64_t n = (a & 0xffffULL) + 1ULL, s = 0;
    while (n != 1ULL && s < 64ULL) { n = (n & 1ULL) ? (3ULL * n + 1ULL) : (n / 2ULL); s++; }
    return s;
}
static uint64_t ref_const_table(uint64_t a) {
    uint64_t lo = verify_const_table[a & 15ULL];
    uint64_t hi = verify_const_table[(a >> 4) & 15ULL];
    return (lo ^ hi) + a;
}
"""

DRIVER_TEMPLATE = r"""
static uint64_t splitmix64(uint64_t *state) {{
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}}

int main(void) {{
    static const uint64_t edges[] = {{
        0ULL, 1ULL, 2ULL, 3ULL, 7ULL, 15ULL, 16ULL, 42ULL,
        0xffULL, 0x100ULL, 0xffffULL, 0x10000ULL,
        0x7fffffffULL, 0x80000000ULL, 0xffffffffULL,
        0x100000000ULL, 0x7fffffffffffffffULL, 0xffffffffffffffffULL
    }};
    const int n_edges = (int)(sizeof(edges) / sizeof(edges[0]));
    uint64_t rng = 0x123456789abcdef0ULL;
    int total = 0, passed = 0;
    for (int i = 0; i < 1000; i++) {{
        uint64_t a = (i < n_edges) ? edges[i] : splitmix64(&rng);
        uint64_t b = (i < n_edges) ? edges[(i * 7 + 3) % n_edges] : splitmix64(&rng);
        // For edge pairs also test a == b, a < b, a > b
        if (i == n_edges) {{ a = 42ULL; b = 42ULL; }}
        if (i == n_edges + 1) {{ a = 0ULL; b = 0ULL; }}
        if (i == n_edges + 2) {{ a = 100ULL; b = 0ULL; }}
        if (i == n_edges + 3) {{ a = 0ULL; b = 100ULL; }}
        uint64_t expect = {ref_call};
        uint64_t got = (uint64_t)({decompiled_call});
        total++;
        if (got == expect) {{
            passed++;
        }} else if (total - passed <= 3) {{
            fprintf(stderr, "MISMATCH i=%d a=0x%llx b=0x%llx expect=0x%llx got=0x%llx\n",
                i, (unsigned long long)a, (unsigned long long)b,
                (unsigned long long)expect, (unsigned long long)got);
        }}
    }}
    printf("PASS %d/%d\n", passed, total);
    return (passed == total) ? 0 : 1;
}}
"""


def extract_c_func_name(code, fallback):
    """Find the defined function name in decompiled C output."""
    # Match header line before '{'
    m = re.search(r"^\s*(?:[A-Za-z_][A-Za-z0-9_\s\*]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*\{", code, re.M)
    if m:
        return m.group(1)
    # Multi-line signature (Ghidra puts '{' on its own line)
    m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*\([^\)]*\)\s*\n\s*\{", code, re.M)
    if m:
        return m.group(1)
    return fallback


def compile_and_test(func_name, arity, code):
    """Compile decompiled C with minimal typedef shim and run 1,000 differential test cases."""
    if not code or not code.strip():
        return {"decompiled": False, "compiled": False, "exec_ok": False, "passed": 0, "total": 1000, "reason": "empty_code"}

    # Clean Ghidra calling convention annotations if present (never alter body)
    cleaned = re.sub(r"\b(?:__cdecl|__stdcall|__fastcall|processEntry)\b", "", code)
    c_fn_name = extract_c_func_name(cleaned, func_name)

    ref_call = f"ref_{func_name}(a)" if arity == 1 else f"ref_{func_name}(a, b)"
    dec_call = f"{c_fn_name}(a)" if arity == 1 else f"{c_fn_name}(a, b)"

    src = SHIM_HEADER + "\n// --- DECOMPILED OUTPUT ---\n" + cleaned + "\n" + DRIVER_TEMPLATE.format(
        ref_call=ref_call, decompiled_call=dec_call
    )

    tmp = Path(tempfile.mkdtemp(prefix="verify_exec_"))
    try:
        c_file = tmp / "test.c"
        bin_file = tmp / "test_bin"
        c_file.write_text(src)
        cc = subprocess.run(
            ["clang", "-std=gnu11", "-O1", "-Wno-everything", str(c_file), "-o", str(bin_file)],
            capture_output=True, text=True, timeout=30,
        )
        if cc.returncode != 0:
            err_lines = [l for l in cc.stderr.splitlines() if "error:" in l][:3]
            return {
                "decompiled": True, "compiled": False, "exec_ok": False,
                "passed": 0, "total": 1000,
                "reason": "compile_error: " + " | ".join(err_lines) if err_lines else cc.stderr[:250],
            }
        try:
            run = subprocess.run([str(bin_file)], capture_output=True, text=True, timeout=3)
            m = re.search(r"PASS (\d+)/(\d+)", run.stdout)
            if m:
                p, t = int(m.group(1)), int(m.group(2))
                return {
                    "decompiled": True, "compiled": True, "exec_ok": (p == t and run.returncode == 0),
                    "passed": p, "total": t,
                    "reason": "pass" if p == t else f"wrong_output ({p}/{t}): {run.stderr.strip()[:200]}",
                }
            return {
                "decompiled": True, "compiled": True, "exec_ok": False,
                "passed": 0, "total": 1000,
                "reason": f"crash_rc_{run.returncode}: {run.stderr.strip()[:200]}",
            }
        except subprocess.TimeoutExpired:
            return {
                "decompiled": True, "compiled": True, "exec_ok": False,
                "passed": 0, "total": 1000, "reason": "exec_timeout_infinite_loop",
            }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    syms = json.loads((DATA_DIR / "corpus_symbols.json").read_text())
    all_rows = []
    raw_code = {}

    for tid in VERIFY_TARGETS:
        bin_path = CORPUS_BIN / tid
        va_by_name = {f["name"]: f["va"] for f in syms[tid]}
        print(f"\n=== VERIFY {tid} ===", flush=True)

        # Decompile all 9 functions via zword (warm store)
        zw_codes = {}
        tmp_zw = Path(tempfile.mkdtemp(prefix="zw_ver_"))
        try:
            run_timed([ZWORD_BIN, "prepare", "--store", tmp_zw / "s", "--wait", bin_path])
            for fname, _ in VERIFY_FUNCS:
                va = va_by_name[fname]
                r = run_timed([ZWORD_BIN, "decompile", "--store", tmp_zw / "s", bin_path, va])
                code, status = "", "error"
                if r["ok"] and r["stdout"].strip():
                    d = json.loads(r["stdout"])
                    code = d.get("pseudocode") or ""
                    status = d.get("status") or "unknown"
                zw_codes[fname] = (code, status, r["wall_ms"])
        finally:
            shutil.rmtree(tmp_zw, ignore_errors=True)

        # Decompile all 9 functions via kuna
        ku_codes = {}
        for fname, _ in VERIFY_FUNCS:
            va = va_by_name[fname]
            r = run_timed([
                KUNA_BIN, "decompile", bin_path, va,
                "--addr", "--json", "--omit", "aliases,ranges,line_mappings,types",
                "--max-fn-seconds", "30",
            ])
            code, err = "", None
            if r["stdout"].strip():
                try:
                    d = json.loads(r["stdout"])
                    if d.get("functions"):
                        code = d["functions"][0].get("code") or ""
                        err = d["functions"][0].get("error")
                except Exception as e:
                    err = str(e)
            ku_codes[fname] = (code, "ok" if (code and not err) else str(err), r["wall_ms"])

        # Decompile all 9 functions via ghidra
        out_gh = OUT_DIR / f"tmp_gh_verify_{tid}.json"
        vas_csv = ",".join(va_by_name[fn] for fn, _ in VERIFY_FUNCS)
        r_gh = run_ghidra(bin_path, "targets", [vas_csv, out_gh, "30"], out_gh, timeout=180)
        gh_codes = {}
        if r_gh.get("parsed"):
            for (fname, _), item in zip(VERIFY_FUNCS, r_gh["parsed"].get("results", [])):
                gh_codes[fname] = (item.get("code") or "", "ok" if item.get("ok") else str(item.get("error")), item.get("ms"))
        if out_gh.exists():
            out_gh.unlink()

        raw_code[tid] = {"zword": {}, "kuna": {}, "ghidra": {}}
        for fname, arity in VERIFY_FUNCS:
            for eng, cmap in [("zword", zw_codes), ("kuna", ku_codes), ("ghidra", gh_codes)]:
                code, status, ms = cmap.get(fname, ("", "missing", None))
                raw_code[tid][eng][fname] = code
                res = compile_and_test(fname, arity, code)
                metrics = analyze_c_metrics(code)
                row = {
                    "target": tid,
                    "function": fname,
                    "arity": arity,
                    "va": va_by_name[fname],
                    "engine": eng,
                    "engine_status": status,
                    "decompile_ms": ms,
                    "decompiled": res["decompiled"],
                    "compiled": res["compiled"],
                    "exec_pass": res["exec_ok"],
                    "passed_cases": res["passed"],
                    "total_cases": res["total"],
                    "reason": res["reason"],
                    **metrics,
                }
                all_rows.append(row)
                mark = "PASS" if res["exec_ok"] else ("COMP" if res["compiled"] else "FAIL")
                print(f"  {eng:6s} {fname:12s}: {mark:4s} ({res['passed']:4d}/1000) gotos={metrics['gotos']} lines={metrics['lines']:2d} | {res['reason'][:75]}", flush=True)

    # Summary by target & engine
    summary = {}
    for tid in VERIFY_TARGETS:
        summary[tid] = {}
        for eng in ("zword", "kuna", "ghidra"):
            sub = [r for r in all_rows if r["target"] == tid and r["engine"] == eng]
            summary[tid][eng] = {
                "total": len(sub),
                "decompiled": sum(1 for r in sub if r["decompiled"]),
                "compiled": sum(1 for r in sub if r["compiled"]),
                "exec_pass": sum(1 for r in sub if r["exec_pass"]),
            }
    print("\n=== VERIFY SUMMARY ===", flush=True)
    print(json.dumps(summary, indent=2), flush=True)

    (OUT_DIR / "suite3_verify.json").write_text(json.dumps({"summary": summary, "rows": all_rows}, indent=2))
    (OUT_DIR / "suite3_verify_code.json").write_text(json.dumps(raw_code, indent=2))
    with open(OUT_DIR / "suite3_verify.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(all_rows[0].keys()))
        w.writeheader()
        w.writerows(all_rows)
    print("Saved suite3_verify.json, suite3_verify_code.json, suite3_verify.csv", flush=True)


if __name__ == "__main__":
    main()
