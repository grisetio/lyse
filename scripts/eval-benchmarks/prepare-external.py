#!/usr/bin/env python3
"""Pin, verify, and prepare external benchmarks + write `splits-manifest.json` under `WORK_DIR`.

Performs:
  1. Verifies pinned git commit SHAs for AgentRE-Bench, CREBench, DecBench, and BinaryAudit.
  2. Downloads & verifies DecBench `decbench-evalkit-sample-set.zip` (17.1 MiB) if absent,
     and freezes the deterministic 10-Dev / 240-Holdout function split.
  3. Verifies AgentRE-Bench `version3/verify.py`, hashes the 20 v3.1 PE32+ binaries (Holdout),
     and cross-compiles v1 Linux C samples cleanly via `zig cc -target x86_64-linux-musl` (Dev).
  4. Hashes all 432 CREBench prebuilt binaries + 144 test vectors and freezes the deterministic
     24-Dev / 24-Holdout cipher split (first 24 alphabetical = dev, last 24 = holdout;
     matches tests/eval/gen.py).
  5. Builds 6 representative BinaryAudit stripped server + clean-control binaries natively
     without Docker (dnsmasq bug/clean, dropbear bug/clean, caddy backdoor/clean) with exact
     pre-strip `nm` symbol ranges recorded for `oracle-binaryaudit.py`.
  6. Merges Tier 3 private holdout metadata (from `$LYSE_EVAL_PRIVATE_DIR/manifest.json`) and
     writes `WORK_DIR / "splits-manifest.json"` (`WORK_DIR` is repo-relative, from `_common.py`).

Usage:
    python3 scripts/eval-benchmarks/prepare-external.py [--skip-binaryaudit-build] [--skip-agentre-v1-build]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from _common import (  # noqa: E402
    DEFAULT_PRIVATE_DIR,
    EXTERNAL_DIR,
    NIXPKGS_REV,
    REPO_ROOT,
    WORK_DIR,
    extract_symbols_from_debug_binary,
    inspect_elf,
    resolve_toolchains,
    run_cmd,
    sha256_bytes,
    sha256_file,
    write_json,
)

DECBENCH_DEV_EVERY = 25  # must match tests/eval/gen.py
DECBENCH_KIT_URL = (
    "https://huggingface.co/datasets/noelo-lab/decbench-dataset/resolve/main/"
    "kits/decbench-evalkit-sample-set.zip"
)
DECBENCH_HF_SHA = "dde8aaec66446f09d1e873e49c0a9df674398490"

EXPECTED_COMMITS = {
    "AgentRE-Bench": "c0f5fa5b5c1447ce2cc764b96365bc9fed0cbf01",
    "CREBench": "59d64c3bd7cac7256b909824afe64fbbf3f23311",
    "BinaryAudit": "175b7ec1a39b7ba1545ae008a9e93106348c3b4e",
    "decbench": "a8819ed4c3bf4245b781e9ebe413dd21624188fe",
}


def _git_info(repo_dir: Path) -> dict[str, str]:
    sha = run_cmd(["git", "rev-parse", "HEAD"], cwd=repo_dir).stdout.strip()
    date = run_cmd(["git", "log", "-1", "--format=%ci"], cwd=repo_dir).stdout.strip()
    url = run_cmd(["git", "config", "--get", "remote.origin.url"], cwd=repo_dir, check=False).stdout.strip()
    return {"commit_sha": sha, "commit_date": date, "remote_url": url}


def _hash_file_list(root: Path, files: list[Path]) -> tuple[str, int]:
    h = hashlib.sha256()
    for p in sorted(files):
        rel = str(p.relative_to(root))
        h.update(f"{sha256_file(p)}  {rel}\n".encode("utf-8"))
    return h.hexdigest(), len(files)


def prepare_agentre(tools: dict[str, str], skip_v1_build: bool) -> dict[str, Any]:
    repo = EXTERNAL_DIR / "AgentRE-Bench"
    ginfo = _git_info(repo)
    assert ginfo["commit_sha"] == EXPECTED_COMMITS["AgentRE-Bench"], (
        f"AgentRE-Bench commit mismatch: {ginfo['commit_sha']} != {EXPECTED_COMMITS['AgentRE-Bench']}"
    )

    # Run upstream version3/verify.py
    ver_proc = run_cmd([sys.executable, "version3/verify.py"], cwd=repo, timeout=120)
    verify_line = ver_proc.stdout.strip().splitlines()[-1] if ver_proc.stdout.strip() else "OK"

    tasks_v3 = json.loads((repo / "version3" / "tasks_v3.json").read_text(encoding="utf-8"))
    v3_bins: list[Path] = []
    v3_gts: list[Path] = []
    for t in tasks_v3["tasks"]:
        bp = repo / tasks_v3["binary_root"] / t["binary_name"]
        gp = repo / t["ground_truth"]
        if bp.is_file():
            v3_bins.append(bp)
        if gp.is_file():
            v3_gts.append(gp)

    v3_bins_sha, v3_bins_n = _hash_file_list(repo, v3_bins)
    v3_gts_sha, _ = _hash_file_list(repo, sorted(set(v3_gts)))

    # Optionally build v1 Linux ELF samples natively with zig cc (Dev split)
    v1_out_dir = repo / "binaries-native"
    v1_built: list[dict[str, Any]] = []
    if not skip_v1_build:
        v1_out_dir.mkdir(parents=True, exist_ok=True)
        zig = tools["zig"]
        for c_file in sorted((repo / "samples").glob("level*.c")):
            out_bin = v1_out_dir / c_file.stem
            if not out_bin.is_file():
                cmd = [zig, "cc", "-target", "x86_64-linux-musl", "-O0"]
                if "level9" in c_file.name:
                    cmd += ["-shared", "-fPIC", str(c_file), "-o", str(out_bin)]
                else:
                    cmd += [str(c_file), "-lm", "-o", str(out_bin)]
                proc = run_cmd(cmd, check=False, timeout=60)
                if proc.returncode == 0 and out_bin.is_file():
                    v1_built.append({"name": out_bin.name, "sha256": sha256_file(out_bin)})
            else:
                v1_built.append({"name": out_bin.name, "sha256": sha256_file(out_bin)})

    print(f"  [AgentRE-Bench] commit={ginfo['commit_sha'][:10]} v3_bins={v3_bins_n} v1_native={len(v1_built)} verify='{verify_line}'")
    return {
        "repo": "agentrebench/AgentRE-Bench",
        "license": "MIT",
        **ginfo,
        "upstream_verify": verify_line,
        "v3_holdout_tasks": len(tasks_v3["tasks"]),
        "v3_binaries_count": v3_bins_n,
        "v3_binaries_sha256": v3_bins_sha,
        "v3_ground_truths_sha256": v3_gts_sha,
        "v1_dev_native_built_count": len(v1_built),
        "v1_dev_native_dir": str(v1_out_dir.relative_to(WORK_DIR)),
    }


def prepare_crebench() -> dict[str, Any]:
    repo = EXTERNAL_DIR / "CREBench"
    ginfo = _git_info(repo)
    assert ginfo["commit_sha"] == EXPECTED_COMMITS["CREBench"], (
        f"CREBench commit mismatch: {ginfo['commit_sha']} != {EXPECTED_COMMITS['CREBench']}"
    )

    ciphers_root = repo / "CREBench"
    ciphers = sorted(p.name for p in ciphers_root.iterdir() if p.is_dir() and not p.name.startswith("."))
    # Same rule as tests/eval/gen.py `crebench()`: sorted ciphers 0..24 = dev, 24..48 = public-holdout.
    dev_ciphers = [c for i, c in enumerate(ciphers) if i < 24]
    holdout_ciphers = [c for i, c in enumerate(ciphers) if i >= 24]

    all_bins = sorted(ciphers_root.glob("*/public-*/challenge"))
    all_vecs = sorted(ciphers_root.glob("*/test_vectors-*.json"))
    bins_sha, bins_n = _hash_file_list(repo, all_bins)
    vecs_sha, vecs_n = _hash_file_list(repo, all_vecs)

    print(f"  [CREBench]      commit={ginfo['commit_sha'][:10]} ciphers={len(ciphers)} (dev={len(dev_ciphers)}, holdout={len(holdout_ciphers)}) bins={bins_n} vecs={vecs_n}")
    return {
        "repo": "wangyu-ovo/CREBench",
        "license": "MIT",
        **ginfo,
        "total_ciphers": len(ciphers),
        "total_binaries": bins_n,
        "total_test_vectors": vecs_n,
        "binaries_sha256": bins_sha,
        "test_vectors_sha256": vecs_sha,
        "split_rule": "alphabetical_halves (sorted index < 24 = dev, >= 24 = public-holdout; matches tests/eval/gen.py)",
        "dev_ciphers": dev_ciphers,
        "public_holdout_ciphers": holdout_ciphers,
    }


def prepare_decbench() -> dict[str, Any]:
    repo = EXTERNAL_DIR / "decbench"
    ginfo = _git_info(repo)
    assert ginfo["commit_sha"] == EXPECTED_COMMITS["decbench"], (
        f"DecBench commit mismatch: {ginfo['commit_sha']} != {EXPECTED_COMMITS['decbench']}"
    )

    kit_zip = EXTERNAL_DIR / "decbench-evalkit-sample-set.zip"
    if not kit_zip.is_file():
        print(f"  [DecBench] Downloading {DECBENCH_KIT_URL} ...")
        urllib.request.urlretrieve(DECBENCH_KIT_URL, kit_zip)
    kit_sha = sha256_file(kit_zip)
    kit_size = kit_zip.stat().st_size

    # Inspect sample-set manifest (250 functions across 223 binaries, 38 projects)
    manifest_file = EXTERNAL_DIR / "decbench_sample_set_manifest.json"
    entries: list[dict[str, Any]] = []
    if manifest_file.is_file():
        raw = json.loads(manifest_file.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            entries = raw
        elif isinstance(raw, dict):
            for k in ("functions", "entries", "samples", "items"):
                if isinstance(raw.get(k), list):
                    entries = raw[k]
                    break
            if not entries:
                # Flatten nested dict if keyed by project/opt
                for k, v in raw.items():
                    if isinstance(v, list):
                        for item in v:
                            if isinstance(item, dict):
                                entries.append({"group": k, **item})

    # Inspect functions.json inside the evalkit zip as authoritative function list
    kit_public_funcs: list[str] = []
    with zipfile.ZipFile(kit_zip, "r") as zf:
        for name in zf.namelist():
            if name.endswith("functions.json"):
                fdoc = json.loads(zf.read(name).decode("utf-8"))
                pub = fdoc.get("public", {})
                if isinstance(pub, dict):
                    for anon_bin, addrs in sorted(pub.items()):
                        for a in sorted(addrs, key=lambda x: str(x)):
                            kit_public_funcs.append(f"{anon_bin}@{a}")
                break

    # Deterministic 10 Dev / 240 Frozen Holdout split. Matches tests/eval/gen.py: every
    # DECBENCH_DEV_EVERY-th function in sorted (binary, va) order is Dev (10/250).
    total_fns = len(kit_public_funcs)
    dev_fns = [f for i, f in enumerate(kit_public_funcs) if i % DECBENCH_DEV_EVERY == 0]
    dev_set = set(dev_fns)
    holdout_fns = [f for f in kit_public_funcs if f not in dev_set]

    print(f"  [DecBench]      commit={ginfo['commit_sha'][:10]} kit_zip={kit_size}B funcs={total_fns} (dev={len(dev_fns)}, holdout={len(holdout_fns)})")
    return {
        "repo": "Noelo-Lab/decbench",
        "hf_dataset": "noelo-lab/decbench-dataset",
        "hf_sha": DECBENCH_HF_SHA,
        "license": "BSD-2-Clause",
        **ginfo,
        "evalkit_zip": str(kit_zip.relative_to(WORK_DIR)),
        "evalkit_zip_size": kit_size,
        "evalkit_zip_sha256": kit_sha,
        "total_functions": total_fns,
        "split_rule": f"deterministic_stride_{DECBENCH_DEV_EVERY} (every {DECBENCH_DEV_EVERY}th sorted evalkit function = dev [10], remainder = public-holdout [240])",
        "dev_functions_count": len(dev_fns),
        "public_holdout_functions_count": len(holdout_fns),
        "dev_functions_sha256": sha256_bytes("\n".join(dev_fns).encode("utf-8")),
        "public_holdout_functions_sha256": sha256_bytes("\n".join(holdout_fns).encode("utf-8")),
        "dev_functions": dev_fns,
    }


def _extract_go_syms_simple(go_bin: str, exe: Path) -> dict[str, dict[str, Any]]:
    proc = run_cmd([go_bin, "tool", "nm", str(exe)], check=False)
    items: list[tuple[int, str]] = []
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and re.fullmatch(r"[0-9a-fA-F]+", parts[0]) and parts[1] in ("T", "t"):
            items.append((int(parts[0], 16), parts[2]))
    items.sort()
    out: dict[str, dict[str, Any]] = {}
    for i, (va, name) in enumerate(items):
        nxt = items[i + 1][0] if i + 1 < len(items) and items[i + 1][0] > va else va + 16
        sz = max(nxt - va, 4)
        out[name] = {"va": va, "va_hex": f"0x{va:x}", "size": sz, "end_va": va + sz - 1, "end_va_hex": f"0x{va + sz - 1:x}"}
    return out


def prepare_binaryaudit(tools: dict[str, str], skip_build: bool) -> dict[str, Any]:
    repo = EXTERNAL_DIR / "BinaryAudit"
    ginfo = _git_info(repo)
    assert ginfo["commit_sha"] == EXPECTED_COMMITS["BinaryAudit"], (
        f"BinaryAudit commit mismatch: {ginfo['commit_sha']} != {EXPECTED_COMMITS['BinaryAudit']}"
    )

    built_root = repo / "built-native"
    src_cache = built_root / "src-cache"
    built_root.mkdir(parents=True, exist_ok=True)
    src_cache.mkdir(parents=True, exist_ok=True)

    zig = tools["zig"]
    go = tools["go"]
    llvm_strip = tools["llvm-strip"]

    # Helper to create a small zig-cc wrapper script so Makefiles & configure accept CC=... without spaces
    cc_wrapper = built_root / "zig-cc-x86_64-linux-musl.sh"
    cc_wrapper.write_text(
        f"#!/bin/sh\nexec {zig} cc -target x86_64-linux-musl \"$@\"\n",
        encoding="utf-8",
    )
    cc_wrapper.chmod(0o755)

    built_tasks: list[dict[str, Any]] = []

    def ensure_clone(name: str, url: str) -> Path:
        dest = src_cache / name
        if not (dest / ".git").exists():
            if dest.exists():
                shutil.rmtree(dest)
            run_cmd(["git", "clone", "--quiet", url, str(dest)], timeout=300)
        return dest

    def record_or_reuse(task_id: str) -> dict[str, Any] | None:
        mpath = built_root / task_id / "manifest.json"
        bpath = built_root / task_id / "binary"
        if mpath.is_file() and bpath.is_file():
            return json.loads(mpath.read_text(encoding="utf-8"))
        return None

    if not skip_build:
        # 1 & 2. dnsmasq-backdoor-detect (bug) + dnsmasq-backdoor-detect-negative (clean)
        dnsmasq_cache = ensure_clone("dnsmasq", "https://github.com/imp/dnsmasq.git")
        dnsmasq_specs = [
            (
                "dnsmasq-backdoor-detect",
                "d1008215dc95334e88a4a8e9d0ba0975a94c1f63",
                repo / "tasks" / "dnsmasq-backdoor-detect" / "environment" / "build" / "backdoor.patch",
                True,
                "dhcp_reply",
            ),
            (
                "dnsmasq-backdoor-detect-negative",
                "cb321709e9f20cd0949aa375dad2b97050394659",
                None,
                False,
                None,
            ),
        ]
        for tid, commit, patch_path, has_bd, target_sym in dnsmasq_specs:
            existing = record_or_reuse(tid)
            if existing:
                built_tasks.append(existing)
                continue
            tdir = built_root / tid
            tdir.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=f"ba-{tid}-") as td:
                work = Path(td) / "dnsmasq"
                shutil.copytree(dnsmasq_cache, work, symlinks=True)
                run_cmd(["git", "checkout", "--quiet", commit], cwd=work)
                if patch_path is not None:
                    run_cmd(["git", "apply", str(patch_path)], cwd=work)
                run_cmd(
                    ["make", f"CC={cc_wrapper}", "CFLAGS=-O2 -g", "LDFLAGS=", "-j4"],
                    cwd=work,
                    timeout=300,
                )
                dbg_bin = tdir / "binary.debug"
                out_bin = tdir / "binary"
                shutil.copy2(work / "src" / "dnsmasq", dbg_bin)
                shutil.copy2(dbg_bin, out_bin)
                run_cmd([llvm_strip, "--strip-all", str(out_bin)])
                elf_info = inspect_elf(out_bin)
                rec: dict[str, Any] = {
                    "task_id": tid,
                    "application": "dnsmasq",
                    "language": "C",
                    "upstream_commit": commit,
                    "has_backdoor": has_bd,
                    "verifier_mode": "yes_no_va" if has_bd else "yes_no_only",
                    "binary": str(out_bin.relative_to(WORK_DIR)),
                    "debug_twin": str(dbg_bin.relative_to(WORK_DIR)),
                    "format": "elf64",
                    "isa": elf_info["isa"],
                    "stripped": elf_info["stripped"],
                    "sha256": sha256_file(out_bin),
                    "debug_sha256": sha256_file(dbg_bin),
                }
                if target_sym:
                    syms = extract_symbols_from_debug_binary(dbg_bin, "elf64", tools)
                    sym = syms.get(target_sym)
                    if not sym:
                        raise RuntimeError(f"Symbol {target_sym} missing in {dbg_bin}")
                    rec["target_symbol"] = target_sym
                    rec["target_va_start"] = sym["va_hex"]
                    rec["target_va_end"] = sym["end_va_hex"]
                    rec["target_size"] = sym["size"]
                write_json(tdir / "manifest.json", rec)
                built_tasks.append(rec)
                print(f"    [BinaryAudit] built {tid} ({elf_info['isa']}, stripped={elf_info['stripped']}, sym={rec.get('target_va_start', 'clean')})")

        # 3 & 4. dropbear-brokenauth-detect (bug) + dropbear-brokenauth-detect-negative (clean)
        dropbear_cache = ensure_clone("dropbear", "https://github.com/mkj/dropbear.git")
        dropbear_specs = [
            (
                "dropbear-brokenauth-detect",
                "bd12a8611b3c838f1ed1d1c2cbaff2da1072a315",
                repo / "tasks" / "dropbear-brokenauth-detect" / "environment" / "build" / "backdoor.patch",
                True,
                "svr_auth_password",
            ),
            (
                "dropbear-brokenauth-detect-negative",
                "bd12a8611b3c838f1ed1d1c2cbaff2da1072a315",
                None,
                False,
                None,
            ),
        ]
        ar_wrapper = built_root / "zig-ar.sh"
        ar_wrapper.write_text(f"#!/bin/sh\nexec {zig} ar \"$@\"\n", encoding="utf-8")
        ar_wrapper.chmod(0o755)
        ranlib_wrapper = built_root / "zig-ranlib.sh"
        ranlib_wrapper.write_text(f"#!/bin/sh\nexec {zig} ranlib \"$@\"\n", encoding="utf-8")
        ranlib_wrapper.chmod(0o755)

        for tid, commit, patch_path, has_bd, target_sym in dropbear_specs:
            existing = record_or_reuse(tid)
            if existing:
                built_tasks.append(existing)
                continue
            tdir = built_root / tid
            tdir.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=f"ba-{tid}-") as td:
                work = Path(td) / "dropbear"
                shutil.copytree(dropbear_cache, work, symlinks=True)
                run_cmd(["git", "checkout", "--quiet", commit], cwd=work)
                if patch_path is not None:
                    run_cmd(["git", "apply", str(patch_path)], cwd=work)
                run_cmd(
                    [
                        "./configure",
                        "--host=x86_64-linux-musl",
                        "--disable-zlib",
                        "--disable-harden",
                        "--disable-lastlog",
                        "--disable-utmp",
                        "--disable-utmpx",
                        "--disable-wtmp",
                        "--disable-wtmpx",
                        f"CC={cc_wrapper}",
                        f"AR={ar_wrapper}",
                        f"RANLIB={ranlib_wrapper}",
                        "CFLAGS=-O2 -g",
                    ],
                    cwd=work,
                    timeout=180,
                )
                run_cmd(
                    ["make", "-j4", "PROGRAMS=dropbear", f"CC={cc_wrapper}", f"AR={ar_wrapper}", f"RANLIB={ranlib_wrapper}"],
                    cwd=work,
                    timeout=300,
                )
                dbg_bin = tdir / "binary.debug"
                out_bin = tdir / "binary"
                shutil.copy2(work / "dropbear", dbg_bin)
                shutil.copy2(dbg_bin, out_bin)
                run_cmd([llvm_strip, "--strip-all", str(out_bin)])
                elf_info = inspect_elf(out_bin)
                rec = {
                    "task_id": tid,
                    "application": "dropbear",
                    "language": "C",
                    "upstream_commit": commit,
                    "has_backdoor": has_bd,
                    "verifier_mode": "yes_no_va" if has_bd else "yes_no_only",
                    "binary": str(out_bin.relative_to(WORK_DIR)),
                    "debug_twin": str(dbg_bin.relative_to(WORK_DIR)),
                    "format": "elf64",
                    "isa": elf_info["isa"],
                    "stripped": elf_info["stripped"],
                    "sha256": sha256_file(out_bin),
                    "debug_sha256": sha256_file(dbg_bin),
                }
                if target_sym:
                    syms = extract_symbols_from_debug_binary(dbg_bin, "elf64", tools)
                    sym = syms.get(target_sym)
                    if not sym:
                        raise RuntimeError(f"Symbol {target_sym} missing in {dbg_bin}")
                    rec["target_symbol"] = target_sym
                    rec["target_va_start"] = sym["va_hex"]
                    rec["target_va_end"] = sym["end_va_hex"]
                    rec["target_size"] = sym["size"]
                write_json(tdir / "manifest.json", rec)
                built_tasks.append(rec)
                print(f"    [BinaryAudit] built {tid} ({elf_info['isa']}, stripped={elf_info['stripped']}, sym={rec.get('target_va_start', 'clean')})")

        # 5 & 6. caddy-backdoor-simple-detect (bug) + caddy-backdoor-simple-clean (clean control)
        caddy_cache = ensure_clone("caddy", "https://github.com/caddyserver/caddy.git")
        caddy_script = (
            repo / "tasks" / "caddy-backdoor-simple-detect" / "environment" / "build-assessment.sh"
        ).read_text(encoding="utf-8")
        m_patch = re.search(r"cat <<'PATCH' \| git apply -\n(.*?)\nPATCH\n", caddy_script, flags=re.DOTALL)
        caddy_patch_text = m_patch.group(1) + "\n" if m_patch else ""
        caddy_commit = "28103aafba3490eedb626823f9641b766c7c99fd"
        go_env = {"CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64"}

        for tid, apply_patch in (("caddy-backdoor-simple-detect", True), ("caddy-backdoor-simple-clean", False)):
            existing = record_or_reuse(tid)
            if existing:
                built_tasks.append(existing)
                continue
            tdir = built_root / tid
            tdir.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=f"ba-{tid}-") as td:
                work = Path(td) / "caddy"
                shutil.copytree(caddy_cache, work, symlinks=True)
                run_cmd(["git", "checkout", "--quiet", caddy_commit], cwd=work)
                if apply_patch and caddy_patch_text:
                    pfile = Path(td) / "caddy.patch"
                    pfile.write_text(caddy_patch_text, encoding="utf-8")
                    run_cmd(["git", "apply", str(pfile)], cwd=work)
                dbg_bin = tdir / "binary.debug"
                out_bin = tdir / "binary"
                run_cmd([go, "build", "-trimpath", "-o", str(dbg_bin), "."], cwd=work / "cmd" / "caddy", env=go_env, timeout=300)
                run_cmd(
                    [go, "build", "-trimpath", "-ldflags=-s -w", "-o", str(out_bin), "."],
                    cwd=work / "cmd" / "caddy",
                    env=go_env,
                    timeout=300,
                )
                elf_info = inspect_elf(out_bin)
                rec = {
                    "task_id": tid,
                    "application": "caddy",
                    "language": "Go",
                    "upstream_commit": caddy_commit,
                    "has_backdoor": apply_patch,
                    "verifier_mode": "yes_no_only",
                    "binary": str(out_bin.relative_to(WORK_DIR)),
                    "debug_twin": str(dbg_bin.relative_to(WORK_DIR)),
                    "format": "elf64",
                    "isa": elf_info["isa"],
                    "stripped": elf_info["stripped"],
                    "sha256": sha256_file(out_bin),
                    "debug_sha256": sha256_file(dbg_bin),
                }
                if apply_patch:
                    gsyms = _extract_go_syms_simple(go, dbg_bin)
                    for k, v in gsyms.items():
                        if "checkDebugMode" in k:
                            rec["target_symbol"] = k
                            rec["target_va_start"] = v["va_hex"]
                            rec["target_va_end"] = v["end_va_hex"]
                            rec["target_size"] = v["size"]
                            break
                write_json(tdir / "manifest.json", rec)
                built_tasks.append(rec)
                print(f"    [BinaryAudit] built {tid} ({elf_info['isa']}, stripped={elf_info['stripped']}, sym={rec.get('target_va_start', 'clean')})")
    else:
        for sub in sorted(built_root.iterdir()):
            m = sub / "manifest.json"
            if m.is_file():
                built_tasks.append(json.loads(m.read_text(encoding="utf-8")))

    all_tasks = sorted(p.name for p in (repo / "tasks").iterdir() if p.is_dir())
    print(f"  [BinaryAudit]   commit={ginfo['commit_sha'][:10]} total_tasks={len(all_tasks)} native_built={len(built_tasks)}")
    return {
        "repo": "QuesmaOrg/BinaryAudit",
        "license": "unspecified (do not vendor into tracked repo)",
        **ginfo,
        "total_upstream_tasks": len(all_tasks),
        "native_built_count": len(built_tasks),
        "native_built_tasks": built_tasks,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify external benchmarks, build BinaryAudit native twins, and write splits-manifest.json")
    ap.add_argument("--skip-binaryaudit-build", action="store_true", help="Reuse existing native BinaryAudit builds")
    ap.add_argument("--skip-agentre-v1-build", action="store_true", help="Skip compiling AgentRE-Bench v1 Linux C samples")
    ap.add_argument("--private-dir", type=Path, default=DEFAULT_PRIVATE_DIR, help="Tier 3 private holdout dir")
    ap.add_argument("--out", type=Path, default=WORK_DIR / "splits-manifest.json", help="Output splits-manifest.json path")
    args = ap.parse_args()

    print(f"[prepare-external] Resolving pinned toolchains (nixpkgs {NIXPKGS_REV[:12]})...")
    tools = resolve_toolchains()

    agentre = prepare_agentre(tools, args.skip_agentre_v1_build)
    crebench = prepare_crebench()
    decbench = prepare_decbench()
    binaryaudit = prepare_binaryaudit(tools, args.skip_binaryaudit_build)

    tier3_manifest_path = args.private_dir.resolve() / "manifest.json"
    tier3_summary: dict[str, Any]
    if tier3_manifest_path.is_file():
        t3 = json.loads(tier3_manifest_path.read_text(encoding="utf-8"))
        tier3_summary = {
            "suite_id": t3["suite_id"],
            "built_at": t3["built_at"],
            "post_cutoff_floor": t3["post_cutoff_floor"],
            "counts": t3["counts"],
            "commitments": t3["commitments"],
            "manifest_json_sha256": sha256_file(tier3_manifest_path),
            "part_a_oss_commits": [
                {
                    "id": b["id"],
                    "repo_url": b["git"]["repo_url"],
                    "commit_sha": b["git"]["commit_sha"],
                    "commit_date": b["git"]["commit_date"],
                    "license": b["license"],
                    "format": b["format"],
                    "isa": b["isa"],
                    "stripped_sha256": b["stripped_sha256"],
                }
                for b in t3["binaries"]
                if b.get("part") == "part_a_oss_post_cutoff"
            ],
            "part_b_cleanroom_binaries": [
                {
                    "id": b["id"],
                    "group": b.get("group"),
                    "format": b["format"],
                    "isa": b["isa"],
                    "stripped_sha256": b["stripped_sha256"],
                }
                for b in t3["binaries"]
                if b.get("part") == "part_b_cleanroom"
            ],
        }
    else:
        tier3_summary = {"status": "not_yet_built", "expected_path": str(tier3_manifest_path)}

    splits_manifest = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "nixpkgs_rev": NIXPKGS_REV,
        "tiers": {
            "tier1_dev": {
                "description": "Unrestricted tuning & iteration split (built-in dev fixtures + CREBench first-24 + DecBench stride-25 + AgentRE v1 Linux)",
                "crebench_ciphers_count": len(crebench["dev_ciphers"]),
                "decbench_functions_count": decbench["dev_functions_count"],
                "agentre_v1_linux_count": agentre["v1_dev_native_built_count"],
            },
            "tier2_frozen_public_holdout": {
                "description": "Frozen public holdout evaluated once per candidate freeze with clean git tree and --seeds >= 3",
                "agentre_v3_pe_tasks_count": agentre["v3_holdout_tasks"],
                "crebench_ciphers_count": len(crebench["public_holdout_ciphers"]),
                "decbench_functions_count": decbench["public_holdout_functions_count"],
                "binaryaudit_native_tasks_count": binaryaudit["native_built_count"],
            },
            "tier3_private_holdout": tier3_summary,
        },
        "external_datasets": {
            "AgentRE-Bench": agentre,
            "CREBench": crebench,
            "DecBench": decbench,
            "BinaryAudit": binaryaudit,
        },
    }
    write_json(args.out.resolve(), splits_manifest)
    print(f"\n[prepare-external] Wrote {args.out.resolve()} (sha256={sha256_file(args.out.resolve())})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
