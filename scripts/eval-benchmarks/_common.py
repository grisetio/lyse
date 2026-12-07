#!/usr/bin/env python3
"""Shared utilities for Track 2D evaluation benchmarks, builders, and oracles.

Uses Python standard library only. Never invokes `nix` with `path:/...`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
WORK_DIR = REPO_ROOT / ".work" / "zword-eval-vision"
# External datasets ($LYSE_EVAL_EXT_DIR, the same variable the suites' `env:` binaries use).
EXTERNAL_DIR = Path(
    os.environ.get("LYSE_EVAL_EXT_DIR") or str(WORK_DIR / "external-datasets")
).resolve()
DEFAULT_PRIVATE_DIR = Path(
    os.environ.get(
        "LYSE_EVAL_PRIVATE_DIR",
        str(WORK_DIR / "tier3-private-holdout"),
    )
).resolve()

NIXPKGS_REV = "31ecbaca1bdefa45dffc409f0250bd8039ea0010"
NIXPKGS_REF = f"github:NixOS/nixpkgs/{NIXPKGS_REV}"

# Cutoff floor for Tier 3 Part A post-cutoff OSS commits (October 2026).
POST_CUTOFF_FLOOR = "2026-10-01"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(obj, indent=2, sort_keys=True) + "\n"
    path.write_text(text, encoding="utf-8")


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 300,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=merged_env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout[-2000:]}\nSTDERR:\n{proc.stderr[-2000:]}"
        )
    return proc


def resolve_toolchains() -> dict[str, str]:
    """Resolve pinned Nix and host toolchain binary paths once per run."""
    tools: dict[str, str] = {}

    # 1. Host Apple / system tools
    for name in ("clang", "clang++", "swiftc", "codesign", "strip", "otool", "nm", "git", "curl", "make"):
        found = shutil.which(name)
        if found:
            tools[f"host_{name}"] = found

    # 2. Pinned nixpkgs cross & analysis tools (no path:/... flake ref)
    nix_pkgs = [
        f"{NIXPKGS_REF}#zig",
        f"{NIXPKGS_REF}#go",
        f"{NIXPKGS_REF}#pkgsCross.mingwW64.stdenv.cc",
        f"{NIXPKGS_REF}#llvmPackages.llvm",
        f"{NIXPKGS_REF}#binutils",
    ]
    probe_script = (
        "for b in zig go x86_64-w64-mingw32-gcc x86_64-w64-mingw32-g++ "
        "x86_64-w64-mingw32-strip x86_64-w64-mingw32-nm llvm-strip llvm-nm llvm-objdump llvm-dwarfdump readelf; do "
        "p=$(command -v $b 2>/dev/null || true); "
        "printf '%s=%s\\n' \"$b\" \"$p\"; "
        "done"
    )
    proc = run_cmd(["nix", "shell", *nix_pkgs, "-c", "sh", "-c", probe_script], timeout=600)
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            if v.strip():
                tools[k.strip()] = v.strip()

    # 3. Rustc / Cargo from flake devShell (`nix develop . --command ...`)
    rust_probe = run_cmd(
        [
            "nix",
            "develop",
            ".",
            "--command",
            "sh",
            "-c",
            "printf 'rustc=%s\\ncargo=%s\\n' \"$(command -v rustc)\" \"$(command -v cargo)\"",
        ],
        cwd=REPO_ROOT,
        timeout=300,
    )
    for line in rust_probe.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            if v.strip():
                tools[k.strip()] = v.strip()

    return tools


def tool_version(binary: str, flag: str = "--version") -> str:
    try:
        args = [binary, "version"] if Path(binary).name in ("go", "zig") else [binary, flag]
        proc = run_cmd(args, check=False, timeout=20)
        out = (proc.stdout or proc.stderr).strip().splitlines()
        return out[0].strip() if out else "unknown"
    except Exception:
        return "unknown"


# ---------------------------------------------------------------------------
# Pure-Python Binary Format Inspectors (ELF, Mach-O, PE, APK, IPA)
# ---------------------------------------------------------------------------

ELF_MACHINES = {
    62: "x86_64",
    183: "aarch64",
}

ELF_TYPES = {
    1: "ET_REL",
    2: "ET_EXEC",
    3: "ET_DYN",
}


def inspect_elf(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError(f"Not an ELF file: {path}")
    ei_class = data[4]
    ei_data = data[5]
    if ei_class != 2 or ei_data != 1:
        raise ValueError(f"Unsupported ELF class/endian ({ei_class}/{ei_data}): {path}")
    e_type, e_machine, _e_ver, e_entry, e_phoff, e_shoff = struct.unpack_from("<HHIQQQ", data, 16)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)

    sections: dict[str, dict[str, int]] = {}
    has_symtab = False
    has_debug = False
    shstr_data = b""
    if e_shoff and e_shnum and e_shstrndx < e_shnum:
        str_off = e_shoff + e_shstrndx * e_shentsize
        if str_off + 64 <= len(data):
            _, _, _, _, s_off, s_size = struct.unpack_from("<IIQQQQ", data, str_off)
            shstr_data = data[s_off : s_off + s_size]

    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        if off + 64 > len(data):
            break
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", data, off)
        name = ""
        if sh_name < len(shstr_data):
            end = shstr_data.find(b"\x00", sh_name)
            name = shstr_data[sh_name : end if end != -1 else len(shstr_data)].decode("latin1", errors="replace")
        if sh_type == 2 or name == ".symtab":  # SHT_SYMTAB
            has_symtab = True
        if name.startswith(".debug_"):
            has_debug = True
        if name:
            sections[name] = {
                "type": sh_type,
                "flags": sh_flags,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
            }

    return {
        "format": "elf64",
        "isa": ELF_MACHINES.get(e_machine, f"unknown_{e_machine}"),
        "e_type": ELF_TYPES.get(e_type, f"unknown_{e_type}"),
        "e_entry": e_entry,
        "has_symtab": has_symtab,
        "has_debug": has_debug,
        "stripped": not has_symtab and not has_debug,
        "sections": sections,
        "size": len(data),
    }


def elf_va_to_file_offset(elf_info: dict[str, Any], va: int) -> int | None:
    for sec in elf_info["sections"].values():
        addr = sec["addr"]
        size = sec["size"]
        if addr and addr <= va < addr + size:
            return sec["offset"] + (va - addr)
    return None


def inspect_macho(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    return inspect_macho_bytes(data, str(path))


def inspect_macho_bytes(data: bytes, label: str = "<bytes>") -> dict[str, Any]:
    if len(data) < 32:
        raise ValueError(f"Too small for Mach-O: {label}")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != 0xFEEDFACF:
        raise ValueError(f"Expected thin 64-bit Mach-O (0xfeedfacf), got 0x{magic:08x}: {label}")
    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _reserved = struct.unpack_from("<IIIIIII", data, 4)
    isa = {0x0100000C: "arm64", 0x01000007: "x86_64"}.get(cputype, f"unknown_0x{cputype:x}")

    LC_SEGMENT_64 = 0x19
    LC_SYMTAB = 0x02
    LC_DYSYMTAB = 0x0B
    LC_CODE_SIGNATURE = 0x1D
    LC_ENCRYPTION_INFO = 0x21
    LC_ENCRYPTION_INFO_64 = 0x2C

    sections: dict[str, dict[str, int]] = {}
    symoff = 0
    nsyms = 0
    stroff = 0
    strsize = 0
    nlocalsym = 0
    has_code_signature = False
    encryption_commands: list[dict[str, int]] = []
    has_dwarf_segment = False

    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            break
        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            segname = data[off + 8 : off + 24].split(b"\x00", 1)[0].decode("latin1", errors="replace")
            if segname == "__DWARF":
                has_dwarf_segment = True
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            soff = off + 72
            for _s in range(nsects):
                if soff + 80 > off + cmdsize:
                    break
                sectname = data[soff : soff + 16].split(b"\x00", 1)[0].decode("latin1", errors="replace")
                s_seg = data[soff + 16 : soff + 32].split(b"\x00", 1)[0].decode("latin1", errors="replace")
                s_addr, s_size, s_offset = struct.unpack_from("<QQI", data, soff + 32)
                sections[f"{s_seg},{sectname}"] = {
                    "addr": s_addr,
                    "size": s_size,
                    "offset": s_offset,
                }
                soff += 80
        elif cmd == LC_SYMTAB and cmdsize >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, off + 8)
        elif cmd == LC_DYSYMTAB and cmdsize >= 20:
            _ilocalsym, nlocalsym = struct.unpack_from("<II", data, off + 8)
        elif cmd == LC_CODE_SIGNATURE:
            has_code_signature = True
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and cmdsize >= 20:
            cryptoff, cryptsize, cryptid = struct.unpack_from("<III", data, off + 8)
            encryption_commands.append({"cmd": cmd, "cryptoff": cryptoff, "cryptsize": cryptsize, "cryptid": cryptid})
        off += cmdsize

    # Parse nlist_64 table to accurately verify stripped status:
    # zero N_STAB debug entries and zero defined non-header/non-redacted section symbols.
    defined_user_syms = 0
    debug_stab_syms = 0
    if symoff and nsyms and symoff + nsyms * 16 <= len(data) and stroff + strsize <= len(data):
        strtab = data[stroff : stroff + strsize]
        for idx in range(nsyms):
            n_strx, n_type, _n_sect, _n_desc, _n_value = struct.unpack_from("<IBBHQ", data, symoff + idx * 16)
            if n_strx < len(strtab):
                end = strtab.find(b"\x00", n_strx)
                sname = strtab[n_strx : end if end != -1 else len(strtab)].decode("latin1", errors="replace")
            else:
                sname = ""
            if (n_type & 0xE0) != 0:  # N_STAB
                # Ignore Apple cctools `strip` synthetic radar sentinel (N_OPT 0x3c 'radr://5614542')
                if not (n_type == 0x3C and sname == "radr://5614542"):
                    debug_stab_syms += 1
                continue
            if (n_type & 0x0E) == 0x0E:  # N_SECT (defined symbol)
                if sname not in ("", "<redacted>", "__mh_execute_header"):
                    defined_user_syms += 1

    fairplay_encrypted = any(e["cryptid"] != 0 for e in encryption_commands)
    max_cryptid = max((e["cryptid"] for e in encryption_commands), default=0)

    return {
        "format": "macho64",
        "isa": isa,
        "filetype": filetype,
        "nsyms": nsyms,
        "nlocalsym": nlocalsym,
        "defined_user_syms": defined_user_syms,
        "debug_stab_syms": debug_stab_syms,
        "has_dwarf_segment": has_dwarf_segment,
        "stripped": defined_user_syms == 0 and debug_stab_syms == 0 and not has_dwarf_segment,
        "has_code_signature": has_code_signature,
        "encryption_commands": encryption_commands,
        "cryptid": max_cryptid,
        "fairplay_encrypted": fairplay_encrypted,
        "sections": sections,
        "size": len(data),
    }


def macho_va_to_file_offset(macho_info: dict[str, Any], va: int) -> int | None:
    for sec in macho_info["sections"].values():
        addr = sec["addr"]
        size = sec["size"]
        if addr <= va < addr + size:
            return sec["offset"] + (va - addr)
    return None


def inspect_pe(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"Not a PE file (missing MZ): {path}")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError(f"Invalid PE header offset: {path}")
    (
        machine,
        num_sections,
        _timestamp,
        ptr_symtab,
        num_syms,
        opt_hdr_size,
        characteristics,
    ) = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    opt_off = pe_off + 24
    opt_magic = struct.unpack_from("<H", data, opt_off)[0] if opt_off + 2 <= len(data) else 0
    image_base = 0
    if opt_magic == 0x20B and opt_off + 32 <= len(data):  # PE32+
        image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]

    sec_off = opt_off + opt_hdr_size
    sections: dict[str, dict[str, int]] = {}
    has_debug_sec = False
    for idx in range(num_sections):
        o = sec_off + idx * 40
        if o + 40 > len(data):
            break
        raw_name = data[o : o + 8].split(b"\x00", 1)[0].decode("latin1", errors="replace")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, o + 8)
        if raw_name.startswith(".debug") or raw_name.startswith("/"):
            has_debug_sec = True
        sections[raw_name] = {
            "vsize": vsize,
            "vaddr": vaddr,
            "va": image_base + vaddr,
            "raw_size": raw_size,
            "raw_ptr": raw_ptr,
        }

    isa = {0x8664: "x86_64", 0xAA64: "aarch64", 0x14C: "x86"}.get(machine, f"unknown_0x{machine:x}")
    return {
        "format": "pe32+" if opt_magic == 0x20B else f"pe_0x{opt_magic:x}",
        "isa": isa,
        "image_base": image_base,
        "ptr_symtab": ptr_symtab,
        "num_syms": num_syms,
        "has_debug_sec": has_debug_sec,
        "stripped": num_syms == 0 and not has_debug_sec,
        "characteristics": characteristics,
        "sections": sections,
        "size": len(data),
    }


def extract_symbols_from_debug_binary(
    path: Path, fmt: str, tools: dict[str, str]
) -> dict[str, dict[str, Any]]:
    """Extract {name: {va, size, end_va, sym_type}} from an unstripped binary."""
    symbols: dict[str, dict[str, Any]] = {}
    if fmt == "elf64":
        nm_bin = tools.get("llvm-nm") or "nm"
        proc = run_cmd([nm_bin, "--print-size", "--numeric-sort", str(path)], check=False)
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) == 4:
                addr_s, size_s, stype, name = parts
                if stype in ("T", "t", "W", "w"):
                    va = int(addr_s, 16)
                    size = int(size_s, 16)
                    symbols[name] = {
                        "va": va,
                        "va_hex": f"0x{va:x}",
                        "size": size,
                        "end_va": va + max(size, 1) - 1,
                        "end_va_hex": f"0x{va + max(size, 1) - 1:x}",
                        "sym_type": stype,
                    }
            elif len(parts) == 3:
                addr_s, stype, name = parts
                if stype in ("T", "t", "W", "w") and re.fullmatch(r"[0-9a-fA-F]+", addr_s):
                    va = int(addr_s, 16)
                    if name not in symbols:
                        symbols[name] = {
                            "va": va,
                            "va_hex": f"0x{va:x}",
                            "size": 0,
                            "end_va": va,
                            "end_va_hex": f"0x{va:x}",
                            "sym_type": stype,
                        }
        # Fill missing sizes (e.g. Go ELF binaries where nm omits sizes) using next text symbol
        ordered = sorted(symbols.items(), key=lambda kv: kv[1]["va"])
        elf_info = inspect_elf(path)
        text_end = 0
        if ".text" in elf_info["sections"]:
            text_end = elf_info["sections"][".text"]["addr"] + elf_info["sections"][".text"]["size"]
        for i, (name, rec) in enumerate(ordered):
            if rec["size"] == 0:
                next_va = ordered[i + 1][1]["va"] if i + 1 < len(ordered) else text_end
                if next_va > rec["va"]:
                    sz = next_va - rec["va"]
                    rec["size"] = sz
                    rec["end_va"] = rec["va"] + sz - 1
                    rec["end_va_hex"] = f"0x{rec['end_va']:x}"
    elif fmt == "macho64":
        nm_bin = tools.get("host_nm") or "nm"
        proc = run_cmd([nm_bin, "-n", str(path)], check=False)
        ordered_list: list[tuple[int, str, str]] = []
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and re.fullmatch(r"[0-9a-fA-F]+", parts[0]):
                va = int(parts[0], 16)
                stype = parts[1]
                raw_name = parts[2]
                if stype in ("T", "t"):
                    name = raw_name[1:] if raw_name.startswith("_") else raw_name
                    ordered_list.append((va, stype, name))
        macho_info = inspect_macho(path)
        text_sec = macho_info["sections"].get("__TEXT,__text", {})
        text_end = text_sec.get("addr", 0) + text_sec.get("size", 0)
        ordered_list.sort(key=lambda x: x[0])
        for i, (va, stype, name) in enumerate(ordered_list):
            # Find next strictly greater VA
            next_va = text_end
            for j in range(i + 1, len(ordered_list)):
                if ordered_list[j][0] > va:
                    next_va = ordered_list[j][0]
                    break
            sz = max(next_va - va, 4) if next_va > va else 4
            symbols[name] = {
                "va": va,
                "va_hex": f"0x{va:x}",
                "size": sz,
                "end_va": va + sz - 1,
                "end_va_hex": f"0x{va + sz - 1:x}",
                "sym_type": stype,
            }
    elif fmt == "pe32+":
        nm_bin = tools.get("x86_64-w64-mingw32-nm") or tools.get("llvm-nm") or "nm"
        proc = run_cmd([nm_bin, "--numeric-sort", str(path)], check=False)
        ordered_list_pe: list[tuple[int, str, str]] = []
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and re.fullmatch(r"[0-9a-fA-F]+", parts[0]):
                va = int(parts[0], 16)
                stype = parts[1]
                name = parts[2]
                if stype in ("T", "t"):
                    ordered_list_pe.append((va, stype, name))
        pe_info = inspect_pe(path)
        text_sec = pe_info["sections"].get(".text", {})
        text_end = text_sec.get("va", 0) + text_sec.get("vsize", 0)
        ordered_list_pe.sort(key=lambda x: x[0])
        for i, (va, stype, name) in enumerate(ordered_list_pe):
            next_va = text_end
            for j in range(i + 1, len(ordered_list_pe)):
                if ordered_list_pe[j][0] > va:
                    next_va = ordered_list_pe[j][0]
                    break
            sz = max(next_va - va, 4) if next_va > va else 4
            symbols[name] = {
                "va": va,
                "va_hex": f"0x{va:x}",
                "size": sz,
                "end_va": va + sz - 1,
                "end_va_hex": f"0x{va + sz - 1:x}",
                "sym_type": stype,
            }
        if not symbols and tools.get("llvm-dwarfdump"):
            dw = run_cmd([tools["llvm-dwarfdump"], "--debug-info", str(path)], check=False)
            cur_low: int | None = None
            cur_high: int | None = None
            cur_name: str | None = None
            in_sub = False
            for line in dw.stdout.splitlines():
                s = line.strip()
                if "DW_TAG_subprogram" in s:
                    if in_sub and cur_low is not None and cur_name:
                        hi = cur_high if (cur_high and cur_high > cur_low) else cur_low + 4
                        symbols[cur_name] = {
                            "va": cur_low,
                            "va_hex": f"0x{cur_low:x}",
                            "size": hi - cur_low,
                            "end_va": hi - 1,
                            "end_va_hex": f"0x{hi - 1:x}",
                            "sym_type": "T",
                        }
                    in_sub = True
                    cur_low, cur_high, cur_name = None, None, None
                elif "DW_TAG_" in s:
                    if in_sub and cur_low is not None and cur_name:
                        hi = cur_high if (cur_high and cur_high > cur_low) else cur_low + 4
                        symbols[cur_name] = {
                            "va": cur_low,
                            "va_hex": f"0x{cur_low:x}",
                            "size": hi - cur_low,
                            "end_va": hi - 1,
                            "end_va_hex": f"0x{hi - 1:x}",
                            "sym_type": "T",
                        }
                    in_sub = False
                elif in_sub:
                    m_lo = re.search(r"DW_AT_low_pc\s+\(0x([0-9a-fA-F]+)\)", s)
                    m_hi = re.search(r"DW_AT_high_pc\s+\(0x([0-9a-fA-F]+)\)", s)
                    m_nm = re.search(r'DW_AT_name\s+\("([^"]+)"\)', s)
                    if m_lo:
                        cur_low = int(m_lo.group(1), 16)
                    elif m_hi:
                        cur_high = int(m_hi.group(1), 16)
                    elif m_nm:
                        cur_name = m_nm.group(1)
            if in_sub and cur_low is not None and cur_name:
                hi = cur_high if (cur_high and cur_high > cur_low) else cur_low + 4
                symbols[cur_name] = {
                    "va": cur_low,
                    "va_hex": f"0x{cur_low:x}",
                    "size": hi - cur_low,
                    "end_va": hi - 1,
                    "end_va_hex": f"0x{hi - 1:x}",
                    "sym_type": "T",
                }
    return symbols


def hash_function_bytes(binary_path: Path, fmt: str, va: int, size: int) -> str:
    """Return SHA-256 of raw instruction bytes at [va, va + size)."""
    data = binary_path.read_bytes()
    if fmt == "elf64":
        info = inspect_elf(binary_path)
        off = elf_va_to_file_offset(info, va)
    elif fmt == "macho64":
        info = inspect_macho(binary_path)
        off = macho_va_to_file_offset(info, va)
    else:
        raise ValueError(f"Unsupported format for code hashing: {fmt}")
    if off is None or off + size > len(data):
        raise ValueError(f"Cannot map VA 0x{va:x} (size {size}) in {binary_path}")
    return sha256_bytes(data[off : off + size])


def inspect_apk(path: Path) -> dict[str, Any]:
    """Verify Android APK ZIP structure, AXML, DEX 041, APK Sig Block v2, and ELF .so slices."""
    raw = path.read_bytes()
    has_sig_block_42 = b"APK Sig Block 42" in raw
    with zipfile.ZipFile(path, "r") as zf:
        names = zf.namelist()
        bad_zip = zf.testzip()
        axml_valid = False
        dex_valid = False
        so_slices: dict[str, dict[str, Any]] = {}
        manifest_bytes = b""
        dex_bytes = b""
        if "AndroidManifest.xml" in names:
            manifest_bytes = zf.read("AndroidManifest.xml")
            if len(manifest_bytes) >= 8:
                res_type, hdr_sz, chunk_sz = struct.unpack_from("<HHI", manifest_bytes, 0)
                axml_valid = (res_type == 0x0003 and hdr_sz == 8 and chunk_sz == len(manifest_bytes))
        if "classes.dex" in names:
            dex_bytes = zf.read("classes.dex")
            dex_valid = len(dex_bytes) >= 0x70 and dex_bytes[:8] == b"dex\n041\x00"
        for name in names:
            if name.startswith("lib/") and name.endswith(".so"):
                so_data = zf.read(name)
                tmp_valid = len(so_data) >= 64 and so_data[:4] == b"\x7fELF"
                e_type, e_machine = struct.unpack_from("<HH", so_data, 16) if tmp_valid else (0, 0)
                # Quick strip check via section headers
                e_shoff = struct.unpack_from("<Q", so_data, 40)[0] if tmp_valid else 0
                e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", so_data, 58) if tmp_valid else (0, 0, 0)
                has_symtab = False
                for idx in range(e_shnum):
                    off = e_shoff + idx * e_shentsize
                    if off + 64 <= len(so_data):
                        sh_type = struct.unpack_from("<I", so_data, off + 4)[0]
                        if sh_type == 2:
                            has_symtab = True
                so_slices[name] = {
                    "valid_elf": tmp_valid,
                    "e_type": ELF_TYPES.get(e_type, str(e_type)),
                    "isa": ELF_MACHINES.get(e_machine, str(e_machine)),
                    "stripped": not has_symtab,
                    "sha256": sha256_bytes(so_data),
                    "size": len(so_data),
                }
    return {
        "format": "apk",
        "crc_ok": bad_zip is None,
        "entries": names,
        "axml_valid": axml_valid,
        "dex_valid": dex_valid,
        "has_apk_sig_block_v2": has_sig_block_42,
        "so_slices": so_slices,
        "manifest_bytes_len": len(manifest_bytes),
        "dex_bytes_len": len(dex_bytes),
        "size": len(raw),
    }


def inspect_ipa(path: Path) -> dict[str, Any]:
    """Verify unencrypted iOS IPA ZIP structure, Info.plist, and Mach-O cryptid == 0."""
    raw = path.read_bytes()
    with zipfile.ZipFile(path, "r") as zf:
        names = zf.namelist()
        bad_zip = zf.testzip()
        app_dirs = sorted({n.split("/", 2)[1] for n in names if n.startswith("Payload/") and ".app/" in n})
        plist_valid = False
        bundle_exec = None
        macho_info: dict[str, Any] | None = None
        plist_text = ""
        if len(app_dirs) == 1:
            app_dir = app_dirs[0]
            plist_name = f"Payload/{app_dir}/Info.plist"
            if plist_name in names:
                plist_bytes = zf.read(plist_name)
                plist_text = plist_bytes.decode("utf-8", errors="replace")
                m = re.search(r"<key>CFBundleExecutable</key>\s*<string>([^<]+)</string>", plist_text)
                if m:
                    bundle_exec = m.group(1)
                    plist_valid = True
            if bundle_exec:
                exec_name = f"Payload/{app_dir}/{bundle_exec}"
                if exec_name in names:
                    macho_bytes = zf.read(exec_name)
                    macho_info = inspect_macho_bytes(macho_bytes, exec_name)
                    macho_info["sha256"] = sha256_bytes(macho_bytes)
    return {
        "format": "ipa",
        "crc_ok": bad_zip is None,
        "entries": names,
        "app_bundles": app_dirs,
        "plist_valid": plist_valid,
        "bundle_executable": bundle_exec,
        "macho": macho_info,
        "fairplay_encrypted": bool(macho_info and macho_info["fairplay_encrypted"]),
        "cryptid": macho_info["cryptid"] if macho_info else -1,
        "size": len(raw),
    }
