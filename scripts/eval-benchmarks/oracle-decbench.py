#!/usr/bin/env python3
"""Deterministic DecBench recompilation oracle for `lyse-bench` (`oracle = "command"`).

Scores one decompiled function from the DecBench sample-set evalkit the way
DecBench's own `byte_match` metric does, with no LLM judge:

  1. Extract the candidate C (last ```c fenced block, else the raw answer).
  2. Recompile it with clang for the target binary's ISA and the kit's recorded
     optimization level (`functions.json` -> `private` -> `opt`). Like DecBench's
     fixup pass, only what the compiler asks for is repaired, uniformly for every
     arm: unresolvable `#include`s are dropped and unknown pseudo-types
     (`undefined4`, `_DWORD`, ...) or undeclared globals get width-matched
     declarations. Each repair is counted and lowers the compile score.
  3. Find the target function in the target binary (never executed: static
     disassembly only). Its extent comes from `.symtab`, `.eh_frame` FDEs, or
     `.ARM.exidx` when present, else from a linear sweep that stops at the first
     return past every forward branch.
  4. Disassemble both with llvm-objdump, normalize layout-dependent operands
     (branch targets, PC-relative displacements, NOPs), and take DecBench's
     line-diff Jaccard similarity (shared / (a_only + shared + b_only)).

DecBench compiles with gcc and the project's DWARF-recorded flags; this oracle
uses clang and the recorded `-O` level only, so absolute similarities run lower
than the public leaderboard's. Every arm is scored the same way, so paired
comparisons stay fair.

score  = 0.3 * compile_score + 0.7 * byte_match
solved = recompiled, the target function is defined, and byte_match >= --min-byte-match

The kit is read from `--kit` (a directory, or `<kit>.zip` / a `.zip` path when the
directory is absent). The answer comes from `--answer-file`, `$LYSE_EVAL_ANSWER_FILE`,
or stdin. Prints one JSON object `{"solved", "score", "detail", ...}`; exits 0 when
solved, 1 otherwise, 2 on a usage or kit error.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
from _common import EXTERNAL_DIR  # noqa: E402

DEFAULT_KIT = EXTERNAL_DIR / "decbench-evalkit-sample-set"
MAX_FIXUP_ROUNDS = 12
SWEEP_WINDOW = 0x4000
MAX_SWEEP_INSNS = 8192
# C locale for parseable diagnostics; NIX_HARDENING_ENABLE="" stops the nixpkgs clang
# wrapper from adding host hardening flags that cross targets reject.
C_ENV = {**os.environ, "LC_ALL": "C", "LANG": "C", "NIX_HARDENING_ENABLE": ""}


class OracleError(Exception):
    """Kit or usage problem (exit 2), distinct from an unsolved answer."""


# ---------------------------------------------------------------------------
# Kit access (directory or zip; binaries are only ever read as bytes)
# ---------------------------------------------------------------------------


class Kit:
    def __init__(self, path: Path):
        self.dir: Path | None = None
        self.zip: zipfile.ZipFile | None = None
        self.prefix = ""
        if path.is_dir():
            self.dir = path
            return
        zpath = path if path.suffix == ".zip" else path.with_name(path.name + ".zip")
        if not zpath.is_file():
            raise OracleError(f"DecBench kit not found: {path} (nor {zpath})")
        self.zip = zipfile.ZipFile(zpath)
        tops = {n.split("/", 1)[0] for n in self.zip.namelist() if "/" in n}
        if len(tops) == 1:
            self.prefix = tops.pop() + "/"

    def read(self, rel: str) -> bytes:
        if self.dir is not None:
            p = self.dir / rel
            if not p.is_file():
                raise OracleError(f"missing kit file {p}")
            return p.read_bytes()
        assert self.zip is not None
        try:
            return self.zip.read(self.prefix + rel)
        except KeyError as e:
            raise OracleError(f"missing kit member {self.prefix + rel}") from e


# ---------------------------------------------------------------------------
# Answer extraction
# ---------------------------------------------------------------------------

FENCE_RE = re.compile(r"```[ \t]*([A-Za-z0-9_+-]*)[^\n]*\n(.*?)```", re.DOTALL)
C_LANGS = {"c", "h", "cpp", "c++", "cc", "objc", ""}


def extract_c(answer: str) -> str:
    blocks = [(lang.lower(), body) for lang, body in FENCE_RE.findall(answer)]
    for lang, body in reversed(blocks):
        if lang in C_LANGS and body.strip():
            return body.strip() + "\n"
    if blocks:
        return ""
    # Unfenced: accept the raw answer only if it looks like C (a braced definition).
    if re.search(r"\)\s*\{", answer):
        return answer.strip() + "\n"
    return ""


# ---------------------------------------------------------------------------
# Binary inspection (ELF32/64 little-endian, PE/COFF)
# ---------------------------------------------------------------------------


@dataclass
class Section:
    name: str
    type: int
    addr: int
    offset: int
    size: int


@dataclass
class Image:
    fmt: str
    machine: int
    is64: bool
    entry: int
    sections: list[Section] = field(default_factory=list)
    func_syms: list[tuple[int, int]] = field(default_factory=list)  # (addr, size)

    def section(self, name: str) -> Section | None:
        return next((s for s in self.sections if s.name == name), None)

    def read_at(self, data: bytes, va: int, n: int) -> bytes:
        for s in self.sections:
            if s.addr <= va < s.addr + s.size and s.type != 8:  # not SHT_NOBITS
                off = s.offset + (va - s.addr)
                return data[off : off + min(n, s.addr + s.size - va)]
        return b""


def parse_image(data: bytes) -> Image:
    if data[:4] == b"\x7fELF":
        return parse_elf(data)
    if data[:2] == b"MZ":
        return parse_pe(data)
    raise OracleError("target is neither ELF nor PE")


def parse_elf(d: bytes) -> Image:
    is64 = d[4] == 2
    if d[5] != 1:
        raise OracleError("big-endian ELF is not supported")
    if is64:
        e_machine, = struct.unpack_from("<H", d, 18)
        e_entry, = struct.unpack_from("<Q", d, 24)
        e_shoff, = struct.unpack_from("<Q", d, 40)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 58)
    else:
        e_machine, = struct.unpack_from("<H", d, 18)
        e_entry, = struct.unpack_from("<I", d, 24)
        e_shoff, = struct.unpack_from("<I", d, 32)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 46)
    img = Image("elf", e_machine, is64, e_entry)
    raw: list[tuple[int, int, int, int, int, int, int]] = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        if o + e_shentsize > len(d):
            break
        if is64:
            n, t, _fl, a, off, sz, link, _info, _al, ent = struct.unpack_from("<IIQQQQIIQQ", d, o)
        else:
            n, t, _fl, a, off, sz, link, _info, _al, ent = struct.unpack_from("<IIIIIIIIII", d, o)
        raw.append((n, t, a, off, sz, link, ent))
    strtab = b""
    if e_shstrndx < len(raw):
        _, _, _, so, ss, _, _ = raw[e_shstrndx]
        strtab = d[so : so + ss]
    for n, t, a, off, sz, _link, _ent in raw:
        end = strtab.find(b"\0", n)
        name = strtab[n : end if end >= 0 else len(strtab)].decode("latin1")
        img.sections.append(Section(name, t, a, off, sz))
    # Function symbols from .symtab / .dynsym (STT_FUNC with a size).
    for idx, (_n, t, _a, off, sz, link, ent) in enumerate(raw):
        if t not in (2, 11) or not ent or link >= len(raw):
            continue
        for k in range(sz // ent):
            o = off + k * ent
            if is64:
                _nm, info, _other, shndx, value, size = struct.unpack_from("<IBBHQQ", d, o)
            else:
                _nm, value, size, info, _other, shndx = struct.unpack_from("<IIIBBH", d, o)
            if info & 0xF == 2 and shndx != 0 and size:
                img.func_syms.append((value & ~1 if e_machine == 40 else value, size))
    return img


def parse_pe(d: bytes) -> Image:
    pe, = struct.unpack_from("<I", d, 0x3C)
    if d[pe : pe + 4] != b"PE\0\0":
        raise OracleError("bad PE header")
    machine, nsec, _ts, _ps, _ns, opt_size, _ch = struct.unpack_from("<HHIIIHH", d, pe + 4)
    opt = pe + 24
    magic, = struct.unpack_from("<H", d, opt)
    if magic == 0x20B:
        image_base, = struct.unpack_from("<Q", d, opt + 24)
    else:
        image_base, = struct.unpack_from("<I", d, opt + 28)
    entry_rva, = struct.unpack_from("<I", d, opt + 16)
    img = Image("pe", machine, magic == 0x20B, image_base + entry_rva)
    so = opt + opt_size
    for i in range(nsec):
        o = so + i * 40
        name = d[o : o + 8].split(b"\0", 1)[0].decode("latin1")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", d, o + 8)
        img.sections.append(Section(name, 1, image_base + vaddr, rptr, min(vsize or rsize, rsize)))
    return img


def read_encoded(d: bytes, pos: int, enc: int, field_va: int, ptr_size: int) -> tuple[int | None, int]:
    """Decode one DW_EH_PE-encoded pointer at `pos`; returns (value, new_pos)."""
    if enc == 0xFF:
        return None, pos
    fmt = enc & 0x0F
    if fmt == 0x00:
        size = ptr_size
        v = int.from_bytes(d[pos : pos + size], "little")
    elif fmt == 0x01:
        v, n = uleb(d, pos)
        size = n - pos
    elif fmt == 0x09:
        v, n = sleb(d, pos)
        size = n - pos
    else:
        size, signed = {0x02: (2, False), 0x03: (4, False), 0x04: (8, False),
                        0x0A: (2, True), 0x0B: (4, True), 0x0C: (8, True)}.get(fmt, (0, False))
        if not size:
            return None, pos
        v = int.from_bytes(d[pos : pos + size], "little", signed=signed)
    if enc & 0x70 == 0x10:  # pcrel
        v += field_va
    return v & ((1 << 64) - 1), pos + size


def uleb(d: bytes, pos: int) -> tuple[int, int]:
    v = shift = 0
    while pos < len(d):
        b = d[pos]
        pos += 1
        v |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            break
    return v, pos


def sleb(d: bytes, pos: int) -> tuple[int, int]:
    v = shift = 0
    b = 0
    while pos < len(d):
        b = d[pos]
        pos += 1
        v |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            break
    if b & 0x40:
        v -= 1 << shift
    return v, pos


def eh_frame_ranges(img: Image, data: bytes) -> list[tuple[int, int]]:
    sec = img.section(".eh_frame")
    if sec is None or sec.type == 8:
        return []
    d = data[sec.offset : sec.offset + sec.size]
    ptr = 8 if img.is64 else 4
    cie_enc: dict[int, int] = {}
    out: list[tuple[int, int]] = []
    pos = 0
    while pos + 4 <= len(d):
        length, = struct.unpack_from("<I", d, pos)
        if length == 0:
            break
        hdr = 4
        if length == 0xFFFFFFFF:
            length, = struct.unpack_from("<Q", d, pos + 4)
            hdr = 12
        start = pos + hdr
        nxt = start + length
        if nxt > len(d):
            break
        cie_id, = struct.unpack_from("<I", d, start)
        if cie_id == 0:
            p = start + 5  # id, version
            aug_end = d.index(b"\0", p)
            aug = d[p:aug_end].decode("latin1")
            p = aug_end + 1
            if "eh" in aug:
                p += ptr
            _, p = uleb(d, p)
            _, p = sleb(d, p)
            if d[start + 4] == 1:
                p += 1
            else:
                _, p = uleb(d, p)
            enc = 0x00
            if aug.startswith("z"):
                _, p = uleb(d, p)
                for ch in aug[1:]:
                    if ch == "R":
                        enc = d[p]
                        p += 1
                    elif ch == "P":
                        penc = d[p]
                        _, p = read_encoded(d, p + 1, penc, 0, ptr)
                    elif ch == "L":
                        p += 1
            cie_enc[pos] = enc
        else:
            cie_pos = start - cie_id
            enc = cie_enc.get(cie_pos, 0x00)
            p = start + 4
            begin, p = read_encoded(d, p, enc, sec.addr + p, ptr)
            rng, p = read_encoded(d, p, enc & 0x0F, 0, ptr)
            if begin is not None and rng:
                out.append((begin, rng))
        pos = nxt
    return out


def arm_exidx_starts(img: Image, data: bytes) -> list[int]:
    sec = img.section(".ARM.exidx")
    if sec is None:
        return []
    starts = []
    for k in range(sec.size // 8):
        w, = struct.unpack_from("<I", data, sec.offset + 8 * k)
        off = w & 0x7FFFFFFF
        if off & 0x40000000:
            off -= 0x80000000
        starts.append((sec.addr + 8 * k + off) & 0xFFFFFFFF)
    return sorted(set(starts))


def known_extent(img: Image, data: bytes, va: int) -> tuple[int | None, str]:
    for a, sz in img.func_syms:
        if a == va:
            return va + sz, "symtab"
    for a, sz in eh_frame_ranges(img, data):
        if a == va:
            return va + sz, "eh_frame"
    starts = arm_exidx_starts(img, data)
    if va in starts:
        later = [s for s in starts if s > va]
        if later:
            return later[0], "ARM.exidx"
    return None, ""


# ---------------------------------------------------------------------------
# Target selection, disassembly and normalization
# ---------------------------------------------------------------------------


@dataclass
class Target:
    triple: str
    objdump_args: list[str]
    clang_args: list[str]


def target_for(img: Image, va: int, objdump: str, bin_path: Path) -> Target:
    if img.fmt == "pe":
        if img.machine == 0x8664:
            return Target("x86_64-w64-windows-gnu", ["--x86-asm-syntax=intel"], [])
        if img.machine == 0x14C:
            return Target("i686-w64-windows-gnu", ["--x86-asm-syntax=intel"], [])
        raise OracleError(f"unsupported PE machine 0x{img.machine:x}")
    if img.machine == 62:
        return Target("x86_64-linux-gnu", ["--x86-asm-syntax=intel"], ["-fno-pic"])
    if img.machine == 3:
        return Target("i686-linux-gnu", ["--x86-asm-syntax=intel"], [])
    if img.machine == 183:
        return Target("aarch64-linux-gnu", [], [])
    if img.machine == 40:
        # Stripped ARM images carry no $a/$t mapping symbols: pick the mode in
        # which the target decodes with fewer invalid instructions.
        best: tuple[int, str] | None = None
        for triple in ("thumbv7em-none-eabi", "armv7a-none-eabi"):
            lines = objdump_lines(objdump, bin_path, ["--triple=" + triple], va, va + 0x100)
            bad = sum(1 for _m, ops in lines if "<unknown>" in ops) + sum(1 for m, _ in lines if m == "<unknown>")
            score = bad * 1000 - len(lines)
            if best is None or score < best[0]:
                best = (score, triple)
        assert best is not None
        triple = best[1]
        extra = ["-mthumb"] if triple.startswith("thumb") else ["-marm"]
        return Target(triple, ["--triple=" + triple], ["-mfloat-abi=soft", *extra])
    raise OracleError(f"unsupported ELF machine {img.machine}")


INSN_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+(.*)$")


def objdump_lines(objdump: str, path: Path, extra: list[str], start: int | None = None,
                  stop: int | None = None, symbol: str | None = None) -> list[tuple[str, str]]:
    cmd = [objdump, "-d", "--no-show-raw-insn", *extra]
    if start is not None:
        cmd.append(f"--start-address=0x{start:x}")
    if stop is not None:
        cmd.append(f"--stop-address=0x{stop:x}")
    if symbol is not None:
        cmd.append(f"--disassemble-symbols={symbol}")
    cmd.append(str(path))
    proc = subprocess.run(cmd, capture_output=True, text=True, env=C_ENV, timeout=60, check=False)
    out: list[tuple[str, str]] = []
    for line in proc.stdout.splitlines():
        m = INSN_RE.match(line)
        if not m:
            continue
        body = m.group(2).strip()
        body = re.sub(r"\s*(?:<[^>]*>)", "", body)  # symbolized targets
        body = re.split(r"\s+(?:#|//|@|;)\s", body, maxsplit=1)[0].strip()
        if not body:
            continue
        parts = body.split(None, 1)
        mnem = parts[0].lower()
        ops = parts[1].strip() if len(parts) > 1 else ""
        out.append((mnem, ops))
    return out


BRANCH_RE = re.compile(
    r"^(?:j[a-z]+|call[a-z]*|loop[a-z]*|jcxz|jecxz|jrcxz"
    r"|b|bl|blx|bx|b\.?(?:eq|ne|cs|cc|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)"
    r"|cbn?z|tbn?z|b\.w|bl\.w|b(?:eq|ne|cs|cc|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)\.[wn])$"
)
NUM_RE = re.compile(r"#?-?(?:0x[0-9a-fA-F]+|\d+)")
PC_REL_RE = re.compile(r"\[(rip|pc|eip)(?:\s*[+\-,]\s*#?-?(?:0x[0-9a-fA-F]+|\d+))?\]")
NOPS = {"nop", "nopw", "nopl", "xchg ax, ax", "data16"}


def normalize(lines: list[tuple[str, str]], x86_64: bool) -> list[str]:
    out: list[str] = []
    for mnem, ops in lines:
        if mnem in NOPS or mnem.startswith("nop"):
            continue
        ops = PC_REL_RE.sub(lambda m: f"[{m.group(1)}+X]", ops)
        if mnem in ("adr", "adrp") or (BRANCH_RE.match(mnem) and "[" not in ops):
            ops = NUM_RE.sub("X", ops)
        ops = re.sub(r"\s+", " ", ops)
        out.append(f"{mnem} {ops}".strip())
    if x86_64:
        out = [
            ln for i, ln in enumerate(out)
            if not (ln in ("mov eax, 0x0", "mov eax, 0", "xor eax, eax")
                    and i + 1 < len(out) and out[i + 1].startswith("call"))
        ]
    return out


def jaccard_lines(a: list[str], b: list[str]) -> tuple[float, int]:
    """DecBench's line-diff similarity: shared / (a_only + shared + b_only)."""
    if not a and not b:
        return 1.0, 0
    if not a or not b:
        return 0.0, len(a) + len(b)
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    shared = sum(blk.size for blk in sm.get_matching_blocks())
    a_only = len(a) - shared
    b_only = len(b) - shared
    return shared / (a_only + shared + b_only), a_only + b_only


RET_RE = re.compile(r"^(?:ret[a-z]*|iret[a-z]*)$")


def is_terminator(mnem: str, ops: str) -> bool:
    if RET_RE.match(mnem):
        return True
    if mnem in ("bx", "bx.n") and ops.strip() == "lr":
        return True
    if mnem.startswith("pop") and "pc" in ops:
        return True
    if mnem.startswith("ldm") and "pc" in ops:
        return True
    if mnem in ("ud2", "hlt", "udf", "brk"):
        return True
    return mnem in ("jmp", "b", "b.w", "b.n") and "[" not in ops  # tail call / unconditional


def branch_target(mnem: str, ops: str) -> int | None:
    if not BRANCH_RE.match(mnem) or mnem.startswith("call") or mnem in ("bl", "blx", "bl.w"):
        return None
    m = re.search(r"(?:^|[\s,#])(0x[0-9a-fA-F]+|[0-9a-fA-F]{4,})\s*$", ops)
    if not m:
        return None
    try:
        return int(m.group(1), 16)
    except ValueError:
        return None


def sweep_extent(objdump: str, path: Path, extra: list[str], va: int) -> int | None:
    """End of the function at `va`: the first terminator past every forward branch."""
    cmd_lines = subprocess.run(
        [objdump, "-d", *extra, f"--start-address=0x{va:x}", f"--stop-address=0x{va + SWEEP_WINDOW:x}", str(path)],
        capture_output=True, text=True, env=C_ENV, timeout=60, check=False,
    ).stdout.splitlines()
    insns: list[tuple[int, int, str, str]] = []  # (addr, size, mnemonic, operands)
    for line in cmd_lines:
        m = INSN_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        body = re.sub(r"\s*<[^>]*>", "", m.group(2))
        # Drop the raw-bytes column (hex byte groups) llvm-objdump prints first.
        toks = body.split("\t")
        toks = [t for t in toks if t.strip()]
        size = 0
        if len(toks) >= 2 and re.fullmatch(r"(?:[0-9a-fA-F]{2,8}\s?)+", toks[0].strip()):
            size = len(re.sub(r"\s", "", toks[0])) // 2
            toks = toks[1:]
        text = " ".join(toks).strip()
        text = re.split(r"\s+(?:#|//|@|;)\s", text, maxsplit=1)[0]
        parts = text.split(None, 1)
        if not parts:
            continue
        insns.append((addr, size, parts[0].lower(), parts[1] if len(parts) > 1 else ""))
        if len(insns) >= MAX_SWEEP_INSNS:
            break
    reach = va
    for addr, size, mnem, ops in insns:
        tgt = branch_target(mnem, ops)
        if tgt is not None and va <= tgt < va + SWEEP_WINDOW:
            reach = max(reach, tgt)
        if is_terminator(mnem, ops) and addr >= reach and size:
            # An unconditional jump back into the body is a loop edge, not the end.
            if mnem in ("jmp", "b", "b.w", "b.n"):
                tgt2 = branch_target(mnem, ops)
                if tgt2 is not None and va <= tgt2 < addr:
                    continue
            return addr + size
    return None


# ---------------------------------------------------------------------------
# Recompilation with diagnostic-driven repair
# ---------------------------------------------------------------------------

PSEUDO_TYPES = {
    "undefined": "unsigned char", "undefined1": "unsigned char", "undefined2": "unsigned short",
    "undefined3": "unsigned int", "undefined4": "unsigned int", "undefined5": "unsigned long long",
    "undefined6": "unsigned long long", "undefined7": "unsigned long long", "undefined8": "unsigned long long",
    "byte": "unsigned char", "uchar": "unsigned char", "ushort": "unsigned short", "uint": "unsigned int",
    "ulong": "unsigned long", "ulonglong": "unsigned long long", "longlong": "long long",
    "sbyte": "signed char", "word": "unsigned short", "dword": "unsigned int", "qword": "unsigned long long",
    "_BYTE": "unsigned char", "_WORD": "unsigned short", "_DWORD": "unsigned int", "_QWORD": "unsigned long long",
    "_BOOL1": "unsigned char", "_BOOL2": "unsigned short", "_BOOL4": "unsigned int", "_BOOL8": "unsigned long long",
    "__int8": "signed char", "__int16": "short", "__int32": "int", "__int64": "long long",
    "_UNKNOWN": "unsigned char", "bool": "_Bool", "code": "void", "BYTE": "unsigned char",
    "WORD": "unsigned short", "DWORD": "unsigned int", "QWORD": "unsigned long long",
    "BOOL": "int", "LPVOID": "void *", "PVOID": "void *", "HANDLE": "void *", "SIZE_T": "size_t",
    "UINT": "unsigned int", "ULONG": "unsigned long", "LONG": "long", "CHAR": "char", "UCHAR": "unsigned char",
}
GLOBAL_PREFIXES = {
    "byte_": "unsigned char", "word_": "unsigned short", "dword_": "unsigned int", "qword_": "unsigned long long",
    "off_": "void *", "unk_": "unsigned char", "stru_": "unsigned char", "BYTE_": "unsigned char",
    "DAT_": "unsigned int", "PTR_": "void *",
}
UNKNOWN_TYPE_RE = re.compile(r"error: unknown type name '([A-Za-z_]\w*)'")
UNDECLARED_RE = re.compile(r"error: use of undeclared identifier '([A-Za-z_]\w*)'")
MISSING_INCLUDE_RE = re.compile(r"^(?:.*?):(\d+):\d+: fatal error: '([^']+)' file not found", re.M)
INCOMPLETE_STRUCT_RE = re.compile(r"error: (?:variable has incomplete type|incomplete definition of type) 'struct ([A-Za-z_]\w*)'")

PRELUDE = "#include <stddef.h>\n#include <stdint.h>\n"
DEMOTED = [
    "-Wno-error=implicit-function-declaration", "-Wno-error=implicit-int", "-Wno-error=int-conversion",
    "-Wno-error=incompatible-pointer-types", "-Wno-error=incompatible-function-pointer-types",
    "-Wno-error=return-type", "-Wno-error=int-to-pointer-cast", "-Wno-error=pointer-to-int-cast",
]


@dataclass
class Compiled:
    ok: bool
    obj: Path | None
    repairs: list[str]
    stderr: str


def opt_flags(opt: str) -> list[str]:
    o = opt.upper()
    flags = ["-O0"] if o.startswith("O0") else ["-O1"] if o.startswith("O1") else ["-O3"] if o.startswith("O3") else ["-Os"] if o.startswith("OS") else ["-O2"]
    if "NOINLINE" in o:
        flags.append("-fno-inline")
    return flags


def compile_candidate(clang: str, src: str, tgt: Target, opt: str, tmp: Path) -> Compiled:
    decls: list[str] = []
    dropped_lines: set[int] = set()
    repairs: list[str] = []
    stderr = ""
    obj = tmp / "cand.o"
    lines = src.splitlines()
    for _ in range(MAX_FIXUP_ROUNDS):
        body = "\n".join(("// " + ln) if i + 1 in dropped_lines else ln for i, ln in enumerate(lines))
        prefix = PRELUDE + "".join(d + "\n" for d in decls) + "#line 1 \"candidate.c\"\n"
        cfile = tmp / "cand.c"
        cfile.write_text(prefix + body + "\n", encoding="utf-8")
        cmd = [clang, f"--target={tgt.triple}", "-std=gnu11", "-ffreestanding", "-fno-builtin",
               "-fno-stack-protector", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
               "-ffunction-sections", "-fcommon", "-fno-color-diagnostics", "-ferror-limit=0", "-w",
               *DEMOTED, *opt_flags(opt), *tgt.clang_args, "-c", str(cfile), "-o", str(obj)]
        proc = subprocess.run(cmd, capture_output=True, text=True, env=C_ENV, timeout=60, check=False)
        stderr = proc.stderr
        if proc.returncode == 0 and obj.is_file():
            return Compiled(True, obj, repairs, stderr)
        new = False
        for m in MISSING_INCLUDE_RE.finditer(stderr):
            ln = int(m.group(1))
            if ln not in dropped_lines and 1 <= ln <= len(lines) and lines[ln - 1].lstrip().startswith("#"):
                dropped_lines.add(ln)
                repairs.append(f"drop #include <{m.group(2)}>")
                new = True
        known = "\n".join(decls)
        for name in dict.fromkeys(UNKNOWN_TYPE_RE.findall(stderr)):
            if re.search(rf"\b{re.escape(name)};", known):
                continue
            base = PSEUDO_TYPES.get(name, "long")
            decls.append(f"typedef {base} {name};")
            repairs.append(f"typedef {name}")
            new = True
        for name in dict.fromkeys(INCOMPLETE_STRUCT_RE.findall(stderr)):
            decl = f"struct {name} {{ unsigned char _opaque[256]; }};"
            if decl not in decls:
                decls.append(decl)
                repairs.append(f"struct {name}")
                new = True
        for name in dict.fromkeys(UNDECLARED_RE.findall(stderr)):
            if re.search(rf"\b{re.escape(name)}\b", known):
                continue
            ty = next((t for p, t in GLOBAL_PREFIXES.items() if name.startswith(p)), "unsigned long")
            decls.append(f"extern {ty} {name};")
            repairs.append(f"extern {name}")
            new = True
        if not new:
            break
    return Compiled(False, None, repairs, stderr)


def defined_functions(objdump: str, obj: Path) -> list[str]:
    proc = subprocess.run([objdump, "-t", str(obj)], capture_output=True, text=True, env=C_ENV, timeout=60, check=False)
    names: list[str] = []
    for line in proc.stdout.splitlines():
        # ELF: "<addr> <flags> F <section>\t<size> <name>"; COFF: "... (scl   2) (nx 0) 0x... name" with ty 20.
        if re.search(r"\sF\s+\.text", line) or re.search(r"\(ty\s+20\)", line):
            nm = line.split()[-1]
            if nm not in names:
                names.append(nm)
    return names


def pick_target_function(names: list[str], va: int) -> tuple[list[str], str]:
    """Candidates for the target: a name carrying the VA, else every defined function."""
    hexva = f"{va:x}"
    by_va = [n for n in names if re.search(rf"(?i)(?:^|[^0-9a-f])0*{hexva}(?:$|[^0-9a-f])", n.lstrip("_"))]
    if by_va:
        return by_va, "named by address"
    return names, "best of all defined functions" if len(names) > 1 else "only defined function"


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def find_tool(explicit: str | None, names: list[str], require_llvm: bool = False) -> str | None:
    if explicit:
        return explicit if shutil.which(explicit) or Path(explicit).is_file() else None
    for n in names:
        p = shutil.which(n)
        if not p:
            continue
        if require_llvm:
            v = subprocess.run([p, "--version"], capture_output=True, text=True, check=False).stdout
            if "LLVM" not in v:
                continue
        return p
    return None


def emit(result: dict[str, Any]) -> int:
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("solved") else 1


def score(args: argparse.Namespace, answer: str) -> dict[str, Any]:
    va = int(args.va, 16) if args.va.lower().startswith("0x") else int(args.va)
    kit = Kit(args.kit)
    funcs = json.loads(kit.read("functions.json"))
    public = funcs.get("public", {}).get(args.binary)
    if public is None:
        raise OracleError(f"{args.binary} is not in the kit's functions.json")
    meta = funcs.get("private", {}).get(args.binary, {})
    opt = str(meta.get("opt", "O2"))

    clang = find_tool(args.clang, ["clang"])
    objdump = find_tool(args.objdump, ["llvm-objdump", "objdump"], require_llvm=True)
    if not clang or not objdump:
        raise OracleError(f"needs clang and llvm-objdump (clang={clang}, llvm-objdump={objdump})")

    data = kit.read(f"binaries/{args.binary}")
    img = parse_image(data)
    listed = {int(x, 16) for x in public}
    if img.fmt == "elf" and img.machine == 40:
        # ARM: DecBench lists even addresses and tolerates the odd Thumb-bit form.
        va &= ~1
        listed = {x & ~1 for x in listed}
    if va not in listed:
        raise OracleError(f"{args.va} is not a listed function of {args.binary}")

    src = extract_c(answer)
    base = {"binary": args.binary, "va": f"0x{va:x}", "opt": opt}
    if not src.strip():
        return {**base, "solved": False, "score": 0.0, "compiled": False, "byte_match": 0.0,
                "detail": "no C code in the answer"}
    with tempfile.TemporaryDirectory(prefix="decbench-oracle-") as td:
        tmp = Path(td)
        bin_path = tmp / "target.bin"  # analysis only: written 0600, never executed
        bin_path.write_bytes(data)
        os.chmod(bin_path, 0o600)
        tgt = target_for(img, va, objdump, bin_path)

        end, extent_src = known_extent(img, data, va)
        if end is None:
            end = sweep_extent(objdump, bin_path, tgt.objdump_args, va)
            extent_src = "sweep" if end is not None else "none"
        x86_64 = tgt.triple.startswith("x86_64")
        target_lines = normalize(objdump_lines(objdump, bin_path, tgt.objdump_args, va, end), x86_64) if end else []

        comp = compile_candidate(clang, src, tgt, opt, tmp)
        if not comp.ok:
            first_err = next((ln for ln in comp.stderr.splitlines() if "error:" in ln), comp.stderr.strip()[:200])
            return {**base, "solved": False, "score": 0.0, "compiled": False, "byte_match": 0.0,
                    "repairs": comp.repairs, "extent": extent_src,
                    "detail": f"does not recompile for {tgt.triple} -{opt}: {first_err.strip()}"}
        assert comp.obj is not None
        names = defined_functions(objdump, comp.obj)
        if not names:
            return {**base, "solved": False, "score": 0.0, "compiled": True, "byte_match": 0.0,
                    "repairs": comp.repairs, "extent": extent_src,
                    "detail": "recompiles but defines no function"}
        cands, how = pick_target_function(names, va)
        best: tuple[float, int, str, int] | None = None  # (sim, -changed, name, insns)
        for nm in cands:
            lines = normalize(objdump_lines(objdump, comp.obj, tgt.objdump_args, symbol=nm), x86_64)
            sim, changed = jaccard_lines(target_lines, lines) if target_lines else (0.0, len(lines))
            if best is None or (sim, -changed) > best[:2]:
                best = (sim, -changed, nm, len(lines))
        assert best is not None
        best_sim, best_changed, best_name, best_len = best[0], -best[1], best[2], best[3]

    compile_score = max(0.5, 1.0 - 0.05 * len(comp.repairs))
    measured = bool(target_lines)
    total = round(0.3 * compile_score + 0.7 * best_sim, 4) if measured else 0.0
    solved = measured and best_sim >= args.min_byte_match
    detail = (
        f"recompiled for {tgt.triple} -{opt} with {len(comp.repairs)} repairs; "
        f"function {best_name} ({how}); byte_match {best_sim:.3f} "
        f"({best_changed} changed lines, target {len(target_lines)} / candidate {best_len} insns, extent {extent_src})"
    )
    if not measured:
        detail = f"recompiled for {tgt.triple} -{opt}, but the target function's extent could not be determined"
    return {**base, "solved": solved, "score": total, "compiled": True, "compile_score": compile_score,
            "byte_match": round(best_sim, 4), "changed_lines": best_changed, "function": best_name,
            "repairs": comp.repairs, "extent": extent_src, "triple": tgt.triple, "detail": detail}


def main() -> int:
    ap = argparse.ArgumentParser(description="DecBench recompilation byte-match oracle")
    ap.add_argument("--kit", type=Path, default=DEFAULT_KIT, help="evalkit directory or .zip")
    ap.add_argument("--binary", required=True, help="anonymized binary name, e.g. bin_022.so")
    ap.add_argument("--va", required=True, help="function address from functions.json -> public")
    ap.add_argument("--answer-file", type=Path)
    ap.add_argument("--clang", help="clang binary (default: clang on PATH)")
    ap.add_argument("--objdump", help="llvm-objdump binary (default: llvm-objdump or an LLVM objdump on PATH)")
    ap.add_argument("--min-byte-match", type=float, default=0.3, help="byte_match needed for solved (default 0.3)")
    args = ap.parse_args()

    ans_path = args.answer_file or (Path(os.environ["LYSE_EVAL_ANSWER_FILE"]) if os.environ.get("LYSE_EVAL_ANSWER_FILE") else None)
    answer = ans_path.read_text(encoding="utf-8", errors="replace") if ans_path and ans_path.is_file() else sys.stdin.read()
    try:
        return emit(score(args, answer))
    except OracleError as e:
        print(json.dumps({"solved": False, "score": 0.0, "detail": f"oracle error: {e}"}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
