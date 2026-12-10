#!/usr/bin/env python3
"""Tier 0 surface check: deterministic agent-surface gates in a few seconds, zero LLM calls.

Starts a throwaway local-guest `lysed`, opens a tiny clean-room C fixture (AES S-box,
CRC32 table, XXH64 constants, three noinline helpers) and the real `lyse-shim` binary,
then checks what an agent would see:

  a) context budget: `status` and `dossier` byte and line ceilings on both binaries
  b) the inline `calc '...'` tip in `lyse status` and in lyse-shim's `tools/list` has no
     placeholders or bogus prefix, and compiles and runs once its variables are declared
  c) signals and --data wiring: `algo:` on the fixture, the `mem` bind hint,
     `calc --data name=0xVA:16:u32` (all four words checked against the file bytes), and the
     lyse-shim tool description size
  d) wall ms of each command

Usage: python3 -I scripts/surface-check.py [--keep]
Needs `just eval-build` (target/eval, guest/target/eval) and a host C compiler ($CC or clang).
Exit status: 0 all gates pass, 1 a gate failed, 2 setup error.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HOST = REPO / "target/eval/release"
GUEST = REPO / "guest/target/eval/release"
BINS = {
    "lysed": HOST / "lysed",
    "lyse": HOST / "lyse",
    "lyse-shim": HOST / "lyse-shim",
    "lyse-guest": GUEST / "lyse-guest",
    "w-native": GUEST / "w-native",
    "w-kuna": GUEST / "w-kuna",
}

# Ceilings: (max lines, max bytes).
STATUS_SMALL = (32, 3500)
STATUS_SHIM = (35, 4000)
DOSSIER = (150, 10240)
TOOL_DESC_MAX = 820
# Declarations substituted into the tip's placeholder variables p, n and v.
TIP_DECLS = "uint8_t p[1]={0}; size_t n=1; uint64_t v=0;"
CMD_TIMEOUT = 60


class SetupError(Exception):
    pass


# ---------------------------------------------------------------------------
# Clean-room fixture
# ---------------------------------------------------------------------------


def aes_sbox() -> list[int]:
    """AES S-box: multiplicative inverse in GF(2^8) followed by the affine map."""

    def mul(a: int, b: int) -> int:
        r = 0
        while b:
            if b & 1:
                r ^= a
            a = ((a << 1) ^ 0x11B) if a & 0x80 else a << 1
            b >>= 1
        return r

    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if mul(a, b) == 1:
                inv[a] = b
                break
    rotl = lambda x, k: ((x << k) | (x >> (8 - k))) & 0xFF  # noqa: E731
    return [x ^ rotl(x, 1) ^ rotl(x, 2) ^ rotl(x, 3) ^ rotl(x, 4) ^ 0x63 for x in inv]


def crc32_table() -> list[int]:
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        t.append(c)
    return t


def c_array(ctype: str, name: str, vals: list[int], fmt: str, per_line: int) -> str:
    rows = [", ".join(fmt % v for v in vals[i : i + per_line]) for i in range(0, len(vals), per_line)]
    return f"static const {ctype} {name}[{len(vals)}] = {{\n    " + ",\n    ".join(rows) + "\n};\n"


SBOX = aes_sbox()
CRC = crc32_table()
assert SBOX[:4] == [0x63, 0x7C, 0x77, 0x7B] and CRC[1] == 0x77073096

FIXTURE_C = (
    "#include <stddef.h>\n#include <stdint.h>\n#include <stdio.h>\n"
    + c_array("uint8_t", "SBOX", SBOX, "0x%02x", 16)
    + c_array("uint32_t", "CRC", CRC, "0x%08xu", 8)
    + r"""
#define P1 0x9E3779B185EBCA87ull
#define P2 0xC2B2AE3D27D4EB4Full
#define P3 0x165667B19E3779F9ull
#define P4 0x85EBCA77C2B2AE63ull
#define P5 0x27D4EB2F165667C5ull
__attribute__((noinline)) static uint64_t mix(uint64_t acc, uint64_t v) {
    acc += v * P2; acc = (acc << 31) | (acc >> 33); return acc * P1;
}
__attribute__((noinline)) static uint32_t crc_sub(const uint8_t *p, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) c = CRC[(c ^ SBOX[p[i]]) & 0xFF] ^ (c >> 8);
    return ~c;
}
__attribute__((noinline)) static uint64_t tag(const uint8_t *p, size_t n) {
    uint64_t h = P5 + n;
    for (size_t i = 0; i < n; i++) h = mix(h, p[i]);
    h ^= crc_sub(p, n);
    h ^= h >> 33; h *= P2; h ^= h >> 29; h *= P3; h ^= h >> 32;
    return h + P4;
}
int main(int argc, char **argv) {
    const char *s = argc > 1 ? argv[1] : "lyse";
    size_t n = 0;
    while (s[n]) n++;
    printf("%016llx\n", (unsigned long long)tag((const uint8_t *)s, n));
    return 0;
}
"""
)


def build_fixture(work: Path) -> Path:
    cc = os.environ.get("CC") or shutil.which("clang") or shutil.which("cc")
    if not cc:
        raise SetupError("no host C compiler: set $CC or put clang on PATH")
    src, out = work / "fx.c", work / "fx"
    src.write_text(FIXTURE_C)
    p = subprocess.run([cc, "-O2", "-w", "-o", str(out), str(src)], capture_output=True, text=True)
    if p.returncode != 0:
        raise SetupError(f"fixture compile failed ({cc}):\n{p.stderr.strip()[-2000:]}")
    return out


# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------


class Run:
    def __init__(self, argv: list[str], rc: int, out: str, err: str, ms: float):
        self.argv, self.rc, self.out, self.err, self.ms = argv, rc, out, err, ms

    @property
    def lines(self) -> int:
        return self.out.count("\n") + (0 if not self.out or self.out.endswith("\n") else 1)

    @property
    def nbytes(self) -> int:
        return len(self.out.encode())

    def brief(self) -> str:
        tail = " ".join((self.err.strip() or self.out.strip()).split())[-400:]
        return f"`{shlex.join(self.argv[1:])[:160]}` exit {self.rc}: {tail}"


class Check:
    def __init__(self) -> None:
        self.rows: list[tuple[bool, str, str]] = []
        self.lat: dict[tuple[str, str], float] = {}

    def gate(self, ok: bool, name: str, detail: str) -> bool:
        self.rows.append((ok, name, detail))
        return ok

    def need(self, ok: bool, name: str, detail: str) -> bool:
        """A precondition: recorded only when it fails."""
        if not ok:
            self.rows.append((False, name, detail))
        return ok

    @property
    def failed(self) -> int:
        return sum(1 for ok, _, _ in self.rows if not ok)


def lyse(env: dict, *args: str, ws: str | None = None, stdin: str | None = None) -> Run:
    argv = [str(BINS["lyse"])] + (["--ws", ws] if ws else []) + list(args)
    t0 = time.monotonic()
    p = subprocess.run(argv, env=env, input=stdin, capture_output=True, text=True, timeout=CMD_TIMEOUT)
    return Run(argv, p.returncode, p.stdout, p.stderr, (time.monotonic() - t0) * 1000)


def wait_socket(sock: Path, proc: subprocess.Popen, log: Path, limit_s: float = 5.0) -> None:
    deadline = time.monotonic() + limit_s
    while time.monotonic() < deadline:
        if sock.exists():
            return
        if proc.poll() is not None:
            raise SetupError(f"lysed exited {proc.returncode} before listening:\n{log.read_text()[-2000:]}")
        time.sleep(0.01)
    raise SetupError(f"lysed did not create {sock} within {limit_s:.0f}s:\n{log.read_text()[-2000:]}")


def open_many(env: dict, paths: list[Path]) -> list[tuple[str, float]]:
    """`lyse open <path> --wait` for every path concurrently; returns (workspace, ms) each."""
    t0 = time.monotonic()
    procs = [
        subprocess.Popen(
            [str(BINS["lyse"]), "open", str(p), "--wait", "--timeout", "60"],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        for p in paths
    ]
    res = []
    for path, proc in zip(paths, procs):
        out, err = proc.communicate(timeout=CMD_TIMEOUT + 10)
        ms = (time.monotonic() - t0) * 1000
        m = re.search(r"^workspace=([0-9a-f]{64})$", out, re.M)
        if proc.returncode != 0 or not m:
            raise SetupError(f"lyse open {path} failed (exit {proc.returncode}): {(err or out).strip()[-1200:]}")
        res.append((m.group(1)[:16], ms))
    return res


def shim_tools_list() -> tuple[str, float]:
    """Spawn lyse-shim over stdio, send Content-Length framed initialize + tools/list,
    and return the `lyse` tool description."""

    def frame(obj: dict) -> bytes:
        body = json.dumps(obj).encode()
        return b"Content-Length: %d\r\n\r\n" % len(body) + body

    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                    "clientInfo": {"name": "surface-check", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    t0 = time.monotonic()
    p = subprocess.run(
        [str(BINS["lyse-shim"]), "--lyse-bin", str(BINS["lyse"])],
        input=b"".join(frame(m) for m in msgs), capture_output=True, timeout=10,
    )
    ms = (time.monotonic() - t0) * 1000
    if p.returncode != 0:
        raise SetupError(f"lyse-shim exited {p.returncode}: {p.stderr.decode(errors='replace')[-800:]}")
    # Parse the Content-Length framed responses.
    buf, replies = p.stdout, {}
    while buf.strip():
        head, sep, rest = buf.partition(b"\r\n\r\n")
        m = re.search(rb"Content-Length:\s*(\d+)", head, re.I)
        if not sep or not m:
            raise SetupError(f"lyse-shim reply is not Content-Length framed: {buf[:200]!r}")
        n = int(m.group(1))
        msg = json.loads(rest[:n])
        replies[msg.get("id")] = msg
        buf = rest[n:]
    try:
        tools = replies[2]["result"]["tools"]
        tool = next(t for t in tools if t["name"] == "lyse")
    except (KeyError, StopIteration, TypeError):
        raise SetupError(f"lyse-shim tools/list has no `lyse` tool: {replies.get(2)!r:.400}")
    return tool["description"], ms


def segments(env: dict, ws: str) -> list[tuple[int, int, int, int, int]]:
    r = lyse(env, "q", "SELECT va, size, file_off, file_size, slice_off FROM seg", ws=ws)
    if r.rc != 0:
        raise SetupError(f"seg query failed: {r.brief()}")
    segs = []
    for line in r.out.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        segs.append(tuple(int(x, 0) for x in line.split("\t")[:5]))
    return segs


def file_bytes(path: Path, segs, va: int, n: int) -> bytes | None:
    """Ground truth: read `n` bytes at `va` straight from the file via the segment map."""
    for sva, size, foff, fsize, slice_off in segs:
        if sva <= va and va + n <= sva + min(size, fsize):
            with open(path, "rb") as f:
                f.seek(slice_off + foff + (va - sva))
                return f.read(n)
    return None


TIP_RE = re.compile(r"calc '([^']*)'")


def tip_gates(chk: Check, env: dict, ws: str, where: str, text: str, lat_key: tuple[str, str]) -> None:
    snippets = TIP_RE.findall(text)
    if not chk.need(len(snippets) >= 1, f"b.tip {where}", "no calc '...' snippet"):
        return
    snip = snippets[0]
    bad = [w for w in ("<", ">", "C17", "c17") if w in snip]
    chk.gate(not bad, f"b.tip-clean {where}", f"{snip!r}" + (f" contains {bad}" if bad else ""))
    if "{" not in snip:
        chk.need(False, f"b.tip-compile {where}", f"no '{{' in {snip!r}")
        return
    i = snip.index("{") + 1
    src = snip[:i] + TIP_DECLS + snip[i:]
    r = lyse(env, "calc", src, ws=ws)
    chk.lat[lat_key] = r.ms
    hexok = bool(r.out.strip()) and all(re.fullmatch(r"(0x)?[0-9a-f]+", l) for l in r.out.split())
    chk.gate(r.rc == 0 and hexok, f"b.tip-compile {where}",
             f"exit {r.rc}, stdout {r.out.split()!r}" if r.rc == 0 else r.brief())


def first_va(pattern: str, text: str) -> int | None:
    m = re.search(pattern, text, re.M)
    return int(m.group(1), 16) if m else None


def check_binary(chk: Check, env: dict, label: str, path: Path, ws: str, status_cap, small: bool) -> None:
    lines_cap, bytes_cap = status_cap
    st = lyse(env, "status", ws=ws)
    chk.lat[("status", label)] = st.ms
    if not chk.need(st.rc == 0, f"a.status {label}", st.brief()):
        return
    chk.gate(st.lines <= lines_cap and st.nbytes <= bytes_cap, f"a.status {label}",
             f"{st.lines} L / {st.nbytes} B  (cap {lines_cap} L / {bytes_cap} B)")

    # Dossier target: the fixture's root (top_fn with in=0), lyse-shim's first top_fn.
    va = (first_va(r"^top_fn 0x([0-9a-f]+) .*\bin=0\b", st.out) if small else None) \
        or first_va(r"^top_fn 0x([0-9a-f]+)", st.out)
    if not chk.need(va is not None, f"a.dossier {label}", "no top_fn line in status"):
        return
    d = lyse(env, "dossier", hex(va), ws=ws)
    chk.lat[("dossier", label)] = d.ms
    chk.gate(d.rc == 0 and d.lines <= DOSSIER[0] and d.nbytes <= DOSSIER[1], f"a.dossier {label}",
             (f"{hex(va)}: {d.lines} L / {d.nbytes} B  (cap {DOSSIER[0]} L / {DOSSIER[1]} B)")
             if d.rc == 0 else d.brief())

    tip_gates(chk, env, ws, f"status {label}", st.out, ("calc tip", label))

    if small:
        m = re.search(r"^algo: (.*)$", st.out, re.M)
        hit = m and re.search(r"\[[^\]]*\b(xxhash64|crc32|aes-sbox)\b", m.group(1))
        chk.gate(bool(hit), f"c.algo {label}", m.group(0)[:90] if m else "no `algo:` line in status")

    # Data VA: first data_refs= in the rodata view, else the first xref target.
    v = lyse(env, "view", "--all", "--asm", "--rodata", ws=ws)
    chk.lat[("view", label)] = v.ms
    dva = first_va(r"\bdata_refs=0x([0-9a-f]+)", v.out)
    src = "view data_refs"
    if dva is None:
        q = lyse(env, "q", "SELECT to_va FROM xref WHERE kind='addr' LIMIT 1", "--hex", ws=ws)
        dva, src = first_va(r"^0x([0-9a-f]+)", q.out) if q.rc == 0 else None, "xref"
    if not chk.need(dva is not None, f"c.data-va {label}", "no data_refs= in view and no xref row"):
        return

    mem = lyse(env, "mem", hex(dva), "256", "--u8", ws=ws)
    chk.lat[("mem", label)] = mem.ms
    header = mem.out.splitlines()[0] if mem.out else ""
    chk.gate(mem.rc == 0 and f"(bind: --data {hex(dva)}" in header, f"c.mem-bind {label}",
             header[:96] if mem.rc == 0 else mem.brief())

    calc = lyse(env, "calc", "--data", f"t={hex(dva)}:16:u32",
                "void calc(void){ out_u64(t[0]); out_u64(t[1]); out_u64(t[2]); out_u64(t[3]); }", ws=ws)
    chk.lat[("calc --data", label)] = calc.ms
    if not chk.need(calc.rc == 0, f"c.calc-data {label}", calc.brief()):
        return
    words = calc.out.split()
    pure_hex = len(words) == 4 and all(re.fullmatch(r"(0x)?[0-9a-f]+", w) for w in words)
    want_err = f"# data: t=uint32_t[4] (16B @ {hex(dva)})"
    truth = file_bytes(path, segments(env, ws), dva, 16)
    want_val = list(struct.unpack("<4I", truth)) if truth else None
    got_val = [int(w, 16) for w in words] if pure_hex else None
    problems = []
    if not pure_hex:
        problems.append(f"stdout not pure hex: {calc.out.strip()[:80]!r}")
    if want_err not in calc.err:
        problems.append(f"stderr lacks {want_err!r}: {calc.err.strip()[:120]!r}")
    if want_val is None:
        problems.append(f"{hex(dva)} not file-backed")
    elif got_val != want_val:
        problems.append(f"t[0..4]={got_val} but file has {[hex(x) for x in want_val]}")
    chk.gate(not problems, f"c.calc-data {label}", "; ".join(problems) or
             f"t[0..4]={','.join(f'{x:x}' for x in got_val)} == file @ {hex(dva)} ({src})")


def main() -> int:
    keep = "--keep" in sys.argv[1:]
    if any(a in ("-h", "--help") for a in sys.argv[1:]):
        print(__doc__.strip())
        return 0
    missing = [str(p.relative_to(REPO)) for p in BINS.values() if not os.access(p, os.X_OK)]
    if missing:
        print(f"surface-check: missing {', '.join(missing)}; run `just eval-build` first", file=sys.stderr)
        return 2

    t_all = time.monotonic()
    work = Path(tempfile.mkdtemp(prefix="lyse-sc.", dir="/tmp" if os.path.isdir("/tmp") else None))
    state, sock, log = work / "state", work / "state/run/lysed.sock", work / "lysed.log"
    env = {k: v for k, v in os.environ.items() if not k.startswith("LYSE_")}
    env.update(LYSE_STATE=str(state), LYSE_SOCK=str(sock))
    argv = [str(BINS["lysed"]), "--state", str(state), "--sock", str(sock),
            "--backend", "local-guest", "--allow-local-guest-for-test",
            "--lyse-guest", str(BINS["lyse-guest"]), "--w-native", str(BINS["w-native"]),
            "--w-kuna", str(BINS["w-kuna"]), "--disable-bg-t3", "--workers", "2"]
    kuna = os.environ.get("LYSE_KUNA") or str(REPO / ".work/zword-eval-vision/kuna-target/release/kuna")
    if os.access(kuna, os.X_OK):
        argv += ["--kuna-bin", kuna]
    chk = Check()
    lysed = None
    try:
        with open(log, "wb") as lf:
            lysed = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=lf, stderr=lf,
                                     start_new_session=True)
        t0 = time.monotonic()
        fx = build_fixture(work)
        cc_ms = (time.monotonic() - t0) * 1000
        wait_socket(sock, lysed, log)
        up_ms = (time.monotonic() - t_all) * 1000

        (ws_fx, open_fx), (ws_shim, open_shim) = open_many(env, [fx, BINS["lyse-shim"]])
        chk.lat[("open", "fixture")], chk.lat[("open", "lyse-shim")] = open_fx, open_shim

        check_binary(chk, env, "fixture", fx, ws_fx, STATUS_SMALL, small=True)
        check_binary(chk, env, "lyse-shim", BINS["lyse-shim"], ws_shim, STATUS_SHIM, small=False)

        desc, shim_ms = shim_tools_list()
        chk.lat[("tools/list", "lyse-shim")] = shim_ms
        n = len(desc.encode())
        chk.gate(n <= TOOL_DESC_MAX, "c.tool-desc shim", f"{n} B  (cap {TOOL_DESC_MAX} B)")
        tip_gates(chk, env, ws_fx, "tools/list shim", desc, ("calc tip", "tools/list"))
    except SetupError as e:
        print(f"surface-check: SETUP ERROR: {e}", file=sys.stderr)
        return 2
    except subprocess.TimeoutExpired as e:
        print(f"surface-check: SETUP ERROR: timed out: {e.cmd}", file=sys.stderr)
        return 2
    finally:
        if lysed is not None and lysed.poll() is None:
            try:
                os.killpg(lysed.pid, 15)
                lysed.wait(timeout=3)
            except ProcessLookupError:
                pass
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(lysed.pid, 9)
                except ProcessLookupError:
                    pass
                lysed.wait()
        if keep:
            print(f"surface-check: kept {work}", file=sys.stderr)
        else:
            shutil.rmtree(work, ignore_errors=True)

    total_ms = (time.monotonic() - t_all) * 1000
    passed = len(chk.rows) - chk.failed
    verdict = "PASS" if chk.failed == 0 else "FAIL"
    print(f"surface-check: {verdict} {passed}/{len(chk.rows)} gates in {total_ms / 1000:.2f} s "
          f"(lysed up {up_ms:.0f} ms, fixture cc {cc_ms:.0f} ms)")
    for ok, name, detail in chk.rows:
        print(f"  {'ok  ' if ok else 'FAIL'} {name:<30} {detail}")
    cmds = ["open", "status", "dossier", "view", "mem", "calc --data", "calc tip"]
    print(f"  latency ms  {'':<10}" + "".join(f"{c:>12}" for c in cmds))
    for label in ("fixture", "lyse-shim"):
        cells = [chk.lat.get((c, label)) for c in cmds]
        print(f"  {'':<12}{label:<10}" + "".join(f"{'-' if v is None else f'{v:.0f}':>12}" for v in cells))
    print(f"  {'':<12}shim mcp  tools/list {chk.lat.get(('tools/list', 'lyse-shim'), 0):.0f} ms, "
          f"its calc tip {chk.lat.get(('calc tip', 'tools/list'), 0):.0f} ms")
    return 0 if chk.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
