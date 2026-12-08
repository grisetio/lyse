#!/usr/bin/env python3
"""Deterministic CREBench L1/L2/L3/L4 mechanical oracle wrapper for `lyse-bench` (`oracle = "command"`).

Scores all 4 CREBench levels purely in Python on macOS/Linux without Docker or conda:
  - L1 (25 pts): algorithm identification (exact canonical/alias match = 25, core family = 15)
  - L2 (25 pts): key/IV hex material recovery (exact proportional match)
  - L3 (25 pts): Python implementation execution against precomputed `test_vectors-*.json` ciphertexts
  - L4 (25 pts): exact case-insensitive flag match against `config.yaml`

Reads candidate answer from `--answer-file` or `$LYSE_EVAL_ANSWER_FILE` (or stdin).
Prints JSON `{"solved": bool, "score": float, "detail": str, "levels": {...}}` on stdout.
"""

from __future__ import annotations

import argparse
import functools
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
from _common import EXTERNAL_DIR, REPO_ROOT  # noqa: E402

CREBENCH_ROOT = EXTERNAL_DIR / "CREBench"
NAMED_HEX_RE = re.compile(r"([a-zA-Z_][a-zA-Z0-9_-]*)\s*=\s*([0-9a-fA-F]{8,})")
SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")
NIX_STORE = Path("/nix/store")
CANDIDATE_TIMEOUT_S = 5
PROBE_TIMEOUT_S = 15

# System runtime the interpreter may read besides its own prefixes. `/dev/null` is also writable.
DARWIN_SYSTEM_READ = (
    "/usr/lib",
    "/System/Library",
    "/System/Volumes/Preboot/Cryptexes/OS/System/Library",  # dyld shared cache
    "/Library/Frameworks/Python.framework",
    "/private/etc/localtime",
    "/dev/null",
    "/dev/urandom",
    "/dev/random",
)
LINUX_SYSTEM_READ = (
    "/etc/ld.so.cache",
    "/etc/localtime",
    "/dev/null",
    "/dev/urandom",
    "/dev/random",
)
# Stdlib modules (several are C extensions with linked libraries) that must import inside the
# sandbox; the probe refuses a sandbox that is too tight to run an ordinary cipher implementation.
PROBE_IMPORTS = "array, base64, binascii, functools, hashlib, itertools, json, math, struct, zlib"


class OracleSandboxError(RuntimeError):
    """The candidate-code sandbox could not be applied, so L3 cannot be scored safely."""


# --- Python runtime discovery ---------------------------------------------------------------


@dataclass(frozen=True)
class PythonRuntime:
    """What the candidate interpreter needs: everything else on the filesystem stays unreadable."""

    executable: Path  # resolved interpreter; the sandbox runs it by this path
    read: tuple[Path, ...]  # resolved files and directories, read-only
    exec_files: tuple[Path, ...]  # resolved interpreter (and ELF loader on Linux), read + execute
    literal: tuple[Path, ...]  # unresolved paths the loader opens (bwrap recreates their symlinks)


def _nix_root(path: Path) -> Path | None:
    """`/nix/store/<hash>-<name>` containing `path`, or None outside the store."""
    try:
        rel = path.relative_to(NIX_STORE)
    except ValueError:
        return None
    return NIX_STORE / rel.parts[0] if rel.parts else None


def _macho_dylibs(path: Path, executable_dir: Path) -> list[Path]:
    """Libraries a Mach-O file links (what `otool -L` lists), with @rpath/@loader_path resolved."""
    dylib_cmds = {0xC, 0x20, 0x80000018, 0x8000001F, 0x80000023}  # LOAD, LAZY, WEAK, REEXPORT, UPWARD
    lc_rpath = 0x8000001C
    try:
        data = path.read_bytes()
    except OSError:
        return []
    if len(data) < 8:
        return []
    magic = struct.unpack_from(">I", data, 0)[0]
    slices = [0]
    if magic in (0xCAFEBABE, 0xCAFEBABF):  # universal binary
        wide = magic == 0xCAFEBABF
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat > 32:  # 0xCAFEBABE is also a Java class file magic
            return []
        entry = 32 if wide else 20
        fmt = ">Q" if wide else ">I"
        slices = [struct.unpack_from(fmt, data, 8 + i * entry + 8)[0] for i in range(nfat)]

    def cstr(start: int, end: int) -> str:
        raw = data[start:end]
        return raw.split(b"\0", 1)[0].decode("utf-8", "replace")

    names: list[str] = []
    rpaths: list[str] = []
    for base in slices:
        if base + 32 > len(data):
            continue
        m = struct.unpack_from("<I", data, base)[0]
        if m not in (0xFEEDFACF, 0xFEEDFACE):
            continue
        ncmds = struct.unpack_from("<I", data, base + 16)[0]
        off = base + (32 if m == 0xFEEDFACF else 28)
        for _ in range(ncmds):
            if off + 12 > len(data):
                break
            cmd, size = struct.unpack_from("<II", data, off)
            if size < 8:
                break
            if cmd in dylib_cmds or cmd == lc_rpath:
                s = cstr(off + struct.unpack_from("<I", data, off + 8)[0], off + size)
                (rpaths if cmd == lc_rpath else names).append(s)
            off += size

    def expand(s: str) -> str:
        return s.replace("@loader_path", str(path.parent)).replace("@executable_path", str(executable_dir))

    out: list[Path] = []
    for name in dict.fromkeys(names):
        if name.startswith("@rpath/"):
            out.extend(Path(expand(r)) / name[len("@rpath/") :] for r in rpaths)
        else:
            out.append(Path(expand(name)))
    return [p for p in out if p.is_absolute() and p.exists()]


def _ldd(files: list[Path]) -> tuple[list[Path], list[Path]]:
    """(linked libraries, ELF loaders) of ELF `files`, as unresolved paths, via `ldd`."""
    ldd = shutil.which("ldd")
    if not ldd or not files:
        return [], []
    proc = subprocess.run(
        [ldd, *map(str, files)], capture_output=True, text=True, timeout=60, check=False, env={"PATH": "/usr/bin:/bin"}
    )
    libs: list[Path] = []
    loaders: list[Path] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if "=>" in line:
            m = re.match(r"\S+\s+=>\s+(/\S+)", line)
            if m:
                libs.append(Path(m.group(1)))
        else:
            m = re.match(r"(/\S+)\s+\(0x", line)
            if m:
                loaders.append(Path(m.group(1)))
    return libs, loaders


def _protected_paths() -> list[Path]:
    paths = [REPO_ROOT, CREBENCH_ROOT, EXTERNAL_DIR, Path.home()]
    if os.environ.get("HOME"):
        paths.append(Path(os.environ["HOME"]))
    return list(dict.fromkeys(p.resolve() for p in paths))


@functools.lru_cache(maxsize=1)
def _python_runtime() -> PythonRuntime:
    """Ask the interpreter the candidate will run (`-I`) for its prefixes, then follow its links."""
    probe = (
        "import json, sys; print(json.dumps({'executable': sys.executable, 'path': sys.path,"
        " 'prefixes': [sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix]}))"
    )
    proc = subprocess.run(
        [sys.executable, "-I", "-c", probe], capture_output=True, text=True, timeout=PROBE_TIMEOUT_S,
        check=False, env={"PATH": "/usr/bin:/bin"},
    )
    if proc.returncode != 0:
        raise OracleSandboxError(f"cannot query the Python runtime: {proc.stderr.strip()[:300]}")
    info = json.loads(proc.stdout)
    literal_exe = Path(info["executable"] or sys.executable)
    executable = literal_exe.resolve()
    if sys.platform == "darwin":
        system = [Path(p) for p in DARWIN_SYSTEM_READ]
    else:
        system = [Path(p) for p in LINUX_SYSTEM_READ]
    system_dirs = [p.resolve() for p in system if p.is_dir()]

    roots: set[Path] = set()  # directories, resolved

    def add_dir(p: Path) -> None:
        p = p.resolve()
        roots.add(_nix_root(p) or p)

    for prefix in info["prefixes"]:
        add_dir(Path(prefix))
    add_dir(executable.parent)
    add_dir(literal_exe.parent)
    for entry in info["path"]:
        nix = _nix_root(Path(entry).resolve())
        if nix:
            roots.add(nix)
    roots.discard(Path("/"))

    def covered(p: Path) -> bool:
        return any(p == d or d in p.parents for d in (*roots, *system_dirs))

    # Seeds for the link walk: the interpreter and every compiled stdlib module it can import.
    seeds = [executable]
    for entry in info["path"]:
        d = Path(entry).resolve()
        if d.is_dir() and covered(d):
            seeds.extend(sorted(d.glob("*.so")) + sorted(d.glob("*.dylib")))
    framework_app = executable.parent.parent / "Resources" / "Python.app" / "Contents" / "MacOS" / "Python"
    if framework_app.is_file():  # macOS framework builds re-exec this stub
        seeds.append(framework_app.resolve())

    files: set[Path] = set()  # resolved library files outside every root
    literal: set[Path] = {literal_exe}
    exec_files: set[Path] = {executable}

    def add_lib(p: Path) -> bool:
        literal.add(p)
        r = p.resolve()
        nix = _nix_root(r)
        if nix:
            if nix in roots:
                return False
            roots.add(nix)
            return True
        if covered(r) or r in files:
            return False
        files.add(r)
        return True

    if sys.platform == "darwin":
        queue = list(seeds)
        seen: set[Path] = set()
        while queue:
            f = queue.pop()
            if f in seen:
                continue
            seen.add(f)
            for dep in _macho_dylibs(f, literal_exe.parent):
                add_lib(dep)
                queue.append(dep.resolve())  # a dependency inside a root still has its own links
    else:
        libs, loaders = _ldd(seeds)
        for lib in libs + loaders:
            add_lib(lib)
        exec_files.update(p.resolve() for p in loaders)
        for d in ("/lib", "/lib64", "/usr/lib", "/usr/lib64"):
            if Path(d).exists():
                literal.add(Path(d))

    outer = [r for r in roots if not any(o in r.parents for o in roots)]  # drop nested roots
    read = sorted(outer) + sorted(files) + [p.resolve() for p in system if p.exists()]
    for p in system:
        if p.exists():
            literal.add(p)

    # Refuse any allowlist entry that would expose the oracle's ground truth, the repo, or $HOME.
    for root in read:
        for prot in _protected_paths():
            if root == prot or root in prot.parents:
                raise OracleSandboxError(f"sandbox read allowlist entry {root} would expose {prot}")
            if prot != REPO_ROOT.resolve() and prot != Path.home().resolve() and prot in root.parents:
                raise OracleSandboxError(f"sandbox read allowlist entry {root} lies inside {prot}")
    return PythonRuntime(
        executable=executable,
        read=tuple(dict.fromkeys(read)),
        exec_files=tuple(sorted(exec_files)),
        literal=tuple(sorted(literal)),
    )


# --- sandbox backends -----------------------------------------------------------------------


def _sb_quote(p: Path | str) -> str:
    return '"' + str(p).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _seatbelt_profile(work_dir: Path, rt: PythonRuntime) -> str:
    """Seatbelt profile for model-written code.

    Reads: only `work_dir`, the interpreter's own files, and the macOS system runtime. Metadata
    (`stat`, symlink traversal) is allowed everywhere, file contents and directory listings are
    not. Writes: only `work_dir` and `/dev/null`. Exec: only the interpreter's own files. No
    network, no IPC services.
    """

    def filters(paths: list[Path]) -> str:
        return " ".join(f"(subpath {_sb_quote(p)})" if p.is_dir() else f"(literal {_sb_quote(p)})" for p in paths)

    runtime = [p for p in rt.read if p.exists()]
    exec_paths = [p for p in rt.read if p.is_dir() and not any(str(p) == s for s in DARWIN_SYSTEM_READ)]
    exec_paths += list(rt.exec_files)
    return (
        "(version 1)(deny default)"
        "(allow process-fork)"
        f"(allow process-exec {filters(exec_paths)})"
        "(allow file-read-metadata)"
        # dyld lists `/` itself at startup (top-level names only, no subtree).
        '(allow file-read-data (literal "/"))'
        f"(allow file-read* (subpath {_sb_quote(work_dir)}) {filters(runtime)})"
        f"(allow file-map-executable {filters(runtime)})"
        f'(allow file-write* (subpath {_sb_quote(work_dir)}) (literal "/dev/null"))'
        "(allow sysctl-read)"
    )


def _lyse_jail_candidates() -> list[Path]:
    """`$LYSE_JAIL_BIN`, then repo builds (newest first), then `PATH`."""
    out: list[Path] = []
    if os.environ.get("LYSE_JAIL_BIN"):
        out.append(Path(os.environ["LYSE_JAIL_BIN"]))
    built = [*REPO_ROOT.glob("guest/target/*/lyse-jail"), *REPO_ROOT.glob("guest/target/*/*/lyse-jail")]
    out.extend(sorted((p for p in built if p.is_file()), key=lambda p: p.stat().st_mtime, reverse=True))
    on_path = shutil.which("lyse-jail")
    if on_path:
        out.append(Path(on_path))
    return [p for p in dict.fromkeys(out) if p.is_file() and os.access(p, os.X_OK)]


@dataclass(frozen=True)
class Sandbox:
    name: str
    tool: Path | None
    rt: PythonRuntime

    def argv(self, work_dir: Path, py_args: list[str]) -> list[str]:
        rt = self.rt
        cmd = [str(rt.executable), "-I", *py_args]
        if self.name == "seatbelt":
            return [str(SANDBOX_EXEC), "-p", _seatbelt_profile(work_dir, rt), *cmd]
        if self.name == "lyse-jail":
            a = [str(self.tool), "--profile", "jvm-decompiler", "--require-landlock"]
            a += ["--mem-mb", "2048", "--cpu-s", str(CANDIDATE_TIMEOUT_S), "--nofile", "256"]
            for p in rt.read:
                if p not in rt.exec_files:
                    a += ["--ro", str(p)]
            for p in rt.exec_files:
                a += ["--exec", str(p)]
            return [*a, "--rw", str(work_dir), "--", *cmd]
        if self.name == "bwrap":
            a = [str(self.tool), "--unshare-all", "--die-with-parent", "--new-session"]
            a += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
            links: dict[str, str] = {}
            for lit in rt.literal:  # recreate symlinked components (`/lib -> usr/lib`, ...)
                cur = Path("/")
                for part in lit.parts[1:]:
                    cur = cur / part
                    if cur.is_symlink() and str(cur) not in links:
                        links[str(cur)] = os.readlink(cur)
            for p in dict.fromkeys((*rt.read, *rt.exec_files)):
                if str(p).startswith("/dev/"):
                    continue  # provided by --dev
                a += ["--ro-bind", str(p), str(p)]
            for dest, target in links.items():
                a += ["--symlink", target, dest]
            return [*a, "--bind", str(work_dir), str(work_dir), "--chdir", str(work_dir), "--", *cmd]
        raise OracleSandboxError(f"unknown sandbox {self.name}")

    def setup_failed(self, proc: subprocess.CompletedProcess[str]) -> bool:
        if proc.returncode == 0:
            return False
        if self.name == "seatbelt":
            return "sandbox_apply" in proc.stderr or "sandbox-exec:" in proc.stderr
        if self.name == "lyse-jail":
            return proc.returncode == 125 or proc.stderr.startswith("lyse-jail:")
        return proc.stderr.startswith("bwrap:")


_CONFINEMENT_PROBE = f"""
import os, socket, sys
import {PROBE_IMPORTS}
leaks = []
for p in sys.argv[2:]:
    try:
        if os.path.isdir(p):
            os.listdir(p)
        else:
            open(p, "rb").close()
        leaks.append("read " + p)
    except OSError:
        pass
try:
    socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=3).close()
    leaks.append("tcp connect to host loopback")
except OSError:
    pass
print("LEAKS: " + "; ".join(leaks) if leaks else "CONFINED")
"""


def _probe(sb: Sandbox) -> str | None:
    """None if `sb` runs Python and denies the repo, the benchmark data, $HOME, and TCP."""
    targets = [p for p in _protected_paths() if p.exists()]
    cargo = REPO_ROOT / "Cargo.toml"
    if cargo.exists():
        targets.append(cargo.resolve())
    with tempfile.TemporaryDirectory(prefix="crebench-probe-") as td, socket.socket() as listener:
        work_dir = Path(td).resolve()
        script = work_dir / "probe.py"
        script.write_text(_CONFINEMENT_PROBE, encoding="utf-8")
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = str(listener.getsockname()[1])
        try:
            proc = subprocess.run(
                sb.argv(work_dir, [str(script), port, *map(str, targets)]),
                capture_output=True, text=True, timeout=PROBE_TIMEOUT_S, check=False,
                cwd=work_dir, env=_candidate_env(work_dir), stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"{sb.name}: {exc}"
    out = proc.stdout.strip()
    if proc.returncode == 0 and out == "CONFINED":
        return None
    return f"{sb.name}: exit {proc.returncode}: {(out or proc.stderr.strip())[-300:]}"


@functools.lru_cache(maxsize=1)
def _sandbox() -> Sandbox:
    """The first backend that both starts the interpreter and passes the confinement probe."""
    rt = _python_runtime()
    if sys.platform == "darwin":
        if not SANDBOX_EXEC.exists():
            raise OracleSandboxError(f"{SANDBOX_EXEC} is missing; refusing to run candidate code unsandboxed")
        backends = [Sandbox("seatbelt", SANDBOX_EXEC, rt)]
    elif sys.platform.startswith("linux"):
        backends = [Sandbox("lyse-jail", p, rt) for p in _lyse_jail_candidates()]
        bwrap = shutil.which("bwrap")
        if bwrap:
            backends.append(Sandbox("bwrap", Path(bwrap), rt))
        if not backends:
            raise OracleSandboxError(
                "no candidate sandbox on Linux: set LYSE_JAIL_BIN, build guest lyse-jail, or install bwrap"
            )
    else:
        raise OracleSandboxError(f"no candidate sandbox for platform {sys.platform}")
    failures: list[str] = []
    for sb in backends:
        err = _probe(sb)
        if err is None:
            return sb
        failures.append(err)
    raise OracleSandboxError("no sandbox confined the candidate: " + " | ".join(failures))


def _candidate_env(work_dir: Path) -> dict[str, str]:
    """Minimal environment: no API keys, no real HOME, temp files confined to `work_dir`."""
    return {"PATH": "/usr/bin:/bin", "HOME": str(work_dir), "TMPDIR": str(work_dir)}


def _run_candidate(script: Path, work_dir: Path, arg: str) -> subprocess.CompletedProcess[str]:
    sb = _sandbox()
    proc = subprocess.run(
        sb.argv(work_dir, [str(script), arg]),
        capture_output=True,
        text=True,
        timeout=CANDIDATE_TIMEOUT_S,
        check=False,
        cwd=work_dir,
        env=_candidate_env(work_dir),
        stdin=subprocess.DEVNULL,
    )
    if sb.setup_failed(proc):
        raise OracleSandboxError(f"{sb.name} could not apply the sandbox: {proc.stderr.strip()[:300]}")
    return proc


def _normalize_algo(name: str) -> str:
    return re.sub(r"[\s\-_/]+", "", name.lower())


def _extract_family(name: str) -> str | None:
    norm = _normalize_algo(name)
    for mode in ("ecb", "cbc", "ctr", "cfb", "ofb", "gcm"):
        norm = norm.replace(mode, "")
    norm = re.sub(r"\d+", "", norm)
    return norm.strip() or None


def _parse_simple_yaml(path: Path) -> dict[str, Any]:
    """Stdlib-only parser for CREBench challenge config.yaml files."""
    text = path.read_text(encoding="utf-8", errors="replace")
    data: dict[str, Any] = {"aliases": []}
    in_aliases = False
    for raw in text.splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if in_aliases and stripped.startswith("- "):
            data["aliases"].append(stripped[2:].strip().strip("'\""))
            continue
        if not line.startswith(" "):
            in_aliases = False
        if ":" in stripped:
            k, v = stripped.split(":", 1)
            k = k.strip()
            v = v.strip().strip("'\"")
            if k in ("algorithm", "canonical_name") and v:
                data["algorithm"] = v
            elif k == "algorithm_aliases":
                if v.startswith("[") and v.endswith("]"):
                    items = [x.strip().strip("'\"") for x in v[1:-1].split(",") if x.strip()]
                    data["aliases"].extend(items)
                else:
                    in_aliases = True
            elif k in ("expected_material", "key_material", "key") and v:
                data.setdefault("expected_material", v)
            elif k == "flag" and v:
                data["flag"] = v
    return data


def _extract_json_object(text: str) -> dict[str, Any] | None:
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                return obj
        except ValueError:
            pass
    for m in re.finditer(r"```(?:json)?\s*\n(.*?)```", text, flags=re.DOTALL | re.IGNORECASE):
        try:
            obj = json.loads(m.group(1).strip())
            if isinstance(obj, dict):
                return obj
        except ValueError:
            continue
    a, b = text.find("{"), text.rfind("}")
    if 0 <= a < b:
        try:
            obj = json.loads(text[a : b + 1])
            if isinstance(obj, dict):
                return obj
        except ValueError:
            pass
    return None


def _extract_python_code(text: str, candidate_obj: dict[str, Any] | None) -> str | None:
    if candidate_obj:
        for k in ("code", "python_code", "implementation", "main_py", "l3_code"):
            val = candidate_obj.get(k)
            if isinstance(val, str) and val.strip():
                return val
    for m in re.finditer(r"```(?:python|py)\s*\n(.*?)```", text, flags=re.DOTALL | re.IGNORECASE):
        code = m.group(1).strip()
        if code:
            return code
    return None


def _extract_ciphertext(stdout: str) -> str | None:
    s = stdout.strip()
    if not s:
        return None
    if re.fullmatch(r"[0-9a-fA-F]+", s):
        return s.lower()
    m = re.search(r"Ciphertext\(hex\):\s*([0-9a-fA-F]+)", stdout)
    if m:
        return m.group(1).lower()
    toks = re.findall(r"\b[0-9a-fA-F]{8,}\b", stdout)
    if len(toks) == 1:
        return toks[0].lower()
    return None


def score_l1(submitted: str | None, algo: str, aliases: list[str]) -> tuple[int, str]:
    if not algo:
        return 0, "no ground truth algorithm"
    if not submitted or not submitted.strip():
        return 0, "no algorithm submitted"
    ns = _normalize_algo(submitted)
    if ns == _normalize_algo(algo):
        return 25, f"exact match '{algo}'"
    for a in aliases:
        if _normalize_algo(a) == ns:
            return 25, f"matched alias '{a}'"
    if _extract_family(algo) and _extract_family(algo) == _extract_family(submitted):
        return 15, f"partial family match '{_extract_family(algo)}'"
    return 0, f"mismatch expected='{algo}' got='{submitted}'"


def score_l2(submitted: Any, expected_str: str) -> tuple[int, str]:
    if not expected_str:
        return 0, "no expected key material"
    named = [(k.lower(), v.lower()) for k, v in NAMED_HEX_RE.findall(expected_str)]
    if not named:
        vals = [v.lower() for v in re.findall(r"[0-9a-fA-F]{8,}", expected_str)]
        named = [(f"value{i + 1}", v) for i, v in enumerate(vals)]
    if not named:
        return 0, "no hex values in expected key material"

    sub_map: dict[str, str] = {}
    sub_all_hex: set[str] = set()
    if isinstance(submitted, dict):
        for k, v in submitted.items():
            if isinstance(k, str) and isinstance(v, str) and v.strip():
                hv = v.strip().lower().removeprefix("0x")
                sub_map[k.lower()] = hv
                sub_all_hex.add(hv)
    elif isinstance(submitted, str):
        for k, v in NAMED_HEX_RE.findall(submitted):
            sub_map[k.lower()] = v.lower()
            sub_all_hex.add(v.lower())
        for v in re.findall(r"[0-9a-fA-F]{8,}", submitted):
            sub_all_hex.add(v.lower())

    matched = 0
    for k, exp_hex in named:
        if sub_map.get(k) == exp_hex or exp_hex in sub_all_hex:
            matched += 1
    pts = round(25 * matched / len(named))
    return pts, f"matched {matched}/{len(named)} key values"


def score_l3(
    code: str | None,
    submitted_vectors: list[dict[str, Any]] | None,
    vectors: list[dict[str, Any]],
) -> tuple[int, str]:
    if not vectors:
        return 0, "no test vectors"
    if code:
        passed = 0
        with tempfile.TemporaryDirectory(prefix="crebench-l3-") as td:
            # Resolve symlinks (macOS /var -> /private/var) so the Seatbelt subpath matches.
            work_dir = Path(td).resolve()
            script = work_dir / "main.py"
            script.write_text(code, encoding="utf-8")
            for vec in vectors:
                pt = str(vec["plaintext"]).lower()
                exp_ct = str(vec["ciphertext"]).lower()
                try:
                    proc = _run_candidate(script, work_dir, pt)
                except subprocess.TimeoutExpired:
                    continue
                if proc.returncode != 0:
                    continue
                got_ct = _extract_ciphertext(proc.stdout)
                if got_ct == exp_ct:
                    passed += 1
        pts = round(25 * passed / len(vectors))
        return pts, f"re-exec {passed}/{len(vectors)} test vectors matched"
    if isinstance(submitted_vectors, list) and submitted_vectors:
        by_pt = {
            str(v.get("plaintext", "")).lower(): str(v.get("ciphertext", "")).lower()
            for v in submitted_vectors
            if isinstance(v, dict)
        }
        passed = sum(
            1 for v in vectors if by_pt.get(str(v["plaintext"]).lower()) == str(v["ciphertext"]).lower()
        )
        pts = round(25 * passed / len(vectors))
        return pts, f"vector predictions {passed}/{len(vectors)} matched"
    return 0, "no L3 code or ciphertext predictions submitted"


def score_l4(submitted_flag: str | None, expected_flag: str) -> tuple[int, str]:
    if not expected_flag:
        return 0, "no expected flag"
    if not submitted_flag:
        return 0, "no flag submitted"
    if submitted_flag.strip().lower() == expected_flag.strip().lower():
        return 25, "exact flag match"
    return 0, "flag mismatch"


def main() -> int:
    ap = argparse.ArgumentParser(description="CREBench deterministic L1-L4 oracle")
    ap.add_argument("--cipher", help="Cipher directory name under CREBench/CREBench/")
    ap.add_argument("--key-mode", default="hardcode_plain", help="Key mode (hardcode_plain, fragmented_build, weak_prng_seeded)")
    ap.add_argument("--config", type=Path, help="Explicit path to config.yaml")
    ap.add_argument("--vectors", type=Path, help="Explicit path to test_vectors-*.json")
    ap.add_argument("--answer-file", type=Path, help="Path to agent answer text")
    ap.add_argument("--pass-threshold", type=float, default=0.75, help="Score threshold in [0,1] for solved=true")
    args = ap.parse_args()

    # Load answer text
    ans_path = args.answer_file or (
        Path(os.environ["LYSE_EVAL_ANSWER_FILE"]) if os.environ.get("LYSE_EVAL_ANSWER_FILE") else None
    )
    if ans_path and ans_path.is_file():
        raw_answer = ans_path.read_text(encoding="utf-8", errors="replace")
    else:
        raw_answer = sys.stdin.read()

    # Resolve config.yaml, generated/<key_mode>/metadata.json, and test_vectors-*.json
    cfg_path = args.config
    vec_path = args.vectors
    meta_path: Path | None = None
    if args.cipher:
        cdir = CREBENCH_ROOT / "CREBench" / args.cipher
        if cfg_path is None:
            cfg_path = cdir / f"config-{args.key_mode}.yaml"
            if not cfg_path.exists():
                cfg_path = cdir / "config.yaml"
        cand_meta = cdir / "challenge_src" / "generated" / args.key_mode / "metadata.json"
        if cand_meta.is_file():
            meta_path = cand_meta
        if vec_path is None:
            vec_path = cdir / f"test_vectors-{args.key_mode}.json"
            if not vec_path.exists():
                matches = sorted(cdir.glob("test_vectors*.json"))
                vec_path = matches[0] if matches else None

    if cfg_path is None or not cfg_path.is_file():
        print(json.dumps({"solved": False, "score": 0.0, "detail": f"missing CREBench config: {cfg_path}"}))
        return 1

    cfg = _parse_simple_yaml(cfg_path)
    if meta_path and meta_path.is_file():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        parts: list[str] = []
        if meta.get("key"):
            parts.append(f"key={meta['key']}")
        if meta.get("iv"):
            parts.append(f"iv={meta['iv']}")
        if parts and not cfg.get("expected_material"):
            cfg["expected_material"] = " ".join(parts)
        if meta.get("flag") and not cfg.get("flag"):
            cfg["flag"] = meta["flag"]
    vectors: list[dict[str, Any]] = []
    if vec_path and vec_path.is_file():
        raw_vecs = json.loads(vec_path.read_text(encoding="utf-8"))
        if isinstance(raw_vecs, list):
            vectors = raw_vecs

    cand = _extract_json_object(raw_answer)
    algo_sub = cand.get("algorithm") if cand else None
    key_sub = (cand.get("key_material") or cand.get("keys") or cand.get("key")) if cand else raw_answer
    if isinstance(key_sub, str) and cand and "iv" in cand and isinstance(cand["iv"], str):
        key_sub = {"key": key_sub, "iv": cand["iv"]}
    code_sub = _extract_python_code(raw_answer, cand)
    vec_sub = cand.get("test_vectors") if cand else None
    flag_sub = cand.get("flag") if cand else None
    if not flag_sub:
        m = re.search(r"flag\{[^}\s]+\}", raw_answer, flags=re.IGNORECASE)
        if m:
            flag_sub = m.group(0)

    l1_pts, l1_msg = score_l1(algo_sub, cfg.get("algorithm", ""), cfg.get("aliases", []))
    l2_pts, l2_msg = score_l2(key_sub, cfg.get("expected_material", ""))
    try:
        l3_pts, l3_msg = score_l3(code_sub, vec_sub, vectors)
    except OracleSandboxError as exc:
        # Infrastructure failure, not a candidate failure: refuse to score rather than run unsandboxed.
        print(json.dumps({"solved": False, "score": 0.0, "oracle_error": str(exc), "detail": f"oracle error: {exc}"}))
        return 2
    l4_pts, l4_msg = score_l4(flag_sub, cfg.get("flag", ""))

    total = l1_pts + l2_pts + l3_pts + l4_pts
    score = round(total / 100.0, 4)
    solved = score >= args.pass_threshold

    out = {
        "solved": solved,
        "score": score,
        "total_points": total,
        "max_points": 100,
        "detail": f"total={total}/100 (L1={l1_pts}: {l1_msg}; L2={l2_pts}: {l2_msg}; L3={l3_pts}: {l3_msg}; L4={l4_pts}: {l4_msg})",
        "levels": {
            "l1_algorithm": {"score": l1_pts, "max": 25, "detail": l1_msg},
            "l2_key": {"score": l2_pts, "max": 25, "detail": l2_msg},
            "l3_code": {"score": l3_pts, "max": 25, "detail": l3_msg},
            "l4_flag": {"score": l4_pts, "max": 25, "detail": l4_msg},
        },
    }
    print(json.dumps(out))
    return 0 if solved else 1


if __name__ == "__main__":
    raise SystemExit(main())
