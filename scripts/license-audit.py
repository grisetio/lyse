#!/usr/bin/env python3
"""lyse license audit (`just license-audit`).

Checks the licensing invariants of docs/ARCHITECTURE.md section 2:

  lic1  INV-LIC-1  Every member of the root and `guest/` workspaces declares
                   `license-file` pointing to the repository root LICENSE, no
                   `license` expression, and `publish = false` (from
                   `cargo metadata --no-deps`). The root LICENSE is
                   FSL-1.1-ALv2 (docs/adr/0003-fsl-1.1-alv2.md).
  lic2  INV-LIC-2  `cargo deny check licenses bans sources` passes for both
                   workspaces, and deny.toml allows exactly the nine SPDX
                   expressions (docs/adr/0001-apache-llvm-exception.md).
  lic3  INV-LIC-3  Both lockfiles are vendored. Every pinned crate version has
                   a row in licenses/audit.tsv whose checksum, license-file
                   hashes, detected license texts, and SPDX expression match
                   the vendored source, and the upstream license agrees with
                   the crate metadata. A `[[licenses.clarify]]` entry in
                   deny.toml replaces the crate metadata; its license files
                   are read from the crate's original source directory (for
                   example the root of a pinned git checkout).
  lic5  INV-LIC-5  licenses/artifacts.toml is complete and well formed, holds
                   only OSI-approved (or public-domain) licenses, and carries a
                   source offer on every redistributed GPL or LGPL entry. With
                   --check-closure, it is compared against the Nix runtime
                   closures of the flake packages and images (and INV-LIC-4:
                   no closure contains libkrunfw).
  lic7  INV-LIC-7  deny.toml bans every permanently banned crate, neither
                   lockfile contains one, and no non-OSI tool is listed in
                   licenses/artifacts.toml.

Prints one summary line per check on success, and full diagnostics for every
failing check. Exit status: 0 pass, 1 audit failure, 2 usage error.

Use --generate to create or refresh licenses/audit.tsv from the vendored
sources. Rows that a human reviewed (review column starting with "manual")
keep their upstream_license as long as the crate's checksum and license files
are unchanged.

Standard library only.
"""

from __future__ import annotations

import argparse
import csv
import fnmatch
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------------------
# Policy constants (normative values from docs/ARCHITECTURE.md section 2)
# ---------------------------------------------------------------------------

# INV-LIC-1 (docs/adr/0003-fsl-1.1-alv2.md): every workspace member sets
# `license-file` to the repository root LICENSE, which holds FSL-1.1-ALv2.
MEMBER_LICENSE = "FSL-1.1-ALv2"
MEMBER_LICENSE_FILE = "LICENSE"
MEMBER_LICENSE_MARKERS = (
    "# Functional Source License, Version 1.1, ALv2 Future License",
    "FSL-1.1-ALv2",
)

# INV-LIC-2: exactly these, in deny.toml and for every dependency. The last
# entry is the only one with an exception (docs/adr/0001-apache-llvm-exception.md).
ALLOWED_DEP_LICENSES = (
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "0BSD",
    "Unicode-3.0",
    "Zlib",
    "Apache-2.0 WITH LLVM-exception",
)

# INV-LIC-7 and docs/SOTA-STACK.md "Banned, skipped, or dead items".
BANNED_CRATES = (
    "unicorn-engine",
    "il2cpp_dumper",
    "lief",
    "frida-rust",
    "goblin",
    "framehop",
    "bolero",
    "apple-codesign",
    "fdt",
    "pdb",
    "abxml",
    "dex",
    "pelite",
    "bad64",
    "binwalk",
    "hakoniwa",
    "dotnetdll",
    "smali",
    "libsla",
    "sleigh-config",
)

# INV-LIC-6: optional sidecars that must never appear in a lockfile.
SIDECAR_ONLY = ("speakeasy", "angr", "unblob", "pyvex")

WORKSPACES = (("root", Path("Cargo.toml")), ("guest", Path("guest/Cargo.toml")))

# OSI-approved SPDX identifiers that lyse may plausibly ship (INV-LIC-5/7).
OSI_APPROVED = {
    "0BSD", "AFL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "Apache-2.0",
    "Artistic-2.0", "BSD-1-Clause", "BSD-2-Clause", "BSD-2-Clause-Patent",
    "BSD-3-Clause", "BSL-1.0", "CDDL-1.0", "ECL-2.0", "EPL-1.0", "EPL-2.0",
    "EUPL-1.2", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only",
    "GPL-3.0-or-later", "ISC", "LGPL-2.0-only", "LGPL-2.0-or-later",
    "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
    "MIT", "MIT-0", "MPL-2.0", "MS-PL", "NCSA", "OFL-1.1", "OpenSSL",
    "PostgreSQL", "PSF-2.0", "Python-2.0", "Unicode-3.0", "Unicode-DFS-2016",
    "Unlicense", "UPL-1.0", "W3C", "Zlib", "ZPL-2.1",
}
# Public-domain dedications. Not OSI licenses, but ARCHITECTURE.md 2.3 lists
# SQLite ("Public domain") explicitly.
PUBLIC_DOMAIN = {"blessing", "CC0-1.0", "LicenseRef-PublicDomain"}
AGGREGATE = "LicenseRef-lyse-aggregate"
KNOWN_EXCEPTIONS = {
    "LLVM-exception", "Classpath-exception-2.0", "GCC-exception-3.1",
    "Linux-syscall-note", "OpenJDK-assembly-exception-1.0",
}
# Source-available or otherwise non-OSI licenses, rejected with a clear reason.
NON_OSI = {
    "FSL-1.0", "FSL-1.1", "FSL-1.1-MIT", "FSL-1.1-ALv2", "FSL-1.1-Apache-2.0",
    "BUSL-1.1", "SSPL-1.0", "Elastic-2.0", "Commons-Clause",
    "LicenseRef-Proprietary", "LicenseRef-FSL-1.1",
}
NON_OSI_PREFIXES = ("PolyForm-", "FSL-", "BUSL-", "CC-BY-NC")
# Tools banned by name regardless of the license string written down.
BANNED_TOOLS = {"tart": "FSL-1.1 is source-available, not OSI-approved (ARCHITECTURE.md 2.5)",
                "disrobe": "proprietary, restricts competing development (SOTA-STACK.md)"}

ARTIFACT_REQUIRED = {
    "id": str, "name": str, "kind": str, "status": str, "version": str,
    "source_url": str, "source_hash": str, "spdx": str, "use": str,
    "redistributed": bool,
}
ARTIFACT_KINDS = {"runtime", "library", "toolchain", "data", "image"}
# Minimum coverage required by the table in ARCHITECTURE.md 2.3.
REQUIRED_ARTIFACT_IDS = (
    "linux-guest-kernel", "guest-glibc", "openjdk", "ghidra", "clang", "kuna",
    "libkrun", "sqlite",
)
STATUS_RE = re.compile(r"^(pinned|pending-step-[1-7])$")
SRI_RE = re.compile(r"^(sha256|sha512)-[A-Za-z0-9+/]+=*$")

AUDIT_COLUMNS = (
    "crate", "version", "source", "checksum", "license_files", "detected",
    "upstream_rev", "upstream_license", "spdx", "review",
)
UNREVIEWED = "UNREVIEWED"

# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


@dataclass
class Result:
    key: str
    title: str
    status: str = "ok"  # ok | fail | skip
    summary: str = ""
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    details: list[str] = field(default_factory=list)  # long tool output

    def fail(self, msg: str) -> None:
        self.status = "fail"
        self.errors.append(msg)


class UsageError(Exception):
    pass


def run(cmd: list[str], cwd: Path | None = None, env: dict | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    except FileNotFoundError as exc:
        return subprocess.CompletedProcess(cmd, 127, "", f"{exc}\n(hint: run inside `nix develop`)")


def fmt_cmd(cmd: list[str]) -> str:
    return " ".join(cmd)


def need_tool(res: Result, tool: str) -> bool:
    if shutil.which(tool):
        return True
    res.fail(f"`{tool}` not found in PATH (run inside `nix develop`, or use `just license-audit`)")
    return False


# ---------------------------------------------------------------------------
# SPDX expressions
# ---------------------------------------------------------------------------

TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z0-9.\-+:]+)")


def normalize_expr(expr: str) -> str:
    """Normalize legacy `A/B` or `A / B` to `A OR B` and collapse whitespace."""
    expr = expr.strip()
    if "/" in expr and not re.search(r"\b(OR|AND|WITH)\b", expr):
        expr = " OR ".join(part.strip() for part in expr.split("/"))
    return " ".join(expr.split())


def parse_expr(expr: str):
    """Parse an SPDX expression into a tree.

    Node forms: ("id", license, exception_or_None), ("and", [nodes]),
    ("or", [nodes]). Raises ValueError on malformed input.
    """
    tokens = []
    pos = 0
    text = expr.strip()
    while pos < len(text):
        m = TOKEN_RE.match(text, pos)
        if not m:
            raise ValueError(f"cannot tokenize SPDX expression {expr!r} at {pos}")
        tokens.append(m.group(1))
        pos = m.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
    if not tokens:
        raise ValueError("empty SPDX expression")
    idx = 0

    def peek():
        return tokens[idx] if idx < len(tokens) else None

    def take():
        nonlocal idx
        tok = tokens[idx]
        idx += 1
        return tok

    def primary():
        tok = peek()
        if tok is None:
            raise ValueError(f"unexpected end of SPDX expression {expr!r}")
        if tok == "(":
            take()
            node = disjunction()
            if peek() != ")":
                raise ValueError(f"missing ')' in SPDX expression {expr!r}")
            take()
            return node
        if tok in (")", "AND", "OR", "WITH"):
            raise ValueError(f"unexpected {tok!r} in SPDX expression {expr!r}")
        lic = take()
        exc = None
        if peek() == "WITH":
            take()
            if peek() is None or peek() in ("(", ")", "AND", "OR", "WITH"):
                raise ValueError(f"missing exception after WITH in {expr!r}")
            exc = take()
        return ("id", lic, exc)

    def conjunction():
        nodes = [primary()]
        while peek() == "AND":
            take()
            nodes.append(primary())
        return nodes[0] if len(nodes) == 1 else ("and", nodes)

    def disjunction():
        nodes = [conjunction()]
        while peek() == "OR":
            take()
            nodes.append(conjunction())
        return nodes[0] if len(nodes) == 1 else ("or", nodes)

    tree = disjunction()
    if idx != len(tokens):
        raise ValueError(f"trailing tokens in SPDX expression {expr!r}: {tokens[idx:]}")
    return tree


def expr_leaves(tree) -> list[tuple[str, str | None]]:
    if tree[0] == "id":
        return [(tree[1], tree[2])]
    out = []
    for child in tree[1]:
        out.extend(expr_leaves(child))
    return out


def expr_satisfiable(tree, ok) -> bool:
    """True when some choice among OR branches uses only leaves where ok()."""
    if tree[0] == "id":
        return ok(tree[1], tree[2])
    if tree[0] == "and":
        return all(expr_satisfiable(c, ok) for c in tree[1])
    return any(expr_satisfiable(c, ok) for c in tree[1])


def is_non_osi(lic: str) -> bool:
    return lic in NON_OSI or lic.startswith(NON_OSI_PREFIXES)


def is_copyleft_gpl(lic: str) -> bool:
    return bool(re.match(r"^(A|L)?GPL-", lic))


# ---------------------------------------------------------------------------
# License text detection (INV-LIC-3)
# ---------------------------------------------------------------------------

LICENSE_FILE_RE = re.compile(r"^(licen[sc]e|copying|unlicense|copyright)", re.IGNORECASE)


def norm_text(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace").lower()
    text = text.replace("‘", "'").replace("’", "'").replace("“", '"').replace("”", '"')
    return " ".join(text.split())


def detect_licenses(raw: bytes) -> set[str]:
    """Detect license families from the text of one license file.

    Returns canonical SPDX ids where the text identifies one exactly, and
    family wildcards ("GPL*", "LGPL*", "AGPL*", "Unicode*") otherwise.
    """
    t = norm_text(raw)
    found: set[str] = set()
    if "apache license" in t and ("version 2.0" in t or "apache-2.0" in t):
        found.add("Apache-2.0")
    if "unicode license v3" in t or "unicode, inc. license agreement" in t or "unicode license agreement" in t:
        found.add("Unicode*")
    if "copy of this software and associated documentation files" in t and "permission is hereby granted, free of charge" in t:
        found.add("MIT")
    if "redistribution and use in source and binary forms" in t:
        if "all advertising materials" in t:
            found.add("BSD-4-Clause")
        elif "neither the name" in t or "names of its contributors may" in t or "name of the copyright holder nor" in t:
            found.add("BSD-3-Clause")
        elif "redistributions in binary form" not in t:
            found.add("BSD-1-Clause")
        else:
            found.add("BSD-2-Clause")
    if re.search(r"permission to use, copy, modify,? (and/or|and) distribute this software for any purpose with or without fee is hereby granted", t):
        if "provided that the above copyright notice and this permission notice appear in all copies" in t:
            found.add("ISC")
        else:
            found.add("0BSD")
    if "this software is provided 'as-is', without any express or implied" in t and "altered source versions must be plainly marked" in t:
        found.add("Zlib")
    if "boost software license" in t:
        found.add("BSL-1.0")
    if "this is free and unencumbered software released into the public domain" in t:
        found.add("Unlicense")
    if "creative commons" in t and "cc0" in t:
        found.add("CC0-1.0")
    if "mozilla public license" in t:
        found.add("MPL-2.0" if "version 2.0" in t else "MPL*")
    if "gnu affero general public license" in t:
        found.add("AGPL*")
    elif "gnu lesser general public license" in t or "gnu library general public license" in t:
        found.add("LGPL*")
    elif "gnu general public license" in t:
        found.add("GPL*")
    if "functional source license" in t or "business source license" in t or "server side public license" in t:
        found.add("LicenseRef-non-osi")
    return found


def detected_matches(detected: str, ids: set[str]) -> bool:
    if detected.endswith("*"):
        stem = detected[:-1]
        return any(i == stem or i.startswith(stem + "-") for i in ids)
    return detected in ids


def license_files(crate_dir: Path, manifest: dict) -> list[Path]:
    files = [p for p in crate_dir.iterdir() if p.is_file() and LICENSE_FILE_RE.match(p.name)]
    for sub in ("LICENSES", "licenses", "LICENSE", "license"):
        d = crate_dir / sub
        if d.is_dir():
            files.extend(p for p in d.rglob("*") if p.is_file())
    lf = (manifest.get("package") or {}).get("license-file")
    if isinstance(lf, str):
        p = (crate_dir / lf).resolve()
        if p.is_file() and crate_dir.resolve() in p.parents:
            files.append(p)
    uniq = {p.resolve(): p for p in files}
    return sorted(uniq.values(), key=lambda p: p.relative_to(crate_dir).as_posix())


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Workspace helpers
# ---------------------------------------------------------------------------


@dataclass
class Workspace:
    name: str
    manifest: Path  # absolute

    @property
    def lockfile(self) -> Path:
        return self.manifest.parent / "Cargo.lock"


def workspaces(repo: Path, res: Result, allow_missing: bool) -> list[Workspace]:
    out = []
    for name, rel in WORKSPACES:
        path = repo / rel
        if path.is_file():
            out.append(Workspace(name, path))
        elif allow_missing:
            res.warnings.append(f"{name} workspace manifest {rel} not found; skipped (--allow-missing-workspaces)")
        else:
            res.fail(f"{name} workspace manifest {rel} not found")
    return out


def read_lock(lock: Path) -> list[dict]:
    with open(lock, "rb") as f:
        return tomllib.load(f).get("package", [])


def lock_key(pkg: dict) -> tuple[str, str, str]:
    return pkg["name"], pkg["version"], source_label(pkg.get("source", ""))


def source_label(source: str) -> str:
    if source.startswith("registry+https://github.com/rust-lang/crates.io-index") or source.startswith("sparse+https://index.crates.io/"):
        return "crates.io"
    if source.startswith("git+"):
        url, _, sha = source[4:].partition("#")
        return f"git:{url.split('?')[0]}#{sha}"
    return source


# ---------------------------------------------------------------------------
# lic1: INV-LIC-1
# ---------------------------------------------------------------------------


def check_lic1(repo: Path, args) -> Result:
    res = Result("lic1", "INV-LIC-1 workspace member licenses")
    wss = workspaces(repo, res, args.allow_missing_workspaces)
    if not wss:
        if res.status != "fail":
            res.status = "skip"
            res.summary = "no workspaces present"
        return res
    root_license = (repo / MEMBER_LICENSE_FILE).resolve()
    text: str | None
    try:
        text = root_license.read_text(encoding="utf-8")
    except OSError as exc:
        res.fail(f"root {MEMBER_LICENSE_FILE} is not readable: {exc}")
        text = None
    if text is not None:
        missing = [m for m in MEMBER_LICENSE_MARKERS if m not in text]
        if missing or not text.startswith(MEMBER_LICENSE_MARKERS[0]):
            res.fail(f"root {MEMBER_LICENSE_FILE} is not the {MEMBER_LICENSE} text (missing {missing or [MEMBER_LICENSE_MARKERS[0] + ' as first line']})")
    if not need_tool(res, "cargo"):
        return res
    member_dirs: set[Path] = set()
    counts = []
    for ws in wss:
        cmd = ["cargo", "metadata", "--no-deps", "--format-version", "1", "--manifest-path", str(ws.manifest)]
        if args.offline:
            cmd.append("--offline")
        cp = run(cmd, cwd=repo)
        if cp.returncode != 0:
            res.fail(f"{ws.name}: `{fmt_cmd(cmd)}` failed")
            res.details.append(cp.stderr)
            continue
        meta = json.loads(cp.stdout)
        members = set(meta.get("workspace_members", []))
        n = 0
        for pkg in meta.get("packages", []):
            if pkg["id"] not in members:
                continue
            n += 1
            member_dirs.add(Path(pkg["manifest_path"]).resolve().parent)
            where = f"{ws.name}: member `{pkg['name']}` ({pkg['manifest_path']})"
            lic = pkg.get("license")
            if lic is not None:
                res.fail(f"{where} sets license = {lic!r}; INV-LIC-1 requires only license-file = root {MEMBER_LICENSE_FILE} ({MEMBER_LICENSE})")
            lf = pkg.get("license_file")
            if not lf:
                res.fail(f"{where} does not set license-file; INV-LIC-1 requires the root {MEMBER_LICENSE_FILE} ({MEMBER_LICENSE})")
            else:
                resolved = (Path(pkg["manifest_path"]).parent / lf).resolve()
                if resolved != root_license:
                    res.fail(f"{where} has license-file = {lf!r}, which resolves to {resolved}, not the root {MEMBER_LICENSE_FILE}")
            # cargo-deny skips private crates ([licenses.private] ignore = true in
            # deny.toml), which is only sound while every member stays unpublished.
            if pkg.get("publish") != []:
                res.fail(f"{where} must set publish = false (cargo-deny skips only private members)")
        counts.append(f"{ws.name} {n}")
    # Crates under crates/ or guest/ that belong to neither workspace escape
    # every other check, so they are errors too.
    for base in ("crates", "guest"):
        root = repo / base
        if not root.is_dir():
            continue
        for manifest in sorted(root.rglob("Cargo.toml")):
            if "target" in manifest.relative_to(repo).parts:
                continue
            if manifest.resolve() == (repo / "guest/Cargo.toml").resolve():
                continue
            try:
                with open(manifest, "rb") as f:
                    data = tomllib.load(f)
            except tomllib.TOMLDecodeError as exc:
                res.fail(f"{manifest.relative_to(repo)}: invalid TOML: {exc}")
                continue
            if "package" in data and manifest.resolve().parent not in member_dirs:
                if any(ws.name == ("guest" if base == "guest" else "root") for ws in wss):
                    res.fail(f"{manifest.relative_to(repo)}: crate is not a member of the {'guest' if base == 'guest' else 'root'} workspace")
                else:
                    res.warnings.append(f"{manifest.relative_to(repo)}: crate exists but its workspace manifest is missing")
    if res.status == "ok":
        res.summary = f"members all license-file = root {MEMBER_LICENSE_FILE} ({MEMBER_LICENSE}), publish = false ({', '.join(counts)})"
    return res


# ---------------------------------------------------------------------------
# lic2: INV-LIC-2
# ---------------------------------------------------------------------------


def load_deny(repo: Path, res: Result) -> dict | None:
    path = repo / "deny.toml"
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except FileNotFoundError:
        res.fail("deny.toml not found")
    except tomllib.TOMLDecodeError as exc:
        res.fail(f"deny.toml: invalid TOML: {exc}")
    return None


def check_lic2(repo: Path, args) -> Result:
    res = Result("lic2", "INV-LIC-2 cargo deny licenses bans sources")
    deny = load_deny(repo, res)
    if deny is not None:
        allow = (deny.get("licenses") or {}).get("allow")
        if allow != list(ALLOWED_DEP_LICENSES):
            res.fail(f"deny.toml [licenses] allow = {allow!r}; INV-LIC-2 requires exactly {list(ALLOWED_DEP_LICENSES)!r}")
        for c in (deny.get("licenses") or {}).get("clarify", []) or []:
            if not isinstance(c, dict) or not c.get("crate") or not c.get("expression") or not c.get("license-files"):
                res.fail(f"deny.toml [[licenses.clarify]] entry {c!r} needs `crate`, `expression`, and `license-files`")
        if (deny.get("licenses") or {}).get("exceptions"):
            res.fail("deny.toml [licenses] exceptions must be empty (INV-LIC-2 allows no other identifiers)")
        # Only the unpublished workspace members (INV-LIC-1, FSL-1.1-ALv2) may
        # be skipped; no registry, source URL, or extra private option may widen
        # the set of crates skipped by cargo-deny.
        private = (deny.get("licenses") or {}).get("private")
        if private is None:
            private = {}
        if not isinstance(private, dict):
            res.fail(f"deny.toml [licenses.private] must be a table, found {private!r}")
        else:
            extra_keys = sorted(set(private) - {"ignore", "registries", "ignore-sources"})
            if extra_keys:
                res.fail(f"deny.toml [licenses.private] has disallowed keys: {extra_keys!r}")
            if private.get("registries"):
                res.fail(f"deny.toml [licenses.private] registries = {private['registries']!r}; it must be empty")
            if private.get("ignore-sources"):
                res.fail(f"deny.toml [licenses.private] ignore-sources = {private['ignore-sources']!r}; it must be empty")
    wss = workspaces(repo, res, args.allow_missing_workspaces)
    if not wss:
        if res.status != "fail":
            res.status = "skip"
            res.summary = "no workspaces present"
        return res
    if not need_tool(res, "cargo") or not need_tool(res, "cargo-deny"):
        return res

    # cargo-deny's `[licenses.private] ignore = true` skips ANY package with
    # `publish = false`, including external git or out-of-workspace path
    # dependencies. Enforce here that only members of the root and `guest/`
    # workspaces have `publish = false` or `source = null`.
    all_member_ids: set[str] = set()
    full_metas: list[tuple[Workspace, dict]] = []
    for ws in wss:
        mcmd = ["cargo", "metadata", "--format-version", "1", "--locked", "--all-features", "--manifest-path", str(ws.manifest)]
        if args.offline:
            mcmd.append("--offline")
        mcp = run(mcmd, cwd=repo)
        if mcp.returncode != 0:
            res.fail(f"{ws.name}: `{fmt_cmd(mcmd)}` failed")
            res.details.append(mcp.stderr)
            continue
        meta = json.loads(mcp.stdout)
        all_member_ids.update(meta.get("workspace_members", []))
        full_metas.append((ws, meta))

    for ws, meta in full_metas:
        for pkg in meta.get("packages", []):
            if pkg["id"] in all_member_ids:
                continue
            if pkg.get("publish") == []:
                res.fail(
                    f"{ws.name}: non-member dependency `{pkg['name']} {pkg['version']}` "
                    f"(source={pkg.get('source')!r}) sets publish = false, which would bypass cargo-deny [licenses.private]"
                )
            elif pkg.get("source") is None:
                res.fail(
                    f"{ws.name}: non-member path dependency `{pkg['name']} {pkg['version']}` "
                    f"({pkg.get('manifest_path')}) is outside root and guest workspaces"
                )

    done = []
    for ws in wss:
        cmd = ["cargo", "deny", "--manifest-path", str(ws.manifest), "--config", str(repo / "deny.toml")]
        cmd += ["--offline"] if args.offline else []
        cmd += ["--locked", "check", "--show-stats", "licenses", "bans", "sources"]
        env = dict(os.environ, CARGO_TERM_COLOR="never")
        cp = run(cmd, cwd=repo, env=env)
        if cp.returncode != 0:
            res.fail(f"{ws.name}: `{fmt_cmd(cmd)}` exited {cp.returncode}")
            res.details.append(f"--- cargo deny ({ws.name}) ---\n{cp.stdout}{cp.stderr}")
        else:
            done.append(ws.name)
    if res.status == "ok":
        res.summary = f"cargo deny ok for {', '.join(done)}"
    return res


# ---------------------------------------------------------------------------
# lic3: INV-LIC-3
# ---------------------------------------------------------------------------


def read_audit(path: Path) -> dict[tuple[str, str, str], dict]:
    rows: dict[tuple[str, str, str], dict] = {}
    if not path.exists():
        return rows
    with open(path, newline="") as f:
        lines = [line for line in f if not line.startswith("#")]
    reader = csv.DictReader(lines, delimiter="\t")
    if reader.fieldnames is None or tuple(reader.fieldnames) != AUDIT_COLUMNS:
        raise ValueError(f"{path}: header must be {AUDIT_COLUMNS}, found {reader.fieldnames}")
    for row in reader:
        rows[(row["crate"], row["version"], row["source"])] = row
    return rows


def write_audit(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tsv.tmp")
    with open(tmp, "w", newline="") as f:
        f.write("# INV-LIC-3 per-dependency source license audit. Generated by `scripts/license-audit.py --generate`;\n")
        f.write("# edit only upstream_license and review (set review to `manual: <reviewer> <date> <note>`).\n")
        w = csv.DictWriter(f, fieldnames=AUDIT_COLUMNS, delimiter="\t", lineterminator="\n")
        w.writeheader()
        for row in sorted(rows, key=lambda r: (r["crate"], r["version"], r["source"])):
            w.writerow(row)
    tmp.replace(path)


def vendor(repo: Path, wss: list[Workspace], dest: Path, args, res: Result) -> bool:
    first, rest = wss[0], wss[1:]
    cmd = ["cargo", "vendor", "--locked", "--versioned-dirs", "--manifest-path", str(first.manifest)]
    for ws in rest:
        cmd += ["--sync", str(ws.manifest)]
    if args.offline:
        cmd.append("--offline")
    cmd.append(str(dest))
    cp = run(cmd, cwd=repo)
    if cp.returncode != 0:
        res.fail(f"`{fmt_cmd(cmd)}` failed")
        res.details.append(cp.stderr)
        return False
    return True


def load_clarifications(repo: Path, res: Result) -> dict[str, dict]:
    """deny.toml [[licenses.clarify]] entries by crate name.

    The `crate` key may be `name` or `name@version`; a version-qualified
    entry is stored under that full spec and wins over a bare name.
    """
    deny = load_deny(repo, res) or {}
    out: dict[str, dict] = {}
    for c in (deny.get("licenses") or {}).get("clarify", []) or []:
        if isinstance(c, dict) and isinstance(c.get("crate"), str):
            out[c["crate"]] = c
    return out


def clarification_for(clar: dict[str, dict], name: str, version: str) -> dict | None:
    return clar.get(f"{name}@{version}") or clar.get(name)


def source_dirs(repo: Path, wss: list["Workspace"], args, res: Result) -> dict[tuple[str, str, str], Path]:
    """Original (non-vendored) source directory of every resolved package."""
    out: dict[tuple[str, str, str], Path] = {}
    for ws in wss:
        cmd = ["cargo", "metadata", "--format-version", "1", "--locked", "--manifest-path", str(ws.manifest)]
        if args.offline:
            cmd.append("--offline")
        cp = run(cmd, cwd=repo)
        if cp.returncode != 0:
            res.fail(f"{ws.name}: `{fmt_cmd(cmd)}` failed")
            res.details.append(cp.stderr)
            continue
        for pkg in json.loads(cp.stdout).get("packages", []):
            if pkg.get("source"):
                key = (pkg["name"], pkg["version"], source_label(pkg["source"]))
                out[key] = Path(pkg["manifest_path"]).parent
    return out


def clarified_files(clarify: dict, src_dir: Path | None) -> tuple[list[tuple[str, Path]], str | None]:
    """Resolve clarify license-files against the crate's original source dir.

    The files must exist and stay inside the source checkout: for a git
    dependency that is the checkout of the pinned revision, so `..` may reach
    the repository root but not leave it.
    """
    if src_dir is None:
        return [], "original source directory unknown (cargo metadata)"
    top = src_dir.resolve()
    # Walk up to the checkout root (the directory that holds `.git` or
    # cargo's `.cargo-ok` marker); registry crates stop at their own dir.
    root = top
    for parent in (top, *top.parents):
        if (parent / ".git").exists() or (parent / ".cargo-ok").exists():
            root = parent
            break
    out = []
    for entry in clarify.get("license-files", []) or []:
        rel = entry.get("path") if isinstance(entry, dict) else None
        if not isinstance(rel, str):
            return [], f"malformed license-files entry {entry!r}"
        path = (top / rel).resolve()
        if not path.is_file():
            return [], f"clarified license file {rel} not found under {top}"
        if path != root and root not in path.parents:
            return [], f"clarified license file {rel} leaves the source checkout {root}"
        out.append((rel, path))
    return out, None


def compute_row(pkg: dict, vendor_dir: Path, clarify: dict | None = None,
                src_dir: Path | None = None) -> tuple[dict | None, str | None]:
    name, version = pkg["name"], pkg["version"]
    crate_dir = vendor_dir / f"{name}-{version}"
    if not crate_dir.is_dir():
        return None, f"{name} {version}: not found in vendored sources ({crate_dir})"
    try:
        with open(crate_dir / "Cargo.toml", "rb") as f:
            manifest = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return None, f"{name} {version}: cannot read vendored Cargo.toml: {exc}"
    package = manifest.get("package") or {}
    lic = package.get("license")
    spdx = normalize_expr(lic) if isinstance(lic, str) else f"LicenseRef-file:{package.get('license-file', 'none')}"
    files = [(p.relative_to(crate_dir).as_posix(), p) for p in license_files(crate_dir, manifest)]
    if clarify is not None:
        # deny.toml [[licenses.clarify]] overrides the crate metadata, as in
        # cargo-deny. Its files are hashed here as well, from the original
        # source, because `cargo vendor` copies only the crate directory.
        spdx = normalize_expr(clarify["expression"])
        extra, err = clarified_files(clarify, src_dir)
        if err:
            return None, f"{name} {version}: deny.toml clarify: {err}"
        files += [(f"clarify:{rel}", p) for rel, p in extra]
    hashes = []
    detected: set[str] = set()
    for rel, p in files:
        hashes.append(f"{rel}={sha256_file(p)}")
        detected |= detect_licenses(p.read_bytes())
    source = source_label(pkg.get("source", ""))
    if source.startswith("git:"):
        checksum = "git:" + source.rpartition("#")[2]
    else:
        checksum = pkg.get("checksum", "")
    repo_url = package.get("repository", "") or "-"
    rev = "-"
    vcs = crate_dir / ".cargo_vcs_info.json"
    if vcs.is_file():
        try:
            rev = json.loads(vcs.read_text()).get("git", {}).get("sha1", "-")
        except (json.JSONDecodeError, OSError):
            rev = "-"
    if source.startswith("git:"):
        rev = source.rpartition("#")[2]
    return {
        "crate": name,
        "version": version,
        "source": source,
        "checksum": checksum,
        "license_files": ";".join(hashes) or "-",
        "detected": ",".join(sorted(detected)) or "-",
        "upstream_rev": f"{repo_url}@{rev}",
        "upstream_license": "",
        "spdx": spdx,
        "review": "",
    }, None


def auto_review(row: dict) -> tuple[str, str]:
    """Return (upstream_license, review) for a freshly computed row."""
    detected = [d for d in row["detected"].split(",") if d and d != "-"]
    try:
        ids = {lic for lic, _ in expr_leaves(parse_expr(row["spdx"]))}
    except ValueError:
        return UNREVIEWED, "needed: unparsable license metadata"
    if not detected:
        return UNREVIEWED, "needed: no recognizable license text in the vendored source"
    stray = [d for d in detected if not detected_matches(d, ids)]
    if stray:
        return UNREVIEWED, f"needed: license text {','.join(stray)} not in crate metadata"
    return row["spdx"], "auto"


def check_lic3(repo: Path, args) -> Result:
    res = Result("lic3", "INV-LIC-3 per-dependency source audit")
    audit_path = repo / "licenses" / "audit.tsv"
    wss = workspaces(repo, res, args.allow_missing_workspaces)
    if not wss:
        if res.status != "fail":
            res.status = "skip"
            res.summary = "no workspaces present"
        return res
    for ws in wss:
        if not ws.lockfile.is_file():
            res.fail(f"{ws.name}: {ws.lockfile.relative_to(repo)} missing (run `cargo generate-lockfile`)")
    if res.status == "fail" or not need_tool(res, "cargo"):
        return res

    # Every registry or git package of both lockfiles.
    pkgs: dict[tuple[str, str, str], dict] = {}
    lock_of: dict[tuple[str, str, str], list[str]] = {}
    for ws in wss:
        for pkg in read_lock(ws.lockfile):
            if not pkg.get("source"):
                continue  # workspace or path crate
            key = lock_key(pkg)
            pkgs[key] = pkg
            lock_of.setdefault(key, []).append(ws.name)

    vendor_dir = Path(args.vendor_dir) if args.vendor_dir else repo / "target" / "license-audit" / "vendor"
    if pkgs and not vendor(repo, wss, vendor_dir, args, res):
        return res

    clar = load_clarifications(repo, res)
    srcs = source_dirs(repo, wss, args, res) if clar else {}
    computed: dict[tuple[str, str, str], dict] = {}
    for key, pkg in sorted(pkgs.items()):
        c = clarification_for(clar, pkg["name"], pkg["version"])
        row, err = compute_row(pkg, vendor_dir, c, srcs.get(key))
        if err:
            res.fail(err)
            continue
        computed[key] = row

    try:
        existing = read_audit(audit_path)
    except ValueError as exc:
        res.fail(str(exc))
        return res

    if args.generate:
        out = []
        kept = 0
        for key, row in computed.items():
            old = existing.get(key)
            if (
                old
                and old["review"].startswith("manual")
                and old["checksum"] == row["checksum"]
                and old["license_files"] == row["license_files"]
                and old["spdx"] == row["spdx"]
            ):
                row["upstream_license"], row["review"] = old["upstream_license"], old["review"]
                kept += 1
            else:
                row["upstream_license"], row["review"] = auto_review(row)
            out.append(row)
        write_audit(audit_path, out)
        res.warnings.append(f"wrote {audit_path.relative_to(repo)}: {len(out)} rows, {kept} manual reviews kept")
        existing = {(r["crate"], r["version"], r["source"]): r for r in out}

    allowed = {expr_leaves(parse_expr(a))[0] for a in ALLOWED_DEP_LICENSES}
    needs_review = 0
    for key, row in computed.items():
        label = f"{key[0]} {key[1]} ({key[2]}; {'+'.join(lock_of[key])})"
        old = existing.get(key)
        if old is None:
            res.fail(f"{label}: no row in licenses/audit.tsv (run `just license-audit --generate`, then review)")
            continue
        for col in ("checksum", "license_files", "detected"):
            if old[col] != row[col]:
                res.fail(f"{label}: {col} differs: audit.tsv has {old[col]!r}, vendored source gives {row[col]!r}")
        if old["spdx"] != row["spdx"]:
            res.fail(f"{label}: spdx {old['spdx']!r} in audit.tsv, crate metadata says {row['spdx']!r}")
        try:
            meta_tree = parse_expr(row["spdx"])
        except ValueError as exc:
            res.fail(f"{label}: {exc}")
            continue
        meta_ids = {lic for lic, _ in expr_leaves(meta_tree)}
        if not expr_satisfiable(meta_tree, lambda lic, exc: (lic, exc) in allowed):
            res.fail(f"{label}: license {row['spdx']!r} has no choice within the INV-LIC-2 allowlist")
        override = old["review"].startswith("manual-override")
        for d in row["detected"].split(","):
            if d and d != "-" and not detected_matches(d, meta_ids):
                msg = f"{label}: vendored license text is {d} but crate metadata says {row['spdx']!r} (upstream disagrees)"
                if override:
                    res.warnings.append(msg + f" [accepted: {old['review']}]")
                else:
                    res.fail(msg)
        up = old["upstream_license"]
        if up == UNREVIEWED or old["review"].startswith("needed"):
            needs_review += 1
            res.fail(f"{label}: upstream license not reviewed ({old['review'] or 'no review'}); "
                     f"record it in audit.tsv with review = `manual: <reviewer> <date> <note>`")
            continue
        try:
            up_ids = {lic for lic, _ in expr_leaves(parse_expr(up))}
        except ValueError as exc:
            res.fail(f"{label}: upstream_license: {exc}")
            continue
        if not up_ids <= meta_ids:
            res.fail(f"{label}: upstream license {up!r} disagrees with crate metadata {row['spdx']!r}")
    stale = sorted(set(existing) - set(computed))
    for key in stale:
        res.warnings.append(f"stale audit.tsv row {key[0]} {key[1]} ({key[2]}): not in any lockfile")
    if res.status == "ok":
        manual = sum(1 for k in computed if existing[k]["review"].startswith("manual"))
        res.summary = f"{len(computed)} crate versions match audit.tsv ({manual} manual reviews, {len(stale)} stale rows)"
    elif needs_review:
        res.errors.append(f"{needs_review} rows need manual review")
    return res


# ---------------------------------------------------------------------------
# lic5: INV-LIC-5 (and INV-LIC-4 when --check-closure)
# ---------------------------------------------------------------------------


def load_artifacts(repo: Path, res: Result) -> dict | None:
    path = repo / "licenses" / "artifacts.toml"
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except FileNotFoundError:
        res.fail("licenses/artifacts.toml not found")
    except tomllib.TOMLDecodeError as exc:
        res.fail(f"licenses/artifacts.toml: invalid TOML: {exc}")
    return None


def check_spdx_osi(where: str, spdx: str, res: Result, allow_aggregate: bool) -> list[str]:
    """Validate an artifact SPDX expression. Returns its leaf license ids."""
    if spdx == AGGREGATE:
        if not allow_aggregate:
            res.fail(f"{where}: {AGGREGATE} is only valid for kind = \"image\"")
        return [spdx]
    try:
        tree = parse_expr(spdx)
    except ValueError as exc:
        res.fail(f"{where}: {exc}")
        return []
    leaves = expr_leaves(tree)
    for lic, exc in leaves:
        if is_non_osi(lic):
            res.fail(f"{where}: {lic} is not OSI-approved (INV-LIC-7); such a tool is never listed")
        elif lic not in OSI_APPROVED and lic not in PUBLIC_DOMAIN:
            res.fail(f"{where}: {lic} is not a known OSI-approved or public-domain SPDX id")
        if exc is not None and exc not in KNOWN_EXCEPTIONS:
            res.fail(f"{where}: unknown license exception {exc!r}")
    return [lic for lic, _ in leaves]


def store_name(path: str) -> str:
    base = path.rstrip("/").rsplit("/", 1)[-1]
    return base.split("-", 1)[1] if "-" in base else base


def pname_of(name: str) -> str:
    """Nix parseDrvName: the name up to the first `-<digit>`."""
    parts = name.split("-")
    out = []
    for part in parts:
        if out and part[:1].isdigit():
            break
        out.append(part)
    return "-".join(out)


def closure_matches(closures: list[str], attr: str) -> bool:
    return any(attr == c or (c.endswith("-") and attr.startswith(c)) for c in closures)


def check_closure(repo: Path, args, artifacts: list[dict], ignore: list[dict], res: Result) -> str:
    if not need_tool(res, "nix"):
        return "nix missing"
    system = args.system or nix_current_system()
    flake = args.flake or f"git+file://{repo}"
    cmd = ["nix", "eval", "--json", f"{flake}#packages.{system}", "--apply", "builtins.attrNames"]
    cp = run(cmd, cwd=repo)
    if cp.returncode != 0:
        res.fail(f"`{fmt_cmd(cmd)}` failed")
        res.details.append(cp.stderr)
        return "eval failed"
    attrs = json.loads(cp.stdout)
    if not attrs:
        res.warnings.append(f"flake exports no packages for {system} yet; closure comparison is vacuous")
        return "0 packages"
    by_pname = {}
    for a in artifacts:
        for p in a.get("nix_pnames", []) or []:
            by_pname.setdefault(p, []).append(a["id"])
    for attr in attrs:
        bcmd = ["nix", "build", "--no-link", "--print-out-paths", f"{flake}#packages.{system}.{attr}"]
        if args.offline:
            bcmd.append("--offline")
        bp = run(bcmd, cwd=repo)
        if bp.returncode != 0:
            res.fail(f"{attr}: `{fmt_cmd(bcmd)}` failed")
            res.details.append(bp.stderr[-8000:])
            continue
        outs = bp.stdout.split()
        cp = run(["nix", "path-info", "-r", *outs], cwd=repo)
        if cp.returncode != 0:
            res.fail(f"{attr}: nix path-info failed")
            res.details.append(cp.stderr)
            continue
        seen_ids: set[str] = set()
        for path in cp.stdout.split():
            name = store_name(path)
            if "libkrunfw" in name:
                res.fail(f"{attr}: closure contains {name} (INV-LIC-4: libkrunfw must be absent)")
            if any(fnmatch.fnmatch(name, ig["pattern"]) for ig in ignore):
                continue
            pname = pname_of(name)
            ids = by_pname.get(pname)
            if ids is None:
                ids = [i for p, lst in by_pname.items() if fnmatch.fnmatch(pname, p) for i in lst]
            if not ids:
                res.fail(f"{attr}: closure path {name} (pname {pname!r}) is not listed in licenses/artifacts.toml")
            seen_ids.update(ids)
        for a in artifacts:
            # `systems` limits where `closures` is expected (for example the
            # host C library, which only Linux hosts have). Listing a path
            # found in a closure is required on every system.
            if "systems" in a and system not in a["systems"]:
                continue
            if a.get("status") == "pinned" and closure_matches(a.get("closures", []) or [], attr) and a["id"] not in seen_ids:
                res.fail(f"{attr}: pinned artifact {a['id']!r} is expected in this closure but was not found")
    return f"{len(attrs)} closures compared"


def nix_current_system() -> str:
    cp = run(["nix", "eval", "--impure", "--raw", "--expr", "builtins.currentSystem"])
    if cp.returncode == 0:
        return cp.stdout.strip()
    machine = platform.machine().replace("arm64", "aarch64")
    return f"{machine}-{'darwin' if sys.platform == 'darwin' else 'linux'}"


def check_lic5(repo: Path, args) -> Result:
    res = Result("lic5", "INV-LIC-5 non-Cargo artifact manifest")
    data = load_artifacts(repo, res)
    if data is None:
        return res
    if data.get("schema_version") != 1:
        res.fail(f"schema_version must be 1, found {data.get('schema_version')!r}")
    artifacts = data.get("artifact")
    if not isinstance(artifacts, list) or not artifacts:
        res.fail("no [[artifact]] entries")
        return res
    ignore = (data.get("closure") or {}).get("ignore", [])
    for ig in ignore:
        if not isinstance(ig, dict) or not ig.get("pattern") or not ig.get("reason"):
            res.fail(f"[closure] ignore entry {ig!r} needs `pattern` and `reason`")
    ids: dict[str, dict] = {}
    pending = 0
    for i, a in enumerate(artifacts):
        where = f"artifact[{i}] {a.get('id', a.get('name', '?'))!r}"
        malformed = False
        for key, typ in ARTIFACT_REQUIRED.items():
            if key not in a:
                res.fail(f"{where}: missing required field `{key}`")
                malformed = True
            elif not isinstance(a[key], typ):
                res.fail(f"{where}: `{key}` must be {typ.__name__}")
                malformed = True
            elif typ is str and not a[key].strip():
                res.fail(f"{where}: `{key}` is empty")
                malformed = True
        if malformed:
            continue
        aid = a["id"]
        if aid in ids:
            res.fail(f"{where}: duplicate id")
        ids[aid] = a
        if a["kind"] not in ARTIFACT_KINDS:
            res.fail(f"{where}: kind {a['kind']!r} not in {sorted(ARTIFACT_KINDS)}")
        for word, reason in BANNED_TOOLS.items():
            if re.search(rf"\b{word}\b", f"{aid} {a['name']}", re.IGNORECASE):
                res.fail(f"{where}: {word} is banned: {reason}")
        status = a["status"]
        if not STATUS_RE.match(status):
            res.fail(f"{where}: status {status!r} must be \"pinned\" or \"pending-step-<1..7>\"")
        if status == "pinned":
            if a["version"] == "pending":
                res.fail(f"{where}: pinned artifact needs an exact version")
            if not SRI_RE.match(a["source_hash"]):
                res.fail(f"{where}: pinned artifact needs an SRI source_hash, found {a['source_hash']!r}")
        else:
            pending += 1
            if a["source_hash"] != "pending" and not SRI_RE.match(a["source_hash"]):
                res.fail(f"{where}: source_hash must be an SRI hash or \"pending\"")
            if args.strict:
                res.fail(f"{where}: status {status} (--strict requires every artifact pinned)")
        if not re.match(r"^https://", a["source_url"]):
            res.fail(f"{where}: source_url must be an https URL")
        leaves = check_spdx_osi(where, a["spdx"], res, allow_aggregate=a["kind"] == "image")
        if a["redistributed"] and any(is_copyleft_gpl(lic) for lic in leaves):
            offer = a.get("source_offer")
            if not isinstance(offer, str) or not offer.strip():
                res.fail(f"{where}: redistributed {a['spdx']} artifact needs a `source_offer`")
        for key in ("nix_pnames", "closures", "components", "systems"):
            if key in a and not (isinstance(a[key], list) and all(isinstance(x, str) for x in a[key])):
                res.fail(f"{where}: `{key}` must be a list of strings")
    for aid, a in ids.items():
        if a.get("kind") == "image":
            comps = a.get("components") or []
            if not comps:
                res.fail(f"image {aid!r}: needs a non-empty `components` list")
            for c in comps:
                if c not in ids:
                    res.fail(f"image {aid!r}: component {c!r} is not an artifact id")
                elif ids[c].get("kind") == "image":
                    res.fail(f"image {aid!r}: component {c!r} is itself an image")
        elif "components" in a:
            res.fail(f"{aid!r}: `components` is only valid for kind = \"image\"")
    for req in REQUIRED_ARTIFACT_IDS:
        if req not in ids:
            res.fail(f"required artifact {req!r} (ARCHITECTURE.md 2.3) is missing")
    if not any(a.get("kind") == "image" for a in ids.values()):
        res.fail("no guest image entries (ARCHITECTURE.md 2.3: every redistributed guest image)")
    closure_note = ""
    if args.check_closure and res.status != "fail":
        closure_note = "; " + check_closure(repo, args, list(ids.values()), ignore, res)
    if res.status == "ok":
        res.summary = f"{len(ids)} artifacts ({len(ids) - pending} pinned, {pending} pending){closure_note}"
    return res


# ---------------------------------------------------------------------------
# lic7: INV-LIC-7 (and INV-LIC-6 lockfile half)
# ---------------------------------------------------------------------------


def check_lic7(repo: Path, args) -> Result:
    res = Result("lic7", "INV-LIC-7 permanent bans")
    deny = load_deny(repo, res)
    if deny is not None:
        entries = (deny.get("bans") or {}).get("deny", [])
        names = set()
        for e in entries:
            if isinstance(e, str):
                names.add(e)
            elif isinstance(e, dict):
                names.add(e.get("crate") or e.get("name") or "")
        missing = [c for c in BANNED_CRATES if c not in names]
        if missing:
            res.fail(f"deny.toml [bans] deny is missing: {', '.join(missing)}")
    locks = 0
    for name, rel in WORKSPACES:
        lock = repo / rel.parent / "Cargo.lock"
        if not lock.is_file():
            continue
        locks += 1
        for pkg in read_lock(lock):
            if pkg["name"] in BANNED_CRATES:
                res.fail(f"{name} lockfile contains banned crate {pkg['name']} {pkg['version']}")
            if pkg["name"] in SIDECAR_ONLY:
                res.fail(f"{name} lockfile contains {pkg['name']}, which is allowed only as an out-of-process sidecar (INV-LIC-6)")
    data = load_artifacts(repo, Result("tmp", "tmp"))
    listed = 0
    for a in (data or {}).get("artifact", []) or []:
        listed += 1
        text = f"{a.get('id', '')} {a.get('name', '')}"
        for word, reason in BANNED_TOOLS.items():
            if re.search(rf"\b{word}\b", text, re.IGNORECASE):
                res.fail(f"licenses/artifacts.toml lists {word}: {reason}")
        spdx = a.get("spdx", "")
        try:
            leaves = expr_leaves(parse_expr(spdx)) if spdx and spdx != AGGREGATE else []
        except ValueError:
            leaves = []  # reported by lic5
        for lic, _ in leaves:
            if is_non_osi(lic):
                res.fail(f"licenses/artifacts.toml entry {a.get('id')!r} uses non-OSI license {lic}")
    if res.status == "ok":
        res.summary = f"{len(BANNED_CRATES)} crate bans in deny.toml; {locks} lockfiles and {listed} artifacts clean"
    return res


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

CHECKS = {"lic1": check_lic1, "lic2": check_lic2, "lic3": check_lic3, "lic5": check_lic5, "lic7": check_lic7}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="license-audit",
        description="Audit lyse licensing invariants (INV-LIC-1, -2, -3, -5, -7).",
    )
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parent.parent,
                    help="repository root (default: parent of scripts/)")
    ap.add_argument("--only", default=",".join(CHECKS),
                    help=f"comma-separated subset of checks (default: {','.join(CHECKS)})")
    ap.add_argument("--generate", action="store_true",
                    help="create or refresh licenses/audit.tsv from vendored sources, then check")
    ap.add_argument("--offline", action="store_true", help="pass --offline to cargo and nix")
    ap.add_argument("--vendor-dir", help="vendor directory (default: target/license-audit/vendor)")
    ap.add_argument("--check-closure", action="store_true",
                    help="compare artifacts.toml with the Nix runtime closures of the flake packages")
    ap.add_argument("--flake", help="flake reference for --check-closure (default: git+file://<repo>)")
    ap.add_argument("--system", help="Nix system for --check-closure (default: current)")
    ap.add_argument("--strict", action="store_true",
                    help="release gate: every artifact must be pinned")
    ap.add_argument("--allow-missing-workspaces", action="store_true",
                    help="skip, instead of failing, when Cargo.toml or guest/Cargo.toml is absent")
    args = ap.parse_args(argv)

    repo = args.repo.resolve()
    selected = [s.strip() for s in args.only.split(",") if s.strip()]
    unknown = [s for s in selected if s not in CHECKS]
    if unknown:
        print(f"license-audit: unknown check(s): {', '.join(unknown)}; valid: {', '.join(CHECKS)}", file=sys.stderr)
        return 2
    if args.generate and "lic3" not in selected:
        print("license-audit: --generate needs lic3 in --only", file=sys.stderr)
        return 2

    results = [CHECKS[name](repo, args) for name in selected]
    failed = [r for r in results if r.status == "fail"]

    print(f"license-audit: {'FAIL' if failed else 'PASS'} ({repo})")
    for r in results:
        tag = {"ok": "ok  ", "fail": "FAIL", "skip": "skip"}[r.status]
        line = r.summary if r.status != "fail" else f"{len(r.errors)} problem(s)"
        print(f"  {r.key}  {tag}  {r.title}: {line}")
        if r.status != "fail":
            for w in r.warnings:
                print(f"              note: {w}")
    for r in failed:
        print(f"\n=== {r.key}: {r.title} ===")
        for e in r.errors:
            print(f"  error: {e}")
        for w in r.warnings:
            print(f"  note:  {w}")
        for d in r.details:
            print(d.rstrip())
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
