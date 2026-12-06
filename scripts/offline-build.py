#!/usr/bin/env python3
"""INV-NIX-1 check (`just offline-build`), ARCHITECTURE.md 9.2.

"After the fixed-output inputs are fetched, `nix build --offline` builds every
package and image."

1. Fetch phase (network allowed): `nix flake archive` fetches the flake
   inputs, then every fixed-output derivation (source tarballs, vendored
   crates) in the closure of every package is realised.
2. Build phase (no network): every package of `packages.<system>` is built
   with `--offline` and substitution disabled. A build that needs anything
   other than the fetched fixed-output paths fails here.

When every output is already in the local store, phase 2 has nothing to do;
the script says so. Use --rebuild to rebuild the top-level packages anyway,
or run on a clean store (CI) for the full proof.

Exit status: 0 pass, 1 failure, 2 setup error. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def run(cmd: list[str]) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, cwd=REPO)
    except FileNotFoundError as exc:
        return subprocess.CompletedProcess(cmd, 127, "", str(exc))


def fail(title: str, cp: subprocess.CompletedProcess) -> int:
    print(f"offline-build: FAIL ({title})")
    print(f"  command: {' '.join(cp.args)}")
    print((cp.stdout + cp.stderr).rstrip()[-20000:])
    return 1


def fixed_output_drvs(show: dict) -> list[str]:
    # `nix derivation show` returns {drv: {...}} or, in newer formats,
    # {"derivations": {drv: {...}}}. A fixed-output derivation has an
    # output with a content hash.
    drvs = show.get("derivations", show)
    out = []
    for path, drv in drvs.items():
        for o in (drv.get("outputs") or {}).values():
            if isinstance(o, dict) and (o.get("hash") or o.get("hashAlgo") or o.get("method")):
                out.append(path if path.startswith("/") else f"/nix/store/{path}")
                break
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="offline-build", description="INV-NIX-1 offline build check")
    ap.add_argument("--flake", default=str(REPO), help="flake reference (default: the repository)")
    ap.add_argument("--system", help="Nix system (default: current)")
    ap.add_argument("--rebuild", action="store_true", help="rebuild top-level packages that already exist")
    args = ap.parse_args(argv)

    system = args.system
    if not system:
        cp = run(["nix", "eval", "--impure", "--raw", "--expr", "builtins.currentSystem"])
        if cp.returncode != 0:
            return fail("cannot determine the current system", cp)
        system = cp.stdout.strip()

    cp = run(["nix", "eval", "--json", f"{args.flake}#packages.{system}", "--apply", "builtins.attrNames"])
    if cp.returncode != 0:
        return fail("cannot evaluate flake packages", cp)
    attrs = json.loads(cp.stdout)
    if not attrs:
        print(f"offline-build: PASS (vacuous: the flake exports no packages for {system} yet)")
        return 0
    installables = [f"{args.flake}#packages.{system}.{a}" for a in attrs]

    # Phase 1: fetch.
    cp = run(["nix", "flake", "archive", args.flake])
    if cp.returncode != 0:
        return fail("nix flake archive", cp)
    cp = run(["nix", "derivation", "show", "--recursive", *installables])
    if cp.returncode != 0:
        return fail("nix derivation show", cp)
    fods = sorted(set(fixed_output_drvs(json.loads(cp.stdout))))
    if fods:
        cp = run(["nix-store", "--realise", *[f"{d}" for d in fods]])
        if cp.returncode != 0:
            return fail("realising fixed-output derivations", cp)

    # Phase 2: build offline, no substitution.
    offline = ["--offline", "--option", "substitute", "false", "--option", "builders-use-substitutes", "false"]
    dry = run(["nix", "build", "--dry-run", "--no-link", *offline, *installables])
    m = re.search(r"these (\d+) derivations? will be built", dry.stderr)
    to_build = int(m.group(1)) if m else (0 if dry.returncode == 0 else -1)
    cmd = ["nix", "build", "--no-link", "--print-out-paths", *offline, *installables]
    if args.rebuild:
        cmd.append("--rebuild")
    cp = run(cmd)
    if cp.returncode != 0:
        return fail("offline build", cp)
    note = (f"{to_build} derivations built offline" if to_build > 0
            else "all outputs were already present; run on a clean store or with --rebuild for a full proof")
    if args.rebuild:
        note += "; top-level packages rebuilt and compared"
    print(f"offline-build: PASS ({len(attrs)} packages for {system}, {len(fods)} fixed-output inputs fetched; {note})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
