"""Out-of-process stdio worker for the optional angr sidecar (INV-LIC-6).

Runs user-installed `angr` strictly in a separate child process with wall-clock
timeout and output byte caps, discarding raw stderr/exceptions (INV-RED-5),
redacting every target-derived string/symbol into canonical handles, and
capping all evidence at `Evidenced` (INV-3-1).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import struct
import subprocess
import sys
import time
from typing import Any, BinaryIO, Callable

from .schema import (
    MAX_FRAME_BYTES,
    AngrRequest,
    SchemaError,
    hash_file_sha256,
    make_error_response,
    redact_raw_result,
)

MAX_CHILD_OUTPUT_BYTES = 8 * 1024 * 1024

# Executed strictly in an isolated child process only when `angr` is installed.
_ANGR_CHILD_SCRIPT = r"""
import json
import sys

def main():
    req = json.loads(sys.stdin.read())
    import angr  # type: ignore

    proj = angr.Project(req["sample_path"], auto_load_libs=False)
    arch_name = getattr(proj.arch, "name", "unknown")
    out = {
        "arch": arch_name,
        "status": "completed",
        "states_explored": 0,
        "found_paths": [],
        "cfg_nodes": [],
        "strings": [],
    }

    op = req["op"]
    if op == "cfg_summary":
        cfg = proj.analyses.CFGFast()
        for va, func in list(cfg.kb.functions.items())[:4096]:
            callees = []
            try:
                for callsite in func.get_call_sites():
                    target = func.get_call_target(callsite)
                    if isinstance(target, int):
                        callees.append(target)
            except Exception:
                pass
            out["cfg_nodes"].append(
                {
                    "va": int(va),
                    "size": int(getattr(func, "size", 0) or 0),
                    "block_count": len(list(func.blocks)),
                    "callees": callees[:256],
                    "name": str(getattr(func, "name", "")),
                }
            )
    else:
        entry = req.get("entry_va")
        if entry is None:
            state = proj.factory.entry_state()
        else:
            state = proj.factory.blank_state(addr=int(entry))
        simgr = proj.factory.simulation_manager(state)
        targets = set(req.get("target_vas", []))
        avoids = set(req.get("avoid_vas", []))
        max_states = int(req.get("max_states", 256))
        max_steps = int(req.get("max_steps", 10000))
        max_stdin = int(req.get("max_stdin_bytes", 64))

        steps = 0
        explored = 0
        hit_state_limit = False
        while simgr.active and steps < max_steps:
            if len(simgr.active) > max_states:
                hit_state_limit = True
                break
            simgr.step()
            steps += 1
            explored += len(simgr.active)
            next_active = []
            for st in simgr.active:
                if st.addr in avoids:
                    continue
                if st.addr in targets:
                    stdin_hex = ""
                    try:
                        stdin_hex = st.posix.dumps(0)[:max_stdin].hex()
                    except Exception:
                        stdin_hex = ""
                    bvas = [int(a) for a in list(st.history.bbl_addrs)[-4096:]]
                    constraints = [str(c) for c in st.solver.constraints]
                    out["found_paths"].append(
                        {
                            "target_va": int(st.addr),
                            "step_count": steps,
                            "block_vas": bvas,
                            "constraints": constraints,
                            "concrete_stdin_hex": stdin_hex,
                            "references": [],
                        }
                    )
                    if len(out["found_paths"]) >= 64:
                        break
                else:
                    next_active.append(st)
            simgr.stashes["active"] = next_active
            if len(out["found_paths"]) >= 64:
                break

        out["states_explored"] = explored
        if out["found_paths"]:
            out["status"] = "found"
        elif hit_state_limit:
            out["status"] = "state_limit"
        else:
            out["status"] = "unsat"

    sys.stdout.write(json.dumps(out))

if __name__ == "__main__":
    main()
"""

RunnerFn = Callable[[AngrRequest], dict[str, Any]]


def is_angr_installed() -> bool:
    return importlib.util.find_spec("angr") is not None


class AngrWorker:
    """Bounded closed-schema angr sidecar worker."""

    def __init__(
        self,
        *,
        python_bin: str = sys.executable,
        runner: RunnerFn | None = None,
        max_output_bytes: int = MAX_CHILD_OUTPUT_BYTES,
    ) -> None:
        self.python_bin = python_bin
        self._runner = runner
        self.max_output_bytes = max_output_bytes

    def _run_child(self, req: AngrRequest) -> dict[str, Any]:
        if not is_angr_installed():
            raise SchemaError("E_UNSUPPORTED", 1)

        payload = json.dumps(
            {
                "op": req.op,
                "sample_path": req.sample_path,
                "entry_va": req.entry_va,
                "target_vas": list(req.target_vas),
                "avoid_vas": list(req.avoid_vas),
                "max_states": req.max_states,
                "max_steps": req.max_steps,
                "max_stdin_bytes": req.max_stdin_bytes,
            }
        ).encode("utf-8")

        try:
            proc = subprocess.run(
                [self.python_bin, "-c", _ANGR_CHILD_SCRIPT],
                input=payload,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=req.timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SchemaError("E_TIMEOUT", 1) from exc
        except OSError as exc:
            raise SchemaError("E_WORKER_FAILED", 2) from exc

        if len(proc.stdout) > self.max_output_bytes:
            raise SchemaError("E_SIZE_LIMIT_EXCEEDED", len(proc.stdout))
        if proc.returncode != 0:
            raise SchemaError("E_WORKER_FAILED", proc.returncode & 0xFFFF)

        try:
            parsed = json.loads(proc.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SchemaError("E_WORKER_FAILED", 3) from exc
        if not isinstance(parsed, dict):
            raise SchemaError("E_WORKER_FAILED", 4)
        return parsed

    def handle_request_dict(self, obj: Any) -> dict[str, Any]:
        start = time.monotonic()
        try:
            req = AngrRequest.from_dict(obj)
            sample_sha = hash_file_sha256(req.sample_path)
            raw = self._runner(req) if self._runner is not None else self._run_child(req)
            elapsed_ms = int((time.monotonic() - start) * 1000)
            return redact_raw_result(req, sample_sha, raw, elapsed_ms)
        except SchemaError as err:
            return make_error_response(err.code, err.detail)
        except subprocess.TimeoutExpired:
            return make_error_response("E_TIMEOUT", 2)
        except Exception:
            # Never leak raw exception text (INV-RED-5).
            return make_error_response("E_WORKER_FAILED", 99)

    def handle_request_bytes(self, data: bytes) -> bytes:
        if len(data) > MAX_FRAME_BYTES:
            resp = make_error_response("E_SIZE_LIMIT_EXCEEDED", len(data))
        else:
            try:
                obj = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                resp = make_error_response("E_INVALID_REQUEST", 100)
            else:
                resp = self.handle_request_dict(obj)
        return json.dumps(resp, separators=(",", ":"), sort_keys=True).encode("utf-8")

    def serve_length_framed(self, stdin: BinaryIO, stdout: BinaryIO) -> int:
        while True:
            hdr = stdin.read(4)
            if not hdr:
                return 0
            if len(hdr) < 4:
                err = json.dumps(
                    make_error_response("E_INVALID_REQUEST", 101),
                    separators=(",", ":"),
                ).encode("utf-8")
                _write_length_frame(stdout, err)
                return 1
            (length,) = struct.unpack("<I", hdr)
            if length > MAX_FRAME_BYTES:
                err = json.dumps(
                    make_error_response("E_SIZE_LIMIT_EXCEEDED", length),
                    separators=(",", ":"),
                ).encode("utf-8")
                _write_length_frame(stdout, err)
                return 1
            body = stdin.read(length)
            if len(body) < length:
                err = json.dumps(
                    make_error_response("E_INVALID_REQUEST", 102),
                    separators=(",", ":"),
                ).encode("utf-8")
                _write_length_frame(stdout, err)
                return 1
            out = self.handle_request_bytes(body)
            _write_length_frame(stdout, out)

    def serve_jsonl(self, stdin: BinaryIO, stdout: BinaryIO) -> int:
        while True:
            line = stdin.readline(MAX_FRAME_BYTES + 2)
            if not line:
                return 0
            if len(line) > MAX_FRAME_BYTES:
                # Drain remainder of oversized line safely before replying.
                while not line.endswith(b"\n"):
                    chunk = stdin.readline(65536)
                    if not chunk:
                        break
                    line = chunk
                out = json.dumps(
                    make_error_response("E_SIZE_LIMIT_EXCEEDED", MAX_FRAME_BYTES + 1),
                    separators=(",", ":"),
                ).encode("utf-8")
            else:
                stripped = line.strip()
                if not stripped:
                    continue
                out = self.handle_request_bytes(stripped)
            stdout.write(out + b"\n")
            stdout.flush()


def _write_length_frame(stdout: BinaryIO, payload: bytes) -> None:
    stdout.write(struct.pack("<I", len(payload)))
    stdout.write(payload)
    stdout.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="lyse optional angr sidecar (INV-LIC-6)")
    parser.add_argument(
        "--framing",
        choices=("length", "jsonl"),
        default="length",
        help="stdio framing mode",
    )
    parser.add_argument("--python", default=sys.executable, help="Python interpreter with angr")
    args = parser.parse_args(argv)

    worker = AngrWorker(python_bin=args.python)
    if args.framing == "jsonl":
        return worker.serve_jsonl(sys.stdin.buffer, sys.stdout.buffer)
    return worker.serve_length_framed(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    raise SystemExit(main())
