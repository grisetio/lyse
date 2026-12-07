"""Out-of-process stdio worker for the optional speakeasy sidecar (INV-LIC-6).

Runs user-installed `speakeasy` strictly in an isolated child process with
wall-clock timeout, output byte caps, and stderr isolation (INV-RED-5),
redacting every emulated API argument, path, network indicator, and decoded
buffer into canonical handles and closed enums capped at `Evidenced` (INV-3-1).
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
    SchemaError,
    SpeakeasyRequest,
    hash_file_sha256,
    make_error_response,
    redact_speakeasy_report,
)

MAX_CHILD_OUTPUT_BYTES = 16 * 1024 * 1024

_SPEAKEASY_CHILD_SCRIPT = r"""
import json
import sys

def main():
    req = json.loads(sys.stdin.read())
    import speakeasy  # type: ignore

    se = speakeasy.Speakeasy()
    if req["mode"] == "shellcode":
        arch_const = (
            speakeasy.winenv.arch.ARCH_AMD64
            if req["arch"] == "x86_64"
            else speakeasy.winenv.arch.ARCH_X86
        )
        sc_addr = se.load_shellcode(req["sample_path"], arch_const)
        se.run_shellcode(sc_addr)
    else:
        mod = se.load_module(req["sample_path"])
        se.run_module(mod)

    report = se.get_report()
    sys.stdout.write(json.dumps(report))

if __name__ == "__main__":
    main()
"""

RunnerFn = Callable[[SpeakeasyRequest], dict[str, Any]]


def is_speakeasy_installed() -> bool:
    return importlib.util.find_spec("speakeasy") is not None


class SpeakeasyWorker:
    """Bounded closed-schema speakeasy sidecar worker."""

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

    def _run_child(self, req: SpeakeasyRequest) -> dict[str, Any]:
        if not is_speakeasy_installed():
            raise SchemaError("E_UNSUPPORTED", 1)

        payload = json.dumps(
            {
                "mode": req.mode,
                "arch": req.arch,
                "sample_path": req.sample_path,
            }
        ).encode("utf-8")

        try:
            proc = subprocess.run(
                [self.python_bin, "-c", _SPEAKEASY_CHILD_SCRIPT],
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
            req = SpeakeasyRequest.from_dict(obj)
            sample_sha = hash_file_sha256(req.sample_path)
            raw = self._runner(req) if self._runner is not None else self._run_child(req)
            elapsed_ms = int((time.monotonic() - start) * 1000)
            return redact_speakeasy_report(req, sample_sha, raw, elapsed_ms)
        except SchemaError as err:
            return make_error_response(err.code, err.detail)
        except subprocess.TimeoutExpired:
            return make_error_response("E_TIMEOUT", 2)
        except Exception:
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
    parser = argparse.ArgumentParser(description="lyse optional speakeasy sidecar (INV-LIC-6)")
    parser.add_argument(
        "--framing",
        choices=("length", "jsonl"),
        default="length",
        help="stdio framing mode",
    )
    parser.add_argument("--python", default=sys.executable, help="Python interpreter with speakeasy")
    args = parser.parse_args(argv)

    worker = SpeakeasyWorker(python_bin=args.python)
    if args.framing == "jsonl":
        return worker.serve_jsonl(sys.stdin.buffer, sys.stdout.buffer)
    return worker.serve_length_framed(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    raise SystemExit(main())
