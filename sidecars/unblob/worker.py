"""Out-of-process stdio worker for the optional unblob sidecar (INV-LIC-6).

Invokes user-installed `unblob` CLI strictly out-of-process into a private
scratch directory, enforces size/count/depth/timeout quotas and strict
symlink/path-traversal rejection, hashes every member to `SliceSha256`,
redacts filenames and magic labels into canonical handles + closed format
enums, and caps all evidence at `Evidenced` (INV-3-1).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, BinaryIO, Callable

from .schema import (
    MAX_FRAME_BYTES,
    MAX_TIER,
    SCHEMA_VERSION,
    SIDECAR_NAME,
    SchemaError,
    UnblobRequest,
    classify_container_format,
    hash_file_sha256_bounded,
    make_error_response,
    make_fo_handle,
    validate_relative_member_path,
    validate_response,
)

# Report metadata map: relative_path -> (offset, raw_magic_label)
ReportIndex = dict[str, tuple[int, str]]
ExtractFn = Callable[[UnblobRequest, str, str], None]


def find_unblob_binary(unblob_bin: str = "unblob") -> str | None:
    if os.path.sep in unblob_bin:
        return unblob_bin if (os.path.isfile(unblob_bin) and os.access(unblob_bin, os.X_OK)) else None
    return shutil.which(unblob_bin)


def _hash_sample_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _parse_unblob_report(report_path: str, extract_root_real: str) -> ReportIndex:
    """Extract (offset, raw_handler_or_magic) per relative path from unblob JSON report.

    Validates every reported path against traversal and ignores unknown shapes safely.
    """
    index: ReportIndex = {}
    if not os.path.isfile(report_path):
        return index
    try:
        with open(report_path, "rb") as f:
            raw = f.read(8 * 1024 * 1024)
        data = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return index

    def _visit(node: Any) -> None:
        if isinstance(node, list):
            for item in node:
                _visit(item)
            return
        if not isinstance(node, dict):
            return

        rel = node.get("rel_path") or node.get("path")
        if isinstance(rel, str) and rel:
            # If unblob wrote an absolute path inside extract_root, convert strictly.
            if os.path.isabs(rel):
                norm_abs = os.path.normpath(rel)
                prefix = extract_root_real.rstrip(os.sep) + os.sep
                if not norm_abs.startswith(prefix):
                    raise SchemaError("E_INTEGRITY_FAILURE", 10)
                rel = norm_abs[len(prefix) :].replace(os.sep, "/")
            safe_rel = validate_relative_member_path(rel)
            offset = node.get("start_offset", node.get("offset", 0))
            if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
                offset = 0
            label = node.get("handler_name") or node.get("magic") or node.get("format") or ""
            if not isinstance(label, str):
                label = ""
            index[safe_rel] = (offset, label)

        for child_key in ("reports", "chunks", "tasks", "subtasks", "members"):
            if child_key in node:
                _visit(node[child_key])

    _visit(data)
    return index


def _walk_and_collect_members(
    extract_dir: str,
    req: UnblobRequest,
    report_index: ReportIndex,
) -> tuple[list[dict[str, Any]], int]:
    """Safely walk extracted members under `extract_dir` with strict quotas & traversal checks."""
    root_real = os.path.realpath(extract_dir)
    collected: list[dict[str, Any]] = []
    total_bytes = 0

    def _scan_dir(current_dir: str, rel_prefix: str, depth: int) -> None:
        nonlocal total_bytes
        if depth > req.max_depth:
            raise SchemaError("E_SIZE_LIMIT_EXCEEDED", depth)

        try:
            entries = sorted(os.scandir(current_dir), key=lambda e: e.name)
        except OSError as exc:
            raise SchemaError("E_WORKER_FAILED", 30) from exc

        for entry in entries:
            name = entry.name
            if name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
                raise SchemaError("E_INTEGRITY_FAILURE", 20)

            rel_path = f"{rel_prefix}/{name}" if rel_prefix else name
            safe_rel = validate_relative_member_path(rel_path)

            try:
                st = os.lstat(entry.path)
            except OSError as exc:
                raise SchemaError("E_INTEGRITY_FAILURE", 21) from exc

            mode = st.st_mode
            # Never follow symlinks and reject special files (FIFO, device, socket).
            if stat.S_ISLNK(mode):
                raise SchemaError("E_INTEGRITY_FAILURE", 22)
            if stat.S_ISDIR(mode):
                real_sub = os.path.realpath(entry.path)
                if not (real_sub == root_real or real_sub.startswith(root_real + os.sep)):
                    raise SchemaError("E_INTEGRITY_FAILURE", 23)
                _scan_dir(entry.path, safe_rel, depth + 1)
                continue
            if not stat.S_ISREG(mode):
                raise SchemaError("E_INTEGRITY_FAILURE", 24)

            real_file = os.path.realpath(entry.path)
            if not real_file.startswith(root_real + os.sep):
                raise SchemaError("E_INTEGRITY_FAILURE", 25)

            if len(collected) >= req.max_members:
                raise SchemaError("E_SIZE_LIMIT_EXCEEDED", len(collected) + 1)

            if st.st_size > req.max_member_bytes:
                raise SchemaError("E_SIZE_LIMIT_EXCEEDED", st.st_size)

            digest, size_bytes = hash_file_sha256_bounded(entry.path, req.max_member_bytes)
            total_bytes += size_bytes
            if total_bytes > req.max_total_bytes:
                raise SchemaError("E_SIZE_LIMIT_EXCEEDED", total_bytes)

            offset, raw_magic = report_index.get(safe_rel, (0, ""))
            fmt = classify_container_format(raw_magic)
            collected.append(
                {
                    "offset": offset,
                    "depth": depth,
                    "slice_sha256": digest,
                    "size_bytes": size_bytes,
                    "format": fmt,
                    "name_handle": make_fo_handle("str", offset, safe_rel.encode("utf-8")),
                    "magic_handle": make_fo_handle("str", offset, raw_magic.encode("utf-8")),
                }
            )

    _scan_dir(extract_dir, "", 1)

    # Deterministic ordering independent of raw filenames.
    collected.sort(key=lambda m: (m["offset"], m["depth"], m["slice_sha256"], m["name_handle"]))
    members: list[dict[str, Any]] = []
    for idx, item in enumerate(collected):
        members.append(
            {
                "member_index": idx,
                "slice_id": f"unblob:{idx}",
                "slice_sha256": item["slice_sha256"],
                "size_bytes": item["size_bytes"],
                "offset": item["offset"],
                "depth": item["depth"],
                "format": item["format"],
                "name_handle": item["name_handle"],
                "magic_handle": item["magic_handle"],
            }
        )
    return members, total_bytes


class UnblobWorker:
    """Bounded closed-schema unblob firmware extraction worker."""

    def __init__(
        self,
        *,
        unblob_bin: str = "unblob",
        extractor: ExtractFn | None = None,
    ) -> None:
        self.unblob_bin = unblob_bin
        self._extractor = extractor

    def _run_unblob_cli(self, req: UnblobRequest, extract_dir: str, report_path: str) -> None:
        exe = find_unblob_binary(self.unblob_bin)
        if exe is None:
            raise SchemaError("E_UNSUPPORTED", 1)

        cmd = [
            exe,
            "--extract-dir",
            extract_dir,
            "--report",
            report_path,
            "--depth",
            str(req.max_depth),
            "--no-pretty",
            req.sample_path,
        ]
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=req.timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SchemaError("E_TIMEOUT", 1) from exc
        except OSError as exc:
            raise SchemaError("E_WORKER_FAILED", 2) from exc

        if proc.returncode != 0:
            raise SchemaError("E_WORKER_FAILED", proc.returncode & 0xFFFF)

    def handle_request_dict(self, obj: Any) -> dict[str, Any]:
        start = time.monotonic()
        try:
            req = UnblobRequest.from_dict(obj)
            sample_sha = _hash_sample_sha256(req.sample_path)
            with tempfile.TemporaryDirectory(prefix="lyse-unblob-") as scratch:
                extract_dir = os.path.join(scratch, "extracted")
                report_path = os.path.join(scratch, "report.json")
                os.makedirs(extract_dir, mode=0o700, exist_ok=True)

                if self._extractor is not None:
                    self._extractor(req, extract_dir, report_path)
                else:
                    self._run_unblob_cli(req, extract_dir, report_path)

                report_index = _parse_unblob_report(report_path, os.path.realpath(extract_dir))
                members, total_bytes = _walk_and_collect_members(extract_dir, req, report_index)

            elapsed_ms = int((time.monotonic() - start) * 1000)
            resp = {
                "schema_version": SCHEMA_VERSION,
                "sidecar": SIDECAR_NAME,
                "ok": True,
                "max_tier": MAX_TIER,
                "sample_sha256": sample_sha,
                "elapsed_ms": max(0, elapsed_ms),
                "total_extracted_bytes": total_bytes,
                "member_count": len(members),
                "members": members,
            }
            validate_response(resp)
            return resp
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
    parser = argparse.ArgumentParser(description="lyse optional unblob sidecar (INV-LIC-6)")
    parser.add_argument(
        "--framing",
        choices=("length", "jsonl"),
        default="length",
        help="stdio framing mode",
    )
    parser.add_argument("--unblob", default="unblob", help="Path to unblob executable")
    args = parser.parse_args(argv)

    worker = UnblobWorker(unblob_bin=args.unblob)
    if args.framing == "jsonl":
        return worker.serve_jsonl(sys.stdin.buffer, sys.stdout.buffer)
    return worker.serve_length_framed(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    raise SystemExit(main())
