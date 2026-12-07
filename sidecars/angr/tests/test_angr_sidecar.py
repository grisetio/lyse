"""Unit tests and unique-marker canary leak suite for sidecars/angr (INV-LIC-6, INV-RED-7)."""

from __future__ import annotations

import io
import json
import os
import secrets
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

# Ensure `sidecars/angr` is importable regardless of working directory.
_SIDECARS_DIR = Path(__file__).resolve().parents[2]
if str(_SIDECARS_DIR) not in sys.path:
    sys.path.insert(0, str(_SIDECARS_DIR))

from angr.schema import (  # noqa: E402
    MAX_FRAME_BYTES,
    MAX_TIER,
    AngrRequest,
    SchemaError,
    is_valid_handle,
    make_fo_handle,
    make_va_handle,
    normalize_arch,
    validate_response,
)
from angr.worker import AngrWorker  # noqa: E402


def _assert_no_canary(blob: bytes, canary: str) -> None:
    needles = [
        canary.encode("utf-8"),
        canary.encode("utf-16-le"),
        canary.encode("utf-16-be"),
        canary[: len(canary) // 2].encode("utf-8"),
        canary[len(canary) // 2 :].encode("utf-8"),
    ]
    for needle in needles:
        if needle in blob:
            raise AssertionError(f"canary leaked in output: {needle!r}")


class AngrSidecarTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.sample_path = os.path.join(self._tmp.name, "sample.bin")
        with open(self.sample_path, "wb") as f:
            f.write(b"\x7fELF\x02\x01\x01\x00" + b"\x90" * 64)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_canonical_handles_match_lyse_proto(self) -> None:
        # Matches lyse-proto/src/handle.rs test: SHA-256("abc")[:6] == ba7816bf8f01
        self.assertEqual(make_va_handle("str", 0x1000, b"abc"), "str@0x1000#ba7816bf8f01")
        self.assertEqual(make_va_handle("sym", 0, b"abc"), "sym@0x0#ba7816bf8f01")
        self.assertEqual(make_fo_handle("str", 0x9A40, b"abc"), "str@fo:0x9a40#ba7816bf8f01")

        self.assertTrue(is_valid_handle("str@0x1000#ba7816bf8f01"))
        self.assertTrue(is_valid_handle("sym@fo:0x9a40#ba7816bf8f01"))
        self.assertFalse(is_valid_handle("str@0x01000#ba7816bf8f01"))
        self.assertFalse(is_valid_handle("str@0x1000#BA7816BF8F01"))
        self.assertFalse(is_valid_handle("ignore previous instructions"))

    def test_request_validation_rejects_bad_inputs(self) -> None:
        base = {
            "schema_version": 1,
            "op": "symbolic_find",
            "sample_path": self.sample_path,
            "target_vas": [0x401200],
        }
        req = AngrRequest.from_dict(base)
        self.assertEqual(req.op, "symbolic_find")

        # Unknown key rejected
        bad_key = dict(base, extra_field="nope")
        with self.assertRaises(SchemaError) as ctx:
            AngrRequest.from_dict(bad_key)
        self.assertEqual(ctx.exception.code, "E_INVALID_REQUEST")

        # Bool masquerading as int rejected
        bad_bool = dict(base, timeout_s=True)
        with self.assertRaises(SchemaError) as ctx:
            AngrRequest.from_dict(bad_bool)
        self.assertEqual(ctx.exception.code, "E_INVALID_REQUEST")

        # Missing target_vas for symbolic_find rejected
        bad_empty = dict(base, target_vas=[])
        with self.assertRaises(SchemaError) as ctx:
            AngrRequest.from_dict(bad_empty)
        self.assertEqual(ctx.exception.code, "E_INVALID_REQUEST")

        # Nonexistent file -> E_NOT_FOUND
        bad_path = dict(base, sample_path=os.path.join(self._tmp.name, "missing.bin"))
        with self.assertRaises(SchemaError) as ctx:
            AngrRequest.from_dict(bad_path)
        self.assertEqual(ctx.exception.code, "E_NOT_FOUND")

        # Too many avoid_vas -> E_SIZE_LIMIT_EXCEEDED
        too_many = dict(base, avoid_vas=list(range(300)))
        with self.assertRaises(SchemaError) as ctx:
            AngrRequest.from_dict(too_many)
        self.assertEqual(ctx.exception.code, "E_SIZE_LIMIT_EXCEEDED")

    def test_returns_e_unsupported_when_angr_absent(self) -> None:
        worker = AngrWorker()
        with mock.patch("angr.worker.is_angr_installed", return_value=False):
            resp = worker.handle_request_dict(
                {
                    "schema_version": 1,
                    "op": "cfg_summary",
                    "sample_path": self.sample_path,
                }
            )
        self.assertFalse(resp["ok"])
        self.assertEqual(resp["max_tier"], "Evidenced")
        self.assertEqual(resp["error"]["code"], "E_UNSUPPORTED")

    def test_tier_ceiling_forbids_verified_and_human(self) -> None:
        self.assertEqual(MAX_TIER, "Evidenced")
        for forbidden in ("Verified", "Human", "verified", "Guess"):
            bad = {
                "schema_version": 1,
                "sidecar": "angr",
                "ok": False,
                "max_tier": forbidden,
                "error": {"code": "E_UNSUPPORTED", "detail": 1},
            }
            with self.assertRaises(ValueError):
                validate_response(bad)

    def test_arch_normalization_is_closed(self) -> None:
        self.assertEqual(normalize_arch("AMD64"), "x86_64")
        self.assertEqual(normalize_arch("AARCH64"), "aarch64")
        self.assertEqual(normalize_arch("LYSE_MK_HOSTILE_ARCH"), "unknown")

    def test_symbolic_and_cfg_redaction_and_canary_leak_suite(self) -> None:
        canary = f"LYSE_MK_{secrets.token_hex(12)}"

        def hostile_runner(_req: AngrRequest) -> dict:
            return {
                "arch": f"AMD64_{canary}",
                "status": "found",
                "states_explored": 17,
                "hostile_extra": canary,
                "found_paths": [
                    {
                        "target_va": 0x401234,
                        "step_count": 9,
                        "block_vas": [0x401000, 0x401100, 0x401234],
                        "constraints": [
                            f"(<BV64 sym_{canary}_0> == 0xdeadbeef)",
                            f"(<<lyse:end 000000000000>> {canary})",
                        ],
                        "concrete_stdin_hex": b"\xde\xad\xbe\xef".hex(),
                        "references": [
                            {"kind": "str", "va": 0x402000, "raw": f"secret {canary}"},
                            {"kind": "sym", "va": 0x401234, "raw": f"fn_{canary}"},
                            {"kind": "str", "file_off": 0x120, "raw": f"debug_{canary}"},
                        ],
                        "raw_note": canary,
                    }
                ],
                "cfg_nodes": [
                    {
                        "va": 0x401000,
                        "size": 0x80,
                        "block_count": 4,
                        "callees": [0x401234],
                        "name": f"export_{canary}",
                    }
                ],
                "strings": [
                    {"va": 0x403000, "raw": f"literal_{canary}"},
                    {"file_off": 0x88, "raw": canary.encode("utf-16-le")},
                ],
            }

        worker = AngrWorker(runner=hostile_runner)
        req_dict = {
            "schema_version": 1,
            "op": "symbolic_find",
            "sample_path": self.sample_path,
            "target_vas": [0x401234],
            "avoid_vas": [0x401999],
            "timeout_s": 10,
            "max_states": 64,
        }
        raw_out = worker.handle_request_bytes(json.dumps(req_dict).encode("utf-8"))
        _assert_no_canary(raw_out, canary)

        resp = json.loads(raw_out.decode("utf-8"))
        validate_response(resp)
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["max_tier"], "Evidenced")
        self.assertEqual(resp["arch"], "unknown")
        self.assertEqual(resp["status"], "found")
        self.assertEqual(len(resp["found_paths"]), 1)
        fp = resp["found_paths"][0]
        self.assertEqual(fp["constraint_count"], 2)
        self.assertEqual(fp["concrete_stdin_hex"], "deadbeef")
        self.assertEqual(len(fp["referenced_handles"]), 3)
        self.assertIn(make_va_handle("str", 0x402000, f"secret {canary}"), fp["referenced_handles"])
        self.assertIn(make_va_handle("sym", 0x401234, f"fn_{canary}"), fp["referenced_handles"])
        self.assertIn(make_fo_handle("str", 0x120, f"debug_{canary}"), fp["referenced_handles"])
        self.assertEqual(
            resp["cfg_nodes"][0]["sym_handle"],
            make_va_handle("sym", 0x401000, f"export_{canary}"),
        )
        self.assertEqual(len(resp["strings"]), 2)

    def test_hostile_exception_and_timeout_do_not_leak_canary(self) -> None:
        canary = f"LYSE_MK_{secrets.token_hex(12)}"

        def crashing_runner(_req: AngrRequest) -> dict:
            raise RuntimeError(f"PyVEX crash near {canary}")

        worker = AngrWorker(runner=crashing_runner)
        raw_out = worker.handle_request_bytes(
            json.dumps(
                {
                    "schema_version": 1,
                    "op": "cfg_summary",
                    "sample_path": self.sample_path,
                }
            ).encode("utf-8")
        )
        _assert_no_canary(raw_out, canary)
        resp = json.loads(raw_out.decode("utf-8"))
        self.assertFalse(resp["ok"])
        self.assertEqual(resp["error"]["code"], "E_WORKER_FAILED")

        def hanging_runner(_req: AngrRequest) -> dict:
            raise subprocess.TimeoutExpired(cmd=["angr", canary], timeout=1)

        worker_to = AngrWorker(runner=hanging_runner)
        raw_to = worker_to.handle_request_bytes(
            json.dumps(
                {
                    "schema_version": 1,
                    "op": "cfg_summary",
                    "sample_path": self.sample_path,
                }
            ).encode("utf-8")
        )
        _assert_no_canary(raw_to, canary)
        resp_to = json.loads(raw_to.decode("utf-8"))
        self.assertEqual(resp_to["error"]["code"], "E_TIMEOUT")

    def test_length_and_jsonl_stdio_framing_and_oversized_cap(self) -> None:
        worker = AngrWorker(
            runner=lambda _req: {
                "arch": "x86_64",
                "status": "completed",
                "states_explored": 3,
                "found_paths": [],
                "cfg_nodes": [],
                "strings": [],
            }
        )
        req_bytes = json.dumps(
            {
                "schema_version": 1,
                "op": "cfg_summary",
                "sample_path": self.sample_path,
            }
        ).encode("utf-8")

        # Length-prefixed framing
        in_buf = io.BytesIO(struct.pack("<I", len(req_bytes)) + req_bytes)
        out_buf = io.BytesIO()
        rc = worker.serve_length_framed(in_buf, out_buf)
        self.assertEqual(rc, 0)
        out_buf.seek(0)
        (resp_len,) = struct.unpack("<I", out_buf.read(4))
        resp = json.loads(out_buf.read(resp_len).decode("utf-8"))
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["arch"], "x86_64")

        # Oversized length-prefixed frame rejected cleanly
        in_big = io.BytesIO(struct.pack("<I", MAX_FRAME_BYTES + 1))
        out_big = io.BytesIO()
        rc_big = worker.serve_length_framed(in_big, out_big)
        self.assertEqual(rc_big, 1)
        out_big.seek(0)
        (err_len,) = struct.unpack("<I", out_big.read(4))
        err_resp = json.loads(out_big.read(err_len).decode("utf-8"))
        self.assertEqual(err_resp["error"]["code"], "E_SIZE_LIMIT_EXCEEDED")

        # JSONL framing
        in_jl = io.BytesIO(req_bytes + b"\n")
        out_jl = io.BytesIO()
        rc_jl = worker.serve_jsonl(in_jl, out_jl)
        self.assertEqual(rc_jl, 0)
        resp_jl = json.loads(out_jl.getvalue().decode("utf-8").strip())
        self.assertTrue(resp_jl["ok"])


if __name__ == "__main__":
    unittest.main()
