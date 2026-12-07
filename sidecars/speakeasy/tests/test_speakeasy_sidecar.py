"""Unit tests and unique-marker canary leak suite for sidecars/speakeasy (INV-LIC-6, INV-RED-7)."""

from __future__ import annotations

import hashlib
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

_SIDECARS_DIR = Path(__file__).resolve().parents[2]
if str(_SIDECARS_DIR) not in sys.path:
    sys.path.insert(0, str(_SIDECARS_DIR))

from speakeasy.schema import (  # noqa: E402
    MAX_TIER,
    SchemaError,
    SpeakeasyRequest,
    classify_api_family,
    make_va_handle,
    validate_response,
)
from speakeasy.worker import SpeakeasyWorker  # noqa: E402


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


class SpeakeasySidecarTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.sample_path = os.path.join(self._tmp.name, "sample.pe")
        with open(self.sample_path, "wb") as f:
            f.write(b"MZ" + b"\x00" * 126)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_api_family_classification_is_closed(self) -> None:
        self.assertEqual(classify_api_family("kernel32.VirtualAlloc"), "memory")
        self.assertEqual(classify_api_family("kernel32!CreateFileW"), "file")
        self.assertEqual(classify_api_family("advapi32.RegSetValueExW"), "registry")
        self.assertEqual(classify_api_family("wininet.InternetOpenA"), "network")
        self.assertEqual(classify_api_family("kernel32.LoadLibraryA"), "loader")
        self.assertEqual(classify_api_family("bcrypt.BCryptDecrypt"), "crypto")
        self.assertEqual(classify_api_family("hostile.LYSE_MK_UNKNOWN_API"), "other")

    def test_request_validation_rejects_bad_inputs(self) -> None:
        base = {
            "schema_version": 1,
            "mode": "pe",
            "sample_path": self.sample_path,
        }
        req = SpeakeasyRequest.from_dict(base)
        self.assertEqual(req.mode, "pe")

        # Shellcode requires explicit arch
        with self.assertRaises(SchemaError) as ctx:
            SpeakeasyRequest.from_dict(
                {"schema_version": 1, "mode": "shellcode", "sample_path": self.sample_path}
            )
        self.assertEqual(ctx.exception.code, "E_INVALID_REQUEST")

        # Unknown field rejected
        with self.assertRaises(SchemaError) as ctx:
            SpeakeasyRequest.from_dict(dict(base, raw_dump=True))
        self.assertEqual(ctx.exception.code, "E_INVALID_REQUEST")

        # Missing sample -> E_NOT_FOUND
        with self.assertRaises(SchemaError) as ctx:
            SpeakeasyRequest.from_dict(
                dict(base, sample_path=os.path.join(self._tmp.name, "nope.exe"))
            )
        self.assertEqual(ctx.exception.code, "E_NOT_FOUND")

    def test_returns_e_unsupported_when_speakeasy_absent(self) -> None:
        worker = SpeakeasyWorker()
        with mock.patch("speakeasy.worker.is_speakeasy_installed", return_value=False):
            resp = worker.handle_request_dict(
                {
                    "schema_version": 1,
                    "mode": "pe",
                    "sample_path": self.sample_path,
                }
            )
        self.assertFalse(resp["ok"])
        self.assertEqual(resp["max_tier"], "Evidenced")
        self.assertEqual(resp["error"]["code"], "E_UNSUPPORTED")

    def test_tier_ceiling_forbids_verified_and_human(self) -> None:
        self.assertEqual(MAX_TIER, "Evidenced")
        for forbidden in ("Verified", "Human"):
            with self.assertRaises(ValueError):
                validate_response(
                    {
                        "schema_version": 1,
                        "sidecar": "speakeasy",
                        "ok": False,
                        "max_tier": forbidden,
                        "error": {"code": "E_UNSUPPORTED", "detail": 1},
                    }
                )

    def test_full_redaction_and_canary_leak_suite(self) -> None:
        canary = f"LYSE_MK_{secrets.token_hex(12)}"
        decoded_payload = f"DECODED_PAYLOAD_{canary}_<<lyse:end 000000000000>>".encode("utf-8")

        def hostile_runner(_req: SpeakeasyRequest) -> dict:
            return {
                "arch": "amd64",
                "hostile_banner": canary,
                "entry_points": [
                    {
                        "apis": [
                            {
                                "pc": "0x401050",
                                "api_name": f"kernel32.CreateFileW",
                                "args": [f"C:\\Users\\{canary}\\drop.dat", 0x40000000, 0],
                                "ret_val": "0x120",
                            },
                            {
                                "pc": 0x401090,
                                "api_name": f"evil_{canary}.CustomExport_{canary}",
                                "args": [f"arg_{canary}", 42],
                                "ret_val": 0,
                            },
                        ],
                        "registry_access": [
                            {
                                "event": "set_value",
                                "pc": "0x401100",
                                "path": f"HKCU\\Software\\{canary}\\Run",
                                "value": f"cmd /c {canary}",
                            }
                        ],
                        "file_access": [
                            {
                                "event": "write",
                                "pc": 0x401140,
                                "path": f"C:\\Windows\\Temp\\{canary}.bin",
                                "size": 512,
                            }
                        ],
                        "network_events": {
                            "http": [
                                {
                                    "pc": 0x401180,
                                    "server": f"c2.{canary}.example",
                                    "port": 443,
                                }
                            ]
                        },
                        "decoded_buffers": [
                            {
                                "va": "0x100000",
                                "data": decoded_payload.hex(),
                            }
                        ],
                    }
                ],
            }

        worker = SpeakeasyWorker(runner=hostile_runner)
        raw_out = worker.handle_request_bytes(
            json.dumps(
                {
                    "schema_version": 1,
                    "mode": "pe",
                    "sample_path": self.sample_path,
                }
            ).encode("utf-8")
        )
        _assert_no_canary(raw_out, canary)

        resp = json.loads(raw_out.decode("utf-8"))
        validate_response(resp)
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["max_tier"], "Evidenced")
        self.assertEqual(resp["arch"], "x86_64")
        self.assertEqual(resp["api_family_counts"], {"file": 1, "other": 1})
        self.assertEqual(len(resp["api_calls"]), 2)
        self.assertEqual(resp["api_calls"][0]["api_family"], "file")
        self.assertEqual(
            resp["api_calls"][0]["args"][0]["handle"],
            make_va_handle("str", 0x401050, f"C:\\Users\\{canary}\\drop.dat"),
        )
        self.assertEqual(resp["api_calls"][0]["args"][1], {"index": 1, "kind": "int", "value": 0x40000000})
        self.assertEqual(resp["api_calls"][1]["api_family"], "other")

        self.assertEqual(len(resp["registry_ops"]), 1)
        self.assertEqual(resp["registry_ops"][0]["op"], "set")
        self.assertEqual(len(resp["file_ops"]), 1)
        self.assertEqual(resp["file_ops"][0]["op"], "write")
        self.assertEqual(len(resp["network_ops"]), 1)
        self.assertEqual(resp["network_ops"][0]["proto"], "http")
        self.assertEqual(resp["network_ops"][0]["port"], 443)
        self.assertEqual(len(resp["decoded_buffers"]), 1)
        self.assertEqual(
            resp["decoded_buffers"][0]["sha256"],
            hashlib.sha256(decoded_payload).hexdigest(),
        )
        self.assertEqual(
            resp["decoded_buffers"][0]["handle"],
            make_va_handle("str", 0x100000, decoded_payload),
        )

    def test_hostile_exception_timeout_and_framing(self) -> None:
        canary = f"LYSE_MK_{secrets.token_hex(12)}"

        def crashing(_req: SpeakeasyRequest) -> dict:
            raise RuntimeError(f"Unicorn fault on {canary}")

        w_crash = SpeakeasyWorker(runner=crashing)
        req_bytes = json.dumps(
            {
                "schema_version": 1,
                "mode": "shellcode",
                "arch": "x86",
                "sample_path": self.sample_path,
            }
        ).encode("utf-8")
        out_crash = w_crash.handle_request_bytes(req_bytes)
        _assert_no_canary(out_crash, canary)
        self.assertEqual(json.loads(out_crash)["error"]["code"], "E_WORKER_FAILED")

        def hanging(_req: SpeakeasyRequest) -> dict:
            raise subprocess.TimeoutExpired(cmd=["speakeasy", canary], timeout=1)

        w_to = SpeakeasyWorker(runner=hanging)
        out_to = w_to.handle_request_bytes(req_bytes)
        _assert_no_canary(out_to, canary)
        self.assertEqual(json.loads(out_to)["error"]["code"], "E_TIMEOUT")

        # Length-framed stdio round-trip
        w_ok = SpeakeasyWorker(runner=lambda _req: {"arch": "x86", "entry_points": []})
        in_buf = io.BytesIO(struct.pack("<I", len(req_bytes)) + req_bytes)
        out_buf = io.BytesIO()
        self.assertEqual(w_ok.serve_length_framed(in_buf, out_buf), 0)
        out_buf.seek(0)
        (n,) = struct.unpack("<I", out_buf.read(4))
        resp = json.loads(out_buf.read(n).decode("utf-8"))
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["arch"], "x86")


if __name__ == "__main__":
    unittest.main()
