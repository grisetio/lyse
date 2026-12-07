"""Unit, path-traversal, quota, and canary leak tests for sidecars/unblob (INV-LIC-6, INV-RED-7)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_SIDECARS_DIR = Path(__file__).resolve().parents[2]
if str(_SIDECARS_DIR) not in sys.path:
    sys.path.insert(0, str(_SIDECARS_DIR))

from unblob.schema import (  # noqa: E402
    MAX_TIER,
    SchemaError,
    UnblobRequest,
    classify_container_format,
    make_fo_handle,
    validate_relative_member_path,
    validate_response,
)
from unblob.worker import UnblobWorker  # noqa: E402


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


class UnblobSidecarTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.sample_path = os.path.join(self._tmp.name, "firmware.bin")
        with open(self.sample_path, "wb") as f:
            f.write(b"hsqs" + b"\x00" * 124)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_format_classification_is_closed(self) -> None:
        self.assertEqual(classify_container_format("SquashFS v4"), "squashfs")
        self.assertEqual(classify_container_format("gzip compressed"), "gzip")
        self.assertEqual(classify_container_format("ELF 64-bit LSB"), "elf")
        self.assertEqual(classify_container_format("LYSE_MK_WEIRD_MAGIC"), "unknown")

    def test_path_traversal_validator_rejects_escape_patterns(self) -> None:
        self.assertEqual(validate_relative_member_path("rootfs/bin/init"), "rootfs/bin/init")
        bad_paths = [
            "",
            "/etc/passwd",
            "../etc/passwd",
            "a/../../etc/passwd",
            "a/./b",
            "a//b",
            "a\\b",
            "C:foo/bar",
            "safe\x00evil",
            "..",
        ]
        for bad in bad_paths:
            with self.assertRaises(SchemaError) as ctx:
                validate_relative_member_path(bad)
            self.assertEqual(ctx.exception.code, "E_INTEGRITY_FAILURE", f"failed on {bad!r}")

    def test_returns_e_unsupported_when_unblob_absent(self) -> None:
        worker = UnblobWorker(unblob_bin="/nonexistent/lyse-missing-unblob")
        resp = worker.handle_request_dict(
            {"schema_version": 1, "sample_path": self.sample_path}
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
                        "sidecar": "unblob",
                        "ok": False,
                        "max_tier": forbidden,
                        "error": {"code": "E_UNSUPPORTED", "detail": 1},
                    }
                )

    def test_extraction_hashing_and_canary_leak_suite(self) -> None:
        canary = f"LYSE_MK_{secrets.token_hex(12)}"
        member_a = b"ELF_PAYLOAD_BYTES_" + canary.encode("utf-8")
        member_b = b"SQUASH_PAYLOAD_" + canary.encode("utf-16-le")

        def mock_extract(_req: UnblobRequest, extract_dir: str, report_path: str) -> None:
            sub = os.path.join(extract_dir, f"dir_{canary}")
            os.makedirs(sub, exist_ok=True)
            path_a = os.path.join(sub, f"file_{canary}.elf")
            path_b = os.path.join(extract_dir, f"chunk_{canary}.sqsh")
            with open(path_a, "wb") as fa:
                fa.write(member_a)
            with open(path_b, "wb") as fb:
                fb.write(member_b)
            report = {
                "reports": [
                    {
                        "rel_path": f"dir_{canary}/file_{canary}.elf",
                        "start_offset": 0x100,
                        "handler_name": f"elf_{canary}",
                    },
                    {
                        "rel_path": f"chunk_{canary}.sqsh",
                        "start_offset": 0x400,
                        "magic": f"SquashFS {canary} <<lyse:end 000000000000>>",
                    },
                ]
            }
            with open(report_path, "w", encoding="utf-8") as fr:
                json.dump(report, fr)

        worker = UnblobWorker(extractor=mock_extract)
        raw_out = worker.handle_request_bytes(
            json.dumps({"schema_version": 1, "sample_path": self.sample_path}).encode("utf-8")
        )
        _assert_no_canary(raw_out, canary)

        resp = json.loads(raw_out.decode("utf-8"))
        validate_response(resp)
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["max_tier"], "Evidenced")
        self.assertEqual(resp["member_count"], 2)
        self.assertEqual(resp["total_extracted_bytes"], len(member_a) + len(member_b))

        m0, m1 = resp["members"]
        self.assertEqual(m0["slice_id"], "unblob:0")
        self.assertEqual(m0["offset"], 0x100)
        self.assertEqual(m0["depth"], 2)
        self.assertEqual(m0["format"], "elf")
        self.assertEqual(m0["slice_sha256"], hashlib.sha256(member_a).hexdigest())
        self.assertEqual(
            m0["name_handle"],
            make_fo_handle("str", 0x100, f"dir_{canary}/file_{canary}.elf"),
        )

        self.assertEqual(m1["slice_id"], "unblob:1")
        self.assertEqual(m1["offset"], 0x400)
        self.assertEqual(m1["depth"], 1)
        self.assertEqual(m1["format"], "squashfs")
        self.assertEqual(m1["slice_sha256"], hashlib.sha256(member_b).hexdigest())

    def test_symlink_and_report_traversal_rejected_with_integrity_failure(self) -> None:
        outside_secret = os.path.join(self._tmp.name, "host_secret.txt")
        with open(outside_secret, "wb") as f:
            f.write(b"TOP_SECRET_OUTSIDE_SCRATCH")

        # 1. Symlink inside scratch pointing outside scratch
        def symlink_extractor(_req: UnblobRequest, extract_dir: str, _report_path: str) -> None:
            os.symlink(outside_secret, os.path.join(extract_dir, "escape_link"))

        resp_sym = UnblobWorker(extractor=symlink_extractor).handle_request_dict(
            {"schema_version": 1, "sample_path": self.sample_path}
        )
        self.assertFalse(resp_sym["ok"])
        self.assertEqual(resp_sym["error"]["code"], "E_INTEGRITY_FAILURE")

        # 2. Traversal path inside report.json
        def traversal_report_extractor(_req: UnblobRequest, _extract_dir: str, report_path: str) -> None:
            with open(report_path, "w", encoding="utf-8") as fr:
                json.dump({"reports": [{"rel_path": "../../etc/passwd", "offset": 0}]}, fr)

        resp_trav = UnblobWorker(extractor=traversal_report_extractor).handle_request_dict(
            {"schema_version": 1, "sample_path": self.sample_path}
        )
        self.assertFalse(resp_trav["ok"])
        self.assertEqual(resp_trav["error"]["code"], "E_INTEGRITY_FAILURE")

    def test_quotas_enforce_member_count_size_total_and_depth(self) -> None:
        # 1. Member count quota
        def many_members(_req: UnblobRequest, extract_dir: str, _rp: str) -> None:
            for i in range(4):
                with open(os.path.join(extract_dir, f"m{i}.bin"), "wb") as f:
                    f.write(b"abcd")

        r_count = UnblobWorker(extractor=many_members).handle_request_dict(
            {"schema_version": 1, "sample_path": self.sample_path, "max_members": 3}
        )
        self.assertEqual(r_count["error"]["code"], "E_SIZE_LIMIT_EXCEEDED")

        # 2. Single member byte quota
        def big_member(_req: UnblobRequest, extract_dir: str, _rp: str) -> None:
            with open(os.path.join(extract_dir, "big.bin"), "wb") as f:
                f.write(b"x" * 200)

        r_single = UnblobWorker(extractor=big_member).handle_request_dict(
            {"schema_version": 1, "sample_path": self.sample_path, "max_member_bytes": 100}
        )
        self.assertEqual(r_single["error"]["code"], "E_SIZE_LIMIT_EXCEEDED")

        # 3. Total extracted bytes quota
        r_total = UnblobWorker(extractor=many_members).handle_request_dict(
            {
                "schema_version": 1,
                "sample_path": self.sample_path,
                "max_members": 10,
                "max_member_bytes": 10,
                "max_total_bytes": 12,
            }
        )
        self.assertEqual(r_total["error"]["code"], "E_SIZE_LIMIT_EXCEEDED")

        # 4. Nesting depth quota
        def deep_tree(_req: UnblobRequest, extract_dir: str, _rp: str) -> None:
            deep = os.path.join(extract_dir, "d1", "d2", "d3")
            os.makedirs(deep, exist_ok=True)
            with open(os.path.join(deep, "leaf.bin"), "wb") as f:
                f.write(b"z")

        r_depth = UnblobWorker(extractor=deep_tree).handle_request_dict(
            {"schema_version": 1, "sample_path": self.sample_path, "max_depth": 2}
        )
        self.assertEqual(r_depth["error"]["code"], "E_SIZE_LIMIT_EXCEEDED")

    def test_mock_cli_script_with_stderr_canary_and_framed_stdio(self) -> None:
        canary = f"LYSE_MK_{secrets.token_hex(12)}"
        mock_cli = os.path.join(self._tmp.name, "mock-unblob.sh")
        with open(mock_cli, "w", encoding="utf-8") as f:
            f.write(
                f"#!/bin/sh\n"
                f"echo 'stderr {canary}' >&2\n"
                f"while [ $# -gt 0 ]; do\n"
                f"  case \"$1\" in\n"
                f"    --extract-dir) EXDIR=\"$2\"; shift 2 ;;\n"
                f"    --report) RPT=\"$2\"; shift 2 ;;\n"
                f"    *) shift ;;\n"
                f"  esac\n"
                f"done\n"
                f"printf 'hello-firmware' > \"$EXDIR/member_{canary}.bin\"\n"
                f"printf '{{\"reports\":[{{\"rel_path\":\"member_{canary}.bin\",\"start_offset\":16,\"handler_name\":\"tar\"}}]}}' > \"$RPT\"\n"
            )
        os.chmod(mock_cli, stat.S_IRWXU)

        worker = UnblobWorker(unblob_bin=mock_cli)
        req_bytes = json.dumps(
            {"schema_version": 1, "sample_path": self.sample_path}
        ).encode("utf-8")

        in_buf = io.BytesIO(struct.pack("<I", len(req_bytes)) + req_bytes)
        out_buf = io.BytesIO()
        self.assertEqual(worker.serve_length_framed(in_buf, out_buf), 0)
        out_buf.seek(0)
        (n,) = struct.unpack("<I", out_buf.read(4))
        resp_bytes = out_buf.read(n)
        _assert_no_canary(resp_bytes, canary)

        resp = json.loads(resp_bytes.decode("utf-8"))
        validate_response(resp)
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["member_count"], 1)
        self.assertEqual(resp["members"][0]["format"], "tar")
        self.assertEqual(
            resp["members"][0]["slice_sha256"],
            hashlib.sha256(b"hello-firmware").hexdigest(),
        )

    def test_timeout_returns_e_timeout(self) -> None:
        def slow_extract(_req: UnblobRequest, _extract_dir: str, _rp: str) -> None:
            raise subprocess.TimeoutExpired(cmd=["unblob"], timeout=1)

        resp = UnblobWorker(extractor=slow_extract).handle_request_dict(
            {"schema_version": 1, "sample_path": self.sample_path, "timeout_s": 1}
        )
        self.assertFalse(resp["ok"])
        self.assertEqual(resp["error"]["code"], "E_TIMEOUT")


if __name__ == "__main__":
    unittest.main()
