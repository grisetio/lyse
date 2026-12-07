"""Closed schema, format classification, path-traversal checks, and redaction for unblob.

Conforms to ARCHITECTURE.md §2.4 (INV-LIC-6), §5.7 (INV-3-1), and §6 (INV-RED-1..7).
Zero raw member filenames, magic strings, or extractor stderr ever escape.
"""

from __future__ import annotations

import hashlib
import os
import posixpath
import re
from dataclasses import dataclass
from typing import Any

SCHEMA_VERSION = 1
SIDECAR_NAME = "unblob"
MAX_TIER = "Evidenced"

MAX_FRAME_BYTES = 1024 * 1024
MAX_PATH_BYTES = 4096
MAX_TIMEOUT_S = 300
MAX_MEMBERS_CAP = 4096
MAX_MEMBER_BYTES_CAP = 256 * 1024 * 1024
MAX_TOTAL_BYTES_CAP = 1024 * 1024 * 1024
MAX_DEPTH_CAP = 16
MAX_U64 = (1 << 64) - 1

ALLOWED_FORMATS = frozenset(
    {
        "squashfs",
        "cpio",
        "tar",
        "gzip",
        "bzip2",
        "xz",
        "lzma",
        "lz4",
        "zstd",
        "zip",
        "sevenzip",
        "ubi",
        "ubifs",
        "jffs2",
        "yaffs",
        "cramfs",
        "romfs",
        "extfs",
        "fat",
        "iso9660",
        "elf",
        "pe",
        "macho",
        "uefi",
        "android_boot",
        "android_sparse",
        "uimage",
        "fit",
        "trx",
        "dmg",
        "xar",
        "ar",
        "cab",
        "rar",
        "unknown",
    }
)

ALLOWED_ERROR_CODES = frozenset(
    {
        "E_INTERNAL",
        "E_INVALID_REQUEST",
        "E_NOT_FOUND",
        "E_UNSUPPORTED",
        "E_SIZE_LIMIT_EXCEEDED",
        "E_TIMEOUT",
        "E_WORKER_FAILED",
        "E_INTEGRITY_FAILURE",
    }
)

_HANDLE_RE = re.compile(
    r"^(str|sym)@(?:"
    r"0x(?:0|[1-9a-f][0-9a-f]{0,15})|"
    r"fo:0x(?:0|[1-9a-f][0-9a-f]{0,15})|"
    r"cp:(?:0|[1-9][0-9]{0,9})|"
    r"us:0x(?:0|[1-9a-f][0-9a-f]{0,7})|"
    r"ro:0x(?:0|[1-9a-f][0-9a-f]{0,15})"
    r")#[0-9a-f]{12}$"
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SLICE_ID_RE = re.compile(r"^unblob:(?:0|[1-9][0-9]{0,9})$")

_REQUEST_KEYS = frozenset(
    {
        "schema_version",
        "sample_path",
        "timeout_s",
        "max_members",
        "max_member_bytes",
        "max_total_bytes",
        "max_depth",
    }
)

_FORMAT_KEYWORDS: tuple[tuple[tuple[str, ...], str], ...] = (
    (("squashfs",), "squashfs"),
    (("cpio",), "cpio"),
    (("tar",), "tar"),
    (("gzip", "gz"), "gzip"),
    (("bzip2", "bz2"), "bzip2"),
    (("xz",), "xz"),
    (("lzma",), "lzma"),
    (("lz4",), "lz4"),
    (("zstd", "zstandard"), "zstd"),
    (("7z", "7zip", "sevenzip"), "sevenzip"),
    (("zip",), "zip"),
    (("ubifs",), "ubifs"),
    (("ubi",), "ubi"),
    (("jffs2",), "jffs2"),
    (("yaffs",), "yaffs"),
    (("cramfs",), "cramfs"),
    (("romfs",), "romfs"),
    (("ext2", "ext3", "ext4", "extfs"), "extfs"),
    (("fat", "vfat", "msdos"), "fat"),
    (("iso9660", "iso"), "iso9660"),
    (("elf",), "elf"),
    (("pe32", "portable executable", "mz"), "pe"),
    (("mach-o", "macho"), "macho"),
    (("uefi", "efi"), "uefi"),
    (("android_boot", "android boot"), "android_boot"),
    (("android_sparse", "sparse"), "android_sparse"),
    (("uimage", "u-boot"), "uimage"),
    (("fdt", "fit"), "fit"),
    (("trx",), "trx"),
    (("dmg",), "dmg"),
    (("xar",), "xar"),
    (("cab",), "cab"),
    (("rar",), "rar"),
)


class SchemaError(Exception):
    """Typed closed error carrying only an error code and numeric detail (INV-RED-5)."""

    def __init__(self, code: str, detail: int) -> None:
        super().__init__(f"{code}({detail})")
        if code not in ALLOWED_ERROR_CODES:
            raise ValueError(f"invalid error code: {code}")
        self.code = code
        self.detail = int(detail)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _to_raw_bytes(raw: bytes | bytearray | str) -> bytes:
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw)
    if isinstance(raw, str):
        return raw.encode("utf-8", errors="surrogateescape")
    return repr(raw).encode("utf-8", errors="replace")


def hash_file_sha256_bounded(path: str, max_bytes: int) -> tuple[str, int]:
    """Stream-hash a regular file while strictly enforcing a byte cap."""
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise SchemaError("E_SIZE_LIMIT_EXCEEDED", total)
            h.update(chunk)
    return h.hexdigest(), total


def make_fo_handle(kind: str, file_off: int, raw: bytes | bytearray | str) -> str:
    if kind not in ("str", "sym"):
        raise ValueError("kind must be 'str' or 'sym'")
    off_clamped = int(file_off) & MAX_U64
    h12 = hashlib.sha256(_to_raw_bytes(raw)).hexdigest()[:12]
    return f"{kind}@fo:0x{off_clamped:x}#{h12}"


def is_valid_handle(value: Any) -> bool:
    return isinstance(value, str) and bool(_HANDLE_RE.match(value))


def classify_container_format(raw_label: Any) -> str:
    """Classify an unblob handler name or magic label into ALLOWED_FORMATS."""
    if not isinstance(raw_label, str) or not raw_label.strip():
        return "unknown"
    low = raw_label.strip().lower()
    if low == "ar":
        return "ar"
    for keywords, fmt in _FORMAT_KEYWORDS:
        for kw in keywords:
            if kw in low:
                return fmt
    return "unknown"


def validate_relative_member_path(rel_path: str) -> str:
    """Strictly validate a container-relative path and reject any traversal attempt.

    Rejects NUL bytes, absolute paths, Windows drive prefixes, backslashes, and
    any `..` component before or after normalization.
    """
    if not isinstance(rel_path, str) or not rel_path:
        raise SchemaError("E_INTEGRITY_FAILURE", 1)
    if "\x00" in rel_path or "\\" in rel_path:
        raise SchemaError("E_INTEGRITY_FAILURE", 2)
    if rel_path.startswith("/") or re.match(r"^[A-Za-z]:", rel_path):
        raise SchemaError("E_INTEGRITY_FAILURE", 3)

    parts = rel_path.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise SchemaError("E_INTEGRITY_FAILURE", 4)

    norm = posixpath.normpath(rel_path)
    if norm in ("", ".", "..") or norm.startswith("/") or norm.startswith("../"):
        raise SchemaError("E_INTEGRITY_FAILURE", 5)
    return norm


@dataclass(frozen=True)
class UnblobRequest:
    sample_path: str
    timeout_s: int = 60
    max_members: int = 256
    max_member_bytes: int = 32 * 1024 * 1024
    max_total_bytes: int = 128 * 1024 * 1024
    max_depth: int = 4

    @classmethod
    def from_dict(cls, obj: Any) -> UnblobRequest:
        if not isinstance(obj, dict):
            raise SchemaError("E_INVALID_REQUEST", 1)
        if set(obj.keys()) - _REQUEST_KEYS:
            raise SchemaError("E_INVALID_REQUEST", 2)

        ver = obj.get("schema_version")
        if not _is_strict_int(ver) or ver != SCHEMA_VERSION:
            raise SchemaError("E_INVALID_REQUEST", 3)

        sample_path = obj.get("sample_path")
        if (
            not isinstance(sample_path, str)
            or not sample_path
            or "\x00" in sample_path
            or len(sample_path.encode("utf-8", errors="replace")) > MAX_PATH_BYTES
        ):
            raise SchemaError("E_INVALID_REQUEST", 4)

        timeout_s = obj.get("timeout_s", 60)
        if not _is_strict_int(timeout_s) or not (1 <= timeout_s <= MAX_TIMEOUT_S):
            raise SchemaError("E_INVALID_REQUEST", 5)

        max_members = obj.get("max_members", 256)
        if not _is_strict_int(max_members) or not (1 <= max_members <= MAX_MEMBERS_CAP):
            raise SchemaError("E_INVALID_REQUEST", 6)

        max_member_bytes = obj.get("max_member_bytes", 32 * 1024 * 1024)
        if not _is_strict_int(max_member_bytes) or not (1 <= max_member_bytes <= MAX_MEMBER_BYTES_CAP):
            raise SchemaError("E_INVALID_REQUEST", 7)

        max_total_bytes = obj.get("max_total_bytes", 128 * 1024 * 1024)
        if not _is_strict_int(max_total_bytes) or not (1 <= max_total_bytes <= MAX_TOTAL_BYTES_CAP):
            raise SchemaError("E_INVALID_REQUEST", 8)

        max_depth = obj.get("max_depth", 4)
        if not _is_strict_int(max_depth) or not (1 <= max_depth <= MAX_DEPTH_CAP):
            raise SchemaError("E_INVALID_REQUEST", 9)

        if not os.path.isfile(sample_path):
            raise SchemaError("E_NOT_FOUND", 1)

        return cls(
            sample_path=sample_path,
            timeout_s=timeout_s,
            max_members=max_members,
            max_member_bytes=max_member_bytes,
            max_total_bytes=max_total_bytes,
            max_depth=max_depth,
        )


def make_error_response(code: str, detail: int) -> dict[str, Any]:
    if code not in ALLOWED_ERROR_CODES:
        code = "E_INTERNAL"
    resp = {
        "schema_version": SCHEMA_VERSION,
        "sidecar": SIDECAR_NAME,
        "ok": False,
        "max_tier": MAX_TIER,
        "error": {"code": code, "detail": int(detail)},
    }
    validate_response(resp)
    return resp


def validate_response(resp: Any) -> None:
    """Strictly verify closed schema invariants (INV-RED-1, INV-DB-5, INV-3-1)."""
    if not isinstance(resp, dict):
        raise ValueError("response must be a dict")
    if resp.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("invalid schema_version")
    if resp.get("sidecar") != SIDECAR_NAME:
        raise ValueError("invalid sidecar name")
    if resp.get("max_tier") != MAX_TIER:
        raise ValueError("max_tier must be strictly 'Evidenced'")

    ok = resp.get("ok")
    if not isinstance(ok, bool):
        raise ValueError("ok must be bool")

    if not ok:
        if set(resp.keys()) != {"schema_version", "sidecar", "ok", "max_tier", "error"}:
            raise ValueError("unexpected keys in error response")
        err = resp["error"]
        if not isinstance(err, dict) or set(err.keys()) != {"code", "detail"}:
            raise ValueError("invalid error object")
        if err["code"] not in ALLOWED_ERROR_CODES or not _is_strict_int(err["detail"]):
            raise ValueError("invalid error code or detail")
        return

    expected_keys = {
        "schema_version",
        "sidecar",
        "ok",
        "max_tier",
        "sample_sha256",
        "elapsed_ms",
        "total_extracted_bytes",
        "member_count",
        "members",
    }
    if set(resp.keys()) != expected_keys:
        raise ValueError("unexpected keys in success response")
    if not isinstance(resp["sample_sha256"], str) or not _SHA256_RE.match(resp["sample_sha256"]):
        raise ValueError("invalid sample_sha256")
    if not _is_strict_int(resp["elapsed_ms"]) or resp["elapsed_ms"] < 0:
        raise ValueError("invalid elapsed_ms")
    if not _is_strict_int(resp["total_extracted_bytes"]) or resp["total_extracted_bytes"] < 0:
        raise ValueError("invalid total_extracted_bytes")
    if not _is_strict_int(resp["member_count"]) or resp["member_count"] != len(resp["members"]):
        raise ValueError("invalid member_count")

    m_keys = {
        "member_index",
        "slice_id",
        "slice_sha256",
        "size_bytes",
        "offset",
        "depth",
        "format",
        "name_handle",
        "magic_handle",
    }
    for m in resp["members"]:
        if not isinstance(m, dict) or set(m.keys()) != m_keys:
            raise ValueError("invalid member keys")
        if not all(_is_strict_int(m[k]) and m[k] >= 0 for k in ("member_index", "size_bytes", "offset", "depth")):
            raise ValueError("invalid member ints")
        if not isinstance(m["slice_id"], str) or not _SLICE_ID_RE.match(m["slice_id"]):
            raise ValueError("invalid slice_id")
        if not isinstance(m["slice_sha256"], str) or not _SHA256_RE.match(m["slice_sha256"]):
            raise ValueError("invalid slice_sha256")
        if m["format"] not in ALLOWED_FORMATS:
            raise ValueError("invalid format enum")
        if not is_valid_handle(m["name_handle"]) or not is_valid_handle(m["magic_handle"]):
            raise ValueError("non-canonical handle in member")
