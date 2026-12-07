"""Closed schema, canonical handle construction, and redaction for the angr sidecar.

Conforms to ARCHITECTURE.md §2.4 (INV-LIC-6), §5.7 (INV-3-1), and §6 (INV-RED-1..7).
Zero raw target text may appear anywhere in validated responses.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from typing import Any

SCHEMA_VERSION = 1
SIDECAR_NAME = "angr"
MAX_TIER = "Evidenced"

MAX_FRAME_BYTES = 1024 * 1024
MAX_PATH_BYTES = 4096
MAX_TARGET_VAS = 64
MAX_AVOID_VAS = 256
MAX_TIMEOUT_S = 300
MAX_STATES = 4096
MAX_STEPS = 100_000
MAX_STDIN_BYTES = 4096
MAX_BLOCK_VAS = 4096
MAX_CFG_NODES = 4096
MAX_FOUND_PATHS = 64
MAX_HANDLES = 4096
MAX_U64 = (1 << 64) - 1

ALLOWED_OPS = frozenset({"symbolic_find", "cfg_summary", "path_constraints"})
ALLOWED_ARCHES = frozenset(
    {
        "x86_64",
        "x86",
        "aarch64",
        "arm",
        "mips",
        "mips64",
        "ppc",
        "ppc64",
        "riscv64",
        "unknown",
    }
)
ALLOWED_STATUSES = frozenset({"found", "unsat", "timeout", "state_limit", "completed"})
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
_HEX_RE = re.compile(r"^[0-9a-f]*$")

_REQUEST_KEYS = frozenset(
    {
        "schema_version",
        "op",
        "sample_path",
        "entry_va",
        "target_vas",
        "avoid_vas",
        "timeout_s",
        "max_states",
        "max_steps",
        "max_stdin_bytes",
    }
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


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def make_va_handle(kind: str, va: int, raw: bytes | bytearray | str) -> str:
    """Build canonical `<kind>@0x<va>#<hash12>` matching `lyse-proto` Handle grammar."""
    if kind not in ("str", "sym"):
        raise ValueError("kind must be 'str' or 'sym'")
    va_clamped = int(va) & MAX_U64
    h12 = hashlib.sha256(_to_raw_bytes(raw)).hexdigest()[:12]
    return f"{kind}@0x{va_clamped:x}#{h12}"


def make_fo_handle(kind: str, file_off: int, raw: bytes | bytearray | str) -> str:
    """Build canonical `<kind>@fo:0x<off>#<hash12>` matching `lyse-proto` Handle grammar."""
    if kind not in ("str", "sym"):
        raise ValueError("kind must be 'str' or 'sym'")
    off_clamped = int(file_off) & MAX_U64
    h12 = hashlib.sha256(_to_raw_bytes(raw)).hexdigest()[:12]
    return f"{kind}@fo:0x{off_clamped:x}#{h12}"


def is_valid_handle(value: Any) -> bool:
    return isinstance(value, str) and bool(_HANDLE_RE.match(value))


def normalize_arch(raw_arch: Any) -> str:
    """Map an arbitrary architecture label into the closed ALLOWED_ARCHES enum."""
    if not isinstance(raw_arch, str):
        return "unknown"
    key = raw_arch.strip().lower()
    mapping = {
        "amd64": "x86_64",
        "x86_64": "x86_64",
        "x64": "x86_64",
        "x86": "x86",
        "i386": "x86",
        "i686": "x86",
        "aarch64": "aarch64",
        "arm64": "aarch64",
        "armel": "arm",
        "armhf": "arm",
        "arm": "arm",
        "mips32": "mips",
        "mipsel": "mips",
        "mips": "mips",
        "mips64": "mips64",
        "ppc32": "ppc",
        "ppc": "ppc",
        "ppc64": "ppc64",
        "riscv64": "riscv64",
    }
    return mapping.get(key, "unknown")


@dataclass(frozen=True)
class AngrRequest:
    op: str
    sample_path: str
    entry_va: int | None = None
    target_vas: tuple[int, ...] = ()
    avoid_vas: tuple[int, ...] = ()
    timeout_s: int = 30
    max_states: int = 256
    max_steps: int = 10_000
    max_stdin_bytes: int = 64

    @classmethod
    def from_dict(cls, obj: Any) -> AngrRequest:
        if not isinstance(obj, dict):
            raise SchemaError("E_INVALID_REQUEST", 1)
        unknown = set(obj.keys()) - _REQUEST_KEYS
        if unknown:
            raise SchemaError("E_INVALID_REQUEST", 2)

        ver = obj.get("schema_version")
        if not _is_strict_int(ver) or ver != SCHEMA_VERSION:
            raise SchemaError("E_INVALID_REQUEST", 3)

        op = obj.get("op")
        if not isinstance(op, str) or op not in ALLOWED_OPS:
            raise SchemaError("E_INVALID_REQUEST", 4)

        sample_path = obj.get("sample_path")
        if (
            not isinstance(sample_path, str)
            or not sample_path
            or "\x00" in sample_path
            or len(sample_path.encode("utf-8", errors="replace")) > MAX_PATH_BYTES
        ):
            raise SchemaError("E_INVALID_REQUEST", 5)

        entry_va = obj.get("entry_va")
        if entry_va is not None:
            if not _is_strict_int(entry_va) or not (0 <= entry_va <= MAX_U64):
                raise SchemaError("E_INVALID_REQUEST", 6)

        target_vas = _parse_va_list(obj.get("target_vas", []), MAX_TARGET_VAS, 7)
        avoid_vas = _parse_va_list(obj.get("avoid_vas", []), MAX_AVOID_VAS, 8)

        timeout_s = obj.get("timeout_s", 30)
        if not _is_strict_int(timeout_s) or not (1 <= timeout_s <= MAX_TIMEOUT_S):
            raise SchemaError("E_INVALID_REQUEST", 9)

        max_states = obj.get("max_states", 256)
        if not _is_strict_int(max_states) or not (1 <= max_states <= MAX_STATES):
            raise SchemaError("E_INVALID_REQUEST", 10)

        max_steps = obj.get("max_steps", 10_000)
        if not _is_strict_int(max_steps) or not (1 <= max_steps <= MAX_STEPS):
            raise SchemaError("E_INVALID_REQUEST", 11)

        max_stdin_bytes = obj.get("max_stdin_bytes", 64)
        if not _is_strict_int(max_stdin_bytes) or not (0 <= max_stdin_bytes <= MAX_STDIN_BYTES):
            raise SchemaError("E_INVALID_REQUEST", 12)

        if op in ("symbolic_find", "path_constraints") and not target_vas:
            raise SchemaError("E_INVALID_REQUEST", 13)

        if not os.path.isfile(sample_path):
            raise SchemaError("E_NOT_FOUND", 1)

        return cls(
            op=op,
            sample_path=sample_path,
            entry_va=entry_va,
            target_vas=target_vas,
            avoid_vas=avoid_vas,
            timeout_s=timeout_s,
            max_states=max_states,
            max_steps=max_steps,
            max_stdin_bytes=max_stdin_bytes,
        )


def _parse_va_list(val: Any, cap: int, err_detail: int) -> tuple[int, ...]:
    if not isinstance(val, list):
        raise SchemaError("E_INVALID_REQUEST", err_detail)
    if len(val) > cap:
        raise SchemaError("E_SIZE_LIMIT_EXCEEDED", err_detail)
    out: list[int] = []
    for item in val:
        if not _is_strict_int(item) or not (0 <= item <= MAX_U64):
            raise SchemaError("E_INVALID_REQUEST", err_detail)
        out.append(item)
    return tuple(out)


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


def redact_raw_result(
    req: AngrRequest,
    sample_sha256: str,
    raw: Any,
    elapsed_ms: int,
) -> dict[str, Any]:
    """Project untrusted child-process output strictly onto the closed schema."""
    if not isinstance(raw, dict):
        raise SchemaError("E_WORKER_FAILED", 20)

    arch = normalize_arch(raw.get("arch"))
    raw_status = raw.get("status")
    status = raw_status if isinstance(raw_status, str) and raw_status in ALLOWED_STATUSES else "completed"

    states_explored = raw.get("states_explored", 0)
    if not _is_strict_int(states_explored) or states_explored < 0:
        states_explored = 0

    found_paths: list[dict[str, Any]] = []
    raw_paths = raw.get("found_paths", [])
    if isinstance(raw_paths, list):
        for entry in raw_paths[:MAX_FOUND_PATHS]:
            if not isinstance(entry, dict):
                continue
            target_va = entry.get("target_va", 0)
            target_va = int(target_va) & MAX_U64 if _is_strict_int(target_va) else 0
            step_count = entry.get("step_count", 0)
            step_count = max(0, int(step_count)) if _is_strict_int(step_count) else 0

            raw_blocks = entry.get("block_vas", [])
            block_vas: list[int] = []
            if isinstance(raw_blocks, list):
                for bva in raw_blocks[:MAX_BLOCK_VAS]:
                    if _is_strict_int(bva) and 0 <= bva <= MAX_U64:
                        block_vas.append(bva)

            raw_constraints = entry.get("constraints", [])
            if isinstance(raw_constraints, list):
                c_hasher = hashlib.sha256()
                c_hasher.update(b"lyse-angr-constraints-v1\x00")
                c_count = 0
                for c_item in raw_constraints:
                    c_bytes = _to_raw_bytes(c_item)
                    c_hasher.update(len(c_bytes).to_bytes(4, "little"))
                    c_hasher.update(c_bytes)
                    c_count += 1
                constraint_count = c_count
                constraint_hash = c_hasher.hexdigest()
            else:
                constraint_count = 0
                constraint_hash = sha256_hex(b"lyse-angr-constraints-v1\x00")

            # Concrete stdin bytes encoded strictly as lowercase hex and capped.
            stdin_raw = entry.get("concrete_stdin_hex", "")
            stdin_bytes = b""
            if isinstance(stdin_raw, str):
                try:
                    stdin_bytes = bytes.fromhex(stdin_raw)[: req.max_stdin_bytes]
                except ValueError:
                    stdin_bytes = b""
            elif isinstance(stdin_raw, (bytes, bytearray)):
                stdin_bytes = bytes(stdin_raw)[: req.max_stdin_bytes]
            concrete_stdin_hex = stdin_bytes.hex()

            # Redact all referenced target strings / symbols into canonical handles.
            ref_handles: set[str] = set()
            raw_refs = entry.get("references", [])
            if isinstance(raw_refs, list):
                for ref in raw_refs[:MAX_HANDLES]:
                    if not isinstance(ref, dict):
                        continue
                    rkind = "sym" if ref.get("kind") == "sym" else "str"
                    rtext = ref.get("raw", b"")
                    if _is_strict_int(ref.get("va")):
                        ref_handles.add(make_va_handle(rkind, ref["va"], rtext))
                    elif _is_strict_int(ref.get("file_off")):
                        ref_handles.add(make_fo_handle(rkind, ref["file_off"], rtext))

            found_paths.append(
                {
                    "target_va": target_va,
                    "step_count": step_count,
                    "block_vas": block_vas,
                    "constraint_count": constraint_count,
                    "constraint_hash": constraint_hash,
                    "concrete_stdin_hex": concrete_stdin_hex,
                    "referenced_handles": sorted(ref_handles),
                }
            )

    cfg_nodes: list[dict[str, Any]] = []
    raw_cfg = raw.get("cfg_nodes", [])
    if isinstance(raw_cfg, list):
        for node in raw_cfg[:MAX_CFG_NODES]:
            if not isinstance(node, dict):
                continue
            va = node.get("va", 0)
            va = int(va) & MAX_U64 if _is_strict_int(va) else 0
            size = node.get("size", 0)
            size = max(0, int(size)) if _is_strict_int(size) else 0
            bcount = node.get("block_count", 0)
            bcount = max(0, int(bcount)) if _is_strict_int(bcount) else 0
            callees: list[int] = []
            if isinstance(node.get("callees"), list):
                for cva in node["callees"][:MAX_BLOCK_VAS]:
                    if _is_strict_int(cva) and 0 <= cva <= MAX_U64:
                        callees.append(cva)
            sym_handle: str | None = None
            raw_name = node.get("name")
            if isinstance(raw_name, (str, bytes, bytearray)) and len(raw_name) > 0:
                sym_handle = make_va_handle("sym", va, raw_name)
            cfg_nodes.append(
                {
                    "va": va,
                    "size": size,
                    "block_count": bcount,
                    "callees": callees,
                    "sym_handle": sym_handle,
                }
            )

    string_handles: set[str] = set()
    raw_strings = raw.get("strings", [])
    if isinstance(raw_strings, list):
        for s_item in raw_strings[:MAX_HANDLES]:
            if not isinstance(s_item, dict):
                continue
            s_raw = s_item.get("raw", b"")
            if _is_strict_int(s_item.get("va")):
                string_handles.add(make_va_handle("str", s_item["va"], s_raw))
            elif _is_strict_int(s_item.get("file_off")):
                string_handles.add(make_fo_handle("str", s_item["file_off"], s_raw))

    resp = {
        "schema_version": SCHEMA_VERSION,
        "sidecar": SIDECAR_NAME,
        "ok": True,
        "max_tier": MAX_TIER,
        "op": req.op,
        "sample_sha256": sample_sha256,
        "arch": arch,
        "status": status,
        "elapsed_ms": max(0, int(elapsed_ms)),
        "states_explored": states_explored,
        "found_paths": found_paths,
        "cfg_nodes": cfg_nodes,
        "strings": sorted(string_handles),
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
    # Epistemic ceiling: never Verified or Human (INV-3-1).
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
        "op",
        "sample_sha256",
        "arch",
        "status",
        "elapsed_ms",
        "states_explored",
        "found_paths",
        "cfg_nodes",
        "strings",
    }
    if set(resp.keys()) != expected_keys:
        raise ValueError("unexpected keys in success response")
    if resp["op"] not in ALLOWED_OPS:
        raise ValueError("invalid op")
    if not isinstance(resp["sample_sha256"], str) or not _SHA256_RE.match(resp["sample_sha256"]):
        raise ValueError("invalid sample_sha256")
    if resp["arch"] not in ALLOWED_ARCHES:
        raise ValueError("invalid arch")
    if resp["status"] not in ALLOWED_STATUSES:
        raise ValueError("invalid status")
    if not _is_strict_int(resp["elapsed_ms"]) or resp["elapsed_ms"] < 0:
        raise ValueError("invalid elapsed_ms")
    if not _is_strict_int(resp["states_explored"]) or resp["states_explored"] < 0:
        raise ValueError("invalid states_explored")

    for fp in resp["found_paths"]:
        fp_keys = {
            "target_va",
            "step_count",
            "block_vas",
            "constraint_count",
            "constraint_hash",
            "concrete_stdin_hex",
            "referenced_handles",
        }
        if not isinstance(fp, dict) or set(fp.keys()) != fp_keys:
            raise ValueError("invalid found_path shape")
        if not _is_strict_int(fp["target_va"]) or not _is_strict_int(fp["step_count"]):
            raise ValueError("invalid found_path ints")
        if not all(_is_strict_int(v) for v in fp["block_vas"]):
            raise ValueError("invalid block_vas")
        if not _is_strict_int(fp["constraint_count"]):
            raise ValueError("invalid constraint_count")
        if not isinstance(fp["constraint_hash"], str) or not _SHA256_RE.match(fp["constraint_hash"]):
            raise ValueError("invalid constraint_hash")
        if (
            not isinstance(fp["concrete_stdin_hex"], str)
            or len(fp["concrete_stdin_hex"]) % 2 != 0
            or not _HEX_RE.match(fp["concrete_stdin_hex"])
        ):
            raise ValueError("invalid concrete_stdin_hex")
        if not all(is_valid_handle(h) for h in fp["referenced_handles"]):
            raise ValueError("non-canonical handle in referenced_handles")

    for node in resp["cfg_nodes"]:
        n_keys = {"va", "size", "block_count", "callees", "sym_handle"}
        if not isinstance(node, dict) or set(node.keys()) != n_keys:
            raise ValueError("invalid cfg_node shape")
        if not all(_is_strict_int(node[k]) for k in ("va", "size", "block_count")):
            raise ValueError("invalid cfg_node ints")
        if not all(_is_strict_int(c) for c in node["callees"]):
            raise ValueError("invalid callees")
        if node["sym_handle"] is not None and not is_valid_handle(node["sym_handle"]):
            raise ValueError("non-canonical sym_handle in cfg_node")

    if not all(is_valid_handle(h) for h in resp["strings"]):
        raise ValueError("non-canonical handle in strings")
