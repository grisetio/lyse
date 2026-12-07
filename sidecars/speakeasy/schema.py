"""Closed schema, Windows API-family classification, and redaction for speakeasy.

Conforms to ARCHITECTURE.md §2.4 (INV-LIC-6), §5.7 (INV-3-1), and §6 (INV-RED-1..7).
All emulated API names, arguments, registry paths, file paths, network endpoints,
and decoded buffers are redacted into canonical handles and closed enums.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from typing import Any

SCHEMA_VERSION = 1
SIDECAR_NAME = "speakeasy"
MAX_TIER = "Evidenced"

MAX_FRAME_BYTES = 1024 * 1024
MAX_PATH_BYTES = 4096
MAX_TIMEOUT_S = 300
MAX_API_COUNT = 10_000
MAX_ARGS_PER_CALL = 16
MAX_OPS_PER_KIND = 4096
MAX_BUFFERS = 256
MAX_U64 = (1 << 64) - 1

ALLOWED_MODES = frozenset({"pe", "shellcode"})
ALLOWED_ARCHES = frozenset({"x86", "x86_64", "unknown"})
ALLOWED_API_FAMILIES = frozenset(
    {
        "memory",
        "process",
        "file",
        "registry",
        "network",
        "loader",
        "crypto",
        "sync",
        "system",
        "service",
        "com",
        "other",
    }
)
ALLOWED_REG_OPS = frozenset({"open", "create", "query", "set", "delete", "other"})
ALLOWED_FILE_OPS = frozenset({"open", "create", "read", "write", "delete", "other"})
ALLOWED_NET_PROTOS = frozenset({"tcp", "udp", "http", "dns", "other"})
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

_REQUEST_KEYS = frozenset(
    {
        "schema_version",
        "mode",
        "arch",
        "sample_path",
        "timeout_s",
        "max_api_count",
        "max_buffers",
    }
)

_API_PREFIX_MAP: tuple[tuple[tuple[str, ...], str], ...] = (
    (
        (
            "virtualalloc",
            "virtualfree",
            "virtualprotect",
            "heapalloc",
            "heapcreate",
            "rtlallocateheap",
            "ntallocatevirtualmemory",
            "ntprotectvirtualmemory",
            "globalalloc",
            "localalloc",
            "mapviewoffile",
        ),
        "memory",
    ),
    (
        (
            "createprocess",
            "openprocess",
            "terminateprocess",
            "createremotethread",
            "createthread",
            "ntcreatethread",
            "writeprocessmemory",
            "readprocessmemory",
            "resumeThread".lower(),
            "shellexecute",
            "winexec",
        ),
        "process",
    ),
    (
        (
            "createfile",
            "readfile",
            "writefile",
            "deletefile",
            "copyfile",
            "movefile",
            "gettemppath",
            "gettempfilename",
            "findfirstfile",
            "ntcreatefile",
            "ntwritefile",
            "setfilepointer",
            "closehandle",
        ),
        "file",
    ),
    (
        (
            "regopenkey",
            "regcreatekey",
            "regsetvalue",
            "regqueryvalue",
            "regdelete",
            "regclosekey",
            "ntopenkey",
            "ntsetvaluekey",
        ),
        "registry",
    ),
    (
        (
            "wsastartup",
            "wsasocket",
            "socket",
            "connect",
            "send",
            "recv",
            "internetopen",
            "internetconnect",
            "httpopenrequest",
            "httpsendrequest",
            "urldownloadtofile",
            "winhttp",
            "getaddrinfo",
            "gethostbyname",
            "dnsquery",
        ),
        "network",
    ),
    (
        (
            "loadlibrary",
            "getprocaddress",
            "ldrloaddll",
            "ldrgetprocedureaddress",
            "getmodulehandle",
            "freelibrary",
        ),
        "loader",
    ),
    (
        (
            "cryptacquirecontext",
            "cryptencrypt",
            "cryptdecrypt",
            "cryptcreatehash",
            "crypthashdata",
            "cryptderivekey",
            "bcrypt",
        ),
        "crypto",
    ),
    (
        (
            "createmutex",
            "openmutex",
            "createevent",
            "waitforsingleobject",
            "sleep",
        ),
        "sync",
    ),
    (
        (
            "getsysteminfo",
            "getversion",
            "getcomputername",
            "getusername",
            "isdebuggerpresent",
            "gettickcount",
            "queryperformancecounter",
            "getenvironmentvariable",
        ),
        "system",
    ),
    (
        (
            "openscmanager",
            "createservice",
            "openservice",
            "startservice",
            "controlservice",
        ),
        "service",
    ),
    (
        (
            "coinitialize",
            "cocreateinstance",
            "oleinitialize",
        ),
        "com",
    ),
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
    if kind not in ("str", "sym"):
        raise ValueError("kind must be 'str' or 'sym'")
    va_clamped = int(va) & MAX_U64
    h12 = hashlib.sha256(_to_raw_bytes(raw)).hexdigest()[:12]
    return f"{kind}@0x{va_clamped:x}#{h12}"


def make_fo_handle(kind: str, file_off: int, raw: bytes | bytearray | str) -> str:
    if kind not in ("str", "sym"):
        raise ValueError("kind must be 'str' or 'sym'")
    off_clamped = int(file_off) & MAX_U64
    h12 = hashlib.sha256(_to_raw_bytes(raw)).hexdigest()[:12]
    return f"{kind}@fo:0x{off_clamped:x}#{h12}"


def is_valid_handle(value: Any) -> bool:
    return isinstance(value, str) and bool(_HANDLE_RE.match(value))


def classify_api_family(api_name: Any) -> str:
    """Classify a Windows API name into a closed API-family enum (never echoes input)."""
    if not isinstance(api_name, str) or not api_name:
        return "other"
    # Strip module prefix like "kernel32.CreateFileA" or "kernel32!CreateFileW".
    short = api_name.rsplit(".", 1)[-1].rsplit("!", 1)[-1].strip().lower()
    for prefixes, family in _API_PREFIX_MAP:
        for prefix in prefixes:
            if short.startswith(prefix):
                return family
    return "other"


def _parse_int_or_hex(value: Any) -> int | None:
    if _is_strict_int(value):
        return int(value) & MAX_U64
    if isinstance(value, str):
        s = value.strip()
        if s.startswith(("0x", "0X")):
            try:
                return int(s, 16) & MAX_U64
            except ValueError:
                return None
    return None


def _normalize_arch(raw: Any) -> str:
    if not isinstance(raw, str):
        return "unknown"
    low = raw.strip().lower()
    if low in ("x86", "i386", "32", "x86_32"):
        return "x86"
    if low in ("x86_64", "amd64", "x64", "64"):
        return "x86_64"
    return "unknown"


def _classify_reg_op(raw: Any) -> str:
    if not isinstance(raw, str):
        return "other"
    low = raw.lower()
    for op in ("create", "open", "query", "set", "delete"):
        if op in low:
            return op
    return "other"


def _classify_file_op(raw: Any) -> str:
    if not isinstance(raw, str):
        return "other"
    low = raw.lower()
    for op in ("create", "open", "read", "write", "delete"):
        if op in low:
            return op
    return "other"


def _classify_proto(raw: Any) -> str:
    if not isinstance(raw, str):
        return "other"
    low = raw.lower()
    for p in ("http", "dns", "tcp", "udp"):
        if p in low:
            return p
    return "other"


@dataclass(frozen=True)
class SpeakeasyRequest:
    mode: str
    sample_path: str
    arch: str = "unknown"
    timeout_s: int = 30
    max_api_count: int = 2000
    max_buffers: int = 64

    @classmethod
    def from_dict(cls, obj: Any) -> SpeakeasyRequest:
        if not isinstance(obj, dict):
            raise SchemaError("E_INVALID_REQUEST", 1)
        if set(obj.keys()) - _REQUEST_KEYS:
            raise SchemaError("E_INVALID_REQUEST", 2)

        ver = obj.get("schema_version")
        if not _is_strict_int(ver) or ver != SCHEMA_VERSION:
            raise SchemaError("E_INVALID_REQUEST", 3)

        mode = obj.get("mode")
        if not isinstance(mode, str) or mode not in ALLOWED_MODES:
            raise SchemaError("E_INVALID_REQUEST", 4)

        arch = obj.get("arch", "unknown")
        if not isinstance(arch, str) or arch not in ALLOWED_ARCHES:
            raise SchemaError("E_INVALID_REQUEST", 5)
        if mode == "shellcode" and arch == "unknown":
            raise SchemaError("E_INVALID_REQUEST", 6)

        sample_path = obj.get("sample_path")
        if (
            not isinstance(sample_path, str)
            or not sample_path
            or "\x00" in sample_path
            or len(sample_path.encode("utf-8", errors="replace")) > MAX_PATH_BYTES
        ):
            raise SchemaError("E_INVALID_REQUEST", 7)

        timeout_s = obj.get("timeout_s", 30)
        if not _is_strict_int(timeout_s) or not (1 <= timeout_s <= MAX_TIMEOUT_S):
            raise SchemaError("E_INVALID_REQUEST", 8)

        max_api_count = obj.get("max_api_count", 2000)
        if not _is_strict_int(max_api_count) or not (1 <= max_api_count <= MAX_API_COUNT):
            raise SchemaError("E_INVALID_REQUEST", 9)

        max_buffers = obj.get("max_buffers", 64)
        if not _is_strict_int(max_buffers) or not (1 <= max_buffers <= MAX_BUFFERS):
            raise SchemaError("E_INVALID_REQUEST", 10)

        if not os.path.isfile(sample_path):
            raise SchemaError("E_NOT_FOUND", 1)

        return cls(
            mode=mode,
            sample_path=sample_path,
            arch=arch,
            timeout_s=timeout_s,
            max_api_count=max_api_count,
            max_buffers=max_buffers,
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


def _redact_api_arg(index: int, pc: int, arg: Any) -> dict[str, Any]:
    """Redact one API call argument: pure integers remain ints, everything else is hashed."""
    if _is_strict_int(arg):
        return {"index": index, "kind": "int", "value": int(arg) & MAX_U64}
    # Even a string like "0x1000" could be a target string; only numeric int stays int,
    # while strings/bytes/dicts/lists are always hashed to canonical handles.
    raw = _to_raw_bytes(arg)
    return {
        "index": index,
        "kind": "handle",
        "handle": make_va_handle("str", pc, raw),
        "byte_len": len(raw),
    }


def redact_speakeasy_report(
    req: SpeakeasyRequest,
    sample_sha256: str,
    report: Any,
    elapsed_ms: int,
) -> dict[str, Any]:
    """Project an untrusted Speakeasy JSON report strictly onto the closed schema."""
    if not isinstance(report, dict):
        raise SchemaError("E_WORKER_FAILED", 20)

    arch = _normalize_arch(report.get("arch", req.arch))
    if arch == "unknown" and req.arch != "unknown":
        arch = req.arch

    api_calls: list[dict[str, Any]] = []
    api_family_counts: dict[str, int] = {}
    registry_ops: list[dict[str, Any]] = []
    file_ops: list[dict[str, Any]] = []
    network_ops: list[dict[str, Any]] = []
    decoded_buffers: list[dict[str, Any]] = []

    entry_points = report.get("entry_points", [])
    if not isinstance(entry_points, list):
        entry_points = []

    for ep in entry_points:
        if not isinstance(ep, dict):
            continue
        raw_apis = ep.get("apis", [])
        if isinstance(raw_apis, list):
            for call in raw_apis:
                if len(api_calls) >= req.max_api_count:
                    break
                if not isinstance(call, dict):
                    continue
                pc = _parse_int_or_hex(call.get("pc")) or 0
                raw_api_name = call.get("api_name", "")
                family = classify_api_family(raw_api_name)
                api_family_counts[family] = api_family_counts.get(family, 0) + 1
                api_handle = make_va_handle("sym", pc, _to_raw_bytes(raw_api_name))

                raw_args = call.get("args", [])
                redacted_args: list[dict[str, Any]] = []
                if isinstance(raw_args, list):
                    for idx, a in enumerate(raw_args[:MAX_ARGS_PER_CALL]):
                        redacted_args.append(_redact_api_arg(idx, pc, a))

                ret_val = _parse_int_or_hex(call.get("ret_val"))
                api_calls.append(
                    {
                        "pc": pc,
                        "api_family": family,
                        "api_handle": api_handle,
                        "args": redacted_args,
                        "ret_value": ret_val,
                    }
                )

        # Redact registry operations
        raw_reg = ep.get("registry_access", [])
        if isinstance(raw_reg, list):
            for r in raw_reg:
                if len(registry_ops) >= MAX_OPS_PER_KIND:
                    break
                if not isinstance(r, dict):
                    continue
                pc = _parse_int_or_hex(r.get("pc")) or 0
                path_raw = _to_raw_bytes(r.get("path", ""))
                val_raw = r.get("value")
                val_handle: str | None = None
                val_len = 0
                if val_raw is not None:
                    vb = _to_raw_bytes(val_raw)
                    val_handle = make_va_handle("str", pc, vb)
                    val_len = len(vb)
                registry_ops.append(
                    {
                        "op": _classify_reg_op(r.get("event", "")),
                        "pc": pc,
                        "path_handle": make_va_handle("str", pc, path_raw),
                        "value_handle": val_handle,
                        "byte_len": len(path_raw) + val_len,
                    }
                )

        # Redact file operations
        raw_files = ep.get("file_access", [])
        if isinstance(raw_files, list):
            for f_item in raw_files:
                if len(file_ops) >= MAX_OPS_PER_KIND:
                    break
                if not isinstance(f_item, dict):
                    continue
                pc = _parse_int_or_hex(f_item.get("pc")) or 0
                path_raw = _to_raw_bytes(f_item.get("path", ""))
                size_val = f_item.get("size", len(path_raw))
                byte_len = int(size_val) if _is_strict_int(size_val) and size_val >= 0 else len(path_raw)
                file_ops.append(
                    {
                        "op": _classify_file_op(f_item.get("event", "")),
                        "pc": pc,
                        "path_handle": make_va_handle("str", pc, path_raw),
                        "byte_len": byte_len,
                    }
                )

        # Redact network indicators
        raw_net = ep.get("network_events", {})
        if isinstance(raw_net, dict):
            for proto_key, events in raw_net.items():
                if not isinstance(events, list):
                    continue
                proto = _classify_proto(proto_key)
                for ev in events:
                    if len(network_ops) >= MAX_OPS_PER_KIND:
                        break
                    if not isinstance(ev, dict):
                        continue
                    pc = _parse_int_or_hex(ev.get("pc")) or 0
                    ep_raw = _to_raw_bytes(
                        ev.get("server") or ev.get("query") or ev.get("url") or ev.get("endpoint") or ""
                    )
                    port_raw = ev.get("port", 0)
                    port = int(port_raw) & 0xFFFF if _is_strict_int(port_raw) else 0
                    network_ops.append(
                        {
                            "proto": proto,
                            "pc": pc,
                            "endpoint_handle": make_va_handle("str", pc, ep_raw),
                            "port": port,
                            "byte_len": len(ep_raw),
                        }
                    )

        # Redact decoded / dynamically written buffers (hash + VA handle only)
        raw_bufs = ep.get("decoded_buffers", [])
        if isinstance(raw_bufs, list):
            for buf in raw_bufs:
                if len(decoded_buffers) >= req.max_buffers:
                    break
                if not isinstance(buf, dict):
                    continue
                va = _parse_int_or_hex(buf.get("va")) or 0
                raw_data = buf.get("data", b"")
                if isinstance(raw_data, str):
                    try:
                        data_bytes = bytes.fromhex(raw_data)
                    except ValueError:
                        data_bytes = raw_data.encode("utf-8", errors="surrogateescape")
                else:
                    data_bytes = _to_raw_bytes(raw_data)
                digest = hashlib.sha256(data_bytes).hexdigest()
                decoded_buffers.append(
                    {
                        "va": va,
                        "size": len(data_bytes),
                        "sha256": digest,
                        "handle": make_va_handle("str", va, data_bytes),
                    }
                )

    resp = {
        "schema_version": SCHEMA_VERSION,
        "sidecar": SIDECAR_NAME,
        "ok": True,
        "max_tier": MAX_TIER,
        "mode": req.mode,
        "arch": arch,
        "sample_sha256": sample_sha256,
        "elapsed_ms": max(0, int(elapsed_ms)),
        "api_family_counts": api_family_counts,
        "api_calls": api_calls,
        "registry_ops": registry_ops,
        "file_ops": file_ops,
        "network_ops": network_ops,
        "decoded_buffers": decoded_buffers,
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
        "mode",
        "arch",
        "sample_sha256",
        "elapsed_ms",
        "api_family_counts",
        "api_calls",
        "registry_ops",
        "file_ops",
        "network_ops",
        "decoded_buffers",
    }
    if set(resp.keys()) != expected_keys:
        raise ValueError("unexpected keys in success response")
    if resp["mode"] not in ALLOWED_MODES:
        raise ValueError("invalid mode")
    if resp["arch"] not in ALLOWED_ARCHES:
        raise ValueError("invalid arch")
    if not isinstance(resp["sample_sha256"], str) or not _SHA256_RE.match(resp["sample_sha256"]):
        raise ValueError("invalid sample_sha256")
    if not _is_strict_int(resp["elapsed_ms"]) or resp["elapsed_ms"] < 0:
        raise ValueError("invalid elapsed_ms")

    if not isinstance(resp["api_family_counts"], dict):
        raise ValueError("api_family_counts must be dict")
    for k, v in resp["api_family_counts"].items():
        if k not in ALLOWED_API_FAMILIES or not _is_strict_int(v) or v < 0:
            raise ValueError("invalid api_family_counts entry")

    for c in resp["api_calls"]:
        if set(c.keys()) != {"pc", "api_family", "api_handle", "args", "ret_value"}:
            raise ValueError("invalid api_call keys")
        if not _is_strict_int(c["pc"]):
            raise ValueError("invalid pc")
        if c["api_family"] not in ALLOWED_API_FAMILIES:
            raise ValueError("invalid api_family")
        if not is_valid_handle(c["api_handle"]):
            raise ValueError("invalid api_handle")
        if c["ret_value"] is not None and not _is_strict_int(c["ret_value"]):
            raise ValueError("invalid ret_value")
        for a in c["args"]:
            kind = a.get("kind")
            if kind == "int":
                if set(a.keys()) != {"index", "kind", "value"} or not _is_strict_int(a["value"]):
                    raise ValueError("invalid int arg")
            elif kind == "handle":
                if (
                    set(a.keys()) != {"index", "kind", "handle", "byte_len"}
                    or not is_valid_handle(a["handle"])
                    or not _is_strict_int(a["byte_len"])
                ):
                    raise ValueError("invalid handle arg")
            else:
                raise ValueError("invalid arg kind")

    for r in resp["registry_ops"]:
        if set(r.keys()) != {"op", "pc", "path_handle", "value_handle", "byte_len"}:
            raise ValueError("invalid registry_op keys")
        if r["op"] not in ALLOWED_REG_OPS or not is_valid_handle(r["path_handle"]):
            raise ValueError("invalid registry_op")
        if r["value_handle"] is not None and not is_valid_handle(r["value_handle"]):
            raise ValueError("invalid registry value_handle")

    for f_op in resp["file_ops"]:
        if set(f_op.keys()) != {"op", "pc", "path_handle", "byte_len"}:
            raise ValueError("invalid file_op keys")
        if f_op["op"] not in ALLOWED_FILE_OPS or not is_valid_handle(f_op["path_handle"]):
            raise ValueError("invalid file_op")

    for n_op in resp["network_ops"]:
        if set(n_op.keys()) != {"proto", "pc", "endpoint_handle", "port", "byte_len"}:
            raise ValueError("invalid network_op keys")
        if n_op["proto"] not in ALLOWED_NET_PROTOS or not is_valid_handle(n_op["endpoint_handle"]):
            raise ValueError("invalid network_op")

    for buf in resp["decoded_buffers"]:
        if set(buf.keys()) != {"va", "size", "sha256", "handle"}:
            raise ValueError("invalid decoded_buffer keys")
        if not _SHA256_RE.match(buf["sha256"]) or not is_valid_handle(buf["handle"]):
            raise ValueError("invalid decoded_buffer")
