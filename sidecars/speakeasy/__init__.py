"""Optional out-of-process speakeasy Windows PE/shellcode sidecar for lyse (INV-LIC-6)."""

from .schema import (
    ALLOWED_API_FAMILIES,
    ALLOWED_ARCHES,
    ALLOWED_MODES,
    MAX_FRAME_BYTES,
    MAX_TIER,
    SpeakeasyRequest,
    classify_api_family,
    is_valid_handle,
    make_error_response,
    make_fo_handle,
    make_va_handle,
    redact_speakeasy_report,
    validate_response,
)
from .worker import SpeakeasyWorker

__all__ = [
    "ALLOWED_API_FAMILIES",
    "ALLOWED_ARCHES",
    "ALLOWED_MODES",
    "MAX_FRAME_BYTES",
    "MAX_TIER",
    "SpeakeasyRequest",
    "SpeakeasyWorker",
    "classify_api_family",
    "is_valid_handle",
    "make_error_response",
    "make_fo_handle",
    "make_va_handle",
    "redact_speakeasy_report",
    "validate_response",
]
