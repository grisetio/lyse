# Clean-Room Provenance: `w-py` (Component #4, PyInstaller part)

Per `docs/ARCHITECTURE.md` §8.3, clean-room component #4 includes the
PyInstaller extractor. It lives in `src/pyinstaller.rs`:

- the CArchive cookie (`MEI\014\013\012\013\016`), table of contents,
  entry types, and zlib-compressed members;
- the `PYZ\0` archive: Python magic, TOC offset, and the marshalled TOC of
  `(name, (is_package, offset, length))` entries.

`src/pyc.rs` (the `.pyc` header and `marshal` walker for CPython 3.8 to
3.13) is also written in this crate from public CPython documentation.

## Public references used

No code was copied from GPL, LGPL, MPL, or source-available
implementations. PyInstaller is GPL-2.0 with a bootloader exception and was
not used as a source of code. Layouts and constants were written from
public documentation:

- PyInstaller documentation, "Advanced Topics: The Bootstrap Process in
  Detail" and "Inspecting Archives" (CArchive and ZlibArchive/PYZ
  descriptions, cookie fields, TOC entry fields, and type codes).
- Python documentation for the `marshal` module, `importlib.util.MAGIC_NUMBER`,
  and `zlib`.
- PEP 552, "Deterministic pycs" (the 16-byte header and its flags field).
- CPython's published list of bytecode magic numbers per release
  (PSF-licensed), used only as a table of version constants.
- CPython documentation for code objects (`co_*` attributes) and the `dis`
  module, used for field order and opcode-size facts per minor version.
- RFC 1950 (zlib) for stream validation. Inflation uses the
  `miniz_oxide` crate (MIT OR Zlib OR Apache-2.0), already present in
  `guest/Cargo.lock`.

## External tools

`pycdc` `0.8.4` (ejfkdev Rust port, MIT) is not linked. `src/pycdc.rs` runs
it as a pinned subprocess with an empty environment, a timeout, and output
caps. A missing binary or a wrong version returns `E_UNSUPPORTED(1)` or
`E_UNSUPPORTED(2)`. Decompiled source never leaves the worker; only sizes,
a SHA-256 digest, and closed syntax counts are reported.

## Redaction and safety

- `#![forbid(unsafe_code)]`. All offsets use checked arithmetic and explicit
  slice bounds. The marshal walker caps depth, object count, and sizes.
- Member inflation is capped per member and by a shared byte quota. A
  member that exceeds it is reported as `quota_exceeded`, not truncated
  silently. Every member gets a SHA-256 over its stored bytes, and over its
  inflated bytes when it inflates within the cap.
- Archive member names are never used as host paths.
- Names, strings, file names, and options become `str@`/`sym@` handles or
  closed enum names (INV-RED-1 to INV-RED-7). `tests/leak.rs` checks this
  with a unique marker in UTF-8, UTF-16LE, and UTF-16BE.
