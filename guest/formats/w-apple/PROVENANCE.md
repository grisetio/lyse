# Clean-Room Provenance: `w-apple`

`w-apple` replaces `apple-codesign` (MPL-2.0, banned by `deny.toml`) and the
`plist` crate with code written in this crate, following the same rules as
the clean-room components of `docs/ARCHITECTURE.md` §8.3:

| Module | Format |
|---|---|
| `src/macho.rs` | Thin and fat Mach-O headers, `LC_SEGMENT`/`LC_SEGMENT_64`, sections, `LC_CODE_SIGNATURE`, `LC_ENCRYPTION_INFO`/`LC_ENCRYPTION_INFO_64` (`cryptoff`, `cryptsize`, `cryptid`), and a chained-fixup pointer heuristic for metadata pointers. |
| `src/objc.rs` | Objective-C 2 runtime metadata: `__objc_classlist`, `class_t`, `class_ro_t`, absolute and relative method lists, `__objc_selrefs`, `__objc_classrefs`, `__objc_methname`, `__objc_imageinfo`. |
| `src/swift.rs` | Swift 5 reflection sections: `__swift5_types`, `__swift5_proto`, `__swift5_fieldmd`, `__swift5_reflstr`; context, type, and conformance descriptors with relative pointers. |
| `src/entitlements.rs` | `CS_SuperBlob`, `CS_BlobIndex`, `CS_CodeDirectory`, XML entitlements (slot 5), DER entitlements (slot 7). |
| `src/plist_parse.rs` | XML property lists and `bplist00` binary property lists. |
| `src/ipa.rs` | `.ipa` archives: a clean-room ZIP reader (EOCD, ZIP64 EOCD locator and record, central directory, local file headers, Store and Deflate entries), a table-driven CRC-32 checked on every inflated entry, the `Payload/<App>.app/` bundle layout, and FairPlay detection through `LC_ENCRYPTION_INFO`/`LC_ENCRYPTION_INFO_64`. Deflate streams are decoded by `flate2`; the ZIP structures are parsed here. |

## Public references used

No code was copied from GPL, LGPL, MPL, or source-available
implementations.

- Apple public headers `mach-o/loader.h` and `mach-o/fat.h`, including
  `encryption_info_command` and `encryption_info_command_64`.
- Apple public header `mach-o/fixup-chains.h` for chained pointer formats.
- Apple XNU public header `osfmk/kern/cs_blobs.h` (`CSMAGIC_*`, `CSSLOT_*`,
  `CS_*` flags, `CS_HASHTYPE_*`, CodeDirectory field order and version
  thresholds).
- Apple open-source `objc4` runtime headers (`objc-runtime-new.h`) for
  `class_t`, `class_ro_t`, `method_list_t`, and relative method lists.
- The Swift project's public ABI documentation (`docs/ABI/TypeMetadata.rst`,
  `docs/ABI/Mangling.rst`) and public `include/swift/ABI/Metadata.h` for
  context descriptor flags, kinds, and relative pointers.
- Apple's public Property List DTD (`PropertyList-1.0.dtd`) and the public
  description of the `bplist00` format in Apple's open-source
  `CFBinaryPList.c` (APSL), used only for the object marker table and
  trailer layout.
- Apple Developer Documentation, "Entitlements" and "Diagnosing issues with
  entitlements" (DER entitlements as an `[APPLICATION 16]` sequence with a
  `[CONTEXT 16]` dictionary), and ITU-T X.690 (DER encoding rules).
- PKWARE `APPNOTE.TXT` (the ZIP file format specification) for the end of
  central directory record, the ZIP64 records, central directory and local
  file headers, general-purpose flags, and compression methods.
- The CRC-32 used by ZIP (reflected polynomial `0xEDB88320`), as specified
  in `APPNOTE.TXT` and ISO 3309.

## Dependencies

Deflate decoding uses `flate2` (MIT OR Apache-2.0) with its pure-Rust
`rust_backend`, `miniz_oxide` (MIT OR Zlib OR Apache-2.0). No C zlib is
linked. `flate2` receives only the bounded compressed bytes of one entry;
the reader caps the inflated size of each entry and of the whole archive
and checks the CRC-32 itself.

## External tools

`ipsw` `v3.1.758` (MIT) is not linked. `src/ipsw.rs` runs
`ipsw class-dump` as a pinned subprocess with an empty environment, a
timeout, and output caps. A missing binary or a wrong version returns
`E_UNSUPPORTED(1)` or `E_UNSUPPORTED(2)`. Its output never leaves the
worker; only sizes, a SHA-256 digest, and closed declaration counts are
reported.

## Redaction and safety

- `#![forbid(unsafe_code)]`. All offsets use checked arithmetic and explicit
  slice bounds. Fat slice, load command, section, class, method, type,
  blob, plist node, and depth counts are capped, and binary plist and DER
  object graphs cannot loop past the depth cap.
- Class, method, selector, type, field, protocol, module, identifier, team
  ID, entitlement key, and string value bytes become `str@`/`sym@` handles.
  Known entitlement and `Info.plist` keys map to closed snake_case names.
  Segment and section names appear only as closed names from a fixed table
  (INV-RED-1 to INV-RED-7). `tests/leak.rs` checks this with a unique marker
  in UTF-8, UTF-16LE, and UTF-16BE.
