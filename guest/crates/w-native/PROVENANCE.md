# Clean-Room Provenance: `w-native` (Component #3)

Per `docs/ARCHITECTURE.md` §8.3, Clean-room component #3 lives in `guest/crates/w-native` and covers:

1. Mach-O `LC_DYLD_CHAINED_FIXUPS` header, segment page tables, import tables, and chained rebase/bind pointer walking.
2. Mach-O ARM64e Pointer Authentication (PAC) pointer formats (`DYLD_CHAINED_PTR_ARM64E`, `DYLD_CHAINED_PTR_ARM64E_USERLAND`, `DYLD_CHAINED_PTR_ARM64E_USERLAND24`) alongside 64-bit formats (`DYLD_CHAINED_PTR_64`, `DYLD_CHAINED_PTR_64_OFFSET`).
3. Mach-O `LC_FUNCTION_STARTS` ULEB128 function-start decoding.
4. Mach-O `LC_CODE_SIGNATURE` `CS_SuperBlob`, `CS_BlobIndex`, `CS_CodeDirectory`, and entitlement-slot presence parsing (replacing `apple-codesign`, which is MPL-2.0 and banned by `deny.toml`).

## Public References Used

No code was copied from GPL, LGPL, MPL, or source-available implementations. All structure layouts, magic constants, and bitfield positions in `src/macho_cleanroom.rs` were written directly from the following public Apple interface headers and public ABI documentation:

- Apple XNU / dyld public C header `mach-o/fixup-chains.h` (Apple Open Source `dyld`, Apache-2.0 / APSL header definitions of `dyld_chained_fixups_header`, `dyld_chained_starts_in_image`, `dyld_chained_starts_in_segment`, `dyld_chained_import*`, `dyld_chained_ptr_64_*`, `dyld_chained_ptr_arm64e_*`, and `DYLD_CHAINED_PTR_*` constants).
- Apple XNU public C header `mach-o/loader.h` (`mach_header_64`, `load_command`, `segment_command_64`, `linkedit_data_command`, `LC_SEGMENT_64`, `LC_CODE_SIGNATURE`, `LC_FUNCTION_STARTS`, `LC_DYLD_CHAINED_FIXUPS`, `CPU_TYPE_X86_64`, `CPU_TYPE_ARM64`, `CPU_SUBTYPE_ARM64E`).
- Apple XNU public C header `mach-o/fat.h` (`fat_header`, `fat_arch`, `fat_arch_64`, `FAT_MAGIC`, `FAT_CIGAM`, `FAT_MAGIC_64`, `FAT_CIGAM_64`).
- Apple XNU public C header `osfmk/kern/cs_blobs.h` and Apple Security framework header `Security/CSCommon.h` (`CS_SuperBlob`, `CS_BlobIndex`, `CS_CodeDirectory`, `CSMAGIC_EMBEDDED_SIGNATURE`, `CSMAGIC_CODEDIRECTORY`, `CSMAGIC_EMBEDDED_ENTITLEMENTS`, `CSMAGIC_EMBEDDED_DER_ENTITLEMENTS`, `CSMAGIC_REQUIREMENTS`, `CSMAGIC_BLOBWRAPPER`, `CSSLOT_*`, `CS_ADHOC`, `CS_HARD`, `CS_KILL`, `CS_RUNTIME`, `CS_LINKER_SIGNED`, and `CS_HASHTYPE_*` constants).
- Apple Developer Documentation: "Code Signing Services" and "Mach-O Programming Topics" (public documentation of `LC_FUNCTION_STARTS` ULEB128 delta encoding from `__TEXT` base and code directory flags).

## Redaction & Safety Guarantees

- `src/macho_cleanroom.rs` forbids `unsafe` code (`#![forbid(unsafe_code)]`), performs checked arithmetic and explicit slice bounds checks on every offset, and enforces iteration limits on chained pointer walks to prevent hostile loops.
- Raw symbol names from `LC_DYLD_CHAINED_FIXUPS`, raw code-directory identifiers, and raw entitlement payloads are never emitted across the worker wire boundary. They are converted to canonical `sym@...#...` / `str@...#...` handles, `SAFE_TOKENS` allowlist indices, or closed boolean/enum metadata (`INV-RED-1` through `INV-RED-7`).
