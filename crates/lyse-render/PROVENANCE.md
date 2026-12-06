# Provenance: `lyse-render` (clean-room component #2)

`lyse-render` is the trusted host renderer named in `docs/ARCHITECTURE.md` §8.3.
It was written for this project from the public specifications and public API
documentation listed below. No code was copied, translated, or adapted from GPL,
LGPL, or source-available implementations. In particular, no source of Ghidra,
IDA, Binary Ninja, `kuna`, RetDec, radare2/rizin, or objdump/binutils was read
while writing this crate.

License: `FSL-1.1-ALv2`, from the repository root `LICENSE` (INV-LIC-1). Dependencies: `lyse-proto` only.

## References used

### Project specifications

- `docs/ARCHITECTURE.md`, version 1.0:
  §2.1 (crate licensing), §3.5 (read-miss and staleness protocol, `fn/` header,
  `MANIFEST` `idx/` lines, INV-GEN-1), §4.2 (INV-DB-1 publication by
  temp file, sync, and `rename()`; INV-DB-5), §4.4 (claim grammars, tiers,
  precedence, INV-CLM-1, INV-CLM-2, INV-CLM-3), §6.2 to §6.6 (Token IR,
  handles, allowlist, INV-RED-2 to INV-RED-7), §8.3 (clean-room components).
- `crates/lyse-proto` public API: `token` (Token IR and the `SAFE_TOKENS`,
  `MNEMONICS`, `REGISTERS` tables), `claim` (grammar validators and
  `select_winning_claim`), `manifest` (`FnFileHeader`, `IdxEntry`), `handle`,
  and `id`.

### Language and platform documentation

- Rust standard library documentation: `std::fs::rename`,
  `std::fs::File::sync_all`, `std::fs::OpenOptions::create_new`,
  `std::os::unix::fs::OpenOptionsExt::mode`,
  `std::os::unix::fs::PermissionsExt`.
- POSIX.1-2017 (The Open Group Base Specifications, Issue 7): `rename()`
  atomicity, `open()` with `O_CREAT | O_EXCL`, `fsync()`.

### ABI and syntax references (used for type layout and display syntax)

- ISO/IEC 9899:2011 (C11) committee draft N1570, §6.7.2.1: structure and union
  member ordering and padding.
- System V Application Binary Interface, AMD64 Architecture Processor
  Supplement: sizes and alignments of scalar types (LP64).
- Arm Procedure Call Standard for the Arm 64-bit Architecture (AAPCS64):
  sizes and alignments of fundamental data types (LP64).
- Microsoft x64 ABI documentation, "Types and storage": `long` is 4 bytes (LLP64).
- Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 2:
  Intel operand order and memory operand notation (`[base + disp]`).
- Arm Architecture Reference Manual for A-profile architecture: A64 assembly
  syntax (`#imm`, pre-index `[sp, #-16]!`, `b.<cond>`).

## Design notes recorded for review

- The display name defaults (`sub_<va>`, `dat_<va>`, `type_<id>`,
  `field_0x<off>`, `v<slot>`, `L<ord>`) are common conventions in reverse
  engineering practice. They were chosen from the task specification, not
  taken from any implementation.
- The `type` layout in `overlay.rs` implements only the natural-alignment rules
  of the C standard and the ABI documents above. It stops at the first member
  whose size it cannot know (nested aggregates, typedef names, bitfields,
  `long double`), and later members keep host default names.
