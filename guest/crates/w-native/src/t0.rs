#![forbid(unsafe_code)]

//! T0 Fast Indexing (`docs/ARCHITECTURE.md` §8.2, budget `< 2 s` per binary).
//!
//! Parses ELF (`x86_64`, `aarch64`, `i386`, `arm`, `riscv32`, `riscv64`, `mips*`), Mach-O
//! (`x86_64`, `arm64`, `arm64e`), and PE (`x86_64`, `i386`) slices using `object`, `gimli`
//! (`.eh_frame`), `macho-unwind-info` (`__unwind_info`), Clean-room #3
//! (`LC_DYLD_CHAINED_FIXUPS`, `LC_FUNCTION_STARTS`, `LC_CODE_SIGNATURE`), PE `.pdata`, ARM EHABI
//! `.ARM.exidx`, ASCII/UTF-16LE string scanning, packer/entropy heuristics, and `auditable-info`
//! provenance counts.
//!
//! RISC-V and MIPS slices index segments, symbols, strings, and imports, but have no native
//! disassembler: their [`T0Output::isa`] is `None` and T1 emits no functions for them (T3
//! decompilation still works on the indexed slice).
//!
//! AArch32 function symbols, entry points, and `.ARM.exidx` entries carry the Thumb state in the
//! low address bit. Seeds keep that bit (it selects the decoder in `lyse-disasm`); every VA that
//! names a function (`sym_by_va`, `SymRecord::va`) has it cleared.
//!
//! Redaction guarantee (`INV-RED-1..7`, `INV-DB-5`): zero raw strings, symbol names,
//! section names, or crate names escape this module.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use gimli::{BaseAddresses, CieOrFde, EhFrame, LittleEndian, UnwindSection};
use lyse_disasm::{CodeRegion, Isa, Seed, SeedKind};
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::wire::{
    ErrorCode, ImpRecord, MAX_IMPS, MAX_SEGS, MAX_STRS, MAX_SYMS_PER_SLICE, SegKind, SegRecord,
    StrRecord, SymRecord, TypedError,
};
use macho_unwind_info::UnwindInfo;
use object::elf::{PF_R, PF_W, PF_X, PT_LOAD, SHF_EXECINSTR, SHF_WRITE};
use object::pe::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE};
use object::read::elf::{ElfFile, FileHeader, ProgramHeader};
use object::{
    Endianness, ExportTarget, File, NameOrOrdinal, Object, ObjectSection, ObjectSegment,
    ObjectSymbol, RelocationTarget, SectionFlags, SectionKind, SegmentFlags, SymbolKind,
};

use crate::demangle::{
    CompositeDemangler, canonical_sym_handle, is_known_noreturn, match_safe_token,
};
use crate::macho_cleanroom::{
    CodeSignatureInfo, MachoCleanroomFacts, check_macho_not_fairplay_encrypted,
    parse_macho_cleanroom,
};
use crate::slice::classify_thin_slice;

/// Typed packer / obfuscation heuristic flags (zero raw section names).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackerFlag {
    /// Executable section with Shannon entropy >= 7.2 bits/byte (and >= 512 bytes).
    PackedHighEntropy = 1,
    /// Section name matches known UPX packer signature (`UPX0`, `UPX1`, `.UPX`, etc.).
    UpxSection = 2,
    /// Large data/resource section with Shannon entropy >= 7.6 bits/byte.
    HighDataEntropy = 3,
    /// Writable and executable (`W+X`) segment or section present.
    WritableExecutableSegment = 4,
}

/// Redacted symbol/import metadata kept internally between T0 and T1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedactedSymMeta {
    pub handle: Handle,
    pub safe_token: Option<u16>,
    pub is_import: bool,
    pub is_noreturn: bool,
    /// Slice-relative offset of the exact name bytes hashed into `handle`.
    pub name_file_off: u64,
    /// Length of those bytes; `0` when the name has no contiguous bytes in the slice.
    pub name_len: u32,
}

impl RedactedSymMeta {
    /// `true` when `handle` can be re-verified against `slice[name_file_off..][..name_len]`.
    pub fn is_backed(&self) -> bool {
        self.name_len != 0
    }
}

/// Slice-relative `(file_off, byte_len)` of `name` when it borrows directly from `slice_bytes`.
///
/// `object` parses names zero-copy, so ELF `.strtab`/`.dynstr`, Mach-O `LC_SYMTAB` string
/// table, and PE export/import name bytes are subslices of the slice buffer. Their pointer
/// offset is therefore their exact file offset, with no per-format string-table arithmetic.
/// Returns `None` for empty or synthesized names (for example a Mach-O export-trie name).
fn name_location(slice_bytes: &[u8], name: &[u8]) -> Option<(u64, u32)> {
    if name.is_empty() {
        return None;
    }
    let start = name
        .as_ptr()
        .addr()
        .checked_sub(slice_bytes.as_ptr().addr())?;
    let end = start.checked_add(name.len())?;
    let len = u32::try_from(name.len()).ok()?;
    (slice_bytes.get(start..end)? == name).then_some((start as u64, len))
}

/// Keep `(file_off, byte_len)` only if the slice bytes there hash to `handle` (so
/// `lyse view` re-verification of the handle always succeeds); otherwise `(0, 0)`.
fn verified_location(
    slice_bytes: &[u8],
    handle: Handle,
    file_off: u64,
    byte_len: u32,
) -> (u64, u32) {
    if byte_len == 0 {
        return (0, 0);
    }
    let bytes = usize::try_from(file_off)
        .ok()
        .and_then(|start| slice_bytes.get(start..start.checked_add(byte_len as usize)?));
    match bytes {
        Some(raw) if Handle::from_raw_bytes(handle.kind, handle.loc, raw).hash6 == handle.hash6 => {
            (file_off, byte_len)
        }
        _ => (0, 0),
    }
}

/// Build symbol metadata for `raw_name`, hashing exactly the bytes at its slice location.
fn sym_meta(
    slice_bytes: &[u8],
    loc: HandleLoc,
    raw_name: &[u8],
    is_import: bool,
    demangler: &CompositeDemangler,
) -> RedactedSymMeta {
    let name_str = std::str::from_utf8(raw_name).unwrap_or("");
    let (name_file_off, name_len) = name_location(slice_bytes, raw_name).unwrap_or((0, 0));
    RedactedSymMeta {
        handle: canonical_sym_handle(loc, raw_name),
        safe_token: match_safe_token(name_str, demangler),
        is_import,
        is_noreturn: is_known_noreturn(name_str, demangler),
        name_file_off,
        name_len,
    }
}

/// Insert `meta` at `va` unless a symbol is already there; a backed (re-verifiable) name
/// replaces an unbacked one so `FnRecord.sym` points at a resolvable handle when possible.
fn insert_sym_meta(sym_by_va: &mut HashMap<u64, RedactedSymMeta>, va: u64, meta: RedactedSymMeta) {
    sym_by_va
        .entry(va)
        .and_modify(|cur| {
            if !cur.is_backed() && meta.is_backed() {
                *cur = meta;
            }
        })
        .or_insert(meta);
}

/// `true` for a symbol-table entry that names a defined location: not undefined, not a
/// section or file symbol, and not an ELF mapping symbol (`$x`, `$d`, `$a`, `$t`,
/// optionally `.<suffix>`), which marks code/data runs rather than naming anything.
///
/// The same rule decides both `sym_by_va` naming and `SymRecord` emission, so every
/// backed name used for a VA has a `sym` row.
fn is_naming_symbol(sym: &object::Symbol<'_, '_>, raw_name: &[u8]) -> bool {
    let is_mapping = matches!(raw_name, [b'$', b'x' | b'd' | b'a' | b't'])
        || matches!(raw_name, [b'$', b'x' | b'd' | b'a' | b't', b'.', ..]);
    !raw_name.is_empty()
        && !sym.is_undefined()
        && !matches!(sym.kind(), SymbolKind::Section | SymbolKind::File)
        && !is_mapping
}

/// Defined-symbol table records, deduplicated by handle and capped at `MAX_SYMS_PER_SLICE`.
#[derive(Default)]
struct SymTable {
    seen: std::collections::HashSet<Handle>,
    out: Vec<SymRecord>,
}

impl SymTable {
    fn push(&mut self, va: u64, meta: &RedactedSymMeta) {
        if !meta.is_backed()
            || self.out.len() >= MAX_SYMS_PER_SLICE
            || !self.seen.insert(meta.handle)
        {
            return;
        }
        self.out.push(SymRecord {
            handle: meta.handle,
            va: Some(va),
            file_off: meta.name_file_off,
            byte_len: meta.name_len,
            safe_token: meta.safe_token,
        });
    }
}

/// Contiguous executable code region slice indices within the sample slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeRegionSpan {
    pub va: u64,
    pub file_start: usize,
    pub file_end: usize,
    pub is_stub_section: bool,
}

/// Typed T0 metadata (never carries raw target text).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct T0Metadata {
    pub packer_flags: BTreeSet<PackerFlag>,
    /// Maximum Shannon entropy (scaled by 100, e.g. 742 = 7.42 bits/byte) across code sections.
    pub max_code_entropy_x100: u16,
    /// Number of Rust packages recorded in `cargo auditable` metadata, if present.
    pub rust_auditable_pkg_count: Option<u32>,
    /// Parsed Mach-O code signature SuperBlob metadata, if present.
    pub macho_code_signature: Option<CodeSignatureInfo>,
    /// Count of ARM64e PAC chained fixups, if present.
    pub pac_fixup_count: u32,
}

/// Complete output of T0 indexing, ready to feed into T1 (`lyse-disasm`) and wire serialization.
#[derive(Debug, Clone)]
pub struct T0Output {
    pub format: TargetFormatIsa,
    /// Instruction set for `lyse-disasm`, or `None` for a format without a native disassembler
    /// (RISC-V, MIPS). AArch32 is always [`Isa::Arm32`]: Thumb seeds carry the low address bit, and
    /// the A32 PLT must decode in ARM state even in an all-Thumb binary.
    pub isa: Option<Isa>,
    pub segs: Vec<SegRecord>,
    pub strs: Vec<StrRecord>,
    pub imps: Vec<ImpRecord>,
    /// Defined symbols with re-verifiable name bytes (`sym` table).
    pub syms: Vec<SymRecord>,
    pub code_regions: Vec<CodeRegionSpan>,
    /// Readable, non-writable, non-executable file-backed data ranges (`.rodata`, `.rdata`,
    /// `__TEXT,__const`, ...) whose bytes hold their run-time values, for jump-table recovery.
    pub data_regions: Vec<CodeRegionSpan>,
    pub seeds: Vec<Seed>,
    pub relocs: Vec<(u64, u8)>,
    pub noreturn: Vec<u64>,
    /// Redacted symbol/import lookup keyed by VA (used by T1 token emitter).
    pub sym_by_va: HashMap<u64, RedactedSymMeta>,
    /// Redacted string handle lookup keyed by VA (used by T1 token emitter).
    pub str_by_va: HashMap<u64, Handle>,
    /// Mach-O Clean-room #3 facts (when format is Mach-O).
    pub macho_cleanroom: Option<MachoCleanroomFacts>,
    pub metadata: T0Metadata,
}

impl T0Output {
    /// Borrow executable [`CodeRegion`] views into `slice_bytes` for `lyse-disasm`.
    pub fn borrow_code_regions<'a>(&self, slice_bytes: &'a [u8]) -> Vec<CodeRegion<'a>> {
        borrow_spans(&self.code_regions, slice_bytes)
    }

    /// Borrow read-only data [`CodeRegion`] views into `slice_bytes` for jump-table recovery
    /// ([`lyse_disasm::AnalysisInput::data_regions`]).
    pub fn borrow_data_regions<'a>(&self, slice_bytes: &'a [u8]) -> Vec<CodeRegion<'a>> {
        borrow_spans(&self.data_regions, slice_bytes)
    }
}

fn borrow_spans<'a>(spans: &[CodeRegionSpan], slice_bytes: &'a [u8]) -> Vec<CodeRegion<'a>> {
    spans
        .iter()
        .filter_map(|span| {
            let bytes = slice_bytes.get(span.file_start..span.file_end)?;
            if bytes.is_empty() {
                None
            } else {
                Some(CodeRegion { va: span.va, bytes })
            }
        })
        .collect()
}

/// Map a native [`TargetFormatIsa`] to its [`lyse_disasm::Isa`].
///
/// `Ok(None)` for a native format that `lyse-disasm` cannot decode (RISC-V, MIPS): T0 still
/// indexes it. AArch32 maps to [`Isa::Arm32`], with Thumb entries marked by the low address bit
/// of their seeds. Containers and unknown formats are `Unsupported`.
pub fn isa_for_format(format: TargetFormatIsa) -> Result<Option<Isa>, TypedError> {
    match format {
        TargetFormatIsa::ElfX86_64 | TargetFormatIsa::MachoX86_64 | TargetFormatIsa::PeX86_64 => {
            Ok(Some(Isa::X86_64))
        }
        TargetFormatIsa::ElfAarch64
        | TargetFormatIsa::MachoArm64
        | TargetFormatIsa::MachoArm64e => Ok(Some(Isa::Aarch64)),
        TargetFormatIsa::ElfX86 | TargetFormatIsa::PeX86 => Ok(Some(Isa::X86)),
        TargetFormatIsa::ElfArm32 => Ok(Some(Isa::Arm32)),
        TargetFormatIsa::ElfRiscv64 | TargetFormatIsa::ElfRiscv32 | TargetFormatIsa::ElfMips => {
            Ok(None)
        }
        TargetFormatIsa::Other | TargetFormatIsa::AndroidApk | TargetFormatIsa::IosIpa => {
            Err(TypedError::new(ErrorCode::Unsupported, 100))
        }
    }
}

/// Read `len` virtual bytes at `va` using the T0 segment table.
/// Bytes in `SegKind::Bss` (or beyond `file_size`) are returned as zeroes.
pub fn read_virtual_bytes(
    segs: &[SegRecord],
    slice_bytes: &[u8],
    va: u64,
    len: usize,
) -> Option<Vec<u8>> {
    if len == 0 {
        return Some(Vec::new());
    }
    let end = va.checked_add(len as u64)?;
    let mut out = vec![0u8; len];
    let mut cur = va;

    while cur < end {
        let seg = segs
            .iter()
            .find(|s| cur >= s.va && cur < s.va.saturating_add(s.size))?;
        let seg_end = seg.va.saturating_add(seg.size);
        let chunk_end = end.min(seg_end);
        let chunk_len = (chunk_end - cur) as usize;
        let out_off = (cur - va) as usize;
        let offset_in_seg = cur - seg.va;

        if seg.kind != SegKind::Bss && offset_in_seg < seg.file_size {
            let avail_file = (seg.file_size - offset_in_seg).min(chunk_len as u64) as usize;
            let file_start = usize::try_from(seg.file_off.checked_add(offset_in_seg)?).ok()?;
            let file_end = file_start.checked_add(avail_file)?;
            let src = slice_bytes.get(file_start..file_end)?;
            out[out_off..out_off + avail_file].copy_from_slice(src);
            // Any remaining bytes in `chunk_len` beyond `file_size` stay zero (BSS tail).
        }
        cur = chunk_end;
    }

    Some(out)
}

/// Compute Shannon entropy in bits/byte (`0.0..=8.0`).
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn classify_seg_kind(perms: u8, file_size: u64, mem_size: u64) -> SegKind {
    if file_size == 0 && mem_size > 0 {
        SegKind::Bss
    } else if (perms & 0x4) != 0 {
        SegKind::Code
    } else if (perms & 0x2) != 0 {
        SegKind::Data
    } else if (perms & 0x1) != 0 {
        SegKind::RoData
    } else {
        SegKind::Other
    }
}

struct SegSpec {
    va: u64,
    mem_size: u64,
    file_off: u64,
    file_size: u64,
    perms: u8,
    slice_offset: u64,
    kind_override: Option<SegKind>,
}

fn push_seg_with_bss_split(segs: &mut Vec<SegRecord>, spec: SegSpec) {
    if spec.mem_size == 0 || segs.len() >= MAX_SEGS {
        return;
    }
    let clamped_file_size = spec.file_size.min(spec.mem_size);
    if clamped_file_size > 0 {
        let kind = spec
            .kind_override
            .unwrap_or_else(|| classify_seg_kind(spec.perms, clamped_file_size, clamped_file_size));
        segs.push(SegRecord {
            va: spec.va,
            size: clamped_file_size,
            file_off: spec.file_off,
            file_size: clamped_file_size,
            perms: spec.perms & 0x7,
            kind,
            slice_offset: spec.slice_offset,
        });
    }
    if spec.mem_size > clamped_file_size && segs.len() < MAX_SEGS {
        let bss_va = spec.va.saturating_add(clamped_file_size);
        let bss_size = spec.mem_size - clamped_file_size;
        segs.push(SegRecord {
            va: bss_va,
            size: bss_size,
            file_off: 0,
            file_size: 0,
            perms: spec.perms & 0x7,
            kind: if spec.kind_override == Some(SegKind::Other) {
                SegKind::Other
            } else {
                SegKind::Bss
            },
            slice_offset: spec.slice_offset,
        });
    }
}

fn extract_segments(file: &File<'_>, slice_offset: u64) -> Vec<SegRecord> {
    let mut segs = Vec::new();

    match file {
        File::Elf64(elf) => {
            if !extract_elf_load_segments(elf, slice_offset, &mut segs) {
                extract_segments_from_sections(file, slice_offset, &mut segs);
            }
        }
        File::Elf32(elf) => {
            if !extract_elf_load_segments(elf, slice_offset, &mut segs) {
                extract_segments_from_sections(file, slice_offset, &mut segs);
            }
        }
        File::MachO64(_) => {
            for seg in file.segments() {
                let (file_off, file_size) = seg.file_range();
                let mem_size = seg.size();
                let perms = match seg.flags() {
                    SegmentFlags::MachO { initprot, .. } => {
                        u8::from((initprot.0 & 1) != 0)
                            | (u8::from((initprot.0 & 2) != 0) << 1)
                            | (u8::from((initprot.0 & 4) != 0) << 2)
                    }
                    _ => 0x1,
                };
                // Skip `__PAGEZERO` unmapped guard region (`perms == 0 && file_size == 0`).
                if perms == 0 && file_size == 0 {
                    continue;
                }
                // `__LINKEDIT` holds linker metadata (symtab, dyld info, code signature) rather
                // than program `.rodata`; classify it (and any non-empty `__PAGEZERO`) as `Other`.
                let seg_name = seg.name().ok().flatten().unwrap_or("");
                let kind_override =
                    matches!(seg_name, "__LINKEDIT" | "__PAGEZERO").then_some(SegKind::Other);
                push_seg_with_bss_split(
                    &mut segs,
                    SegSpec {
                        va: seg.address(),
                        mem_size,
                        file_off,
                        file_size,
                        perms,
                        slice_offset,
                        kind_override,
                    },
                );
            }
        }
        File::Pe64(_) => {
            extract_segments_from_sections(file, slice_offset, &mut segs);
        }
        _ => {
            extract_segments_from_sections(file, slice_offset, &mut segs);
        }
    }

    segs.sort_by_key(|s| (s.va, s.file_off));
    segs
}

/// Push every `PT_LOAD` program header of an ELF32 or ELF64 file; `false` when there is none.
fn extract_elf_load_segments<Elf: FileHeader<Endian = Endianness>>(
    elf: &ElfFile<'_, Elf>,
    slice_offset: u64,
    segs: &mut Vec<SegRecord>,
) -> bool {
    let endian = elf.endian();
    let mut found_load = false;
    for ph in elf.elf_program_headers() {
        if ph.p_type(endian) != PT_LOAD {
            continue;
        }
        found_load = true;
        let flags = ph.p_flags(endian);
        let perms = u8::from((flags.0 & PF_R.0) != 0)
            | (u8::from((flags.0 & PF_W.0) != 0) << 1)
            | (u8::from((flags.0 & PF_X.0) != 0) << 2);
        push_seg_with_bss_split(
            segs,
            SegSpec {
                va: ph.p_vaddr(endian).into(),
                mem_size: ph.p_memsz(endian).into(),
                file_off: ph.p_offset(endian).into(),
                file_size: ph.p_filesz(endian).into(),
                perms,
                slice_offset,
                kind_override: None,
            },
        );
    }
    found_load
}

fn extract_segments_from_sections(file: &File<'_>, slice_offset: u64, segs: &mut Vec<SegRecord>) {
    for sec in file.sections() {
        let mem_size = sec.size();
        if mem_size == 0 {
            continue;
        }
        let (file_off, file_size) = sec.file_range().unwrap_or((0, 0));
        let perms = section_perms(&sec);
        let kind = match sec.kind() {
            SectionKind::Text => SegKind::Code,
            SectionKind::ReadOnlyData
            | SectionKind::ReadOnlyString
            | SectionKind::ReadOnlyDataWithRel => SegKind::RoData,
            SectionKind::UninitializedData | SectionKind::UninitializedTls => SegKind::Bss,
            SectionKind::Data | SectionKind::Tls => SegKind::Data,
            _ => classify_seg_kind(perms, file_size, mem_size),
        };
        if kind == SegKind::Bss {
            if segs.len() < MAX_SEGS {
                segs.push(SegRecord {
                    va: sec.address(),
                    size: mem_size,
                    file_off: 0,
                    file_size: 0,
                    perms,
                    kind: SegKind::Bss,
                    slice_offset,
                });
            }
        } else {
            push_seg_with_bss_split(
                segs,
                SegSpec {
                    va: sec.address(),
                    mem_size,
                    file_off,
                    file_size,
                    perms,
                    slice_offset,
                    kind_override: None,
                },
            );
        }
    }
}

fn section_perms(sec: &object::Section<'_, '_>) -> u8 {
    match sec.flags() {
        SectionFlags::Elf { sh_flags, .. } => {
            let r = 1u8;
            let w = u8::from((sh_flags.0 & SHF_WRITE.0) != 0) << 1;
            let x = u8::from((sh_flags.0 & SHF_EXECINSTR.0) != 0) << 2;
            r | w | x
        }
        SectionFlags::Coff { characteristics } => {
            let r = u8::from((characteristics.0 & IMAGE_SCN_MEM_READ.0) != 0);
            let w = u8::from((characteristics.0 & IMAGE_SCN_MEM_WRITE.0) != 0) << 1;
            let x = u8::from((characteristics.0 & IMAGE_SCN_MEM_EXECUTE.0) != 0) << 2;
            r | w | x
        }
        SectionFlags::MachO { .. } => match sec.kind() {
            SectionKind::Text => 0x5,
            SectionKind::ReadOnlyData | SectionKind::ReadOnlyString => 0x1,
            SectionKind::Data | SectionKind::UninitializedData => 0x3,
            _ => 0x1,
        },
        _ => 0x1,
    }
}

fn is_stub_section_name(name: &str) -> bool {
    matches!(
        name,
        ".plt"
            | ".plt.got"
            | ".plt.sec"
            | "__stubs"
            | "__stub_helper"
            | "__auth_stubs"
            | "__symbol_stub1"
    )
}

fn is_executable_section(sec: &object::Section<'_, '_>, name: &str) -> bool {
    if sec.kind() == SectionKind::Text || is_stub_section_name(name) {
        return true;
    }
    match sec.flags() {
        SectionFlags::Elf { sh_flags, .. } => (sh_flags.0 & SHF_EXECINSTR.0) != 0,
        SectionFlags::Coff { characteristics } => {
            (characteristics.0 & IMAGE_SCN_MEM_EXECUTE.0) != 0
        }
        SectionFlags::MachO { flags, .. } => {
            // S_ATTR_PURE_INSTRUCTIONS (0x8000_0000) | S_ATTR_SOME_INSTRUCTIONS (0x0000_0400)
            (flags.0 & 0x8000_0400) != 0
        }
        _ => false,
    }
}

fn is_string_scan_section(sec: &object::Section<'_, '_>, name: &str) -> bool {
    if is_executable_section(sec, name) {
        return false;
    }
    // Exclude unwind/relocation/metadata sections that contain noisy structured tables.
    if matches!(
        name,
        ".eh_frame"
            | ".eh_frame_hdr"
            | "__eh_frame"
            | "__unwind_info"
            | ".pdata"
            | ".xdata"
            | ".gcc_except_table"
            | "__gcc_except_table"
            | ".dynsym"
            | ".symtab"
            | ".strtab"
            | ".dynstr"
            | ".shstrtab"
            | ".rela.dyn"
            | ".rela.plt"
            | ".got"
            | ".got.plt"
            | "__got"
            | "__auth_got"
            | "__la_symbol_ptr"
    ) {
        return false;
    }
    if matches!(
        name,
        "__cstring" | "__const" | "__ustring" | "__oslogstring" | ".rodata" | ".rdata"
    ) || name.starts_with(".rodata.")
    {
        return true;
    }
    matches!(
        sec.kind(),
        SectionKind::ReadOnlyData | SectionKind::ReadOnlyString | SectionKind::ReadOnlyDataWithRel
    )
}

/// True for an allocated, file-backed, read-only, non-executable section whose bytes are final at
/// run time: ELF `.rodata*` (not `.data.rel.ro`, which the loader relocates), PE `.rdata`, and
/// Mach-O `__TEXT` data sections (`__TEXT,__const`, `__cstring`; not `__DATA_CONST`, which chained
/// fixups rewrite). These may hold jump tables.
fn is_final_rodata_section(sec: &object::Section<'_, '_>) -> bool {
    if sec.file_range().is_none() {
        return false;
    }
    match sec.flags() {
        SectionFlags::Elf { sh_flags, .. } => {
            let alloc = sh_flags.0 & object::elf::SHF_ALLOC.0 != 0;
            let write = sh_flags.0 & SHF_WRITE.0 != 0;
            let exec = sh_flags.0 & SHF_EXECINSTR.0 != 0;
            alloc
                && !write
                && !exec
                && matches!(
                    sec.kind(),
                    SectionKind::ReadOnlyData | SectionKind::ReadOnlyString
                )
        }
        SectionFlags::Coff { characteristics } => {
            characteristics.0 & IMAGE_SCN_MEM_READ.0 != 0
                && characteristics.0 & (IMAGE_SCN_MEM_WRITE.0 | IMAGE_SCN_MEM_EXECUTE.0) == 0
                && characteristics.0 & object::pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0 != 0
        }
        SectionFlags::MachO { flags, .. } => {
            // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
            flags.0 & 0x8000_0400 == 0
                && sec.segment_name().ok().flatten() == Some("__TEXT")
                && matches!(
                    sec.kind(),
                    SectionKind::ReadOnlyData | SectionKind::ReadOnlyString
                )
        }
        _ => false,
    }
}

#[inline]
fn is_ascii_string_byte(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r')
}

/// Scan a read-only data region for ASCII (>= 4 bytes) and UTF-16LE (>= 4 chars) strings.
/// Emits ONLY canonical `str@0x<va>#<sha12>` handles and numeric locations (INV-DB-5).
fn scan_strings_in_region(
    bytes: &[u8],
    base_va: u64,
    base_file_off: u64,
    out: &mut Vec<StrRecord>,
    str_by_va: &mut HashMap<u64, Handle>,
) {
    const MIN_ASCII: usize = 4;
    const MIN_UTF16_CHARS: usize = 4;
    const MAX_STR_LEN: usize = 4096;

    let mut covered = vec![false; bytes.len()];

    // Pass 1: ASCII strings.
    let mut i = 0usize;
    while i < bytes.len() && out.len() < MAX_STRS {
        if !is_ascii_string_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        let mut printable_non_ws = 0usize;
        while i < bytes.len() && (i - start) < MAX_STR_LEN && is_ascii_string_byte(bytes[i]) {
            if (0x21..=0x7e).contains(&bytes[i]) {
                printable_non_ws += 1;
            }
            i += 1;
        }
        let len = i - start;
        if len >= MIN_ASCII && printable_non_ws >= 3 {
            let raw = &bytes[start..i];
            let va = base_va.wrapping_add(start as u64);
            let file_off = base_file_off.saturating_add(start as u64);
            let handle = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(va), raw);
            out.push(StrRecord {
                handle,
                va: Some(va),
                file_off,
                len: len as u32,
            });
            str_by_va.insert(va, handle);
            for slot in &mut covered[start..i] {
                *slot = true;
            }
        }
        // Advance past NUL separator if present.
        if i < bytes.len() && bytes[i] == 0 {
            i += 1;
        }
    }

    // Pass 2: UTF-16LE strings (`(0x20..=0x7e, 0x00)` repeated >= 4 times).
    let mut j = 0usize;
    while j + 1 < bytes.len() && out.len() < MAX_STRS {
        if covered[j] || covered[j + 1] {
            j += 1;
            continue;
        }
        if !(0x20..=0x7e).contains(&bytes[j]) || bytes[j + 1] != 0 {
            j += 1;
            continue;
        }
        let start = j;
        let mut chars = 0usize;
        let mut non_ws = 0usize;
        while j + 1 < bytes.len()
            && (j - start) < MAX_STR_LEN
            && !covered[j]
            && !covered[j + 1]
            && (0x20..=0x7e).contains(&bytes[j])
            && bytes[j + 1] == 0
        {
            if (0x21..=0x7e).contains(&bytes[j]) {
                non_ws += 1;
            }
            chars += 1;
            j += 2;
        }
        if chars >= MIN_UTF16_CHARS && non_ws >= 3 {
            let raw = &bytes[start..j];
            let va = base_va.wrapping_add(start as u64);
            let file_off = base_file_off.saturating_add(start as u64);
            let handle = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(va), raw);
            out.push(StrRecord {
                handle,
                va: Some(va),
                file_off,
                len: raw.len() as u32,
            });
            str_by_va.insert(va, handle);
        } else {
            j = start + 1;
        }
    }
}

/// Extract function start VAs from `.eh_frame` / `__eh_frame` via `gimli`.
fn extract_eh_frame_seeds(file: &File<'_>, text_va: Option<u64>, seeds: &mut Vec<Seed>) {
    let eh_sec = file
        .section_by_name(".eh_frame")
        .or_else(|| file.section_by_name("__eh_frame"));
    let Some(sec) = eh_sec else {
        return;
    };
    let Ok(data) = sec.data() else {
        return;
    };
    if data.is_empty() {
        return;
    }
    let mut bases = BaseAddresses::default().set_eh_frame(sec.address());
    if let Some(tv) = text_va {
        bases = bases.set_text(tv);
    }
    if let Some(got) = file
        .section_by_name(".got")
        .or_else(|| file.section_by_name(".got.plt"))
        .or_else(|| file.section_by_name("__got"))
    {
        bases = bases.set_got(got.address());
    }

    let mut eh_frame = EhFrame::new(data, LittleEndian);
    eh_frame.set_address_size(if file.is_64() { 8 } else { 4 });
    let mut entries = eh_frame.entries(&bases);
    let mut count = 0usize;
    while count < 262_144 {
        match entries.next() {
            Ok(Some(CieOrFde::Cie(_))) => {}
            Ok(Some(CieOrFde::Fde(partial))) => {
                if let Ok(fde) = partial.parse(|_, bases, off| eh_frame.cie_from_offset(bases, off))
                {
                    let start = fde.initial_address();
                    if start != 0 {
                        seeds.push(Seed {
                            va: start,
                            kind: SeedKind::Unwind,
                        });
                        count += 1;
                    }
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
}

/// Extract function start VAs from Mach-O `__unwind_info` via `macho-unwind-info`.
fn extract_macho_unwind_seeds(file: &File<'_>, text_vmaddr: u64, seeds: &mut Vec<Seed>) {
    let Some(sec) = file.section_by_name("__unwind_info") else {
        return;
    };
    let Ok(data) = sec.data() else {
        return;
    };
    let Ok(unwind) = UnwindInfo::parse(data) else {
        return;
    };
    let mut iter = unwind.functions();
    let mut count = 0usize;
    while count < 262_144 {
        match iter.next() {
            Ok(Some(func)) => {
                if func.start_address != 0 {
                    let va = text_vmaddr.wrapping_add(u64::from(func.start_address));
                    seeds.push(Seed {
                        va,
                        kind: SeedKind::Unwind,
                    });
                    count += 1;
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
}

/// Extract function start VAs from PE `.pdata` (`RUNTIME_FUNCTION` table) for `pe-x86_64`.
fn extract_pe_pdata_seeds(file: &File<'_>, seeds: &mut Vec<Seed>) {
    let File::Pe64(pe) = file else {
        return;
    };
    let image_base = pe.relative_address_base();
    let Some(sec) = file.section_by_name(".pdata") else {
        return;
    };
    let Ok(data) = sec.data() else {
        return;
    };
    for chunk in data.as_chunks::<12>().0.iter().take(262_144) {
        let begin_rva = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let end_rva = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        if begin_rva == 0 || end_rva <= begin_rva {
            continue;
        }
        seeds.push(Seed {
            va: image_base.wrapping_add(u64::from(begin_rva)),
            kind: SeedKind::Unwind,
        });
    }
}

/// Extract function start VAs from the ARM EHABI index table (`.ARM.exidx`).
///
/// Each 8-byte entry starts with a `prel31` offset to its function, relocated by `R_ARM_PREL31`
/// (`((S + A) | T) - P`), so the low bit is set for a Thumb function and the seed keeps it.
fn extract_arm_exidx_seeds(file: &File<'_>, seeds: &mut Vec<Seed>) {
    let Some(sec) = file.section_by_name(".ARM.exidx") else {
        return;
    };
    let Ok(data) = sec.data() else {
        return;
    };
    let base = sec.address();
    for (i, entry) in data.as_chunks::<8>().0.iter().take(262_144).enumerate() {
        let word = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
        if word & 0x8000_0000 != 0 {
            continue;
        }
        // Sign-extend the 31-bit offset.
        let offset = i64::from(((word << 1) as i32) >> 1);
        let place = base.wrapping_add(8 * i as u64);
        let va = place.wrapping_add(offset as u64) & 0xFFFF_FFFF;
        if va != 0 {
            seeds.push(Seed {
                va,
                kind: SeedKind::Unwind,
            });
        }
    }
}

/// Rotated 8-bit immediate of an A32 data-processing instruction (`ror(imm8, 2 * rot)`).
fn a32_rotated_imm(word: u32) -> u32 {
    (word & 0xFF).rotate_right(((word >> 8) & 0xF) * 2)
}

/// GOT slot read by an A32 PLT entry at `va`, and the entry length.
///
/// Recognizes the GNU ld / lld short form (`add ip, pc, #a; add ip, ip, #b; ldr pc, [ip, #c]!`)
/// and the lld long form (`ldr ip, [pc, #4]; add ip, ip, pc; ldr pc, [ip]; .word offset`).
fn arm32_plt_slot(bytes: &[u8], va: u64) -> Option<(u64, usize)> {
    let word = |i: usize| -> Option<u32> {
        let b = bytes.get(i * 4..i * 4 + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let w0 = word(0)?;
    let w1 = word(1)?;
    let w2 = word(2)?;
    // `add ip, pc, #imm` (cond AL, S = 0, Rn = pc, Rd = ip).
    if w0 & 0xFFFF_F000 == 0xE28F_C000 {
        let mut ip = va
            .wrapping_add(8)
            .wrapping_add(u64::from(a32_rotated_imm(w0)));
        let mut next = 1;
        // Any number of `add ip, ip, #imm` (two in practice).
        let mut w = w1;
        while w & 0xFFFF_F000 == 0xE28C_C000 && next < 4 {
            ip = ip.wrapping_add(u64::from(a32_rotated_imm(w)));
            next += 1;
            w = word(next)?;
        }
        // `ldr pc, [ip, #+/-imm12]` with or without writeback.
        if w & 0xFF5F_F000 == 0xE51C_F000 {
            let imm = u64::from(w & 0xFFF);
            let slot = if w & (1 << 23) != 0 {
                ip.wrapping_add(imm)
            } else {
                ip.wrapping_sub(imm)
            };
            return Some((slot & 0xFFFF_FFFF, (next + 1) * 4));
        }
        return None;
    }
    // lld long form.
    if w0 == 0xE59F_C004 && w1 == 0xE08C_C00F && w2 == 0xE59C_F000 {
        let lit = word(3)?;
        let slot = u64::from(lit).wrapping_add(va.wrapping_add(4).wrapping_add(8));
        return Some((slot & 0xFFFF_FFFF, 16));
    }
    None
}

/// GOT slot read by an i386 PLT entry at `bytes[0]`, and the entry length.
///
/// Recognizes `[endbr32;] jmp *slot` (non-PIC, `ff 25 abs32`) and `[endbr32;] jmp *disp(%ebx)`
/// (PIC, `ff a3 disp32`, relative to `.got.plt`).
fn x86_plt_slot(bytes: &[u8], got_plt_va: Option<u64>) -> Option<(u64, usize)> {
    let p = if bytes.starts_with(&[0xF3, 0x0F, 0x1E, 0xFB]) {
        4
    } else {
        0
    };
    let insn = bytes.get(p..p + 6)?;
    if insn[0] != 0xFF {
        return None;
    }
    let disp = u32::from_le_bytes([insn[2], insn[3], insn[4], insn[5]]);
    let slot = match insn[1] {
        0x25 => u64::from(disp),
        0xA3 => got_plt_va?.wrapping_add(u64::from(disp)) & 0xFFFF_FFFF,
        _ => return None,
    };
    Some((slot, p + 6))
}

/// Inspect stub sections (`.plt`, `.plt.sec`, `__stubs`, `__auth_stubs`) to resolve
/// indirect jumps to GOT/import slots. This maps stub VAs to their target import
/// metadata (so calls to `bl _exit` or `call printf@plt` get `CallKind::Import`,
/// `SafeToken` resolution, and `noreturn` hints!).
///
/// Returns the resolved `(stub_va, slot_va)` pairs.
fn resolve_stub_imports(
    isa: Isa,
    got_plt_va: Option<u64>,
    slice_bytes: &[u8],
    code_regions: &[CodeRegionSpan],
    sym_by_va: &mut HashMap<u64, RedactedSymMeta>,
    noreturn: &mut Vec<u64>,
    seeds: &mut Vec<Seed>,
) -> Vec<(u64, u64)> {
    let dec = lyse_disasm::decoder_for(isa);
    let mut resolved_stubs: Vec<(u64, u64, RedactedSymMeta)> = Vec::new();

    for span in code_regions.iter().filter(|s| s.is_stub_section) {
        let Some(bytes) = slice_bytes.get(span.file_start..span.file_end) else {
            continue;
        };
        match isa {
            Isa::Aarch64 => {
                // Mach-O `__stubs` / `__auth_stubs` and ELF `.plt` entries are 12 or 16 bytes
                // (ADRP + LDR [x16, #off] + BR/BRAA x16, or BTI + ADRP + LDR + ADD + BR).
                let mut off = 0usize;
                while off + 12 <= bytes.len() {
                    let stub_va = span.va.wrapping_add(off as u64);
                    let mut adrp_page: Option<(u8, u64)> = None;
                    let mut got_va: Option<u64> = None;
                    let mut stub_len = 4usize;
                    // A stub starts with its ADRP, optionally after a `bti`. Without this
                    // anchor a window starting in padding (the PLT header's trailing `nop`s)
                    // would claim the next entry's GOT slot at the wrong VA.
                    let word = u32::from_le_bytes([
                        bytes[off],
                        bytes[off + 1],
                        bytes[off + 2],
                        bytes[off + 3],
                    ]);
                    let first_step = usize::from((word & 0xFFFF_FF3F) == 0xD503_241F);

                    for step in first_step..5 {
                        let pos = off + step * 4;
                        if pos + 4 > bytes.len() {
                            break;
                        }
                        let va = span.va.wrapping_add(pos as u64);
                        let insn = dec.decode(va, &bytes[pos..pos + 4]);
                        if step == first_step
                            && !matches!(insn.page_op, lyse_disasm::PageOp::Def { .. })
                        {
                            break;
                        }
                        match insn.page_op {
                            lyse_disasm::PageOp::Def { reg, page } => {
                                adrp_page = Some((reg, page));
                            }
                            lyse_disasm::PageOp::Use {
                                base,
                                offset,
                                addr: false,
                                ..
                            } => {
                                if let Some((reg, page)) = adrp_page
                                    && reg == base
                                {
                                    got_va = Some(page.wrapping_add(offset));
                                }
                            }
                            _ => {}
                        }
                        if matches!(
                            insn.flow,
                            lyse_disasm::FlowKind::IndirectBranch
                                | lyse_disasm::FlowKind::UncondBranch(_)
                        ) {
                            stub_len = (step + 1) * 4;
                            break;
                        }
                    }

                    if let Some(slot_va) = got_va
                        && let Some(&meta) = sym_by_va.get(&slot_va)
                    {
                        resolved_stubs.push((stub_va, slot_va, meta));
                        seeds.push(Seed {
                            va: stub_va,
                            kind: SeedKind::Relocation,
                        });
                        off += stub_len;
                        continue;
                    }
                    off += 4;
                }
            }
            Isa::X86_64 => {
                // Scan stub section for `endbr64? ; jmp qword ptr [rip + disp32]`.
                let mut off = 0usize;
                while off < bytes.len() {
                    let stub_va = span.va.wrapping_add(off as u64);
                    let insn = dec.decode(stub_va, &bytes[off..]);
                    if !insn.is_valid() {
                        off += 1;
                        continue;
                    }
                    let mut jump_insn = insn.clone();
                    let mut consumed = usize::from(insn.len);
                    // Handle CET `endbr64` (`f3 0f 1e fa`) followed by `jmp [rip + disp]`.
                    if bytes[off..].starts_with(&[0xF3, 0x0F, 0x1E, 0xFA]) && off + 4 < bytes.len()
                    {
                        let next = dec.decode(stub_va + 4, &bytes[off + 4..]);
                        if next.flow == lyse_disasm::FlowKind::IndirectBranch {
                            jump_insn = next;
                            consumed = 4 + usize::from(jump_insn.len);
                        }
                    }

                    if jump_insn.flow == lyse_disasm::FlowKind::IndirectBranch
                        && let Some(mref) = jump_insn
                            .mem_refs
                            .iter()
                            .find(|m| m.kind == lyse_disasm::MemRefKind::RipRelative)
                        && let Some(&meta) = sym_by_va.get(&mref.target)
                    {
                        resolved_stubs.push((stub_va, mref.target, meta));
                        seeds.push(Seed {
                            va: stub_va,
                            kind: SeedKind::Relocation,
                        });
                        off += consumed;
                        continue;
                    }
                    off += usize::from(insn.len).max(1);
                }
            }
            Isa::X86 => {
                // i386 `.plt` / `.plt.sec`: `[endbr32;] jmp *slot` or `jmp *disp(%ebx)`.
                let mut off = 0usize;
                while off < bytes.len() {
                    if let Some((slot_va, len)) = x86_plt_slot(&bytes[off..], got_plt_va)
                        && let Some(&meta) = sym_by_va.get(&slot_va)
                    {
                        let stub_va = span.va.wrapping_add(off as u64);
                        resolved_stubs.push((stub_va, slot_va, meta));
                        seeds.push(Seed {
                            va: stub_va,
                            kind: SeedKind::Relocation,
                        });
                        off += len;
                        continue;
                    }
                    off += 1;
                }
            }
            Isa::Arm32 | Isa::Thumb => {
                // A32 `.plt` entries are word aligned (the PLT is A32 even in Thumb binaries).
                let mut off = 0usize;
                while off + 12 <= bytes.len() {
                    let stub_va = span.va.wrapping_add(off as u64);
                    if let Some((slot_va, len)) = arm32_plt_slot(&bytes[off..], stub_va)
                        && let Some(&meta) = sym_by_va.get(&slot_va)
                    {
                        resolved_stubs.push((stub_va, slot_va, meta));
                        seeds.push(Seed {
                            va: stub_va,
                            kind: SeedKind::Relocation,
                        });
                        off += len;
                        continue;
                    }
                    off += 4;
                }
            }
        }
    }

    let mut pairs = Vec::with_capacity(resolved_stubs.len());
    for (stub_va, slot_va, meta) in resolved_stubs {
        // A stub is named by the import it jumps through.
        sym_by_va.insert(stub_va, meta);
        if meta.is_noreturn {
            noreturn.push(stub_va);
        }
        pairs.push((stub_va, slot_va));
    }
    pairs
}

/// One imported function of a PE image: its IAT slot VA and its name bytes (`None` when
/// imported by ordinal, carrying the ordinal instead).
struct PeIatImport<'data> {
    slot_va: u64,
    name: Result<&'data [u8], u16>,
}

/// Walk the PE `IMAGE_IMPORT_DESCRIPTOR` table of a PE32+ or PE32 image. Each imported
/// function's IAT slot is `image_base + FirstThunk + W * i` (`W` = 8 for PE32+, 4 for PE32), the
/// target of `call qword ptr [rip + slot]` or `call dword ptr [slot]`.
fn pe_iat_imports<'data>(file: &File<'data>) -> Vec<PeIatImport<'data>> {
    use object::pe::{ImageNtHeaders32, ImageNtHeaders64};
    match file {
        File::Pe64(pe) => pe_iat_imports_of::<ImageNtHeaders64>(
            pe.relative_address_base(),
            pe.import_table().ok().flatten(),
            8,
        ),
        File::Pe32(pe) => pe_iat_imports_of::<ImageNtHeaders32>(
            pe.relative_address_base(),
            pe.import_table().ok().flatten(),
            4,
        ),
        _ => Vec::new(),
    }
}

fn pe_iat_imports_of<'data, Pe: object::read::pe::ImageNtHeaders>(
    image_base: u64,
    table: Option<object::read::pe::ImportTable<'data>>,
    slot_size: u64,
) -> Vec<PeIatImport<'data>> {
    use object::read::pe::Import;

    let Some(table) = table else {
        return Vec::new();
    };
    let Ok(mut descriptors) = table.descriptors() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    while let Ok(Some(desc)) = descriptors.next() {
        let first_thunk = desc.first_thunk.get(object::LittleEndian);
        // Bound imports overwrite the IAT on disk; the lookup table keeps the names.
        let lookup = match desc.original_first_thunk.get(object::LittleEndian) {
            0 => first_thunk,
            rva => rva,
        };
        let Ok(mut thunks) = table.thunks(lookup) else {
            continue;
        };
        let mut slot_rva = u64::from(first_thunk);
        while out.len() < MAX_IMPS {
            let Ok(Some(thunk)) = thunks.next::<Pe>() else {
                break;
            };
            let name = match table.import::<Pe>(thunk) {
                Ok(Import::Name(_, name)) => Ok(name),
                Ok(Import::Ordinal(ord)) => Err(ord),
                Err(_) => break,
            };
            out.push(PeIatImport {
                slot_va: image_base.wrapping_add(slot_rva),
                name,
            });
            slot_rva += slot_size;
        }
    }
    out
}

/// Run T0 Fast Indexing on a single thin binary slice.
pub fn index_t0(slice_bytes: &[u8], slice_offset: u64) -> Result<T0Output, TypedError> {
    let format = classify_thin_slice(slice_bytes)?;
    if matches!(
        format,
        TargetFormatIsa::MachoX86_64 | TargetFormatIsa::MachoArm64 | TargetFormatIsa::MachoArm64e
    ) {
        // Defense in depth: `AnalyzeT0T1` may be called without a prior `SliceScan`.
        check_macho_not_fairplay_encrypted(slice_bytes)?;
    }
    let isa = isa_for_format(format)?;
    let file =
        File::parse(slice_bytes).map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 10))?;
    let demangler = CompositeDemangler;
    // AArch32 function symbols carry the Thumb state in bit 0: seeds keep it, names drop it.
    let is_aarch32 = isa.is_some_and(Isa::is_aarch32);
    let name_va = |kind: SymbolKind, va: u64| {
        if is_aarch32 && kind == SymbolKind::Text {
            va & !1
        } else {
            va
        }
    };

    // 1. Segments.
    let segs = extract_segments(&file, slice_offset);

    // 2. Clean-room #3 Mach-O parsing (`LC_DYLD_CHAINED_FIXUPS`, `LC_FUNCTION_STARTS`, `LC_CODE_SIGNATURE`).
    let macho_cleanroom = match format {
        TargetFormatIsa::MachoX86_64
        | TargetFormatIsa::MachoArm64
        | TargetFormatIsa::MachoArm64e => parse_macho_cleanroom(slice_bytes, &demangler),
        _ => None,
    };

    // 3. Code regions, string scanning, relocations, and packer/entropy heuristics.
    let mut code_regions: Vec<CodeRegionSpan> = Vec::new();
    let mut data_regions: Vec<CodeRegionSpan> = Vec::new();
    let mut strs: Vec<StrRecord> = Vec::new();
    let mut str_by_va: HashMap<u64, Handle> = HashMap::new();
    let mut relocs: Vec<(u64, u8)> = Vec::new();
    let mut metadata = T0Metadata::default();
    let mut text_va: Option<u64> = None;

    for seg in &segs {
        if (seg.perms & 0x6) == 0x6 {
            metadata
                .packer_flags
                .insert(PackerFlag::WritableExecutableSegment);
        }
    }

    for sec in file.sections() {
        let name = sec.name().unwrap_or("");
        let upper = name.to_ascii_uppercase();
        if upper.starts_with("UPX") || upper.starts_with(".UPX") {
            metadata.packer_flags.insert(PackerFlag::UpxSection);
        }

        let Some((file_off, file_size)) = sec.file_range() else {
            continue;
        };
        let file_start = file_off as usize;
        let file_end = file_start
            .saturating_add(file_size as usize)
            .min(slice_bytes.len());
        let sec_bytes = &slice_bytes[file_start..file_end];

        if is_executable_section(&sec, name) {
            if !sec_bytes.is_empty() {
                if text_va.is_none() || name == ".text" || name == "__text" {
                    text_va = Some(sec.address());
                }
                code_regions.push(CodeRegionSpan {
                    va: sec.address(),
                    file_start,
                    file_end,
                    is_stub_section: is_stub_section_name(name),
                });
                let ent = shannon_entropy(sec_bytes);
                let ent_x100 = (ent * 100.0).round().clamp(0.0, 800.0) as u16;
                if ent_x100 > metadata.max_code_entropy_x100 {
                    metadata.max_code_entropy_x100 = ent_x100;
                }
                if sec_bytes.len() >= 512 && ent >= 7.2 {
                    metadata.packer_flags.insert(PackerFlag::PackedHighEntropy);
                }
            }
        } else {
            if sec_bytes.len() >= 4096 {
                let ent = shannon_entropy(sec_bytes);
                if ent >= 7.6 {
                    metadata.packer_flags.insert(PackerFlag::HighDataEntropy);
                }
            }
            if !sec_bytes.is_empty() && is_final_rodata_section(&sec) {
                data_regions.push(CodeRegionSpan {
                    va: sec.address(),
                    file_start,
                    file_end,
                    is_stub_section: false,
                });
            }
        }

        if is_string_scan_section(&sec, name) && !sec_bytes.is_empty() && strs.len() < MAX_STRS {
            scan_strings_in_region(
                sec_bytes,
                sec.address(),
                file_off,
                &mut strs,
                &mut str_by_va,
            );
        }

        // Section relocations.
        for (rel_va, rel) in sec.relocations() {
            let size_bytes = (rel.size() / 8).clamp(1, 8);
            relocs.push((rel_va, size_bytes));
        }
    }

    // Fallback: if no executable sections were found (for example stripped ELF without section
    // headers), recover code regions from executable `PT_LOAD` segments.
    if code_regions.is_empty() {
        for seg in &segs {
            if seg.kind == SegKind::Code && seg.file_size > 0 {
                let start = seg.file_off as usize;
                let end = start
                    .saturating_add(seg.file_size as usize)
                    .min(slice_bytes.len());
                if start < end {
                    if text_va.is_none() {
                        text_va = Some(seg.va);
                    }
                    code_regions.push(CodeRegionSpan {
                        va: seg.va,
                        file_start: start,
                        file_end: end,
                        is_stub_section: false,
                    });
                }
            }
        }
    }

    // Fallback: without section headers, every read-only file-backed segment is data.
    if data_regions.is_empty() && file.sections().next().is_none() {
        for seg in &segs {
            if seg.kind == SegKind::RoData && seg.perms == 0b001 && seg.file_size > 0 {
                let start = seg.file_off as usize;
                let end = start
                    .saturating_add(seg.file_size as usize)
                    .min(slice_bytes.len());
                if start < end {
                    data_regions.push(CodeRegionSpan {
                        va: seg.va,
                        file_start: start,
                        file_end: end,
                        is_stub_section: false,
                    });
                }
            }
        }
    }

    // 4. Seeds, symbols, imports, dynamic relocations, and no-return hints.
    let mut seeds: Vec<Seed> = Vec::new();
    let mut sym_by_va: HashMap<u64, RedactedSymMeta> = HashMap::new();
    let mut imps_by_va: BTreeMap<u64, ImpRecord> = BTreeMap::new();
    let mut noreturn: Vec<u64> = Vec::new();

    if file.entry() != 0 {
        seeds.push(Seed {
            va: file.entry(),
            kind: SeedKind::EntryPoint,
        });
    }

    // Mach-O Clean-room #3 seeds, fixup ranges, binds, and code signature metadata.
    if let Some(ref mc) = macho_cleanroom {
        metadata.macho_code_signature = mc.code_signature;
        for &va in &mc.function_starts {
            seeds.push(Seed {
                va,
                kind: SeedKind::FunctionStarts,
            });
        }
        if let Some(ref cf) = mc.chained_fixups {
            metadata.pac_fixup_count = cf.pac_fixup_count;
            relocs.extend_from_slice(&cf.fixup_ranges);
            for bind in &cf.binds {
                let (name_file_off, name_len) = verified_location(
                    slice_bytes,
                    bind.sym_handle,
                    bind.name_file_off,
                    bind.name_len,
                );
                let meta = RedactedSymMeta {
                    handle: bind.sym_handle,
                    safe_token: bind.safe_token,
                    is_import: true,
                    is_noreturn: bind.is_noreturn,
                    name_file_off,
                    name_len,
                };
                sym_by_va.insert(bind.va, meta);
                if bind.is_noreturn {
                    noreturn.push(bind.va);
                }
                if imps_by_va.len() < MAX_IMPS {
                    imps_by_va.entry(bind.va).or_insert(ImpRecord {
                        handle: bind.sym_handle,
                        va: bind.va,
                        safe_token: bind.safe_token,
                        stub_va: None,
                        file_off: name_file_off,
                        byte_len: name_len,
                    });
                }
            }
        }
    }

    // Symbol table & dynamic symbol table.
    let mut syms = SymTable::default();
    let mut dyn_sym_meta_by_index: HashMap<object::SymbolIndex, RedactedSymMeta> = HashMap::new();
    for sym in file.dynamic_symbols() {
        let raw_name = sym.name_bytes().unwrap_or(b"");
        if raw_name.is_empty() {
            continue;
        }
        let seed_va = sym.address();
        let va = name_va(sym.kind(), seed_va);
        // Undefined symbols have no VA: locate them by their name bytes when possible.
        let loc = if va != 0 {
            HandleLoc::Va(va)
        } else {
            match name_location(slice_bytes, raw_name) {
                Some((off, _)) => HandleLoc::FileOff(off),
                None => HandleLoc::FileOff(sym.index().0 as u64),
            }
        };
        let meta = sym_meta(slice_bytes, loc, raw_name, sym.is_undefined(), &demangler);
        dyn_sym_meta_by_index.insert(sym.index(), meta);
        // Undefined symbols with a value (a non-PIE PLT canonical address) are named by
        // their import when the stub resolves, below.
        if va != 0 && is_naming_symbol(&sym, raw_name) {
            insert_sym_meta(&mut sym_by_va, va, meta);
            if meta.is_noreturn {
                noreturn.push(va);
            }
            syms.push(va, &meta);
            if sym.is_definition() && sym.kind() == SymbolKind::Text {
                seeds.push(Seed {
                    va: seed_va,
                    kind: SeedKind::Symbol,
                });
            }
        }
    }

    for sym in file.symbols() {
        let raw_name = sym.name_bytes().unwrap_or(b"");
        let seed_va = sym.address();
        let va = name_va(sym.kind(), seed_va);
        if va == 0 {
            continue;
        }
        if is_naming_symbol(&sym, raw_name) {
            let meta = sym_meta(slice_bytes, HandleLoc::Va(va), raw_name, false, &demangler);
            insert_sym_meta(&mut sym_by_va, va, meta);
            if meta.is_noreturn {
                noreturn.push(va);
            }
            syms.push(va, &meta);
        }
        if sym.is_definition()
            && (sym.kind() == SymbolKind::Text
                || code_regions
                    .iter()
                    .any(|r| va >= r.va && va < r.va + (r.file_end - r.file_start) as u64))
        {
            seeds.push(Seed {
                va: seed_va,
                kind: SeedKind::Symbol,
            });
        }
    }

    // Exports (PE / Mach-O / ELF).
    if let Ok(exports) = file.exports() {
        for exp in exports.flatten() {
            let ExportTarget::Address {
                address: seed_va, ..
            } = exp.target()
            else {
                continue;
            };
            let in_code = |va: u64| {
                code_regions
                    .iter()
                    .any(|r| va >= r.va && va < r.va + (r.file_end - r.file_start) as u64)
            };
            // An AArch32 export in code is a function: its odd address is a Thumb entry.
            let va = if is_aarch32 && in_code(seed_va & !1) {
                seed_va & !1
            } else {
                seed_va
            };
            if va == 0 {
                continue;
            }
            let raw_name: &[u8] = match exp.name() {
                NameOrOrdinal::Name(bytes) => bytes,
                NameOrOrdinal::Ordinal(_) => b"",
            };
            if !raw_name.is_empty() {
                let meta = sym_meta(slice_bytes, HandleLoc::Va(va), raw_name, false, &demangler);
                insert_sym_meta(&mut sym_by_va, va, meta);
                syms.push(va, &meta);
            }
            if in_code(va) {
                seeds.push(Seed {
                    va: seed_va,
                    kind: SeedKind::Symbol,
                });
            }
        }
    }

    // Dynamic relocations (ELF GOT/PLT jump slots, PE relocs).
    if let Some(dyn_relocs) = file.dynamic_relocations() {
        for (rel_va, rel) in dyn_relocs {
            let size_bytes = (rel.size() / 8).clamp(1, 8);
            relocs.push((rel_va, size_bytes));
            if let RelocationTarget::Symbol(idx) = rel.target()
                && let Some(&sym_meta) = dyn_sym_meta_by_index.get(&idx)
            {
                // Imports are named by their GOT slot so tokens, `FnRecord.sym` of the
                // PLT stub, and the `imp` row all carry the same handle.
                let meta = if sym_meta.is_import {
                    RedactedSymMeta {
                        handle: Handle {
                            kind: HandleKind::Sym,
                            loc: HandleLoc::Va(rel_va),
                            hash6: sym_meta.handle.hash6,
                        },
                        ..sym_meta
                    }
                } else {
                    sym_meta
                };
                sym_by_va.insert(rel_va, meta);
                if meta.is_noreturn {
                    noreturn.push(rel_va);
                }
                if meta.is_import && imps_by_va.len() < MAX_IMPS {
                    imps_by_va.entry(rel_va).or_insert(ImpRecord {
                        handle: meta.handle,
                        va: rel_va,
                        safe_token: meta.safe_token,
                        stub_va: None,
                        file_off: meta.name_file_off,
                        byte_len: meta.name_len,
                    });
                }
            }
        }
    }

    // PE IAT slots: imports keyed by the slot their indirect calls read.
    for imp in pe_iat_imports(&file) {
        if imps_by_va.len() >= MAX_IMPS {
            break;
        }
        let meta = match imp.name {
            Ok(name) => sym_meta(
                slice_bytes,
                HandleLoc::Va(imp.slot_va),
                name,
                true,
                &demangler,
            ),
            // An ordinal has no name bytes in the file: its handle stays unbacked.
            Err(ord) => RedactedSymMeta {
                handle: canonical_sym_handle(HandleLoc::Va(imp.slot_va), &ord.to_le_bytes()),
                safe_token: None,
                is_import: true,
                is_noreturn: false,
                name_file_off: 0,
                name_len: 0,
            },
        };
        sym_by_va.insert(imp.slot_va, meta);
        if meta.is_noreturn {
            noreturn.push(imp.slot_va);
        }
        imps_by_va.entry(imp.slot_va).or_insert(ImpRecord {
            handle: meta.handle,
            va: imp.slot_va,
            safe_token: meta.safe_token,
            stub_va: None,
            file_off: meta.name_file_off,
            byte_len: meta.name_len,
        });
    }

    // High-level `object::Object::imports()` (classic Mach-O, ELF fallback; PE imports
    // above are skipped here by name hash).
    if let Ok(imports) = file.imports() {
        let mut seen_import_hashes: std::collections::HashSet<[u8; 6]> =
            imps_by_va.values().map(|r| r.handle.hash6).collect();
        for (idx, imp) in imports.flatten().enumerate() {
            if imps_by_va.len() >= MAX_IMPS {
                break;
            }
            let ord_buf;
            let raw_name: &[u8] = match imp.name() {
                NameOrOrdinal::Name(bytes) => bytes,
                NameOrOrdinal::Ordinal(ord) => {
                    ord_buf = ord.to_le_bytes();
                    &ord_buf
                }
            };
            // Check if this import was already recorded via chained fixups or dynamic relocs.
            let probe_hash =
                Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::Va(0), raw_name).hash6;
            if !seen_import_hashes.insert(probe_hash) {
                continue;
            }

            // Ordinal imports have no name bytes in the file and stay unbacked.
            let loc = match name_location(slice_bytes, raw_name) {
                Some((off, _)) => HandleLoc::FileOff(off),
                None => HandleLoc::FileOff(idx as u64),
            };
            let meta = sym_meta(slice_bytes, loc, raw_name, true, &demangler);
            let key = (idx as u64) << 1 | 1; // avoid colliding with VA 0
            imps_by_va.entry(key).or_insert(ImpRecord {
                handle: meta.handle,
                va: 0,
                safe_token: meta.safe_token,
                stub_va: None,
                file_off: meta.name_file_off,
                byte_len: meta.name_len,
            });
        }
    }

    // Resolve `.plt` / `__stubs` entries to their GOT import slots, and record the lowest
    // stub per slot on its import so `imp.stub_va` matches `CallRecord.to_va`.
    let got_plt_va = file
        .section_by_name(".got.plt")
        .or_else(|| file.section_by_name(".got"))
        .map(|s| s.address());
    let resolved = match isa {
        Some(isa) => resolve_stub_imports(
            isa,
            got_plt_va,
            slice_bytes,
            &code_regions,
            &mut sym_by_va,
            &mut noreturn,
            &mut seeds,
        ),
        None => Vec::new(),
    };
    for (stub_va, slot_va) in resolved {
        if let Some(imp) = imps_by_va.get_mut(&slot_va)
            && imp.va == slot_va
        {
            imp.stub_va = Some(imp.stub_va.map_or(stub_va, |cur| cur.min(stub_va)));
        }
    }

    // 5. Unwind-table function start seeds.
    if file.endianness() == Endianness::Little {
        extract_eh_frame_seeds(&file, text_va, &mut seeds);
    }
    if let Some(ref mc) = macho_cleanroom {
        extract_macho_unwind_seeds(&file, mc.text_vmaddr, &mut seeds);
    }
    if format == TargetFormatIsa::PeX86_64 {
        extract_pe_pdata_seeds(&file, &mut seeds);
    }
    if is_aarch32 {
        extract_arm_exidx_seeds(&file, &mut seeds);
    }

    // 6. Rust `auditable-info` provenance count (typed integer only, never crate names).
    if let Ok(audit) = auditable_info::audit_info_from_slice(slice_bytes, 8 * 1024 * 1024) {
        metadata.rust_auditable_pkg_count = u32::try_from(audit.packages.len()).ok();
    }

    // Deduplicate and sort outputs deterministically.
    code_regions.sort_by_key(|r| (r.va, r.file_start));
    data_regions.sort_by_key(|r| (r.va, r.file_start));
    data_regions.dedup();
    seeds.sort();
    seeds.dedup();
    relocs.sort();
    relocs.dedup();
    noreturn.sort();
    noreturn.dedup();
    strs.sort_by_key(|s| (s.va.unwrap_or(u64::MAX), s.file_off));
    let imps: Vec<ImpRecord> = imps_by_va.into_values().take(MAX_IMPS).collect();
    let mut syms = syms.out;
    syms.sort_by_key(|s| (s.va, s.file_off, s.handle.hash6));

    Ok(T0Output {
        format,
        isa,
        segs,
        strs,
        imps,
        syms,
        code_regions,
        data_regions,
        seeds,
        relocs,
        noreturn,
        sym_by_va,
        str_by_va,
        macho_cleanroom,
        metadata,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_ascii_and_utf16le_strings_into_handles_only() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"CANARY_ASCII_STR\0\0");
        // UTF-16LE "CANARY_UTF16"
        for ch in "CANARY_UTF16".bytes() {
            buf.push(ch);
            buf.push(0);
        }
        buf.extend_from_slice(&[0, 0]);

        let mut strs = Vec::new();
        let mut by_va = HashMap::new();
        scan_strings_in_region(&buf, 0x2000, 0x200, &mut strs, &mut by_va);
        assert_eq!(strs.len(), 2);
        assert_eq!(strs[0].va, Some(0x2000));
        assert_eq!(strs[0].len, 16);
        assert_eq!(strs[1].va, Some(0x2000 + 18));
        assert_eq!(strs[1].len, 24);
        let dbg = format!("{strs:?}");
        assert!(!dbg.contains("CANARY"));
    }

    #[test]
    fn shannon_entropy_bounds() {
        assert_eq!(shannon_entropy(&[0u8; 256]), 0.0);
        let uniform: Vec<u8> = (0..=255u8).collect();
        assert!((shannon_entropy(&uniform) - 8.0).abs() < 1e-6);
    }

    fn build_synthetic_macho64(segments: &[(&str, u64, u64, u64, u64, u32)]) -> Vec<u8> {
        const MH_MAGIC_64: u32 = 0xFEED_FACF;
        const CPU_TYPE_ARM64: u32 = 0x0100_000C;
        const MH_EXECUTE: u32 = 2;
        const LC_SEGMENT_64: u32 = 0x19;
        const SEG64_CMD_SIZE: u32 = 72;

        let ncmds = segments.len() as u32;
        let sizeofcmds = ncmds * SEG64_CMD_SIZE;
        let mut total_file_len = 32usize + sizeofcmds as usize;
        for &(_, _, _, file_off, file_size, _) in segments {
            total_file_len = total_file_len.max((file_off + file_size) as usize);
        }
        let mut buf = vec![0u8; total_file_len];

        // mach_header_64 (32 bytes)
        buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        buf[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        buf[8..12].copy_from_slice(&0u32.to_le_bytes()); // cpusubtype
        buf[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
        buf[16..20].copy_from_slice(&ncmds.to_le_bytes());
        buf[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
        buf[24..28].copy_from_slice(&0u32.to_le_bytes()); // flags
        buf[28..32].copy_from_slice(&0u32.to_le_bytes()); // reserved

        let mut off = 32usize;
        for &(name, vmaddr, vmsize, fileoff, filesize, initprot) in segments {
            buf[off..off + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&SEG64_CMD_SIZE.to_le_bytes());
            let name_bytes = name.as_bytes();
            let copy_len = name_bytes.len().min(16);
            buf[off + 8..off + 8 + copy_len].copy_from_slice(&name_bytes[..copy_len]);
            buf[off + 24..off + 32].copy_from_slice(&vmaddr.to_le_bytes());
            buf[off + 32..off + 40].copy_from_slice(&vmsize.to_le_bytes());
            buf[off + 40..off + 48].copy_from_slice(&fileoff.to_le_bytes());
            buf[off + 48..off + 56].copy_from_slice(&filesize.to_le_bytes());
            buf[off + 56..off + 60].copy_from_slice(&initprot.to_le_bytes()); // maxprot
            buf[off + 60..off + 64].copy_from_slice(&initprot.to_le_bytes()); // initprot
            // nsects = 0, flags = 0
            off += SEG64_CMD_SIZE as usize;
        }
        buf
    }

    #[test]
    fn macho_linkedit_classified_as_other_not_rodata() {
        let macho = build_synthetic_macho64(&[
            ("__PAGEZERO", 0x0, 0x1_0000_0000, 0, 0, 0),
            ("__TEXT", 0x1_0000_0000, 0x4000, 0, 0x4000, 5), // R+X
            ("__RODATA", 0x1_0000_4000, 0x4000, 0x4000, 0x1000, 1), // R
            ("__DATA_CONST", 0x1_0000_8000, 0x4000, 0x5000, 0x1000, 3), // R+W
            ("__LINKEDIT", 0x1_0000_C000, 0x4000, 0x6000, 0x800, 1), // R (linker metadata)
        ]);

        let file = File::parse(macho.as_slice()).expect("valid synthetic Mach-O");
        let segs = extract_segments(&file, 0);

        // `__PAGEZERO` is skipped.
        assert!(segs.iter().all(|s| s.va != 0));

        let kind_at = |va: u64| {
            segs.iter()
                .find(|s| s.va == va)
                .map(|s| s.kind)
                .expect("segment at expected VA")
        };

        assert_eq!(kind_at(0x1_0000_0000), SegKind::Code);
        assert_eq!(kind_at(0x1_0000_4000), SegKind::RoData);
        assert_eq!(kind_at(0x1_0000_8000), SegKind::Data);
        // `__LINKEDIT` (both file-backed part and page-aligned zero tail) must be `Other`,
        // never `RoData` or `Bss`.
        let linkedit_segs: Vec<_> = segs
            .iter()
            .filter(|s| s.va >= 0x1_0000_C000 && s.va < 0x1_0001_0000)
            .collect();
        assert!(!linkedit_segs.is_empty());
        for seg in &linkedit_segs {
            assert_eq!(
                seg.kind,
                SegKind::Other,
                "unexpected kind for __LINKEDIT: {seg:?}"
            );
        }
        assert!(
            segs.iter()
                .filter(|s| s.kind == SegKind::RoData)
                .all(|s| s.va == 0x1_0000_4000)
        );

        // Read-only `__DATA_CONST` (`initprot = 1`) remains `RoData`, while `__LINKEDIT` stays `Other`.
        let macho_ro_data_const = build_synthetic_macho64(&[
            ("__TEXT", 0x1_0000_0000, 0x4000, 0, 0x4000, 5),
            ("__DATA_CONST", 0x1_0000_4000, 0x4000, 0x4000, 0x1000, 1),
            ("__LINKEDIT", 0x1_0000_8000, 0x4000, 0x5000, 0x800, 1),
        ]);
        let file2 = File::parse(macho_ro_data_const.as_slice()).expect("valid Mach-O");
        let segs2 = extract_segments(&file2, 0);
        assert_eq!(
            segs2.iter().find(|s| s.va == 0x1_0000_4000).unwrap().kind,
            SegKind::RoData
        );
        assert_eq!(
            segs2.iter().find(|s| s.va == 0x1_0000_8000).unwrap().kind,
            SegKind::Other
        );
    }
}
