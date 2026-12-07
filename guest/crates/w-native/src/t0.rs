#![forbid(unsafe_code)]

//! T0 Fast Indexing (`docs/ARCHITECTURE.md` §8.2, budget `< 2 s` per binary).
//!
//! Parses ELF (`x86_64`, `aarch64`), Mach-O (`x86_64`, `arm64`, `arm64e`), and PE
//! (`x86_64`) slices using `object`, `gimli` (`.eh_frame`), `macho-unwind-info`
//! (`__unwind_info`), Clean-room #3 (`LC_DYLD_CHAINED_FIXUPS`, `LC_FUNCTION_STARTS`,
//! `LC_CODE_SIGNATURE`), PE `.pdata`, ASCII/UTF-16LE string scanning, packer/entropy
//! heuristics, and `auditable-info` provenance counts.
//!
//! Redaction guarantee (`INV-RED-1..7`, `INV-DB-5`): zero raw strings, symbol names,
//! section names, or crate names escape this module.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use gimli::{BaseAddresses, CieOrFde, EhFrame, LittleEndian, UnwindSection};
use lyse_disasm::{CodeRegion, Isa, Seed, SeedKind};
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::wire::{
    ErrorCode, ImpRecord, MAX_IMPS, MAX_SEGS, MAX_STRS, SegKind, SegRecord, StrRecord, TypedError,
};
use macho_unwind_info::UnwindInfo;
use object::elf::{PF_R, PF_W, PF_X, PT_LOAD, SHF_EXECINSTR, SHF_WRITE};
use object::pe::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE};
use object::read::elf::ProgramHeader;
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
    pub isa: Isa,
    pub segs: Vec<SegRecord>,
    pub strs: Vec<StrRecord>,
    pub imps: Vec<ImpRecord>,
    pub code_regions: Vec<CodeRegionSpan>,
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
        self.code_regions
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
}

/// Map Wave 1 [`TargetFormatIsa`] to [`lyse_disasm::Isa`].
pub fn isa_for_format(format: TargetFormatIsa) -> Result<Isa, TypedError> {
    match format {
        TargetFormatIsa::ElfX86_64 | TargetFormatIsa::MachoX86_64 | TargetFormatIsa::PeX86_64 => {
            Ok(Isa::X86_64)
        }
        TargetFormatIsa::ElfAarch64
        | TargetFormatIsa::MachoArm64
        | TargetFormatIsa::MachoArm64e => Ok(Isa::Aarch64),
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

fn push_seg_with_bss_split(
    segs: &mut Vec<SegRecord>,
    va: u64,
    mem_size: u64,
    file_off: u64,
    file_size: u64,
    perms: u8,
    slice_offset: u64,
) {
    if mem_size == 0 || segs.len() >= MAX_SEGS {
        return;
    }
    let clamped_file_size = file_size.min(mem_size);
    if clamped_file_size > 0 {
        let kind = classify_seg_kind(perms, clamped_file_size, clamped_file_size);
        segs.push(SegRecord {
            va,
            size: clamped_file_size,
            file_off,
            file_size: clamped_file_size,
            perms: perms & 0x7,
            kind,
            slice_offset,
        });
    }
    if mem_size > clamped_file_size && segs.len() < MAX_SEGS {
        let bss_va = va.saturating_add(clamped_file_size);
        let bss_size = mem_size - clamped_file_size;
        segs.push(SegRecord {
            va: bss_va,
            size: bss_size,
            file_off: 0,
            file_size: 0,
            perms: perms & 0x7,
            kind: SegKind::Bss,
            slice_offset,
        });
    }
}

fn extract_segments(file: &File<'_>, slice_offset: u64) -> Vec<SegRecord> {
    let mut segs = Vec::new();

    match file {
        File::Elf64(elf) => {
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
                    &mut segs,
                    ph.p_vaddr(endian),
                    ph.p_memsz(endian),
                    ph.p_offset(endian),
                    ph.p_filesz(endian),
                    perms,
                    slice_offset,
                );
            }
            if !found_load {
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
                push_seg_with_bss_split(
                    &mut segs,
                    seg.address(),
                    mem_size,
                    file_off,
                    file_size,
                    perms,
                    slice_offset,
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
                sec.address(),
                mem_size,
                file_off,
                file_size,
                perms,
                slice_offset,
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

    let eh_frame = EhFrame::new(data, LittleEndian);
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

/// Inspect stub sections (`.plt`, `.plt.sec`, `__stubs`, `__auth_stubs`) to resolve
/// indirect jumps to GOT/import slots. This maps stub VAs to their target import
/// metadata (so calls to `bl _exit` or `call printf@plt` get `CallKind::Import`,
/// `SafeToken` resolution, and `noreturn` hints!).
fn resolve_stub_imports(
    isa: Isa,
    slice_bytes: &[u8],
    code_regions: &[CodeRegionSpan],
    sym_by_va: &mut HashMap<u64, RedactedSymMeta>,
    noreturn: &mut Vec<u64>,
    seeds: &mut Vec<Seed>,
) {
    let dec = lyse_disasm::decoder_for(isa);
    let mut resolved_stubs: Vec<(u64, RedactedSymMeta)> = Vec::new();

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

                    for step in 0..5 {
                        let pos = off + step * 4;
                        if pos + 4 > bytes.len() {
                            break;
                        }
                        let va = span.va.wrapping_add(pos as u64);
                        let insn = dec.decode(va, &bytes[pos..pos + 4]);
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
                        resolved_stubs.push((stub_va, meta));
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
                        resolved_stubs.push((stub_va, meta));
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
        }
    }

    for (stub_va, meta) in resolved_stubs {
        sym_by_va.entry(stub_va).or_insert(meta);
        if meta.is_noreturn {
            noreturn.push(stub_va);
        }
    }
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
        } else if sec_bytes.len() >= 4096 {
            let ent = shannon_entropy(sec_bytes);
            if ent >= 7.6 {
                metadata.packer_flags.insert(PackerFlag::HighDataEntropy);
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
                let meta = RedactedSymMeta {
                    handle: bind.sym_handle,
                    safe_token: bind.safe_token,
                    is_import: true,
                    is_noreturn: bind.is_noreturn,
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
                    });
                }
            }
        }
    }

    // Symbol table & dynamic symbol table.
    let mut dyn_sym_meta_by_index: HashMap<object::SymbolIndex, RedactedSymMeta> = HashMap::new();
    for sym in file.dynamic_symbols() {
        let raw_name = sym.name_bytes().unwrap_or(b"");
        if raw_name.is_empty() {
            continue;
        }
        let name_str = std::str::from_utf8(raw_name).unwrap_or("");
        let va = sym.address();
        let loc = if va != 0 {
            HandleLoc::Va(va)
        } else {
            HandleLoc::FileOff(sym.index().0 as u64)
        };
        let handle = canonical_sym_handle(loc, raw_name);
        let safe_token = match_safe_token(name_str, &demangler);
        let is_nr = is_known_noreturn(name_str, &demangler);
        let is_imp = sym.is_undefined();
        let meta = RedactedSymMeta {
            handle,
            safe_token,
            is_import: is_imp,
            is_noreturn: is_nr,
        };
        dyn_sym_meta_by_index.insert(sym.index(), meta);
        if va != 0 {
            sym_by_va.entry(va).or_insert(meta);
            if is_nr {
                noreturn.push(va);
            }
            if sym.is_definition() && sym.kind() == SymbolKind::Text {
                seeds.push(Seed {
                    va,
                    kind: SeedKind::Symbol,
                });
            }
        }
    }

    for sym in file.symbols() {
        let raw_name = sym.name_bytes().unwrap_or(b"");
        let va = sym.address();
        if va == 0 {
            continue;
        }
        if !raw_name.is_empty() {
            let name_str = std::str::from_utf8(raw_name).unwrap_or("");
            let handle = canonical_sym_handle(HandleLoc::Va(va), raw_name);
            let safe_token = match_safe_token(name_str, &demangler);
            let is_nr = is_known_noreturn(name_str, &demangler);
            let meta = RedactedSymMeta {
                handle,
                safe_token,
                is_import: sym.is_undefined(),
                is_noreturn: is_nr,
            };
            sym_by_va.entry(va).or_insert(meta);
            if is_nr {
                noreturn.push(va);
            }
        }
        if sym.is_definition()
            && (sym.kind() == SymbolKind::Text
                || code_regions
                    .iter()
                    .any(|r| va >= r.va && va < r.va + (r.file_end - r.file_start) as u64))
        {
            seeds.push(Seed {
                va,
                kind: SeedKind::Symbol,
            });
        }
    }

    // Exports (PE / Mach-O / ELF).
    if let Ok(exports) = file.exports() {
        for exp in exports.flatten() {
            let ExportTarget::Address { address: va, .. } = exp.target() else {
                continue;
            };
            if va == 0 {
                continue;
            }
            let raw_name: &[u8] = match exp.name() {
                NameOrOrdinal::Name(bytes) => bytes,
                NameOrOrdinal::Ordinal(_) => b"",
            };
            if !raw_name.is_empty() {
                let name_str = std::str::from_utf8(raw_name).unwrap_or("");
                let handle = canonical_sym_handle(HandleLoc::Va(va), raw_name);
                let safe_token = match_safe_token(name_str, &demangler);
                let is_nr = is_known_noreturn(name_str, &demangler);
                sym_by_va.entry(va).or_insert(RedactedSymMeta {
                    handle,
                    safe_token,
                    is_import: false,
                    is_noreturn: is_nr,
                });
            }
            if code_regions
                .iter()
                .any(|r| va >= r.va && va < r.va + (r.file_end - r.file_start) as u64)
            {
                seeds.push(Seed {
                    va,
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
                && let Some(&meta) = dyn_sym_meta_by_index.get(&idx)
            {
                sym_by_va.insert(rel_va, meta);
                if meta.is_noreturn {
                    noreturn.push(rel_va);
                }
                if meta.is_import && imps_by_va.len() < MAX_IMPS {
                    let handle = Handle {
                        kind: HandleKind::Sym,
                        loc: HandleLoc::Va(rel_va),
                        hash6: meta.handle.hash6,
                    };
                    imps_by_va.entry(rel_va).or_insert(ImpRecord {
                        handle,
                        va: rel_va,
                        safe_token: meta.safe_token,
                    });
                }
            }
        }
    }

    // High-level `object::Object::imports()` (PE IAT, classic Mach-O, ELF fallback).
    if let Ok(imports) = file.imports() {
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
            let name_str = std::str::from_utf8(raw_name).unwrap_or("");
            let safe_token = match_safe_token(name_str, &demangler);
            let is_nr = is_known_noreturn(name_str, &demangler);

            // Check if this import was already recorded via chained fixups or dynamic relocs.
            let probe_hash =
                Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::Va(0), raw_name).hash6;
            let already_seen = imps_by_va.values().any(|r| r.handle.hash6 == probe_hash);
            if already_seen {
                continue;
            }

            let synth_va = 0u64;
            let handle = canonical_sym_handle(HandleLoc::FileOff(idx as u64), raw_name);
            let key = (idx as u64) << 1 | 1; // avoid colliding with VA 0
            imps_by_va.entry(key).or_insert(ImpRecord {
                handle,
                va: synth_va,
                safe_token,
            });
            let _ = is_nr;
        }
    }

    // Resolve `.plt` / `__stubs` entries to their GOT import slots.
    resolve_stub_imports(
        isa,
        slice_bytes,
        &code_regions,
        &mut sym_by_va,
        &mut noreturn,
        &mut seeds,
    );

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

    // 6. Rust `auditable-info` provenance count (typed integer only, never crate names).
    if let Ok(audit) = auditable_info::audit_info_from_slice(slice_bytes, 8 * 1024 * 1024) {
        metadata.rust_auditable_pkg_count = u32::try_from(audit.packages.len()).ok();
    }

    // Deduplicate and sort outputs deterministically.
    code_regions.sort_by_key(|r| (r.va, r.file_start));
    seeds.sort();
    seeds.dedup();
    relocs.sort();
    relocs.dedup();
    noreturn.sort();
    noreturn.dedup();
    strs.sort_by_key(|s| (s.va.unwrap_or(u64::MAX), s.file_off));
    let imps: Vec<ImpRecord> = imps_by_va.into_values().take(MAX_IMPS).collect();

    Ok(T0Output {
        format,
        isa,
        segs,
        strs,
        imps,
        code_regions,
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
}
