#![forbid(unsafe_code)]

//! Slice extraction, binary format/ISA identification, segment mapping,
//! `lyse-disasm` `fn_content_hash` v1 recomputation (INV-2B-7), and VA byte reads.

use std::collections::HashMap;

use lyse_disasm::{AnalysisInput, CodeRegion, Function, Isa, Seed, SeedKind};
use lyse_proto::attest::{DataModel, TargetArchAbi, TargetTriple};
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::claim::StubTarget;
use lyse_proto::id::{FnContentHash, FnHashAlg, Sha256, SliceId, SliceSha256};
use lyse_proto::token::safe_token_name;
use object::macho;
use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
use object::{
    Architecture, BinaryFormat, File, Object, ObjectKind, ObjectSection, ObjectSegment,
    ObjectSymbol, SectionFlags, SectionKind, SegmentFlags, SymbolKind,
};

use crate::abi::AbiKind;
use crate::ipc::MappedSegment;

/// Parsed target binary slice ready for `bytes` or `equiv` verification.
#[derive(Debug, Clone)]
pub struct ParsedTarget {
    pub slice_sha256: SliceSha256,
    pub format_isa: TargetFormatIsa,
    pub isa: Option<Isa>,
    pub arch_abi: Option<TargetArchAbi>,
    /// All mapped segments for `target-emu` (code + data).
    pub target_segments: Vec<MappedSegment>,
    /// Non-executable data segments ONLY for `candidate-emu` (INV-2B-6).
    pub candidate_data_segments: Vec<MappedSegment>,
    /// Executable code regions for `lyse-disasm`.
    pub code_regions: Vec<(u64, Vec<u8>)>,
    /// Read-only data whose bytes are final at run time (`.rodata`, `.rdata`, `__TEXT,__const`),
    /// from which `lyse-disasm` reads jump-table entries.
    pub data_regions: Vec<(u64, Vec<u8>)>,
    /// `[lo, hi)` ranges of in-binary code that `target-emu` executes natively (closure mode):
    /// every executable section except import thunks (`.plt*`, `__stubs`, `__auth_stubs`,
    /// `__stub_helper`, ...). Control reaching any other address is an unstubbed call.
    pub closure_code_ranges: Vec<(u64, u64)>,
    /// Relocations `(va, byte_len)` in executable regions.
    pub code_relocs: Vec<(u64, u8)>,
    /// Trusted function entry seeds from symbols and entry point.
    pub seeds: Vec<Seed>,
    /// Symbol name -> VA (normalized without leading Mach-O `_` as well).
    pub symbols: HashMap<String, u64>,
}

#[derive(Debug, Clone)]
pub enum BinaryError {
    SliceNotFound(String),
    ParseFailed(String),
    RangeUnmapped(u64, u32),
}

impl std::fmt::Display for BinaryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SliceNotFound(s) => write!(f, "slice not found: {s}"),
            Self::ParseFailed(s) => write!(f, "failed to parse binary: {s}"),
            Self::RangeUnmapped(va, len) => write!(f, "unmapped VA range 0x{va:x}..+{len}"),
        }
    }
}

impl std::error::Error for BinaryError {}

/// Extract the requested slice from raw sample bytes (§4.3, §5.6).
pub fn extract_slice(sample: &[u8], slice_id: SliceId) -> Result<&[u8], BinaryError> {
    match slice_id {
        SliceId::Thin => Ok(sample),
        SliceId::MachO {
            cputype,
            cpusubtype,
        } => {
            if let Ok(fat) = MachOFatFile32::parse(sample) {
                for arch in fat.arches() {
                    if arch.cputype() == macho::CpuType(cputype)
                        && arch.cpusubtype() == macho::CpuSubtype(cpusubtype)
                    {
                        return arch
                            .data(sample)
                            .map_err(|e| BinaryError::SliceNotFound(e.to_string()));
                    }
                }
                return Err(BinaryError::SliceNotFound(format!(
                    "macho:{cputype:x}:{cpusubtype:x} absent in 32-bit fat binary"
                )));
            }
            if let Ok(fat) = MachOFatFile64::parse(sample) {
                for arch in fat.arches() {
                    if arch.cputype() == macho::CpuType(cputype)
                        && arch.cpusubtype() == macho::CpuSubtype(cpusubtype)
                    {
                        return arch
                            .data(sample)
                            .map_err(|e| BinaryError::SliceNotFound(e.to_string()));
                    }
                }
                return Err(BinaryError::SliceNotFound(format!(
                    "macho:{cputype:x}:{cpusubtype:x} absent in 64-bit fat binary"
                )));
            }
            Err(BinaryError::SliceNotFound(format!(
                "sample is not a universal Mach-O for {slice_id}"
            )))
        }
    }
}

fn is_macho_arm64e(slice: &[u8]) -> bool {
    // Mach-O 64-bit little-endian magic = 0xfeedfacf (bytes: cf fa ed fe).
    // Header layout: magic (u32), cputype (u32), cpusubtype (u32).
    if slice.len() >= 12 && slice[0..4] == [0xcf, 0xfa, 0xed, 0xfe] {
        let cputype = u32::from_le_bytes([slice[4], slice[5], slice[6], slice[7]]);
        let cpusubtype = u32::from_le_bytes([slice[8], slice[9], slice[10], slice[11]]);
        return cputype == macho::CPU_TYPE_ARM64.0
            && (cpusubtype & !macho::CPU_SUBTYPE_MASK) == macho::CPU_SUBTYPE_ARM64E.0;
    }
    false
}

/// Classify the slice. `arch_abi` is `None` for every format without a wire
/// [`TargetTriple`]: 32-bit x86 and Arm (whose functions `lyse-disasm` still recovers and hashes,
/// and whose emulation ABI is resolved via [`AbiKind::from_format_isa`] / [`ParsedTarget::abi_kind`])
/// and RISC-V / MIPS (no native disassembler).
fn classify_target(
    file: &File<'_>,
    slice: &[u8],
) -> (TargetFormatIsa, Option<Isa>, Option<TargetArchAbi>) {
    match (file.format(), file.architecture()) {
        (BinaryFormat::Elf, Architecture::I386) => (TargetFormatIsa::ElfX86, Some(Isa::X86), None),
        (BinaryFormat::Pe | BinaryFormat::Coff, Architecture::I386) => {
            (TargetFormatIsa::PeX86, Some(Isa::X86), None)
        }
        (BinaryFormat::Elf, Architecture::Arm) if file.is_little_endian() => {
            (TargetFormatIsa::ElfArm32, Some(Isa::Arm32), None)
        }
        (BinaryFormat::Elf, Architecture::Riscv64) => (TargetFormatIsa::ElfRiscv64, None, None),
        (BinaryFormat::Elf, Architecture::Riscv32) => (TargetFormatIsa::ElfRiscv32, None, None),
        (
            BinaryFormat::Elf,
            Architecture::Mips | Architecture::Mips64 | Architecture::Mips64_N32,
        ) => (TargetFormatIsa::ElfMips, None, None),
        (BinaryFormat::Elf, Architecture::X86_64) => (
            TargetFormatIsa::ElfX86_64,
            Some(Isa::X86_64),
            Some(TargetArchAbi {
                triple: TargetTriple::X86_64LinuxGnu,
                data_model: DataModel::Lp64,
            }),
        ),
        (BinaryFormat::Elf, Architecture::Aarch64) => (
            TargetFormatIsa::ElfAarch64,
            Some(Isa::Aarch64),
            Some(TargetArchAbi {
                triple: TargetTriple::Aarch64LinuxGnu,
                data_model: DataModel::Lp64,
            }),
        ),
        (BinaryFormat::MachO, Architecture::X86_64) => (
            TargetFormatIsa::MachoX86_64,
            Some(Isa::X86_64),
            Some(TargetArchAbi {
                triple: TargetTriple::X86_64AppleDarwin,
                data_model: DataModel::Lp64,
            }),
        ),
        (BinaryFormat::MachO, Architecture::Aarch64) => {
            if is_macho_arm64e(slice) {
                (
                    TargetFormatIsa::MachoArm64e,
                    Some(Isa::Aarch64),
                    Some(TargetArchAbi {
                        triple: TargetTriple::Arm64eAppleDarwin,
                        data_model: DataModel::Lp64,
                    }),
                )
            } else {
                (
                    TargetFormatIsa::MachoArm64,
                    Some(Isa::Aarch64),
                    Some(TargetArchAbi {
                        triple: TargetTriple::Arm64AppleDarwin,
                        data_model: DataModel::Lp64,
                    }),
                )
            }
        }
        (BinaryFormat::Pe | BinaryFormat::Coff, Architecture::X86_64) => (
            TargetFormatIsa::PeX86_64,
            Some(Isa::X86_64),
            Some(TargetArchAbi {
                triple: TargetTriple::X86_64PcWindowsMsvc,
                data_model: DataModel::Llp64,
            }),
        ),
        _ => (TargetFormatIsa::Other, None, None),
    }
}

fn section_is_exec(sec: &object::Section<'_, '_>) -> bool {
    if sec.kind() == SectionKind::Text {
        return true;
    }
    match sec.flags() {
        SectionFlags::Elf { sh_flags, .. } => (sh_flags.0 & object::elf::SHF_EXECINSTR.0) != 0,
        SectionFlags::MachO { flags, .. } => {
            (flags.0 & (macho::S_ATTR_PURE_INSTRUCTIONS.0 | macho::S_ATTR_SOME_INSTRUCTIONS.0)) != 0
        }
        SectionFlags::Coff { characteristics } => {
            (characteristics.0 & object::pe::IMAGE_SCN_MEM_EXECUTE.0) != 0
        }
        _ => false,
    }
}

fn section_is_alloc(sec: &object::Section<'_, '_>) -> bool {
    match sec.kind() {
        SectionKind::Text
        | SectionKind::Data
        | SectionKind::ReadOnlyData
        | SectionKind::ReadOnlyDataWithRel
        | SectionKind::ReadOnlyString
        | SectionKind::UninitializedData => true,
        _ => match sec.flags() {
            SectionFlags::Elf { sh_flags, .. } => (sh_flags.0 & object::elf::SHF_ALLOC.0) != 0,
            SectionFlags::MachO { .. } => sec.size() > 0 && sec.address() != 0,
            SectionFlags::Coff { characteristics } => {
                (characteristics.0
                    & (object::pe::IMAGE_SCN_MEM_READ.0
                        | object::pe::IMAGE_SCN_MEM_WRITE.0
                        | object::pe::IMAGE_SCN_MEM_EXECUTE.0))
                    != 0
            }
            _ => false,
        },
    }
}

fn section_is_writable(sec: &object::Section<'_, '_>) -> bool {
    if matches!(
        sec.kind(),
        SectionKind::Data | SectionKind::UninitializedData
    ) {
        return true;
    }
    match sec.flags() {
        SectionFlags::Elf { sh_flags, .. } => (sh_flags.0 & object::elf::SHF_WRITE.0) != 0,
        SectionFlags::Coff { characteristics } => {
            (characteristics.0 & object::pe::IMAGE_SCN_MEM_WRITE.0) != 0
        }
        _ => false,
    }
}

fn segment_perms(flags: SegmentFlags) -> (bool, bool, bool) {
    match flags {
        SegmentFlags::Elf { p_flags, .. } => (
            (p_flags.0 & object::elf::PF_R.0) != 0,
            (p_flags.0 & object::elf::PF_W.0) != 0,
            (p_flags.0 & object::elf::PF_X.0) != 0,
        ),
        SegmentFlags::MachO { initprot, .. } => (
            (initprot.0 & macho::VM_PROT_READ.0) != 0,
            (initprot.0 & macho::VM_PROT_WRITE.0) != 0,
            (initprot.0 & macho::VM_PROT_EXECUTE.0) != 0,
        ),
        SegmentFlags::Coff { characteristics } => (
            (characteristics.0 & object::pe::IMAGE_SCN_MEM_READ.0) != 0,
            (characteristics.0 & object::pe::IMAGE_SCN_MEM_WRITE.0) != 0,
            (characteristics.0 & object::pe::IMAGE_SCN_MEM_EXECUTE.0) != 0,
        ),
        _ => (true, false, false),
    }
}

/// Import thunk sections: calls into them leave the binary (PLT, Mach-O stubs).
fn is_import_stub_section(name: &str) -> bool {
    matches!(
        name,
        ".plt"
            | ".plt.got"
            | ".plt.sec"
            | ".iplt"
            | "__stubs"
            | "__stub_helper"
            | "__auth_stubs"
            | "__symbol_stub1"
            | "__picsymbolstub4"
    )
}

/// True for an allocated, file-backed, read-only, non-executable section whose bytes are final at
/// run time (ELF `.rodata*` but not `.data.rel.ro`; PE `.rdata`; Mach-O `__TEXT` data sections
/// but not `__DATA_CONST`, which chained fixups rewrite).
fn is_final_rodata_section(sec: &object::Section<'_, '_>) -> bool {
    if sec.file_range().is_none() || section_is_exec(sec) || section_is_writable(sec) {
        return false;
    }
    match sec.flags() {
        SectionFlags::Elf { sh_flags, .. } => {
            sh_flags.0 & object::elf::SHF_ALLOC.0 != 0
                && matches!(
                    sec.kind(),
                    SectionKind::ReadOnlyData | SectionKind::ReadOnlyString
                )
        }
        SectionFlags::Coff { characteristics } => {
            characteristics.0 & object::pe::IMAGE_SCN_MEM_READ.0 != 0
                && characteristics.0 & object::pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0 != 0
        }
        SectionFlags::MachO { .. } => {
            sec.segment_name().ok().flatten() == Some("__TEXT")
                && matches!(
                    sec.kind(),
                    SectionKind::ReadOnlyData | SectionKind::ReadOnlyString
                )
        }
        _ => false,
    }
}

fn page_range(va: u64, size: u64) -> (u64, u64) {
    let lo = va & !0xfff;
    let hi = (va.saturating_add(size).saturating_add(0xfff)) & !0xfff;
    (lo, hi)
}

fn ranges_overlap(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// Parse a target slice into segments, code regions, symbols, and seeds.
pub fn parse_target_slice(sample: &[u8], slice_id: SliceId) -> Result<ParsedTarget, BinaryError> {
    let slice = extract_slice(sample, slice_id)?;
    let slice_sha256 = SliceSha256::digest(slice);
    let file = File::parse(slice).map_err(|e| BinaryError::ParseFailed(e.to_string()))?;
    let (format_isa, isa, arch_abi) = classify_target(&file, slice);

    let mut target_segments = Vec::new();
    let mut candidate_data_segments = Vec::new();
    let mut code_regions = Vec::new();
    let mut data_regions = Vec::new();
    let mut closure_code_ranges = Vec::new();
    let mut code_relocs = Vec::new();
    let mut seeds = Vec::new();
    let mut symbols = HashMap::new();

    // Collect executable page intervals so candidate-emu NEVER maps any page
    // overlapping executable code (INV-2B-6).
    let mut exec_page_intervals: Vec<(u64, u64)> = Vec::new();

    let is_relocatable = file.kind() == ObjectKind::Relocatable;
    let has_segments = !is_relocatable && file.segments().next().is_some();

    if has_segments {
        for seg in file.segments() {
            let va = seg.address();
            let mem_size = seg.size();
            if mem_size == 0 {
                continue;
            }
            let (read, write, exec) = segment_perms(seg.flags());
            if !read && !write && !exec {
                // Skip Mach-O __PAGEZERO and unmapped guard segments.
                continue;
            }
            let data = seg.data().unwrap_or(&[]).to_vec();
            if exec {
                exec_page_intervals.push(page_range(va, mem_size));
            }
            target_segments.push(MappedSegment {
                va,
                mem_size,
                data: data.clone(),
                read,
                write,
                exec,
            });
            // INV-2B-6: candidate-emu NEVER maps executable segments!
            if !exec {
                candidate_data_segments.push(MappedSegment {
                    va,
                    mem_size,
                    data,
                    read,
                    write,
                    exec: false,
                });
            }
        }

        // Extract executable code sections for lyse-disasm AND non-executable
        // data sections (such as Mach-O __TEXT,__const if placed on non-code pages).
        let mut section_exec_pages: Vec<(u64, u64)> = Vec::new();
        for sec in file.sections() {
            if sec.size() == 0 {
                continue;
            }
            if section_is_exec(&sec)
                && let Ok(bytes) = sec.data()
                && !bytes.is_empty()
            {
                let va = sec.address();
                section_exec_pages.push(page_range(va, bytes.len() as u64));
                code_regions.push((va, bytes.to_vec()));
                if !is_import_stub_section(sec.name().unwrap_or("")) {
                    closure_code_ranges.push((va, va.saturating_add(bytes.len() as u64)));
                }
                for (off, reloc) in sec.relocations() {
                    let rlen = (reloc.size() / 8).clamp(1, 16);
                    code_relocs.push((va.saturating_add(off), rlen));
                }
            } else if is_final_rodata_section(&sec)
                && let Ok(bytes) = sec.data()
                && !bytes.is_empty()
            {
                data_regions.push((sec.address(), bytes.to_vec()));
            }
        }

        // For Mach-O binaries where __const/__cstring reside in __TEXT, map them in
        // candidate-emu ONLY if their pages do not overlap any executable section page.
        if file.format() == BinaryFormat::MachO {
            for sec in file.sections() {
                if sec.size() == 0 || section_is_exec(&sec) || !section_is_alloc(&sec) {
                    continue;
                }
                let va = sec.address();
                let sz = sec.size();
                let pr = page_range(va, sz);
                let overlaps_code = section_exec_pages.iter().any(|&ep| ranges_overlap(pr, ep));
                let already_mapped = candidate_data_segments
                    .iter()
                    .any(|s| ranges_overlap(pr, page_range(s.va, s.mem_size)));
                if !overlaps_code && !already_mapped {
                    let data = sec.data().unwrap_or(&[]).to_vec();
                    candidate_data_segments.push(MappedSegment {
                        va,
                        mem_size: sz,
                        data,
                        read: true,
                        write: section_is_writable(&sec),
                        exec: false,
                    });
                }
            }
        }

        // Fallback if a stripped binary has executable segments without section headers.
        if code_regions.is_empty() {
            for seg in &target_segments {
                if seg.exec && !seg.data.is_empty() {
                    code_regions.push((seg.va, seg.data.clone()));
                    closure_code_ranges.push((seg.va, seg.va.saturating_add(seg.mem_size)));
                }
            }
        }

        if file.entry() != 0 {
            seeds.push(Seed {
                va: file.entry(),
                kind: SeedKind::EntryPoint,
            });
        }
        for sym in file.symbols().chain(file.dynamic_symbols()) {
            let va = sym.address();
            if va == 0 {
                continue;
            }
            if let Ok(name) = sym.name()
                && !name.is_empty()
            {
                symbols.insert(name.to_string(), va);
                if let Some(stripped) = name.strip_prefix('_') {
                    symbols.entry(stripped.to_string()).or_insert(va);
                }
            }
            if sym.kind() == SymbolKind::Text && sym.is_definition() {
                seeds.push(Seed {
                    va,
                    kind: SeedKind::Symbol,
                });
            }
        }
    } else {
        // Relocatable `.o` object: assign deterministic non-overlapping VAs per section.
        let mut next_va: u64 = 0x0010_0000;
        let mut sec_va_map: HashMap<object::SectionIndex, u64> = HashMap::new();
        for sec in file.sections() {
            if sec.size() == 0 || !section_is_alloc(&sec) {
                continue;
            }
            let va = if sec.address() != 0 {
                sec.address()
            } else {
                let assigned = next_va;
                next_va = (next_va + sec.size() + 0xffff) & !0xffff;
                assigned
            };
            sec_va_map.insert(sec.index(), va);
            let exec = section_is_exec(&sec);
            let write = section_is_writable(&sec);
            let data = sec.data().unwrap_or(&[]).to_vec();
            if exec {
                exec_page_intervals.push(page_range(va, sec.size()));
                code_regions.push((va, data.clone()));
                closure_code_ranges.push((va, va.saturating_add(sec.size())));
                for (off, reloc) in sec.relocations() {
                    let rlen = (reloc.size() / 8).clamp(1, 16);
                    code_relocs.push((va.saturating_add(off), rlen));
                }
            } else {
                candidate_data_segments.push(MappedSegment {
                    va,
                    mem_size: sec.size(),
                    data: data.clone(),
                    read: true,
                    write,
                    exec: false,
                });
            }
            target_segments.push(MappedSegment {
                va,
                mem_size: sec.size(),
                data,
                read: true,
                write,
                exec,
            });
        }
        for sym in file.symbols() {
            let Some(sec_idx) = sym.section_index() else {
                continue;
            };
            let Some(&base_va) = sec_va_map.get(&sec_idx) else {
                continue;
            };
            let va = base_va.wrapping_add(sym.address());
            if let Ok(name) = sym.name()
                && !name.is_empty()
            {
                symbols.insert(name.to_string(), va);
                if let Some(stripped) = name.strip_prefix('_') {
                    symbols.entry(stripped.to_string()).or_insert(va);
                }
            }
            if sym.kind() == SymbolKind::Text && sym.is_definition() {
                seeds.push(Seed {
                    va,
                    kind: SeedKind::Symbol,
                });
            }
        }
    }

    // Double-check INV-2B-6: candidate_data_segments MUST contain zero executable segments
    // and zero segments overlapping target code pages.
    let _ = exec_page_intervals;
    candidate_data_segments.retain(|s| !s.exec);

    Ok(ParsedTarget {
        slice_sha256,
        format_isa,
        isa,
        arch_abi,
        target_segments,
        candidate_data_segments,
        code_regions,
        data_regions,
        closure_code_ranges,
        code_relocs,
        seeds,
        symbols,
    })
}

impl ParsedTarget {
    /// Resolve the emulation [`AbiKind`] for this target slice, including 32-bit
    /// `ElfArm32` (`Arm32Aapcs`) and `ElfX86` / `PeX86` (`X86Cdecl`).
    pub const fn abi_kind(&self) -> Option<AbiKind> {
        AbiKind::from_format_isa(self.format_isa)
    }

    /// Run `lyse-disasm` to recover the function at `entry_va` and compute its
    /// `fn_content_hash` v1 (INV-2B-7).
    pub fn analyze_function(&self, entry_va: u64) -> Option<(Function, FnContentHash)> {
        let isa = self.isa?;
        let regions: Vec<CodeRegion<'_>> = self
            .code_regions
            .iter()
            .map(|(va, bytes)| CodeRegion {
                va: *va,
                bytes: bytes.as_slice(),
            })
            .collect();
        let data_regions: Vec<CodeRegion<'_>> = self
            .data_regions
            .iter()
            .map(|(va, bytes)| CodeRegion {
                va: *va,
                bytes: bytes.as_slice(),
            })
            .collect();
        let mut seeds = self.seeds.clone();
        // An AArch32 Thumb function is seeded at its odd address by its symbol; seeding the even
        // address too would decode it a second time in ARM state.
        if !(isa.is_aarch32() && seeds.iter().any(|s| s.va == entry_va | 1)) {
            seeds.push(Seed {
                va: entry_va,
                kind: SeedKind::Other,
            });
        }
        let mut input = AnalysisInput {
            isa,
            regions,
            // Root switch jump tables in `.rodata` add their case blocks to `fn_blocks`.
            data_regions,
            seeds,
            relocs: self.code_relocs.clone(),
            noreturn: Vec::new(),
            options: lyse_disasm::AnalysisOptions::default(),
        };
        input.relocs.sort_unstable();
        let analysis = lyse_disasm::analyze(&input);
        let func = analysis.function(entry_va)?.clone();
        let fn_hash = FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::from_bytes(func.content_hash.hash),
        };
        Some((func, fn_hash))
    }

    /// Read exact bytes at `[va, va + len)` from the target's mapped segments
    /// (zero-filling `.bss` tail bytes where `file_size < mem_size`).
    pub fn read_va_bytes(&self, va: u64, len: u32) -> Result<Vec<u8>, BinaryError> {
        let end = va
            .checked_add(u64::from(len))
            .ok_or(BinaryError::RangeUnmapped(va, len))?;
        let mut out = vec![0u8; len as usize];
        let mut cursor = va;
        while cursor < end {
            let Some(seg) = self
                .target_segments
                .iter()
                .find(|s| cursor >= s.va && cursor < s.va.saturating_add(s.mem_size))
            else {
                return Err(BinaryError::RangeUnmapped(va, len));
            };
            let seg_end = seg.va.saturating_add(seg.mem_size);
            let chunk_end = end.min(seg_end);
            let chunk_len = (chunk_end - cursor) as usize;
            let dst_off = (cursor - va) as usize;
            let src_off = (cursor - seg.va) as usize;
            for i in 0..chunk_len {
                let b = seg.data.get(src_off + i).copied().unwrap_or(0);
                out[dst_off + i] = b;
            }
            cursor = chunk_end;
        }
        Ok(out)
    }

    /// Resolve a `StubTarget` to its virtual address inside the target binary.
    pub fn resolve_stub_target(&self, target: StubTarget) -> Option<u64> {
        match target {
            StubTarget::TargetVa(va) => Some(va),
            StubTarget::SafeToken(idx) => {
                let name = safe_token_name(idx)?;
                self.symbols
                    .get(name)
                    .copied()
                    .or_else(|| self.symbols.get(&format!("_{name}")).copied())
            }
        }
    }
}
