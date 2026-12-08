#![forbid(unsafe_code)]

//! Wave 2 `check --mode bytes` verification (§7.4, §9.4).
//!
//! - `const` claims: resolves VA range in the target's mapped segments, compares
//!   exact bytes, computes `range-v1` SHA-256, sets `coverage = 0/0`.
//! - `impl` claims: compiles candidate C source via `clang`, and uses
//!   `objdiff-core` natively for ELF (`x86_64`, `aarch64`) and COFF/PE
//!   (`x86_64`) relocation-aware fuzzy scoring and structured instruction
//!   diffing, falling back cleanly to `object` + `lyse-disasm` relocation
//!   masking for containers that `objdiff-core` does not parse (such as Mach-O).
//! - Exact relocation-aware match -> `Verdict::Pass`; mismatch -> `Verdict::Fail`
//!   with stingy `FailFeedback` (`INV-ATT-5`) carrying only bounded numeric and
//!   structural metrics, never raw target symbol names, string literals, or
//!   target bytes.

use std::path::Path;

use lyse_disasm::{Isa, decoder_for};
use lyse_proto::attest::{
    AssumptionCode, BlockCoverage, FailFeedback, ObservableKind, TargetArchAbi, Verdict,
};
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::claim::{ConstClaimValue, ImplClaimValue};
use lyse_proto::id::{FnContentHash, Sha256};
use lyse_proto::wire::TypedVerdict;
use objdiff_core::diff::{
    Demangler, DiffObjConfig, DiffSide, FunctionRelocDiffs, InstructionDiffKind, MappingConfig,
    SymbolDiff, diff_objs,
};
use objdiff_core::obj::{
    Object as ObjdiffObject, RelocationFlags as ObjdiffRelocFlags, Section as ObjdiffSection,
    SectionData, SectionKind as ObjdiffSectionKind, Symbol as ObjdiffSymbol, SymbolFlag,
    SymbolFlagSet, SymbolKind as ObjdiffSymbolKind, read as objdiff_read,
};
use object::{Architecture, BinaryFormat, File, Object as _};

use crate::binary::ParsedTarget;
use crate::compile::{compile_candidate_object, extract_candidate_function_bytes};
use crate::coordinator::{VerifyError, candidate_failure_reason};

/// Synthetic symbol name used when wrapping raw target function bytes into an
/// `objdiff-core` left-hand `Object`. Never exposed in `FailFeedback`.
const SYNTHETIC_TARGET_SYM: &str = "__lyse_target_fn";

/// Closed structural diff kind for the first mismatching instruction or byte
/// (`INV-ATT-5`: enum discriminant only, never target bytes or names).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BytesDiffKind {
    None = 0,
    OpMismatch = 1,
    ArgMismatch = 2,
    Replace = 3,
    Delete = 4,
    Insert = 5,
    ByteMismatch = 6,
    LengthMismatch = 7,
}

impl BytesDiffKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::OpMismatch),
            2 => Some(Self::ArgMismatch),
            3 => Some(Self::Replace),
            4 => Some(Self::Delete),
            5 => Some(Self::Insert),
            6 => Some(Self::ByteMismatch),
            7 => Some(Self::LengthMismatch),
            _ => None,
        }
    }

    fn from_objdiff(kind: InstructionDiffKind) -> Self {
        match kind {
            InstructionDiffKind::None => Self::None,
            InstructionDiffKind::OpMismatch => Self::OpMismatch,
            InstructionDiffKind::ArgMismatch => Self::ArgMismatch,
            InstructionDiffKind::Replace => Self::Replace,
            InstructionDiffKind::Delete => Self::Delete,
            InstructionDiffKind::Insert => Self::Insert,
        }
    }
}

/// Structured diff summary for ELF/COFF `objdiff-core` (or Mach-O fallback)
/// comparisons (§7.4, §9.4).
///
/// Contains only bounded numeric metrics (`INV-ATT-5`): never raw target symbol
/// names, string literals, or target bytes.
#[derive(Debug, Clone, PartialEq)]
pub struct BytesDiffSummary {
    pub match_percent: f32,
    pub total_insns: u32,
    pub matched_insns: u32,
    pub first_mismatch_offset: Option<u64>,
    pub used_objdiff: bool,
}

impl BytesDiffSummary {
    /// True iff every instruction matched with zero mismatches.
    pub fn is_exact_match(&self) -> bool {
        self.first_mismatch_offset.is_none()
            && self.total_insns > 0
            && self.matched_insns == self.total_insns
    }
}

/// Bounded error variants for `objdiff-core` object diffing (`INV-ATT-5`:
/// carries no raw target text or diagnostics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BytesDiffError {
    UnsupportedContainer,
    ParseFailed,
    SymbolNotFound,
    DiffFailed,
}

impl std::fmt::Display for BytesDiffError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedContainer => f.write_str("unsupported object container for objdiff"),
            Self::ParseFailed => f.write_str("failed to parse object for objdiff"),
            Self::SymbolNotFound => f.write_str("no code symbol found for objdiff"),
            Self::DiffFailed => f.write_str("objdiff comparison failed"),
        }
    }
}

impl std::error::Error for BytesDiffError {}

/// Execute `check --mode bytes` for a `const` claim (§7.4).
pub fn check_const_bytes(
    nonce: [u8; 32],
    target: &ParsedTarget,
    arch_abi: TargetArchAbi,
    claim: &ConstClaimValue,
) -> TypedVerdict {
    let mut assumptions = Vec::new();
    if target.format_isa == TargetFormatIsa::PeX86_64 {
        assumptions.push(AssumptionCode::ConstOnly);
    }

    let actual = match target.read_va_bytes(claim.va, claim.len) {
        Ok(bytes) => bytes,
        Err(_) => {
            return TypedVerdict {
                nonce,
                slice_sha256: target.slice_sha256,
                fn_content_hash: FnContentHash::compute_range_v1(&[]),
                target_arch_abi: arch_abi,
                coverage: BlockCoverage {
                    hit_blocks: 0,
                    total_blocks: 0,
                },
                cases_run: 1,
                unsupported_insns: 0,
                fp_simd_insns: 0,
                unstubbed_calls: 0,
                budget_exhausted: false,
                assumptions,
                verdict: Verdict::Fail,
                fail_feedback: Some(FailFeedback {
                    diverging_input: claim.va.to_le_bytes().to_vec(),
                    observable: ObservableKind::OutBuffer,
                    target_pc: claim.va,
                }),
            };
        }
    };

    let range_hash = FnContentHash::compute_range_v1(&actual);

    if actual == claim.bytes {
        TypedVerdict {
            nonce,
            slice_sha256: target.slice_sha256,
            fn_content_hash: range_hash,
            target_arch_abi: arch_abi,
            coverage: BlockCoverage {
                hit_blocks: 0,
                total_blocks: 0,
            },
            cases_run: 1,
            unsupported_insns: 0,
            fp_simd_insns: 0,
            unstubbed_calls: 0,
            budget_exhausted: false,
            assumptions,
            verdict: Verdict::Pass,
            fail_feedback: None,
        }
    } else {
        // Stingy failure feedback (INV-ATT-5): report ONLY the offset of the first
        // mismatching byte, NEVER the actual target bytes!
        let first_diff = actual
            .iter()
            .zip(claim.bytes.iter())
            .position(|(a, b)| a != b)
            .unwrap_or(0) as u64;
        TypedVerdict {
            nonce,
            slice_sha256: target.slice_sha256,
            fn_content_hash: range_hash,
            target_arch_abi: arch_abi,
            coverage: BlockCoverage {
                hit_blocks: 0,
                total_blocks: 0,
            },
            cases_run: 1,
            unsupported_insns: 0,
            fp_simd_insns: 0,
            unstubbed_calls: 0,
            budget_exhausted: false,
            assumptions,
            verdict: Verdict::Fail,
            fail_feedback: Some(FailFeedback {
                diverging_input: first_diff.to_le_bytes().to_vec(),
                observable: ObservableKind::OutBuffer,
                target_pc: claim.va.saturating_add(first_diff),
            }),
        }
    }
}

/// Build the `DiffObjConfig` used by Zone 2B relocation-aware `bytes` mode:
/// - `FunctionRelocDiffs::None` ignores relocation target name/address diffs
///   while preserving opcode, register, immediate, and internal branch checks.
/// - `Demangler::None` avoids demangling hostile target symbol strings.
fn default_objdiff_config() -> DiffObjConfig {
    DiffObjConfig {
        function_reloc_diffs: FunctionRelocDiffs::None,
        demangler: Demangler::None,
        analyze_data_flow: false,
        ppc_calculate_pool_relocations: false,
        ..Default::default()
    }
}

/// Check whether `obj_bytes` is an ELF or COFF object supported natively by
/// `objdiff-core` (`x86_64` or `aarch64`), returning `(BinaryFormat, Architecture)`.
fn inspect_objdiff_container(
    obj_bytes: &[u8],
) -> Result<(BinaryFormat, Architecture), BytesDiffError> {
    let file = File::parse(obj_bytes).map_err(|_| BytesDiffError::ParseFailed)?;
    let fmt = file.format();
    let arch = file.architecture();
    match (fmt, arch) {
        (BinaryFormat::Elf, Architecture::X86_64 | Architecture::Aarch64)
        | (BinaryFormat::Coff, Architecture::X86_64) => Ok((fmt, arch)),
        _ => Err(BytesDiffError::UnsupportedContainer),
    }
}

/// Normalize architecture-specific ELF relocation types that `objdiff-core 3.8.3`
/// omits from its instruction relocation size/operand tables so relocated calls
/// and data loads compare cleanly as `InstructionArg::Reloc`:
/// - `x86_64` ELF: `R_X86_64_PLT32`, `R_X86_64_32`, `R_X86_64_32S`,
///   `R_X86_64_GOTPCREL`, `R_X86_64_GOTPCRELX`, `R_X86_64_REX_GOTPCRELX` all
///   patch a 4-byte displacement/immediate like `R_X86_64_PC32`.
/// - `aarch64` ELF: 8/16/64/128-bit `R_AARCH64_LDST*_ABS_LO12_NC` patch the
///   same scaled load/store offset operand as `R_AARCH64_LDST32_ABS_LO12_NC`.
fn normalize_objdiff_relocations(obj: &mut ObjdiffObject, fmt: BinaryFormat, arch: Architecture) {
    if fmt != BinaryFormat::Elf {
        return;
    }
    match arch {
        Architecture::X86_64 => {
            const R_PC32: u32 = object::elf::R_X86_64_PC32.0;
            const R_PLT32: u32 = object::elf::R_X86_64_PLT32.0;
            const R_32: u32 = object::elf::R_X86_64_32.0;
            const R_32S: u32 = object::elf::R_X86_64_32S.0;
            const R_GOTPCREL: u32 = object::elf::R_X86_64_GOTPCREL.0;
            const R_GOTPCRELX: u32 = object::elf::R_X86_64_GOTPCRELX.0;
            const R_REX_GOTPCRELX: u32 = object::elf::R_X86_64_REX_GOTPCRELX.0;
            for sec in &mut obj.sections {
                for reloc in &mut sec.relocations {
                    if let ObjdiffRelocFlags::Elf(r_type) = reloc.flags
                        && matches!(
                            r_type,
                            R_PLT32 | R_32 | R_32S | R_GOTPCREL | R_GOTPCRELX | R_REX_GOTPCRELX
                        )
                    {
                        reloc.flags = ObjdiffRelocFlags::Elf(R_PC32);
                    }
                }
            }
        }
        Architecture::Aarch64 => {
            const R_LDST8: u32 = object::elf::R_AARCH64_LDST8_ABS_LO12_NC.0;
            const R_LDST16: u32 = object::elf::R_AARCH64_LDST16_ABS_LO12_NC.0;
            const R_LDST32: u32 = object::elf::R_AARCH64_LDST32_ABS_LO12_NC.0;
            const R_LDST64: u32 = object::elf::R_AARCH64_LDST64_ABS_LO12_NC.0;
            const R_LDST128: u32 = object::elf::R_AARCH64_LDST128_ABS_LO12_NC.0;
            for sec in &mut obj.sections {
                for reloc in &mut sec.relocations {
                    if let ObjdiffRelocFlags::Elf(r_type) = reloc.flags
                        && matches!(r_type, R_LDST8 | R_LDST16 | R_LDST64 | R_LDST128)
                    {
                        reloc.flags = ObjdiffRelocFlags::Elf(R_LDST32);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Select the symbol index of a code function in an `objdiff-core` `Object`.
/// When `explicit_name` is `Some`, finds that exact code symbol; otherwise picks
/// the first non-empty code function symbol (preferring global symbols).
fn select_code_symbol(obj: &ObjdiffObject, explicit_name: Option<&str>) -> Option<usize> {
    if let Some(name) = explicit_name {
        return obj.symbols.iter().position(|sym| {
            sym.name == name
                && sym.size > 0
                && sym.section.is_some_and(|si| {
                    obj.sections
                        .get(si)
                        .is_some_and(|s| s.kind == ObjdiffSectionKind::Code)
                })
        });
    }

    let mut best: Option<(usize, bool)> = None;
    for (idx, sym) in obj.symbols.iter().enumerate() {
        if sym.size == 0 || sym.kind == ObjdiffSymbolKind::Section || sym.name.is_empty() {
            continue;
        }
        if sym.flags.contains(SymbolFlag::Ignored) {
            continue;
        }
        let Some(sec_idx) = sym.section else {
            continue;
        };
        if obj
            .sections
            .get(sec_idx)
            .is_none_or(|s| s.kind != ObjdiffSectionKind::Code)
        {
            continue;
        }
        let is_global = sym.flags.contains(SymbolFlag::Global);
        match best {
            None => best = Some((idx, is_global)),
            Some((_, prev_global)) if !prev_global && is_global => best = Some((idx, is_global)),
            _ => {}
        }
    }
    best.map(|(idx, _)| idx)
}

/// Extract bounded numeric/structural `BytesDiffSummary` and `BytesDiffKind` from
/// an `objdiff-core` `SymbolDiff` (INV-ATT-5: discards all strings and raw bytes).
fn summarize_symbol_diff(
    left_sym_addr: u64,
    sym_diff: &SymbolDiff,
) -> (BytesDiffSummary, BytesDiffKind) {
    let rows = &sym_diff.instruction_rows;
    let total_insns = rows.len() as u32;
    let mut matched_insns = 0u32;
    let mut first_mismatch_offset: Option<u64> = None;
    let mut first_mismatch_kind = BytesDiffKind::None;
    let mut last_left_end_offset = 0u64;

    for row in rows {
        if let Some(ins) = row.ins_ref {
            let rel_off = ins.address.saturating_sub(left_sym_addr);
            if row.kind == InstructionDiffKind::None {
                matched_insns += 1;
            } else if first_mismatch_offset.is_none() {
                first_mismatch_offset = Some(rel_off);
                first_mismatch_kind = BytesDiffKind::from_objdiff(row.kind);
            }
            last_left_end_offset = rel_off.saturating_add(u64::from(ins.size));
        } else if row.kind != InstructionDiffKind::None && first_mismatch_offset.is_none() {
            // Candidate inserted an extra instruction at `last_left_end_offset`.
            first_mismatch_offset = Some(last_left_end_offset);
            first_mismatch_kind = BytesDiffKind::from_objdiff(row.kind);
        }
    }

    let raw_pct = sym_diff.match_percent.unwrap_or(0.0);
    let match_percent = if total_insns == 0 {
        0.0
    } else if first_mismatch_offset.is_none() && matched_insns == total_insns {
        100.0
    } else if matched_insns == 0 && raw_pct >= 100.0 {
        // Guard against objdiff-core's 100.0 fallback when left_ops is empty.
        0.0
    } else {
        // Never report 100.0 if any mismatching instruction row exists.
        raw_pct.clamp(0.0, 99.99)
    };

    (
        BytesDiffSummary {
            match_percent,
            total_insns,
            matched_insns,
            first_mismatch_offset,
            used_objdiff: true,
        },
        first_mismatch_kind,
    )
}

/// Run `objdiff-core` relocation-aware diffing on two parsed `Object`s for a
/// specific `(left_sym_idx, right_sym_idx)` pair.
fn run_objdiff_pair(
    left_obj: &ObjdiffObject,
    right_obj: &ObjdiffObject,
    left_sym_idx: usize,
    right_sym_idx: usize,
    diff_config: &DiffObjConfig,
) -> Result<(BytesDiffSummary, BytesDiffKind), BytesDiffError> {
    let left_sym = left_obj
        .symbols
        .get(left_sym_idx)
        .ok_or(BytesDiffError::SymbolNotFound)?;
    let right_sym = right_obj
        .symbols
        .get(right_sym_idx)
        .ok_or(BytesDiffError::SymbolNotFound)?;

    let mut mapping_config = MappingConfig::default();
    mapping_config
        .mappings
        .insert(left_sym.name.clone(), right_sym.name.clone());

    let diff_res = diff_objs(
        Some(left_obj),
        Some(right_obj),
        None,
        diff_config,
        &mapping_config,
    )
    .map_err(|_| BytesDiffError::DiffFailed)?;

    let left_diff = diff_res.left.ok_or(BytesDiffError::DiffFailed)?;
    let sym_diff = left_diff
        .symbols
        .get(left_sym_idx)
        .ok_or(BytesDiffError::SymbolNotFound)?;

    if sym_diff.target_symbol != Some(right_sym_idx) {
        return Err(BytesDiffError::DiffFailed);
    }

    Ok(summarize_symbol_diff(left_sym.address, sym_diff))
}

/// Compare two relocatable ELF (`x86_64`, `aarch64`) or COFF (`x86_64`) object
/// files directly using `objdiff-core` relocation-aware diffing (§7.4, §9.4).
///
/// When `target_symbol` / `candidate_symbol` are `None`, compares the primary
/// global code symbol in each object. Returns only bounded numeric metrics in
/// [`BytesDiffSummary`] (never raw target symbols or bytes).
pub fn diff_elf_coff_objects(
    target_obj_bytes: &[u8],
    candidate_obj_bytes: &[u8],
    target_symbol: Option<&str>,
    candidate_symbol: Option<&str>,
) -> Result<BytesDiffSummary, BytesDiffError> {
    let (target_fmt, target_arch) = inspect_objdiff_container(target_obj_bytes)?;
    let (cand_fmt, cand_arch) = inspect_objdiff_container(candidate_obj_bytes)?;
    if target_arch != cand_arch {
        return Err(BytesDiffError::UnsupportedContainer);
    }

    let diff_config = default_objdiff_config();
    let mut left_obj = objdiff_read::parse(target_obj_bytes, &diff_config, DiffSide::Target)
        .map_err(|_| BytesDiffError::ParseFailed)?;
    let mut right_obj = objdiff_read::parse(candidate_obj_bytes, &diff_config, DiffSide::Base)
        .map_err(|_| BytesDiffError::ParseFailed)?;

    normalize_objdiff_relocations(&mut left_obj, target_fmt, target_arch);
    normalize_objdiff_relocations(&mut right_obj, cand_fmt, cand_arch);

    let left_sym_idx =
        select_code_symbol(&left_obj, target_symbol).ok_or(BytesDiffError::SymbolNotFound)?;
    let right_sym_idx =
        select_code_symbol(&right_obj, candidate_symbol).ok_or(BytesDiffError::SymbolNotFound)?;

    let (summary, _kind) = run_objdiff_pair(
        &left_obj,
        &right_obj,
        left_sym_idx,
        right_sym_idx,
        &diff_config,
    )?;
    Ok(summary)
}

/// Compare extracted target function bytes at `entry_va` against a compiled
/// candidate `.o` using `objdiff-core` natively for ELF/COFF candidates.
fn diff_target_bytes_via_objdiff(
    entry_va: u64,
    target_bytes: &[u8],
    candidate_obj_bytes: &[u8],
) -> Result<(BytesDiffSummary, BytesDiffKind), BytesDiffError> {
    if target_bytes.is_empty() {
        return Err(BytesDiffError::DiffFailed);
    }
    let (cand_fmt, cand_arch) = inspect_objdiff_container(candidate_obj_bytes)?;
    let diff_config = default_objdiff_config();

    let mut right_obj = objdiff_read::parse(candidate_obj_bytes, &diff_config, DiffSide::Base)
        .map_err(|_| BytesDiffError::ParseFailed)?;
    normalize_objdiff_relocations(&mut right_obj, cand_fmt, cand_arch);
    let right_sym_idx =
        select_code_symbol(&right_obj, None).ok_or(BytesDiffError::SymbolNotFound)?;

    // Build a synthetic left-hand `objdiff_core::obj::Object` sharing the exact
    // same `Arch` decoder and endianness as the candidate `.o`, containing the
    // target function's raw bytes at `entry_va`.
    let mut left_obj = objdiff_read::parse(candidate_obj_bytes, &diff_config, DiffSide::Target)
        .map_err(|_| BytesDiffError::ParseFailed)?;
    left_obj.sections = vec![ObjdiffSection {
        id: ".text-0".to_string(),
        name: ".text".to_string(),
        address: entry_va,
        size: target_bytes.len() as u64,
        kind: ObjdiffSectionKind::Code,
        data: SectionData(target_bytes.to_vec()),
        ..Default::default()
    }];
    left_obj.symbols = vec![ObjdiffSymbol {
        name: SYNTHETIC_TARGET_SYM.to_string(),
        address: entry_va,
        size: target_bytes.len() as u64,
        kind: ObjdiffSymbolKind::Function,
        section: Some(0),
        flags: SymbolFlagSet::default() | SymbolFlag::Global,
        ..Default::default()
    }];
    left_obj.split_meta = None;
    left_obj.flow_analysis_results.clear();

    run_objdiff_pair(&left_obj, &right_obj, 0, right_sym_idx, &diff_config)
}

/// Mask operand bytes covered by `reloc_ranges` in both `cand` and `target` (§7.4).
///
/// x86 relocations patch whole operand bytes, which are zeroed. On AArch64 and AArch32,
/// relocations patch operand bitfields inside an instruction, so only those bits are cleared
/// (`lyse-disasm`'s relocation mask) and the opcode bits are kept. AArch64 and A32 instructions
/// are the aligned 4-byte word holding the patched byte; a T32 instruction (2 or 4 bytes) is
/// found by decoding from `entry_va` on each side.
fn mask_relocations_in_place(
    isa: Isa,
    entry_va: u64,
    cand: &mut [u8],
    target: &mut [u8],
    reloc_ranges: &[(usize, usize)],
) {
    let dec = decoder_for(isa);
    // Instruction `(offset, len)` containing byte `off` of `bytes`.
    let containing = |bytes: &[u8], off: usize| -> Option<(usize, usize)> {
        match isa {
            Isa::Aarch64 | Isa::Arm32 => {
                let insn_off = off & !3;
                (insn_off + 4 <= bytes.len()).then_some((insn_off, 4))
            }
            Isa::Thumb => decode_insn_spans(isa, entry_va, bytes)
                .into_iter()
                .find(|&(o, l)| off >= o && off < o + l),
            Isa::X86_64 | Isa::X86 => None,
        }
    };
    for &(off, len) in reloc_ranges {
        match isa {
            Isa::X86_64 | Isa::X86 => {
                let end = off.saturating_add(len).min(cand.len()).min(target.len());
                if off < end {
                    cand[off..end].fill(0);
                    target[off..end].fill(0);
                }
            }
            Isa::Aarch64 | Isa::Arm32 | Isa::Thumb => {
                for side in [&mut *cand, &mut *target] {
                    let Some((insn_off, insn_len)) = containing(side, off) else {
                        continue;
                    };
                    let lo = off - insn_off;
                    let hi = (lo + len).min(insn_len);
                    let mut insn = dec.decode(
                        entry_va + insn_off as u64,
                        &side[insn_off..insn_off + insn_len],
                    );
                    dec.mask_relocation(&mut insn, lo, hi);
                    let norm = insn.normalized();
                    let n = norm.len().min(insn_len);
                    side[insn_off..insn_off + n].copy_from_slice(&norm[..n]);
                }
            }
        }
    }
}

/// Decode instruction boundaries `(offset, len)` for fallback instruction counting.
fn decode_insn_spans(isa: Isa, entry_va: u64, bytes: &[u8]) -> Vec<(usize, usize)> {
    let dec = decoder_for(isa);
    let mut spans = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let insn = dec.decode(entry_va.saturating_add(off as u64), &bytes[off..]);
        let len = (insn.len as usize).max(1).min(bytes.len() - off);
        spans.push((off, len));
        off += len;
    }
    spans
}

/// Fallback relocation-masked comparison using `object` + `lyse-disasm` for
/// container formats not supported by `objdiff-core` (e.g. Mach-O).
fn diff_target_bytes_fallback(
    isa: Isa,
    entry_va: u64,
    target_bytes: &[u8],
    candidate_obj_bytes: &[u8],
) -> Result<(BytesDiffSummary, BytesDiffKind), BytesDiffError> {
    let compiled = extract_candidate_function_bytes(candidate_obj_bytes, isa)
        .map_err(|_| BytesDiffError::ParseFailed)?;
    let mut cand_masked = compiled.bytes;
    let mut target_masked = target_bytes.to_vec();

    mask_relocations_in_place(
        isa,
        entry_va,
        &mut cand_masked,
        &mut target_masked,
        &compiled.reloc_ranges,
    );

    let target_spans = decode_insn_spans(isa, entry_va, &target_masked);
    let cand_spans = decode_insn_spans(isa, entry_va, &cand_masked);
    let total_insns = target_spans.len().max(cand_spans.len()) as u32;

    if cand_masked.len() == target_masked.len() && cand_masked == target_masked {
        return Ok((
            BytesDiffSummary {
                match_percent: if total_insns > 0 { 100.0 } else { 0.0 },
                total_insns,
                matched_insns: total_insns,
                first_mismatch_offset: None,
                used_objdiff: false,
            },
            BytesDiffKind::None,
        ));
    }

    let mut matched_insns = 0u32;
    let mut first_mismatch_offset: Option<u64> = None;
    for (t_span, c_span) in target_spans.iter().zip(cand_spans.iter()) {
        let t_slice = &target_masked[t_span.0..t_span.0 + t_span.1];
        let c_slice = &cand_masked[c_span.0..c_span.0 + c_span.1];
        if t_slice == c_slice {
            matched_insns += 1;
        } else if first_mismatch_offset.is_none() {
            first_mismatch_offset = Some(t_span.0 as u64);
        }
    }

    let (first_mismatch_offset, diff_kind) = if let Some(off) = first_mismatch_offset {
        (Some(off), BytesDiffKind::ByteMismatch)
    } else {
        let diff_off = cand_masked.len().min(target_masked.len()) as u64;
        (Some(diff_off), BytesDiffKind::LengthMismatch)
    };

    let match_percent = if total_insns == 0 {
        0.0
    } else {
        ((matched_insns as f32 / total_insns as f32) * 100.0).clamp(0.0, 99.99)
    };

    Ok((
        BytesDiffSummary {
            match_percent,
            total_insns,
            matched_insns,
            first_mismatch_offset,
            used_objdiff: false,
        },
        diff_kind,
    ))
}

/// Compare extracted target function bytes against a compiled candidate `.o`,
/// using `objdiff-core` natively for ELF/COFF and falling back cleanly to
/// `object` relocation masking for Mach-O.
pub fn diff_target_bytes_with_candidate_obj(
    isa: Isa,
    entry_va: u64,
    target_bytes: &[u8],
    candidate_obj_bytes: &[u8],
) -> Result<(BytesDiffSummary, BytesDiffKind), BytesDiffError> {
    match diff_target_bytes_via_objdiff(entry_va, target_bytes, candidate_obj_bytes) {
        Ok(res) => Ok(res),
        Err(_) => diff_target_bytes_fallback(isa, entry_va, target_bytes, candidate_obj_bytes),
    }
}

/// Encode stingy `FailFeedback` for a `bytes`-mode mismatch (`INV-ATT-5`).
///
/// Layout of `diverging_input` (16 bytes, strictly numeric/structural):
/// - `0..8`:   `first_mismatch_offset: u64` (LE)
/// - `8..10`:  `match_percent_bps: u16` (`0..=10_000`, LE)
/// - `10..12`: `total_insns: u16` (clamped, LE)
/// - `12..14`: `matched_insns: u16` (clamped, LE)
/// - `14`:     `diff_kind: u8` (`BytesDiffKind::as_u8`)
/// - `15`:     `flags: u8` (bit 0 = `used_objdiff`)
///
/// Never includes raw target bytes, symbol names, or string literals.
pub fn encode_stingy_fail_feedback(
    summary: &BytesDiffSummary,
    diff_kind: BytesDiffKind,
    entry_va: u64,
) -> FailFeedback {
    let first_off = summary.first_mismatch_offset.unwrap_or(0);
    let match_bps = (summary.match_percent.clamp(0.0, 100.0) * 100.0).round() as u16;
    let total_insns = summary.total_insns.min(u16::MAX as u32) as u16;
    let matched_insns = summary.matched_insns.min(u16::MAX as u32) as u16;
    let flags = u8::from(summary.used_objdiff);

    let mut buf = Vec::with_capacity(16);
    buf.extend_from_slice(&first_off.to_le_bytes());
    buf.extend_from_slice(&match_bps.to_le_bytes());
    buf.extend_from_slice(&total_insns.to_le_bytes());
    buf.extend_from_slice(&matched_insns.to_le_bytes());
    buf.push(diff_kind.as_u8());
    buf.push(flags);

    FailFeedback {
        diverging_input: buf,
        observable: ObservableKind::OutBuffer,
        target_pc: entry_va.saturating_add(first_off),
    }
}

/// Wave 1 exact relocation-masked byte equality check (§7.4).
///
/// Returns `Ok(None)` iff candidate and target have identical length and identical
/// bytes after zeroing relocated operand fields. Otherwise returns
/// `Ok(Some((first_diff_offset, is_length_mismatch)))`.
fn exact_masked_bytes_check(
    isa: Isa,
    entry_va: u64,
    target_bytes: &[u8],
    candidate_obj_bytes: &[u8],
) -> Result<Option<(u64, bool)>, BytesDiffError> {
    let compiled = extract_candidate_function_bytes(candidate_obj_bytes, isa)
        .map_err(|_| BytesDiffError::ParseFailed)?;
    let mut cand_masked = compiled.bytes;
    let mut target_masked = target_bytes.to_vec();

    mask_relocations_in_place(
        isa,
        entry_va,
        &mut cand_masked,
        &mut target_masked,
        &compiled.reloc_ranges,
    );

    if cand_masked.len() == target_masked.len() && cand_masked == target_masked {
        return Ok(None);
    }
    if let Some(off) = cand_masked
        .iter()
        .zip(target_masked.iter())
        .position(|(a, b)| a != b)
    {
        Ok(Some((off as u64, false)))
    } else {
        Ok(Some((
            cand_masked.len().min(target_masked.len()) as u64,
            true,
        )))
    }
}

/// Execute `check --mode bytes` for an `impl` claim (§7.4, §9.4), returning both
/// the signed-ready `TypedVerdict` and the structured [`BytesDiffSummary`] when
/// diffing ran.
#[allow(clippy::too_many_arguments)]
pub fn check_impl_bytes_with_summary(
    nonce: [u8; 32],
    target: &ParsedTarget,
    isa: Isa,
    arch_abi: TargetArchAbi,
    entry_va: u64,
    fn_span: (u64, u64),
    recomputed_hash: FnContentHash,
    claim: &ImplClaimValue,
    clang_path: Option<&Path>,
    scratch_dir: Option<&Path>,
) -> Result<(TypedVerdict, Option<BytesDiffSummary>), VerifyError> {
    // §8.1 / caps.rs: `pe-x86_64` `check-bytes` is `degraded(const_only)`.
    // Refuse `impl` byte checks on PE so they never mint `Verified` against the matrix.
    if target.format_isa == TargetFormatIsa::PeX86_64 {
        return Ok((
            TypedVerdict {
                nonce,
                slice_sha256: target.slice_sha256,
                fn_content_hash: recomputed_hash,
                target_arch_abi: arch_abi,
                coverage: BlockCoverage {
                    hit_blocks: 0,
                    total_blocks: 0,
                },
                cases_run: 0,
                unsupported_insns: 0,
                fp_simd_insns: 0,
                unstubbed_calls: 0,
                budget_exhausted: false,
                assumptions: vec![AssumptionCode::ConstOnly],
                verdict: Verdict::Unsupported,
                fail_feedback: None,
            },
            None,
        ));
    }

    let obj_bytes = match compile_candidate_object(&claim.source, arch_abi, clang_path, scratch_dir)
    {
        Ok(b) => b,
        Err(e) => {
            return Ok((
                TypedVerdict {
                    nonce,
                    slice_sha256: target.slice_sha256,
                    fn_content_hash: recomputed_hash,
                    target_arch_abi: arch_abi,
                    coverage: BlockCoverage {
                        hit_blocks: 0,
                        total_blocks: 0,
                    },
                    cases_run: 0,
                    unsupported_insns: 0,
                    fp_simd_insns: 0,
                    unstubbed_calls: 0,
                    budget_exhausted: false,
                    assumptions: Vec::new(),
                    verdict: Verdict::Inconclusive(candidate_failure_reason(e)?),
                    fail_feedback: None,
                },
                None,
            ));
        }
    };

    let span_len = fn_span.1.saturating_sub(entry_va) as u32;
    let target_bytes = match target.read_va_bytes(entry_va, span_len) {
        Ok(b) => b,
        Err(_) => {
            return Ok((
                TypedVerdict {
                    nonce,
                    slice_sha256: target.slice_sha256,
                    fn_content_hash: FnContentHash {
                        alg: recomputed_hash.alg,
                        hash: Sha256::ZERO,
                    },
                    target_arch_abi: arch_abi,
                    coverage: BlockCoverage {
                        hit_blocks: 0,
                        total_blocks: 0,
                    },
                    cases_run: 1,
                    unsupported_insns: 0,
                    fp_simd_insns: 0,
                    unstubbed_calls: 0,
                    budget_exhausted: false,
                    assumptions: Vec::new(),
                    verdict: Verdict::Fail,
                    fail_feedback: Some(FailFeedback {
                        diverging_input: Vec::new(),
                        observable: ObservableKind::OutBuffer,
                        target_pc: entry_va,
                    }),
                },
                None,
            ));
        }
    };

    let (mut summary, mut diff_kind) =
        match diff_target_bytes_with_candidate_obj(isa, entry_va, &target_bytes, &obj_bytes) {
            Ok(pair) => pair,
            Err(_) => {
                return Ok((
                    TypedVerdict {
                        nonce,
                        slice_sha256: target.slice_sha256,
                        fn_content_hash: recomputed_hash,
                        target_arch_abi: arch_abi,
                        coverage: BlockCoverage {
                            hit_blocks: 0,
                            total_blocks: 0,
                        },
                        cases_run: 1,
                        unsupported_insns: 0,
                        fp_simd_insns: 0,
                        unstubbed_calls: 0,
                        budget_exhausted: false,
                        assumptions: Vec::new(),
                        verdict: Verdict::Fail,
                        fail_feedback: Some(FailFeedback {
                            diverging_input: Vec::new(),
                            observable: ObservableKind::OutBuffer,
                            target_pc: entry_va,
                        }),
                    },
                    None,
                ));
            }
        };

    // §7.4: `objdiff-core` provides the fuzzy score and structured diff, but
    // `Verdict::Pass` requires exact byte equality after relocation masking
    // (same length, identical masked bytes). Instruction-level equivalence in
    // objdiff (for example short vs near jumps or immediate sign formatting)
    // must never mint `Verified` when bytes differ.
    let exact_bytes = match exact_masked_bytes_check(isa, entry_va, &target_bytes, &obj_bytes) {
        Ok(None) => true,
        Ok(Some((off, is_len))) => {
            if summary.is_exact_match() {
                summary.match_percent = summary.match_percent.min(99.99);
                summary.first_mismatch_offset = Some(off);
                diff_kind = if is_len {
                    BytesDiffKind::LengthMismatch
                } else {
                    BytesDiffKind::ByteMismatch
                };
            }
            false
        }
        Err(_) => false,
    };

    if exact_bytes && summary.is_exact_match() {
        Ok((
            TypedVerdict {
                nonce,
                slice_sha256: target.slice_sha256,
                fn_content_hash: recomputed_hash,
                target_arch_abi: arch_abi,
                coverage: BlockCoverage {
                    hit_blocks: 0,
                    total_blocks: 0,
                },
                cases_run: 1,
                unsupported_insns: 0,
                fp_simd_insns: 0,
                unstubbed_calls: 0,
                budget_exhausted: false,
                assumptions: Vec::new(),
                verdict: Verdict::Pass,
                fail_feedback: None,
            },
            Some(summary),
        ))
    } else {
        let fb = encode_stingy_fail_feedback(&summary, diff_kind, entry_va);
        Ok((
            TypedVerdict {
                nonce,
                slice_sha256: target.slice_sha256,
                fn_content_hash: recomputed_hash,
                target_arch_abi: arch_abi,
                coverage: BlockCoverage {
                    hit_blocks: 0,
                    total_blocks: 0,
                },
                cases_run: 1,
                unsupported_insns: 0,
                fp_simd_insns: 0,
                unstubbed_calls: 0,
                budget_exhausted: false,
                assumptions: Vec::new(),
                verdict: Verdict::Fail,
                fail_feedback: Some(fb),
            },
            Some(summary),
        ))
    }
}

/// Execute `check --mode bytes` for an `impl` claim (§7.4, §9.4).
#[allow(clippy::too_many_arguments)]
pub fn check_impl_bytes(
    nonce: [u8; 32],
    target: &ParsedTarget,
    isa: Isa,
    arch_abi: TargetArchAbi,
    entry_va: u64,
    fn_span: (u64, u64),
    recomputed_hash: FnContentHash,
    claim: &ImplClaimValue,
    clang_path: Option<&Path>,
    scratch_dir: Option<&Path>,
) -> Result<TypedVerdict, VerifyError> {
    check_impl_bytes_with_summary(
        nonce,
        target,
        isa,
        arch_abi,
        entry_va,
        fn_span,
        recomputed_hash,
        claim,
        clang_path,
        scratch_dir,
    )
    .map(|(verdict, _)| verdict)
}

#[cfg(test)]
mod s1_s2_tests {
    use super::*;
    use lyse_proto::attest::{DataModel, TargetTriple};
    use lyse_proto::claim::ImplClaimValue;
    use lyse_proto::id::SliceSha256;
    use std::collections::HashMap;

    #[test]
    fn s2_pe_x86_64_impl_bytes_check_returns_unsupported_const_only() {
        let abi = TargetArchAbi {
            triple: TargetTriple::X86_64PcWindowsMsvc,
            data_model: DataModel::Llp64,
        };
        let target = ParsedTarget {
            slice_sha256: SliceSha256::digest(b"pe-stub"),
            format_isa: TargetFormatIsa::PeX86_64,
            isa: Some(Isa::X86_64),
            arch_abi: Some(abi),
            target_segments: Vec::new(),
            candidate_data_segments: Vec::new(),
            code_regions: Vec::new(),
            data_regions: Vec::new(),
            closure_code_ranges: Vec::new(),
            code_relocs: Vec::new(),
            seeds: Vec::new(),
            symbols: HashMap::new(),
        };
        let claim = ImplClaimValue {
            source: "uint64_t f(uint64_t a) { return a; }".to_string(),
            input_domain: Vec::new(),
            stub_spec: Vec::new(),
        };
        let hash = FnContentHash {
            alg: lyse_proto::id::FnHashAlg::LyseFnHashV1,
            hash: Sha256::digest(b"fn"),
        };
        let (verdict, summary) = check_impl_bytes_with_summary(
            [1u8; 32],
            &target,
            Isa::X86_64,
            abi,
            0x140001000,
            (0x140001000, 0x140001010),
            hash,
            &claim,
            None,
            None,
        )
        .unwrap();
        assert_eq!(verdict.verdict, Verdict::Unsupported);
        assert_eq!(verdict.assumptions, vec![AssumptionCode::ConstOnly]);
        assert!(summary.is_none());
    }

    #[test]
    fn s1_exact_masked_bytes_rejects_different_length_or_encoding() {
        let abi = TargetArchAbi {
            triple: TargetTriple::X86_64LinuxGnu,
            data_model: DataModel::Lp64,
        };
        let obj = compile_candidate_object(
            "unsigned long f(unsigned long a) { return a + 1; }",
            abi,
            None,
            None,
        )
        .expect("compile x86_64 candidate");
        let compiled = extract_candidate_function_bytes(&obj, Isa::X86_64).unwrap();
        // Exact same bytes pass.
        assert_eq!(
            exact_masked_bytes_check(Isa::X86_64, 0x1000, &compiled.bytes, &obj).unwrap(),
            None
        );
        // Trailing NOP changes length -> rejected as length mismatch.
        let mut padded = compiled.bytes.clone();
        padded.push(0x90);
        assert_eq!(
            exact_masked_bytes_check(Isa::X86_64, 0x1000, &padded, &obj).unwrap(),
            Some((compiled.bytes.len() as u64, true))
        );
        // Flipping an instruction byte -> rejected at offset 0.
        let mut flipped = compiled.bytes.clone();
        flipped[0] ^= 0xff;
        assert_eq!(
            exact_masked_bytes_check(Isa::X86_64, 0x1000, &flipped, &obj).unwrap(),
            Some((0, false))
        );
    }
}
