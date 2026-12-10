//! Function boundary, basic-block, call, and data-reference recovery.
//!
//! Discovery runs in rounds until nothing changes:
//!
//! 1. **Recursive descent** from every known entry. Direct call targets become new entries.
//!    Direct jumps to a known entry or outside the code regions are tail calls, and unconditional
//!    direct jumps to a landing pad, below the function's entry, across another non-speculative
//!    entry, or (once intra-function descent finishes) to an unreached strong prologue are promoted
//!    as tail-call targets.
//!    A call followed (after optional padding) by a frame-setup prologue is treated as a call that
//!    does not return, and the prologue becomes a new entry. Indirect jumps that dispatch through
//!    a jump table are resolved by [`crate::jumptable`] (a forward symbolic data-flow pass over
//!    the function's blocks), and descent continues at every validated case target until no new
//!    table resolves.
//! 2. **Refinement**: functions whose instructions now contain another entry are rebuilt, and
//!    no-return functions are inferred as a fixpoint over tail calls. Calls to them end their
//!    block, and their callers are rebuilt.
//! 3. **Code pointers**: address-taking references (`lea`, `adr`, `adrp`+`add`, `mov r, imm`) to
//!    uncovered code outside the referencing function become entries when the code there decodes
//!    cleanly.
//! 4. **Prologue gap scan**: uncovered bytes are scanned for landing pads, frame setups, and
//!    register-save prologues. Entries queued during the scan are built on the spot so that they
//!    claim their bytes first.
//! 5. **Gap-start scan**, only in a round where steps 3 and 4 found nothing: the first
//!    instruction of a gap (after padding, or after a function that ended cleanly) becomes an
//!    entry when the code there decodes cleanly. Gaps inside one function and gaps right after an
//!    unresolved indirect jump (unreached jump-table cases) are skipped.
//!
//! Speculative candidates of steps 3 to 5 must decode without invalid or rare instructions, must
//! not start with a trap, and must not overlap known code at a different instruction boundary or
//! return through known code. Sharing known instructions on a path that never returns is
//! allowed (gcc's split-off `.cold` error blocks).
//!
//! The result is a pure function of the input. Basic blocks end at branches, returns, traps, and
//! no-return calls, and before every branch target; ordinary calls do not end a block.
//!
//! Jump-table bytes inside code regions and AArch32 literal-pool words count as covered data:
//! gap scans never start a candidate there, and candidates that overlap them are rejected.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use crate::arm64::CALL_CLOBBERS;
use crate::{
    DecodedInsn, Decoder, FlowKind, FnContentHashV1, Isa, MemRef, MemRefKind, PageOp, Prologue,
    arm32, decoder_for, fn_content_hash_v1, jumptable,
};

/// A contiguous range of bytes mapped at `va`: executable code, or read-only data in
/// [`AnalysisInput::data_regions`].
#[derive(Clone, Copy, Debug)]
pub struct CodeRegion<'a> {
    /// Virtual address of `bytes[0]`.
    pub va: u64,
    /// The bytes.
    pub bytes: &'a [u8],
}

impl CodeRegion<'_> {
    fn contains(&self, va: u64) -> bool {
        va >= self.va && va - self.va < self.bytes.len() as u64
    }

    fn end(&self) -> u64 {
        self.va.saturating_add(self.bytes.len() as u64)
    }
}

/// Where a seed entry point came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SeedKind {
    /// Symbol table entry (`STT_FUNC`, Mach-O `N_SECT` text symbol, PE export).
    Symbol,
    /// Unwind information (`.eh_frame` FDE, `.pdata`, compact unwind).
    Unwind,
    /// Mach-O `LC_FUNCTION_STARTS`.
    FunctionStarts,
    /// The image entry point.
    EntryPoint,
    /// Target of a relocation, chained fixup, or pointer in data.
    Relocation,
    /// Any other trusted source.
    Other,
}

/// A trusted function entry point supplied by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Seed {
    /// Entry address.
    pub va: u64,
    /// Source of the seed.
    pub kind: SeedKind,
}

/// Why an address became a function entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EntrySource {
    /// A caller-supplied seed.
    Seed(SeedKind),
    /// Target of a direct call.
    CallTarget,
    /// Target of an unconditional direct jump promoted as a tail call.
    TailCallTarget,
    /// Target of an address-taking instruction.
    CodePointer,
    /// A prologue found after a no-return call or in an uncovered gap.
    Prologue,
    /// The first instruction after padding in an uncovered gap.
    GapStart,
}

impl EntrySource {
    fn is_speculative(self) -> bool {
        matches!(self, Self::CodePointer | Self::GapStart)
    }
}

/// Tuning switches for [`analyze`]. The defaults favour recall on stripped binaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnalysisOptions {
    /// Turn address-taking references into code into entries.
    pub code_pointer_scan: bool,
    /// Scan uncovered gaps for prologues.
    pub gap_prologue_scan: bool,
    /// Accept a cleanly decoding function at the first non-padding byte of a gap.
    pub gap_start_scan: bool,
    /// Upper bound on discovery rounds.
    pub max_rounds: u32,
    /// Upper bound on instructions per function.
    pub max_fn_insns: usize,
}

impl Default for AnalysisOptions {
    fn default() -> Self {
        AnalysisOptions {
            code_pointer_scan: true,
            gap_prologue_scan: true,
            gap_start_scan: true,
            max_rounds: 256,
            max_fn_insns: 1 << 20,
        }
    }
}

/// Input of [`analyze`].
#[derive(Clone, Debug)]
pub struct AnalysisInput<'a> {
    /// Instruction set of every region. For AArch32 ([`Isa::Arm32`] or [`Isa::Thumb`]) this is the
    /// state of seeds whose low bit is clear; a seed with the low bit set is a Thumb entry at the
    /// even address (see [`Isa`]).
    pub isa: Isa,
    /// Executable regions (sections or segments). Order does not matter.
    pub regions: Vec<CodeRegion<'a>>,
    /// Read-only data regions (`.rodata`, `__const`, `.rdata`, ...) from which jump-table entries
    /// may be read. Code regions are always readable and need not be repeated. Pass only bytes
    /// that hold their final values at run time (no unrelocated or writable data).
    pub data_regions: Vec<CodeRegion<'a>>,
    /// Trusted entry points.
    pub seeds: Vec<Seed>,
    /// Byte ranges `(va, len)` patched by relocations or chained fixups. Instruction operand
    /// fields that overlap them are zeroed before hashing.
    pub relocs: Vec<(u64, u8)>,
    /// Addresses of functions known not to return (for example PLT stubs of `exit` or `abort`).
    pub noreturn: Vec<u64>,
    /// Tuning switches.
    pub options: AnalysisOptions,
}

impl<'a> AnalysisInput<'a> {
    /// Input with one region and no seeds, relocations, or no-return hints.
    pub fn new(isa: Isa, va: u64, bytes: &'a [u8]) -> Self {
        AnalysisInput {
            isa,
            regions: vec![CodeRegion { va, bytes }],
            data_regions: Vec::new(),
            seeds: Vec::new(),
            relocs: Vec::new(),
            noreturn: Vec::new(),
            options: AnalysisOptions::default(),
        }
    }
}

/// A basic block: a maximal straight-line run of instructions with one entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasicBlock {
    /// Address of the first instruction.
    pub start_va: u64,
    /// Address one past the last byte of the last instruction.
    pub end_va: u64,
    /// The instructions in address order.
    pub insns: Vec<DecodedInsn>,
    /// Start addresses of the successor blocks inside the same function.
    pub succs: Vec<u64>,
}

/// Kind of an outgoing control transfer to another function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CallKind {
    /// Direct call.
    Call,
    /// Call through a register or memory operand.
    IndirectCall,
    /// Direct jump (conditional or not) to another function or outside the code regions.
    TailCall,
    /// Jump through a memory slot (`jmp [rip+X]`, PLT and import thunks).
    IndirectTailCall,
    /// Execution falls through into the next function's entry.
    FallthroughTail,
}

/// An outgoing call or tail call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CallEdge {
    /// Address of the calling instruction.
    pub from_va: u64,
    /// Static target, when known.
    pub target: Option<u64>,
    /// Kind of transfer.
    pub kind: CallKind,
}

/// A data (or code-pointer) reference made by an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DataXref {
    /// Address of the referencing instruction.
    pub from_va: u64,
    /// Referenced address.
    pub to_va: u64,
    /// How the address is encoded.
    pub kind: MemRefKind,
    /// True for address computations, false for memory accesses.
    pub addr_taken: bool,
}

/// A jump table (or computed branch) recovered for an indirect jump.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JumpTable {
    /// Address of the indirect jump.
    pub jump_va: u64,
    /// Address of the first reachable entry (for a computed branch, of the first branch slot).
    /// When the index has a known lower bound this is past the entries below it.
    pub table_va: u64,
    /// Bytes per entry.
    pub entry_size: u8,
    /// True when the dispatch reads its entries from memory; false for a computed branch into a
    /// run of branch instructions (A32 `add pc, pc, rN, lsl #2`).
    pub is_data: bool,
    /// Case targets in index order (duplicates kept, so `targets.len()` is the entry count).
    pub targets: Vec<u64>,
    /// True when the code limits the index (a compare and branch, a conditional select, a mask,
    /// or a first-level table whose own index is limited, joined over every path). False when
    /// the index is only limited by its width (a byte load, as in a Rust `match` on an enum) or
    /// not at all, and the entries were read until the first invalid one (at most 512); such a
    /// table may be incomplete or include entries past its end, and the function keeps
    /// [`Function::has_unresolved_indirect`].
    pub bounded: bool,
}

impl JumpTable {
    /// One past the last byte of the table.
    pub fn end_va(&self) -> u64 {
        self.table_va
            .wrapping_add(self.targets.len() as u64 * u64::from(self.entry_size))
    }
}

/// A recovered function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    /// Entry address (part of the function identity together with the slice).
    pub entry_va: u64,
    /// Instruction set of the function's code: the analysis ISA, except that AArch32 analyses
    /// report [`Isa::Arm32`] or [`Isa::Thumb`] per function.
    pub isa: Isa,
    /// Why this address is an entry.
    pub source: EntrySource,
    /// Basic blocks sorted by start address.
    pub blocks: Vec<BasicBlock>,
    /// Outgoing calls and tail calls sorted by source address.
    pub calls: Vec<CallEdge>,
    /// Data references sorted by source address, including one [`MemRefKind::JumpTable`]
    /// reference from each recovered table dispatch to its table.
    pub xrefs: Vec<DataXref>,
    /// Recovered jump tables sorted by jump address.
    pub jump_tables: Vec<JumpTable>,
    /// `fn_content_hash` v1.
    pub content_hash: FnContentHashV1,
    /// True when no path returns to the caller.
    pub noreturn: bool,
    /// True when descent stopped at bytes that do not decode.
    pub has_invalid: bool,
    /// True when the function has an indirect jump whose targets are not fully resolved: a
    /// computed goto, or a jump table without a recognised bounds check.
    pub has_unresolved_indirect: bool,
    /// True when any instruction belongs to the FP/SIMD class.
    pub uses_fp_simd: bool,
}

impl Function {
    /// Number of instructions.
    pub fn insn_count(&self) -> usize {
        self.blocks.iter().map(|b| b.insns.len()).sum()
    }

    /// Iterate over all instructions in block order.
    pub fn insns(&self) -> impl Iterator<Item = &DecodedInsn> {
        self.blocks.iter().flat_map(|b| b.insns.iter())
    }

    /// Lowest start and highest end address of the function's blocks.
    pub fn span(&self) -> (u64, u64) {
        span_of(&self.blocks)
    }

    /// The block that contains `va`.
    pub fn block_containing(&self, va: u64) -> Option<&BasicBlock> {
        self.blocks
            .iter()
            .find(|b| b.insns.iter().any(|i| i.va <= va && va < i.end_va()))
    }
}

/// Counters describing a run of [`analyze`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnalysisStats {
    /// Discovery rounds executed.
    pub rounds: u32,
    /// Seeds outside every region or misaligned.
    pub seeds_ignored: usize,
    /// Entries dropped because their first instruction did not decode.
    pub empty_entries: usize,
    /// Speculative candidates (code pointers, gaps) rejected.
    pub speculative_rejected: usize,
    /// Function count per entry source.
    pub by_source: BTreeMap<EntrySource, usize>,
    /// Bytes covered by at least one function.
    pub covered_bytes: u64,
    /// Bytes in all regions.
    pub total_bytes: u64,
}

/// Result of [`analyze`].
#[derive(Clone, Debug)]
pub struct Analysis {
    /// Instruction set.
    pub isa: Isa,
    /// Functions sorted by entry address.
    pub functions: Vec<Function>,
    /// Run counters.
    pub stats: AnalysisStats,
}

impl Analysis {
    /// The function with this entry address.
    pub fn function(&self, entry_va: u64) -> Option<&Function> {
        self.functions
            .binary_search_by_key(&entry_va, |f| f.entry_va)
            .ok()
            .map(|i| &self.functions[i])
    }

    /// Sorted entry addresses.
    pub fn entries(&self) -> Vec<u64> {
        self.functions.iter().map(|f| f.entry_va).collect()
    }
}

/// Analyze one code section: `bytes` mapped at `section_va`, with seeds and relocation ranges.
pub fn analyze_code_section(
    isa: Isa,
    section_va: u64,
    bytes: &[u8],
    seeds: &[Seed],
    relocs: &[(u64, u8)],
) -> Analysis {
    let mut input = AnalysisInput::new(isa, section_va, bytes);
    input.seeds = seeds.to_vec();
    input.relocs = relocs.to_vec();
    analyze(&input)
}

/// Recover functions, basic blocks, calls, data references, and content hashes.
pub fn analyze(input: &AnalysisInput<'_>) -> Analysis {
    let mut engine = Engine::new(input);
    let opts = input.options;
    for round in 0..opts.max_rounds.max(1) {
        engine.stats.rounds = round + 1;
        engine.drain();
        engine.refine();
        if engine.promote_provisional_tails() {
            continue;
        }
        let pointers = opts.code_pointer_scan && engine.scan_code_pointers();
        let prologues = opts.gap_prologue_scan && engine.scan_gaps(false);
        if pointers || prologues {
            continue;
        }
        if opts.gap_start_scan && engine.scan_gaps(true) {
            continue;
        }
        break;
    }
    engine.drain();
    engine.refine();
    engine.finish()
}

// ---------------------------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------------------------

fn span_of(blocks: &[BasicBlock]) -> (u64, u64) {
    let lo = blocks.iter().map(|b| b.start_va).min().unwrap_or(0);
    let hi = blocks.iter().map(|b| b.end_va).max().unwrap_or(0);
    (lo, hi)
}

struct Memory<'a> {
    regions: Vec<CodeRegion<'a>>,
    /// Read-only data regions (jump tables).
    data: Vec<CodeRegion<'a>>,
}

fn sorted_regions<'a>(regions: &[CodeRegion<'a>]) -> Vec<CodeRegion<'a>> {
    let mut regions: Vec<_> = regions
        .iter()
        .copied()
        .filter(|r| !r.bytes.is_empty())
        .collect();
    regions.sort_by_key(|r| r.va);
    regions
}

fn find_region<'r, 'a>(regions: &'r [CodeRegion<'a>], va: u64) -> Option<&'r CodeRegion<'a>> {
    let i = regions.partition_point(|r| r.va <= va);
    let r = regions.get(i.checked_sub(1)?)?;
    r.contains(va).then_some(r)
}

impl<'a> Memory<'a> {
    fn new(regions: &[CodeRegion<'a>], data: &[CodeRegion<'a>]) -> Self {
        Memory {
            regions: sorted_regions(regions),
            data: sorted_regions(data),
        }
    }

    fn region(&self, va: u64) -> Option<&CodeRegion<'a>> {
        find_region(&self.regions, va)
    }

    /// Read `width` (1..=8) little-endian bytes from code or read-only data.
    fn read(&self, va: u64, width: u8) -> Option<u64> {
        let r = self.region(va).or_else(|| find_region(&self.data, va))?;
        let off = usize::try_from(va - r.va).ok()?;
        let bytes = r.bytes.get(off..off.checked_add(usize::from(width))?)?;
        let mut buf = [0u8; 8];
        buf.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(u64::from_le_bytes(buf))
    }

    fn slice_at(&self, va: u64) -> Option<&'a [u8]> {
        let r = self.region(va)?;
        Some(&r.bytes[(va - r.va) as usize..])
    }

    fn contains(&self, va: u64) -> bool {
        self.region(va).is_some()
    }
}

/// Sorted, merged set of half-open byte ranges.
#[derive(Default)]
struct IntervalSet {
    map: BTreeMap<u64, u64>,
}

impl IntervalSet {
    fn insert(&mut self, mut lo: u64, mut hi: u64) {
        if lo >= hi {
            return;
        }
        if let Some((&plo, &phi)) = self.map.range(..=lo).next_back()
            && phi >= lo
        {
            lo = plo;
            hi = hi.max(phi);
            self.map.remove(&plo);
        }
        while let Some((&a, &b)) = self.map.range(lo..=hi).next() {
            hi = hi.max(b);
            self.map.remove(&a);
        }
        self.map.insert(lo, hi);
    }

    fn find(&self, va: u64) -> Option<(u64, u64)> {
        self.map
            .range(..=va)
            .next_back()
            .filter(|&(_, &hi)| va < hi)
            .map(|(&lo, &hi)| (lo, hi))
    }

    fn overlaps(&self, lo: u64, hi: u64) -> bool {
        lo < hi
            && self
                .map
                .range(..hi)
                .next_back()
                .is_some_and(|(_, &h)| h > lo)
    }

    fn gaps(&self, lo: u64, hi: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut pos = lo;
        let start = self.find(lo).map_or(lo, |(l, _)| l);
        for (&a, &b) in self.map.range(start..hi) {
            if a > pos {
                out.push((pos, a.min(hi)));
            }
            pos = pos.max(b);
        }
        if pos < hi {
            out.push((pos, hi));
        }
        out
    }

    fn total(&self) -> u64 {
        self.map.iter().map(|(a, b)| b - a).sum()
    }
}

/// Bytes covered by built functions plus the start addresses of their instructions.
#[derive(Default)]
struct Coverage {
    bytes: IntervalSet,
    starts: HashSet<u64>,
}

impl Coverage {
    fn insert(&mut self, insn: &DecodedInsn) {
        self.bytes.insert(insn.va, insn.end_va());
        self.starts.insert(insn.va);
    }

    /// Add a function's instructions and its data inside code (no instruction starts there, so
    /// candidates overlapping it conflict).
    fn insert_fn(&mut self, st: &FnState) {
        for i in st.func.insns() {
            self.insert(i);
        }
        for &(lo, hi) in &st.data {
            self.bytes.insert(lo, hi);
        }
    }

    fn find(&self, va: u64) -> Option<(u64, u64)> {
        self.bytes.find(va)
    }

    fn gaps(&self, lo: u64, hi: u64) -> Vec<(u64, u64)> {
        self.bytes.gaps(lo, hi)
    }

    /// True when a candidate's `insn` clashes with known code: it overlaps covered bytes at a
    /// different instruction boundary (one of the two decodings is wrong), or it shares a known
    /// `return`. Sharing a known instruction on a path that never returns is legitimate: that is
    /// how functions share a split-off `.cold` error block. Unreached jump-table cases, by
    /// contrast, jump back into their parent and return through its epilogue.
    fn conflicts(&self, insn: &DecodedInsn) -> bool {
        if !self.bytes.overlaps(insn.va, insn.end_va()) {
            return false;
        }
        !self.starts.contains(&insn.va) || insn.flow == FlowKind::Return
    }
}

/// Facts about a built function that drive discovery and no-return inference.
#[derive(Clone, Default)]
struct Meta {
    direct_return: bool,
    fell_off: bool,
    truncated: bool,
    indirect_branch: bool,
    call_targets: Vec<u64>,
    /// Instruction set of each call target (AArch32 calls may switch state).
    target_isas: Vec<(u64, Isa)>,
    tail_targets: Vec<u64>,
    promoted: Vec<(u64, EntrySource)>,
    /// Candidate tail-call targets (backward, cross-region, cross-entry, or unreached strong
    /// prologue) promoted by the engine only if no already-built function covers them.
    provisional_tails: Vec<u64>,
}

struct FnState {
    func: Function,
    meta: Meta,
    span: (u64, u64),
    /// Data inside code regions: jump tables and AArch32 literal-pool words.
    data: Vec<(u64, u64)>,
}

struct Ctx<'e, 'm> {
    mem: &'e Memory<'m>,
    entries: &'e BTreeMap<u64, EntrySource>,
    noreturn: &'e HashSet<u64>,
    relocs: &'e [(u64, u8)],
    max_insns: usize,
    /// True when the caller supplied table-level entry seeds (`Symbol`, `Unwind`, or
    /// `FunctionStarts`), so unseeded `Prologue::Strong` targets are likely shrink-wrapped blocks.
    has_entry_table: bool,
}

impl Ctx<'_, '_> {
    fn apply_relocs(&self, dec: &dyn Decoder, insn: &mut DecodedInsn) {
        if self.relocs.is_empty() {
            return;
        }
        let end = insn.end_va();
        let first = self
            .relocs
            .partition_point(|r| r.0 < insn.va.saturating_sub(u64::from(u8::MAX)));
        for &(rva, rlen) in &self.relocs[first..] {
            if rva >= end {
                break;
            }
            let rend = rva.saturating_add(u64::from(rlen));
            if rend <= insn.va {
                continue;
            }
            let lo = rva.saturating_sub(insn.va) as usize;
            let hi = (rend.min(end) - insn.va) as usize;
            dec.mask_relocation(insn, lo, hi);
        }
    }

    /// When the code after a call at `next` is (after padding) a function prologue, the call does
    /// not return and the prologue starts a new function. Returns that function's entry.
    fn function_after_call(&self, isa: Isa, dec: &dyn Decoder, next: u64) -> Option<u64> {
        let mut pc = next;
        let mut padded = false;
        for _ in 0..64 {
            let n = dec.padding_len(self.mem.slice_at(pc)?);
            if n == 0 {
                break;
            }
            pc = pc.checked_add(n as u64)?;
            padded = true;
        }
        let hit = match dec.prologue(self.mem.slice_at(pc)?) {
            // On x86 an `endbr64`/`endbr32` directly after a call marks a setjmp-style return
            // point.
            Prologue::LandingPad => padded || isa == Isa::Aarch64,
            Prologue::Strong => true,
            // A64 compilers emit no stack adjustment right after a returning call, and functions
            // are packed without padding.
            Prologue::Weak => padded || isa == Isa::Aarch64,
            Prologue::None => false,
        };
        (hit && pc.is_multiple_of(isa.insn_align())).then_some(pc)
    }
}

struct Builder<'c, 'e, 'm> {
    ctx: &'c Ctx<'e, 'm>,
    /// Instruction set of this function's code.
    isa: Isa,
    dec: &'static dyn Decoder,
    entry: u64,
    /// True when descending a speculative `GapStart` or `CodePointer` candidate.
    speculative: bool,
    insns: BTreeMap<u64, DecodedInsn>,
    leaders: BTreeSet<u64>,
    stops: HashSet<u64>,
    work: Vec<u64>,
    calls: Vec<CallEdge>,
    meta: Meta,
    has_invalid: bool,
    /// Indirect jumps that do not go through a fixed pointer slot, in discovery order.
    indirect: Vec<u64>,
    /// Recovered jump tables by jump address.
    tables: BTreeMap<u64, JumpTable>,
    /// Forward unconditional jumps `(from_va, target_va)` deferred until `work` drains so that
    /// fallthroughs and conditional branches into the target are discovered first.
    deferred: Vec<(u64, u64)>,
}

impl Builder<'_, '_, '_> {
    /// The address and instruction set of a call target. AArch32 call targets carry the Thumb
    /// state in the low bit.
    fn call_dest(&self, target: u64) -> (u64, Isa) {
        if !self.isa.is_aarch32() {
            (target, self.isa)
        } else if target & 1 == 1 {
            (target & !1, Isa::Thumb)
        } else {
            (target, Isa::Arm32)
        }
    }

    fn is_promoted(&self, target: u64) -> bool {
        self.meta.promoted.iter().any(|&(va, _)| va == target)
            || self.meta.provisional_tails.contains(&target)
    }

    fn promote_tail(&mut self, from: u64, target: u64) {
        self.tail(from, target);
        if !self.meta.promoted.iter().any(|&(va, _)| va == target) {
            self.meta
                .promoted
                .push((target, EntrySource::TailCallTarget));
        }
    }

    fn record_provisional_tail(&mut self, from: u64, target: u64) {
        self.tail(from, target);
        if !self.meta.provisional_tails.contains(&target) {
            self.meta.provisional_tails.push(target);
        }
    }

    fn has_entry_between(&self, lo: u64, hi: u64) -> bool {
        if lo >= hi {
            return false;
        }
        self.ctx
            .entries
            .range((lo + 1)..hi)
            .any(|(_, src)| !src.is_speculative())
            || self.meta.call_targets.iter().any(|&e| lo < e && e < hi)
            || self.meta.promoted.iter().any(|&(e, _)| lo < e && e < hi)
    }

    /// True when an unconditional direct jump from `from` to `target` should end this block as a
    /// provisional tail call without waiting for the rest of the current function to finish
    /// descending.
    fn is_provisional_immediate_tail(&self, from: u64, target: u64) -> bool {
        let Some(bytes) = self.ctx.mem.slice_at(target) else {
            return false;
        };
        let same_region = self
            .ctx
            .mem
            .region(self.entry)
            .zip(self.ctx.mem.region(target))
            .is_some_and(|(a, b)| a.va == b.va);
        if !same_region {
            return true;
        }
        if (target < self.entry && from >= self.entry) || self.has_entry_between(self.entry, target)
        {
            let insn = self.dec.decode(target, bytes);
            return insn.is_valid() && insn.flow != FlowKind::Trap;
        }
        false
    }

    /// True when a deferred forward unconditional jump to `target` lands on a separate tail-called
    /// function rather than an intra-function block. Runs only after `self.work` drains, so
    /// fallthroughs and conditional branches into shrink-wrapped blocks or loop headers have
    /// already decoded into `self.insns`.
    fn is_deferred_tail_call(&self, target: u64) -> bool {
        let Some(bytes) = self.ctx.mem.slice_at(target) else {
            return false;
        };
        let target_insn = self.dec.decode(target, bytes);
        if !target_insn.is_valid() || target_insn.flow == FlowKind::Trap {
            return false;
        }
        if self.insns.range(target..).next().is_some() {
            return false;
        }
        (!self.ctx.has_entry_table && self.dec.prologue(bytes) >= Prologue::Strong)
            || self.has_entry_between(self.entry, target)
    }

    fn branch_target(&mut self, from: u64, target: u64, conditional: bool) {
        let ctx = self.ctx;
        if target == self.entry {
            self.leaders.insert(target);
            return;
        }
        if ctx.entries.contains_key(&target) || !ctx.mem.contains(target) {
            self.tail(from, target);
            return;
        }
        if !target.is_multiple_of(self.isa.insn_align()) {
            self.has_invalid = true;
            return;
        }
        if !conditional && !self.insns.contains_key(&target) && !self.leaders.contains(&target) {
            if self.is_promoted(target) {
                self.tail(from, target);
                return;
            }
            if ctx
                .mem
                .slice_at(target)
                .is_some_and(|b| self.dec.prologue(b) == Prologue::LandingPad)
            {
                self.promote_tail(from, target);
                return;
            }
            if !self.speculative {
                if self.is_provisional_immediate_tail(from, target) {
                    self.record_provisional_tail(from, target);
                    return;
                }
                self.deferred.push((from, target));
                return;
            }
        }
        self.leaders.insert(target);
        self.work.push(target);
    }

    fn tail(&mut self, from: u64, target: u64) {
        self.calls.push(CallEdge {
            from_va: from,
            target: Some(target),
            kind: CallKind::TailCall,
        });
        self.meta.tail_targets.push(target);
    }

    /// Record a call at `pc` and decide whether it ends the block (a no-return call).
    fn call(&mut self, pc: u64, target: Option<u64>, next: u64) -> bool {
        let ctx = self.ctx;
        let target = target.map(|t| self.call_dest(t));
        self.calls.push(CallEdge {
            from_va: pc,
            target: target.map(|t| t.0),
            kind: if target.is_some() {
                CallKind::Call
            } else {
                CallKind::IndirectCall
            },
        });
        let mut stop = false;
        if let Some((t, isa)) = target {
            self.meta.call_targets.push(t);
            self.meta.target_isas.push((t, isa));
            stop = ctx.noreturn.contains(&t);
        }
        if !stop && let Some(n) = ctx.function_after_call(self.isa, self.dec, next) {
            stop = true;
            self.meta.promoted.push((n, EntrySource::Prologue));
        }
        if stop {
            self.stops.insert(pc);
        }
        stop
    }

    fn descend(&mut self) {
        loop {
            self.descend_work();
            // Resolve deferred forward unconditional jumps in ascending target order so that any
            // earlier intra-function block decodes first (either falling through into a later
            // target or recording its terminator before it).
            let Some(idx) = self
                .deferred
                .iter()
                .enumerate()
                .min_by_key(|&(_, &(from, target))| (target, from))
                .map(|(i, _)| i)
            else {
                break;
            };
            let (from, target) = self.deferred.swap_remove(idx);
            if self.insns.contains_key(&target) || self.leaders.contains(&target) {
                self.leaders.insert(target);
                if !self.insns.contains_key(&target) {
                    self.work.push(target);
                }
                continue;
            }
            if self.ctx.entries.contains_key(&target) || self.is_promoted(target) {
                self.tail(from, target);
                continue;
            }
            if self.is_deferred_tail_call(target) {
                self.record_provisional_tail(from, target);
            } else {
                self.leaders.insert(target);
                self.work.push(target);
            }
        }
        for c in &self.calls {
            if c.kind == CallKind::TailCall
                && let Some(t) = c.target
                && t != self.entry
                && self.insns.contains_key(&t)
            {
                self.leaders.insert(t);
            }
        }
    }

    fn descend_work(&mut self) {
        let ctx = self.ctx;
        let align = self.isa.insn_align();
        let thumb = self.isa == Isa::Thumb;
        while let Some(start) = self.work.pop() {
            let mut pc = start;
            let mut prev: Option<u64> = None;
            // Instructions left in the current T32 `IT` block.
            let mut it_left = 0u8;
            loop {
                if self.insns.contains_key(&pc) {
                    if prev.is_some() {
                        self.leaders.insert(pc);
                    }
                    break;
                }
                if pc != self.entry && ctx.entries.contains_key(&pc) {
                    if let Some(p) = prev {
                        self.calls.push(CallEdge {
                            from_va: p,
                            target: Some(pc),
                            kind: CallKind::FallthroughTail,
                        });
                        self.meta.tail_targets.push(pc);
                    }
                    break;
                }
                if pc % align != 0 {
                    self.has_invalid = true;
                    break;
                }
                let Some(bytes) = ctx.mem.slice_at(pc) else {
                    self.meta.fell_off = true;
                    break;
                };
                if self.insns.len() >= ctx.max_insns {
                    self.meta.truncated = true;
                    break;
                }
                let mut insn = self.dec.decode(pc, bytes);
                if !insn.is_valid() {
                    self.has_invalid = true;
                    break;
                }
                ctx.apply_relocs(self.dec, &mut insn);
                if thumb {
                    if it_left > 0 {
                        insn.conditional = true;
                        if let FlowKind::UncondBranch(t) = insn.flow {
                            insn.flow = FlowKind::CondBranch(t);
                        }
                        it_left -= 1;
                    } else if insn.len == 2
                        && let Some(n) = arm32::it_block_len(insn.word() as u16)
                    {
                        it_left = n;
                    }
                }
                let next = insn.end_va();
                let conditional = insn.conditional;
                let mut stop = false;
                match insn.flow {
                    FlowKind::Fallthrough => {}
                    // `call $+len`: a get-PC idiom, not a call.
                    FlowKind::Call(Some(t)) if self.call_dest(t).0 == next => {}
                    FlowKind::Call(target) => stop = self.call(pc, target, next),
                    FlowKind::IndirectCall => stop = self.call(pc, None, next),
                    FlowKind::CondBranch(target) => {
                        if let Some(t) = target {
                            self.branch_target(pc, t, true);
                        }
                        self.leaders.insert(next);
                    }
                    FlowKind::UncondBranch(target) => {
                        if let Some(t) = target {
                            self.branch_target(pc, t, false);
                        }
                        stop = true;
                    }
                    FlowKind::IndirectBranch => {
                        self.meta.indirect_branch = true;
                        let through_slot = insn.mem_refs.iter().any(|m| {
                            !m.addr_taken
                                && matches!(
                                    m.kind,
                                    MemRefKind::RipRelative
                                        | MemRefKind::Absolute
                                        | MemRefKind::PcRelative
                                )
                        });
                        if through_slot {
                            self.calls.push(CallEdge {
                                from_va: pc,
                                target: None,
                                kind: CallKind::IndirectTailCall,
                            });
                        } else {
                            self.indirect.push(pc);
                        }
                        stop = !conditional;
                    }
                    FlowKind::Return => {
                        self.meta.direct_return = true;
                        stop = !conditional;
                    }
                    FlowKind::Trap => stop = !conditional,
                    FlowKind::Invalid => stop = true,
                }
                if conditional && insn.flow.ends_block() {
                    self.leaders.insert(next);
                }
                self.insns.insert(pc, insn);
                if stop {
                    break;
                }
                prev = Some(pc);
                pc = next;
            }
        }
    }

    fn is_leader(&self, va: u64) -> bool {
        self.leaders.contains(&va) && self.insns.contains_key(&va)
    }

    /// The code address of a raw case target. Interworking jumps (`ldr pc`, `bx`, A32
    /// `add pc`) select the state with the low bit; a case must stay in the function's state.
    fn case_addr(&self, raw: u64, interwork: bool) -> Option<u64> {
        match (self.isa, interwork) {
            (Isa::Thumb, true) => (raw & 1 == 1).then_some(raw & !1),
            (Isa::Arm32, true) => (raw & 1 == 0).then_some(raw),
            _ => Some(raw),
        }
    }

    /// True when `t` can be a case of the jump at `jump`: inside the jump's code region, aligned,
    /// not another function's entry, outside the table bytes `table`, and decodable. Cases of a
    /// table without a bounds check must also lie between the neighbouring known entries and not
    /// split a known instruction.
    fn valid_case(&self, jump: u64, t: u64, table: (u64, u64), bounded: bool) -> bool {
        let ctx = self.ctx;
        let Some(region) = ctx.mem.region(jump) else {
            return false;
        };
        if !region.contains(t)
            || !t.is_multiple_of(self.isa.insn_align())
            || (t != self.entry && ctx.entries.contains_key(&t))
            || (table.0 <= t && t < table.1)
        {
            return false;
        }
        if !bounded {
            let prev = ctx.entries.range(..self.entry).next_back().map(|e| *e.0);
            let next = ctx.entries.range(self.entry + 1..).next().map(|e| *e.0);
            if prev.is_some_and(|p| t <= p) || next.is_some_and(|n| t >= n) {
                return false;
            }
            if let Some((&va, insn)) = self.insns.range(..=t).next_back()
                && va != t
                && t < insn.end_va()
            {
                return false;
            }
        }
        ctx.mem
            .slice_at(t)
            .is_some_and(|b| self.dec.decode(t, b).is_valid())
    }

    /// True when the bytes `lo..hi` overlap a decoded instruction of this function.
    fn overlaps_code(&self, lo: u64, hi: u64) -> bool {
        self.insns
            .range(..hi)
            .next_back()
            .is_some_and(|(_, i)| i.end_va() > lo)
    }

    /// Validate the cases of the dispatch `plan` of the jump at `jump`. Without a bounds check
    /// the entries are read until the first invalid one, at most `plan.count` (no more than
    /// [`jumptable::MAX_SCANNED_ENTRIES`]); with one, every entry must be valid.
    fn recover(&self, jump: u64, plan: &jumptable::Plan) -> Option<JumpTable> {
        let ctx = self.ctx;
        let read = |va: u64, width: u8| ctx.mem.read(va, width);
        let bounded = plan.bounded;
        let count = plan.count;
        let size = u64::from(plan.entry_size());
        let table_va = plan.slot(0);
        // Data tables inside code must not overlap the function's instructions.
        let in_code = plan.is_data() && ctx.mem.contains(table_va);
        let full = (table_va, table_va.wrapping_add(count.wrapping_mul(size)));
        if bounded && in_code && self.overlaps_code(full.0, full.1) {
            return None;
        }
        // Addresses that start some other datum end a scanned table.
        let labels: HashSet<u64> = if bounded {
            HashSet::new()
        } else {
            self.insns
                .values()
                .flat_map(|i| i.mem_refs.iter().map(|m| m.target))
                .chain(self.tables.values().map(|t| t.table_va))
                .collect()
        };
        let mut targets = Vec::new();
        let mut seen = HashSet::new();
        for i in 0..count {
            let slot = plan.slot(i);
            let end = slot.wrapping_add(size);
            if !bounded
                && i > 0
                && (labels.contains(&slot)
                    || (plan.is_data()
                        && (seen.contains(&slot) || (in_code && self.overlaps_code(slot, end)))))
            {
                break;
            }
            let table = if !plan.is_data() {
                (0, 0)
            } else if bounded {
                full
            } else {
                (table_va, end)
            };
            let case = plan
                .target(i, &read)
                .and_then(|raw| self.case_addr(raw, plan.interwork))
                .filter(|&t| self.valid_case(jump, t, table, bounded));
            match case {
                Some(t) => {
                    seen.insert(t);
                    targets.push(t);
                }
                None if bounded => return None,
                None => break,
            }
        }
        if targets.is_empty() {
            return None;
        }
        Some(JumpTable {
            jump_va: jump,
            table_va,
            entry_size: plan.entry_size(),
            is_data: plan.is_data(),
            targets,
            bounded,
        })
    }

    /// Run the data-flow pass over the blocks found so far, recover the tables of unresolved
    /// indirect jumps (those with a bounds check first; scans without one only when no bounded
    /// table resolves), and queue their cases. Returns true when a table was recovered.
    fn resolve_tables(&mut self) -> bool {
        let pending: Vec<u64> = self
            .indirect
            .iter()
            .copied()
            .filter(|j| !self.tables.contains_key(j))
            .collect();
        if pending.is_empty() {
            return false;
        }
        let ctx = self.ctx;
        let read = |va: u64, width: u8| ctx.mem.read(va, width);
        let code = |va: u64| ctx.mem.slice_at(va);
        let blocks = self.blocks();
        let plans = jumptable::evaluate(self.isa, &blocks, self.entry, &pending, &read, &code);
        let mut progress = false;
        for bounded in [true, false] {
            for (jump, plan) in plans.iter().filter(|p| p.1.bounded == bounded) {
                let Some(table) = self.recover(*jump, plan) else {
                    continue;
                };
                let mut queued = HashSet::new();
                for &t in &table.targets {
                    self.leaders.insert(t);
                    if !self.insns.contains_key(&t) && queued.insert(t) {
                        self.work.push(t);
                    }
                }
                self.tables.insert(*jump, table);
                progress = true;
            }
            if progress {
                break;
            }
        }
        progress
    }

    fn blocks(&self) -> Vec<BasicBlock> {
        let mut blocks = Vec::new();
        for &leader in self.leaders.iter().filter(|l| self.insns.contains_key(l)) {
            let mut block = BasicBlock {
                start_va: leader,
                end_va: leader,
                insns: Vec::new(),
                succs: Vec::new(),
            };
            let mut pc = leader;
            while let Some(insn) = self.insns.get(&pc) {
                let next = insn.end_va();
                let flow = insn.flow;
                block.insns.push(insn.clone());
                if flow.ends_block() || self.stops.contains(&pc) {
                    match flow {
                        FlowKind::CondBranch(t) => {
                            if let Some(t) = t.filter(|&t| self.is_leader(t)) {
                                block.succs.push(t);
                            }
                            if self.is_leader(next) {
                                block.succs.push(next);
                            }
                        }
                        FlowKind::UncondBranch(Some(t)) if self.is_leader(t) => {
                            block.succs.push(t);
                        }
                        FlowKind::IndirectBranch => {
                            if let Some(table) = self.tables.get(&pc) {
                                block
                                    .succs
                                    .extend(table.targets.iter().filter(|&&t| self.is_leader(t)));
                            }
                        }
                        _ => {}
                    }
                    if insn.conditional
                        && matches!(
                            flow,
                            FlowKind::Return | FlowKind::IndirectBranch | FlowKind::Trap
                        )
                        && self.is_leader(next)
                    {
                        block.succs.push(next);
                    }
                    break;
                }
                if self.is_leader(next) {
                    block.succs.push(next);
                    break;
                }
                pc = next;
            }
            block.end_va = block.insns.last().map_or(leader, DecodedInsn::end_va);
            block.succs.sort_unstable();
            block.succs.dedup();
            blocks.push(block);
        }
        blocks
    }
}

fn build(ctx: &Ctx<'_, '_>, entry: u64, isa: Isa, source: EntrySource) -> FnState {
    let mut b = Builder {
        ctx,
        isa,
        dec: decoder_for(isa),
        entry,
        speculative: source.is_speculative(),
        insns: BTreeMap::new(),
        leaders: BTreeSet::from([entry]),
        stops: HashSet::new(),
        work: vec![entry],
        calls: Vec::new(),
        meta: Meta::default(),
        has_invalid: false,
        indirect: Vec::new(),
        tables: BTreeMap::new(),
        deferred: Vec::new(),
    };
    b.descend();
    while b.resolve_tables() {
        b.descend();
    }
    let mut blocks = b.blocks();
    if isa == Isa::Aarch64 && !blocks.is_empty() {
        pair_pages(&mut blocks, entry);
    }

    let mut xrefs: Vec<DataXref> = blocks
        .iter()
        .flat_map(|bb| bb.insns.iter())
        .flat_map(|i| {
            i.mem_refs.iter().map(move |m| DataXref {
                from_va: i.va,
                to_va: m.target,
                kind: m.kind,
                addr_taken: m.addr_taken,
            })
        })
        .chain(b.tables.values().filter(|t| t.is_data).map(|t| DataXref {
            from_va: t.jump_va,
            to_va: t.table_va,
            kind: MemRefKind::JumpTable,
            addr_taken: false,
        }))
        .collect();
    xrefs.sort_unstable();
    xrefs.dedup();

    // Data inside code regions: jump tables and AArch32 literal-pool words.
    let mut data: Vec<(u64, u64)> = b
        .tables
        .values()
        .filter(|t| t.is_data && ctx.mem.contains(t.table_va))
        .map(|t| (t.table_va, t.end_va()))
        .collect();
    if isa.is_aarch32() {
        for i in blocks.iter().flat_map(|bb| &bb.insns) {
            for m in &i.mem_refs {
                if m.kind == MemRefKind::PcRelative && !m.addr_taken && ctx.mem.contains(m.target) {
                    data.push((m.target, m.target + arm32::literal_len(isa, i)));
                }
            }
        }
    }
    data.sort_unstable();
    data.dedup();

    let mut calls = b.calls;
    calls.retain(|c| {
        !(c.kind == CallKind::TailCall
            && c.target
                .is_some_and(|t| t != entry && b.insns.contains_key(&t)))
    });
    calls.sort_unstable();
    calls.dedup();

    let mut meta = b.meta;
    meta.tail_targets
        .retain(|&t| !(t != entry && b.insns.contains_key(&t)));
    meta.provisional_tails
        .retain(|&t| !(t != entry && b.insns.contains_key(&t)));
    for v in [&mut meta.call_targets, &mut meta.tail_targets] {
        v.sort_unstable();
        v.dedup();
    }
    meta.target_isas.sort_unstable();
    meta.target_isas.dedup();

    let unresolved = b
        .indirect
        .iter()
        .any(|j| !b.tables.get(j).is_some_and(|t| t.bounded));
    let jump_tables: Vec<JumpTable> = b.tables.into_values().collect();
    let uses_fp_simd = blocks.iter().flat_map(|bb| &bb.insns).any(|i| i.is_fp_simd);
    let span = span_of(&blocks);
    FnState {
        func: Function {
            entry_va: entry,
            isa,
            source,
            blocks,
            calls,
            xrefs,
            jump_tables,
            content_hash: FnContentHashV1 {
                alg_version: crate::FN_HASH_ALG_V1,
                hash: [0; 32],
            },
            noreturn: false,
            has_invalid: b.has_invalid,
            has_unresolved_indirect: unresolved,
            uses_fp_simd,
        },
        meta,
        span,
        data,
    }
}

/// Per-register state of the ADRP tracking data-flow: `(page, defining ADRP)`; either part is
/// `None` when predecessors disagree.
type PageState = [Option<(Option<u64>, Option<u64>)>; 31];

fn meet(a: &PageState, b: &PageState) -> PageState {
    let mut out = [None; 31];
    for (o, (x, y)) in out.iter_mut().zip(a.iter().zip(b)) {
        if let (Some((pa, da)), Some((pb, db))) = (x, y) {
            *o = Some((
                if pa == pb { *pa } else { None },
                if da == db { *da } else { None },
            ));
        }
    }
    out
}

/// Run `block` forward from `state`. With `apply`, pair page-offset consumers with their ADRP:
/// zero the offset bits, record the [`MemRefKind::PagePair`] reference, and note the ADRP.
fn page_transfer(
    block: &mut BasicBlock,
    mut state: PageState,
    mut apply: Option<&mut HashSet<u64>>,
) -> PageState {
    for insn in &mut block.insns {
        if let PageOp::Use {
            base,
            offset,
            field_mask,
            addr,
        } = insn.page_op
            && let Some((page, def)) = state[usize::from(base)]
            && let Some(paired) = apply.as_deref_mut()
        {
            insn.mask_word_bits(field_mask);
            if let Some(page) = page {
                insn.mem_refs.push(MemRef {
                    target: page.wrapping_add(offset),
                    kind: MemRefKind::PagePair,
                    addr_taken: addr,
                });
            }
            if let Some(def) = def {
                paired.insert(def);
            }
        }
        let mut writes = insn.gpr_writes;
        if matches!(insn.flow, FlowKind::Call(_) | FlowKind::IndirectCall) {
            writes |= CALL_CLOBBERS;
        }
        for (r, s) in state.iter_mut().enumerate() {
            if writes & (1 << r) != 0 {
                *s = None;
            }
        }
        if let PageOp::Def { reg, page } = insn.page_op {
            state[usize::from(reg)] = Some((Some(page), Some(insn.va)));
        }
    }
    state
}

/// Pair every ADRP with the `ADD`/load/store instructions that consume its register, by a
/// forward must-analysis over the function's control-flow graph.
fn pair_pages(blocks: &mut [BasicBlock], entry: u64) {
    let index: HashMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start_va, i))
        .collect();
    let n = blocks.len();
    let mut ins: Vec<Option<PageState>> = vec![None; n];
    let mut queue = VecDeque::new();
    let mut queued = vec![false; n];
    let start = index.get(&entry).copied().unwrap_or(0);
    ins[start] = Some([None; 31]);
    queue.push_back(start);
    queued[start] = true;
    while let Some(b) = queue.pop_front() {
        queued[b] = false;
        let Some(state) = ins[b] else { continue };
        let out = page_transfer(&mut blocks[b], state, None);
        for succ in blocks[b].succs.clone() {
            let Some(&j) = index.get(&succ) else { continue };
            let merged = match &ins[j] {
                None => out,
                Some(cur) => meet(cur, &out),
            };
            if ins[j] != Some(merged) {
                ins[j] = Some(merged);
                if !queued[j] {
                    queued[j] = true;
                    queue.push_back(j);
                }
            }
        }
    }
    let mut paired = HashSet::new();
    for (block, state) in blocks.iter_mut().zip(&ins) {
        page_transfer(block, state.unwrap_or([None; 31]), Some(&mut paired));
    }
    for insn in blocks.iter_mut().flat_map(|b| b.insns.iter_mut()) {
        if let PageOp::Def { page, .. } = insn.page_op
            && !paired.contains(&insn.va)
        {
            insn.mem_refs.push(MemRef {
                target: page,
                kind: MemRefKind::PageBase,
                addr_taken: false,
            });
        }
    }
}

struct Engine<'a> {
    /// The input ISA (for AArch32, the state of seeds without the Thumb bit).
    isa: Isa,
    mem: Memory<'a>,
    relocs: Vec<(u64, u8)>,
    opts: AnalysisOptions,
    entries: BTreeMap<u64, EntrySource>,
    /// Instruction set of each entry.
    isas: HashMap<u64, Isa>,
    hints: HashSet<u64>,
    noreturn: HashSet<u64>,
    funcs: BTreeMap<u64, FnState>,
    queue: Vec<u64>,
    stats: AnalysisStats,
    /// Bytes covered by built functions; `None` after a rebuild shrank a function.
    cov: Option<Coverage>,
    /// True when input seeds include `Symbol`, `Unwind`, or `FunctionStarts`.
    has_entry_table: bool,
}

impl<'a> Engine<'a> {
    fn new(input: &AnalysisInput<'a>) -> Self {
        let mem = Memory::new(&input.regions, &input.data_regions);
        let mut relocs = input.relocs.clone();
        relocs.retain(|r| r.1 > 0);
        relocs.sort_unstable();
        let hints: HashSet<u64> = input.noreturn.iter().copied().collect();
        let has_entry_table = input.seeds.iter().any(|s| {
            matches!(
                s.kind,
                SeedKind::Symbol | SeedKind::Unwind | SeedKind::FunctionStarts
            )
        });
        let mut engine = Engine {
            isa: input.isa,
            mem,
            relocs,
            opts: input.options,
            entries: BTreeMap::new(),
            isas: HashMap::new(),
            noreturn: hints.clone(),
            hints,
            funcs: BTreeMap::new(),
            queue: Vec::new(),
            stats: AnalysisStats::default(),
            cov: None,
            has_entry_table,
        };
        engine.stats.total_bytes = engine
            .mem
            .regions
            .iter()
            .map(|r| r.bytes.len() as u64)
            .sum();
        let mut seeds = input.seeds.clone();
        seeds.sort_unstable();
        for seed in seeds {
            let (va, isa) = engine.code_pointer(seed.va, engine.isa);
            if !engine.add_entry(va, isa, EntrySource::Seed(seed.kind))
                && !engine.entries.contains_key(&va)
            {
                engine.stats.seeds_ignored += 1;
            }
        }
        engine.queue.reverse();
        engine
    }

    fn ctx(&self) -> Ctx<'_, 'a> {
        Ctx {
            mem: &self.mem,
            entries: &self.entries,
            noreturn: &self.noreturn,
            relocs: &self.relocs,
            max_insns: self.opts.max_fn_insns,
            has_entry_table: self.has_entry_table,
        }
    }

    /// The entry address and instruction set of a code pointer found in code of state `isa`:
    /// in AArch32 code the low bit selects the Thumb state.
    fn code_pointer(&self, va: u64, isa: Isa) -> (u64, Isa) {
        if self.isa.is_aarch32() && va & 1 == 1 {
            (va & !1, Isa::Thumb)
        } else {
            (va, isa)
        }
    }

    fn entry_isa(&self, va: u64) -> Isa {
        self.isas.get(&va).copied().unwrap_or(self.isa)
    }

    fn add_entry(&mut self, va: u64, isa: Isa, source: EntrySource) -> bool {
        if !self.mem.contains(va)
            || !va.is_multiple_of(isa.insn_align())
            || self.entries.contains_key(&va)
        {
            return false;
        }
        self.entries.insert(va, source);
        self.isas.insert(va, isa);
        self.queue.push(va);
        true
    }

    fn absorb(&mut self, meta: &Meta, isa: Isa) {
        for &(t, target_isa) in &meta.target_isas {
            self.add_entry(t, target_isa, EntrySource::CallTarget);
        }
        for &(t, src) in &meta.promoted {
            self.add_entry(t, isa, src);
        }
    }

    fn rebuild(&mut self, entry: u64) {
        let source = self.entries[&entry];
        let st = build(&self.ctx(), entry, self.entry_isa(entry), source);
        self.absorb(&st.meta, st.func.isa);
        self.insert_fn(entry, st);
    }

    /// Insert or replace a function and keep the coverage cache consistent.
    fn insert_fn(&mut self, entry: u64, st: FnState) {
        let fresh = !self.funcs.contains_key(&entry);
        match (&mut self.cov, fresh) {
            (Some(cov), true) => cov.insert_fn(&st),
            _ => self.cov = None,
        }
        self.funcs.insert(entry, st);
    }

    /// Take the coverage set out of the cache (computing it when stale). Put it back with
    /// `self.cov = Some(..)` once done.
    fn take_coverage(&mut self) -> Coverage {
        self.cov.take().unwrap_or_else(|| self.coverage())
    }

    fn drain(&mut self) {
        while let Some(e) = self.queue.pop() {
            if !self.funcs.contains_key(&e) {
                self.rebuild(e);
            }
        }
    }

    /// Rebuild functions that swallowed a newer entry and propagate no-return facts until stable.
    fn refine(&mut self) {
        loop {
            let mut dirty = BTreeSet::new();
            for (&e, st) in &self.funcs {
                if st
                    .func
                    .insns()
                    .any(|i| i.va != e && self.entries.contains_key(&i.va))
                {
                    dirty.insert(e);
                }
            }
            let inferred = self.infer_noreturn();
            let newly: HashSet<u64> = inferred.difference(&self.noreturn).copied().collect();
            if !newly.is_empty() {
                self.noreturn.extend(&newly);
                for (&e, st) in &self.funcs {
                    if st.meta.call_targets.iter().any(|t| newly.contains(t)) {
                        dirty.insert(e);
                    }
                }
            }
            if dirty.is_empty() {
                break;
            }
            for e in dirty {
                self.rebuild(e);
            }
            self.drain();
        }
    }

    /// Least fixpoint of "may return"; everything else (plus the hints) does not return.
    fn infer_noreturn(&self) -> HashSet<u64> {
        let mut returns: HashSet<u64> = self
            .funcs
            .iter()
            .filter(|(e, st)| {
                !self.hints.contains(e)
                    && (st.meta.direct_return
                        || st.meta.fell_off
                        || st.meta.truncated
                        || st.meta.indirect_branch
                        || st.func.has_invalid)
            })
            .map(|(&e, _)| e)
            .collect();
        loop {
            let mut changed = false;
            for (&e, st) in &self.funcs {
                if returns.contains(&e) || self.hints.contains(&e) {
                    continue;
                }
                let tail_returns = st.meta.tail_targets.iter().any(|t| {
                    !self.hints.contains(t) && (returns.contains(t) || !self.funcs.contains_key(t))
                });
                if tail_returns {
                    returns.insert(e);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let mut out: HashSet<u64> = self
            .funcs
            .keys()
            .copied()
            .filter(|e| !returns.contains(e))
            .collect();
        out.extend(&self.hints);
        out
    }

    fn coverage(&self) -> Coverage {
        let mut cov = Coverage::default();
        for st in self.funcs.values() {
            cov.insert_fn(st);
        }
        cov
    }

    /// Build a candidate function and keep it only if it decodes cleanly, does not start with a
    /// trap (data words such as jump-table entries decode as `udf`), contains no rare instruction,
    /// and does not clash with covered code (see [`Coverage::conflicts`]).
    fn try_speculative(
        &mut self,
        va: u64,
        isa: Isa,
        source: EntrySource,
        covered: &mut Coverage,
    ) -> bool {
        if self.entries.contains_key(&va) || !self.mem.contains(va) {
            return false;
        }
        let st = build(&self.ctx(), va, isa, source);
        let entry_ok = st
            .func
            .blocks
            .iter()
            .find(|b| b.start_va == va)
            .and_then(|b| b.insns.first())
            .is_some_and(|i| i.flow != FlowKind::Trap);
        let tail_hits_covered = st
            .meta
            .promoted
            .iter()
            .any(|&(t, src)| src == EntrySource::TailCallTarget && covered.find(t).is_some())
            || st
                .meta
                .provisional_tails
                .iter()
                .any(|&t| covered.find(t).is_some());
        let clean = entry_ok
            && !st.func.has_invalid
            && !st.meta.fell_off
            && !st.meta.truncated
            && !tail_hits_covered
            && st.func.insns().all(|i| !i.rare && !covered.conflicts(i));
        if !clean {
            self.stats.speculative_rejected += 1;
            return false;
        }
        covered.insert_fn(&st);
        self.entries.insert(va, source);
        self.isas.insert(va, isa);
        self.absorb(&st.meta, isa);
        // `covered` (taken out of the cache by the caller) already includes the new bytes.
        self.funcs.insert(va, st);
        true
    }

    /// Build a queued (trusted) entry during a scan, updating the scan's coverage.
    fn build_queued(&mut self, va: u64, covered: &mut Coverage) {
        let source = self.entries[&va];
        let isa = self.entry_isa(va);
        let st = build(&self.ctx(), va, isa, source);
        covered.insert_fn(&st);
        self.absorb(&st.meta, isa);
        self.funcs.insert(va, st);
    }

    /// Promote provisional tail-call targets recorded by built functions, skipping any target
    /// that already lies inside a built function's instructions (for example, a GCC `.cold`
    /// fragment jumping back into a join block of its parent function).
    fn promote_provisional_tails(&mut self) -> bool {
        let covered = self.take_coverage();
        let mut candidates: BTreeMap<u64, Isa> = BTreeMap::new();
        for st in self.funcs.values() {
            for &t in &st.meta.provisional_tails {
                if !self.entries.contains_key(&t) && covered.find(t).is_none() {
                    candidates.entry(t).or_insert(st.func.isa);
                }
            }
        }
        self.cov = Some(covered);
        let mut added = false;
        for (t, isa) in candidates {
            added |= self.add_entry(t, isa, EntrySource::TailCallTarget);
        }
        added
    }

    fn scan_code_pointers(&mut self) -> bool {
        let mut covered = self.take_coverage();
        let mut candidates = BTreeMap::new();
        for st in self.funcs.values() {
            for x in st.func.xrefs.iter().filter(|x| x.addr_taken) {
                let (t, isa) = self.code_pointer(x.to_va, st.func.isa);
                let inside_referrer = st.span.0 <= t && t < st.span.1;
                if !inside_referrer
                    && t % isa.insn_align() == 0
                    && self.mem.contains(t)
                    && !self.entries.contains_key(&t)
                    && covered.find(t).is_none()
                {
                    candidates.entry(t).or_insert(isa);
                }
            }
        }
        let mut found = false;
        for (t, isa) in candidates {
            if covered.find(t).is_none() {
                found |= self.try_speculative(t, isa, EntrySource::CodePointer, &mut covered);
            }
        }
        self.cov = Some(covered);
        found
    }

    /// Scan uncovered gaps. Prologue candidates are always considered; candidates without a
    /// prologue only when `allow_gap_start` is set, which the driver does only after a pass that
    /// found no prologue candidate, so reliable entries claim their bytes first.
    fn scan_gaps(&mut self, allow_gap_start: bool) -> bool {
        let mut covered = self.take_coverage();
        // Owners of block ends and block starts recognise gaps inside one function (unreached
        // jump-table cases), where only strong prologues are accepted. A gap right after an
        // unresolved indirect jump gets no candidate without a prologue for the same reason.
        let mut block_ends: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut block_starts: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut after_indirect: HashSet<u64> = HashSet::new();
        // Block ends where a function ends cleanly (return, jump, trap, no-return call), as
        // opposed to descent stopping at bytes that do not decode.
        let mut clean_end: HashSet<u64> = HashSet::new();
        for (&e, st) in &self.funcs {
            for b in &st.func.blocks {
                block_ends.entry(b.end_va).or_default().push(e);
                block_starts.entry(b.start_va).or_default().push(e);
                let Some(last) = b.insns.last() else { continue };
                let resolved = st
                    .func
                    .jump_tables
                    .iter()
                    .any(|t| t.jump_va == last.va && t.bounded);
                let unresolved = last.flow == FlowKind::IndirectBranch
                    && last.mem_refs.iter().all(|m| m.addr_taken)
                    && !resolved;
                if unresolved {
                    after_indirect.insert(b.end_va);
                }
                let clean = match last.flow {
                    FlowKind::Return | FlowKind::UncondBranch(_) | FlowKind::Trap => true,
                    FlowKind::IndirectBranch => !unresolved,
                    FlowKind::Call(_) | FlowKind::IndirectCall => b.succs.is_empty(),
                    _ => false,
                };
                if clean {
                    clean_end.insert(b.end_va);
                }
            }
        }
        let regions: Vec<(u64, u64)> = self.mem.regions.iter().map(|r| (r.va, r.end())).collect();
        let mut found = false;
        for (rlo, rhi) in regions {
            for (g0, g1) in covered.gaps(rlo, rhi) {
                let interior = match (block_ends.get(&g0), block_starts.get(&g1)) {
                    (Some(a), Some(b)) => a.iter().any(|e| b.contains(e)),
                    _ => false,
                };
                // AArch32 gaps are scanned in the state of the function that precedes them.
                let isa = block_ends
                    .get(&g0)
                    .and_then(|owners| owners.first())
                    .and_then(|e| self.funcs.get(e))
                    .map_or(self.isa, |st| st.func.isa);
                let dec = decoder_for(isa);
                let align = isa.insn_align();
                let fixed_width = isa == Isa::Aarch64;
                let mut pos = g0.next_multiple_of(align);
                // At the gap start, after padding, or after an accepted function.
                let mut at_boundary = true;
                let mut after_padding = false;
                let mut at_head = true;
                while pos < g1 {
                    if let Some((_, hi)) = covered.find(pos) {
                        pos = hi.next_multiple_of(align);
                        at_boundary = true;
                        after_padding = false;
                        at_head = false;
                        continue;
                    }
                    // A queued entry not built yet (a call target of a function accepted earlier
                    // in this scan): build it now so that it claims its bytes before any guess.
                    if self.entries.contains_key(&pos) && !self.funcs.contains_key(&pos) {
                        self.build_queued(pos, &mut covered);
                        at_boundary = true;
                        after_padding = false;
                        at_head = false;
                        if covered.find(pos).is_none() {
                            pos += align;
                        }
                        continue;
                    }
                    let Some(bytes) = self.mem.slice_at(pos) else {
                        break;
                    };
                    let bytes = &bytes[..bytes.len().min((g1 - pos) as usize)];
                    let pad = dec.padding_len(bytes);
                    if pad > 0 {
                        pos = (pos + pad as u64).next_multiple_of(align);
                        at_boundary = true;
                        after_padding = true;
                        at_head = false;
                        continue;
                    }
                    let p = dec.prologue(bytes);
                    let aligned = fixed_width || pos % 16 == 0;
                    let eligible = match p {
                        Prologue::LandingPad => self.opts.gap_prologue_scan,
                        // A frame setup is specific enough to try anywhere.
                        Prologue::Strong => self.opts.gap_prologue_scan,
                        Prologue::Weak => {
                            self.opts.gap_prologue_scan && !interior && (at_boundary || aligned)
                        }
                        Prologue::None => {
                            allow_gap_start
                                && self.opts.gap_start_scan
                                && at_boundary
                                && !interior
                                && !(at_head && after_indirect.contains(&g0))
                                && (fixed_width
                                    || after_padding
                                    || pos % 16 == 0
                                    || (at_head && clean_end.contains(&g0)))
                        }
                    };
                    if eligible {
                        let source = if p >= Prologue::Weak {
                            EntrySource::Prologue
                        } else {
                            EntrySource::GapStart
                        };
                        if self.try_speculative(pos, isa, source, &mut covered) {
                            found = true;
                            at_boundary = true;
                            after_padding = false;
                            at_head = false;
                            continue;
                        }
                    }
                    at_boundary = false;
                    after_padding = false;
                    at_head = false;
                    pos += align;
                }
            }
        }
        self.cov = Some(covered);
        found
    }

    fn finish(self) -> Analysis {
        let mut stats = self.stats;
        let isa = self.isa;
        let covered = {
            let mut set = IntervalSet::default();
            for st in self.funcs.values() {
                for i in st.func.insns() {
                    set.insert(i.va, i.end_va());
                }
            }
            set
        };
        stats.covered_bytes = covered.total();
        let mut functions = Vec::with_capacity(self.funcs.len());
        for (e, st) in self.funcs {
            let mut f = st.func;
            if f.blocks.is_empty() {
                stats.empty_entries += 1;
                continue;
            }
            f.content_hash = fn_content_hash_v1(f.isa, e, &f.blocks);
            f.noreturn = self.noreturn.contains(&e);
            *stats.by_source.entry(f.source).or_default() += 1;
            functions.push(f);
        }
        Analysis {
            isa,
            functions,
            stats,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(va: u64) -> Seed {
        Seed {
            va,
            kind: SeedKind::EntryPoint,
        }
    }

    fn emit_jmp32(buf: &mut Vec<u8>, base: u64, target: u64) -> u64 {
        let va = base + buf.len() as u64;
        let rel = (target as i64 - (va as i64 + 5)) as i32;
        buf.push(0xE9);
        buf.extend_from_slice(&rel.to_le_bytes());
        va
    }

    fn emit_call32(buf: &mut Vec<u8>, base: u64, target: u64) {
        let va = base + buf.len() as u64;
        let rel = (target as i64 - (va as i64 + 5)) as i32;
        buf.push(0xE8);
        buf.extend_from_slice(&rel.to_le_bytes());
    }

    fn pad_to(buf: &mut Vec<u8>, base: u64, target: u64, fill: u8) {
        assert!(base + buf.len() as u64 <= target);
        buf.resize((target - base) as usize, fill);
    }

    #[test]
    fn forward_tail_call_to_strong_prologue_promotes_callee_and_shared_epilogue_does_not() {
        let base = 0x40_1000u64;
        let helper_va = 0x40_1020u64;

        // Forward tail call to an unreached strong-prologue callee (`push rbp; mov rbp, rsp`)
        // promotes the callee.
        let mut code = Vec::new();
        code.extend_from_slice(&[0x85, 0xFF]); // test edi, edi
        code.extend_from_slice(&[0x74, 0x08]); // je +8 -> .Lret
        code.extend_from_slice(&[0x83, 0xC7, 0x01]); // add edi, 1
        let jmp_va = emit_jmp32(&mut code, base, helper_va);
        code.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        code.push(0xC3); // ret
        pad_to(&mut code, base, helper_va, 0x90);
        // callee at 0x40_1020 with strong prologue:
        //   push rbp; mov rbp, rsp; mov eax, edi; pop rbp; ret
        code.extend_from_slice(&[0x55, 0x48, 0x89, 0xE5, 0x89, 0xF8, 0x5D, 0xC3]);

        let an = analyze_code_section(Isa::X86_64, base, &code, &[seed(base)], &[]);
        assert_eq!(an.entries(), vec![base, helper_va]);

        let caller = an.function(base).unwrap();
        let helper = an.function(helper_va).unwrap();
        assert_eq!(helper.source, EntrySource::TailCallTarget);
        assert_eq!(
            caller.calls,
            vec![CallEdge {
                from_va: jmp_va,
                target: Some(helper_va),
                kind: CallKind::TailCall,
            }]
        );
        assert!(caller.span().1 < helper_va);

        // S10: framed shared epilogue (`pop rbx; ret`) after 16-byte NOP padding with no
        // intervening function must NOT be split into a separate function.
        let mut epilogue_code = Vec::new();
        epilogue_code.push(0x53); // push rbx
        epilogue_code.extend_from_slice(&[0x85, 0xFF]); // test edi, edi
        epilogue_code.extend_from_slice(&[0x74, 0x07]); // je +7 -> second jmp
        epilogue_code.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        emit_jmp32(&mut epilogue_code, base, helper_va);
        epilogue_code.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00]); // mov eax, 1
        emit_jmp32(&mut epilogue_code, base, helper_va);
        pad_to(&mut epilogue_code, base, helper_va, 0x90);
        epilogue_code.extend_from_slice(&[0x5B, 0xC3]); // pop rbx; ret

        let an_ep = analyze_code_section(Isa::X86_64, base, &epilogue_code, &[seed(base)], &[]);
        assert_eq!(an_ep.entries(), vec![base]);
        assert!(an_ep.function(base).unwrap().calls.is_empty());
    }

    #[test]
    fn backward_tail_call_below_entry_promotes_leaf_helper() {
        let base = 0x40_1000u64;
        let helper_va = base;
        let caller_va = 0x40_1010u64;

        let mut code = Vec::new();
        // leaf_helper at 0x40_1000 (not seeded, no prologue):
        //   lea eax, [rdi + 1]
        //   ret
        code.extend_from_slice(&[0x8D, 0x47, 0x01, 0xC3]);
        pad_to(&mut code, base, caller_va, 0x90);
        // caller at 0x40_1010 (seeded):
        //   add edi, edi
        //   jmp helper_va (backward < self.entry)
        code.extend_from_slice(&[0x01, 0xFF]);
        let jmp_va = emit_jmp32(&mut code, base, helper_va);

        let an = analyze_code_section(Isa::X86_64, base, &code, &[seed(caller_va)], &[]);
        assert_eq!(an.entries(), vec![helper_va, caller_va]);

        let caller = an.function(caller_va).unwrap();
        let helper = an.function(helper_va).unwrap();
        assert_eq!(helper.source, EntrySource::TailCallTarget);
        assert_eq!(
            caller.calls,
            vec![CallEdge {
                from_va: jmp_va,
                target: Some(helper_va),
                kind: CallKind::TailCall,
            }]
        );
        assert_eq!(caller.span().0, caller_va);
        assert!(!caller.noreturn);
        assert!(!helper.noreturn);
    }

    #[test]
    fn forward_tail_call_past_called_helper_promotes_stripped_leaf_helper() {
        let base = 0x40_1000u64;
        let mid_va = 0x40_1100u64;
        let tail_va = 0x40_1200u64;

        let mut code = Vec::new();
        // caller at 0x40_1000 calls mid_va and tail-calls stripped leaf tail_va.
        emit_call32(&mut code, base, mid_va);
        code.extend_from_slice(&[0x89, 0xC7]); // mov edi, eax
        let jmp_va = emit_jmp32(&mut code, base, tail_va);
        pad_to(&mut code, base, mid_va, 0xCC);
        // mid_va: leaf helper
        code.extend_from_slice(&[0x8D, 0x47, 0x02, 0xC3]); // lea eax, [rdi+2]; ret
        pad_to(&mut code, base, tail_va, 0xCC);
        // tail_va: stripped leaf helper (no endbr64, no push rbp)
        code.extend_from_slice(&[0x8D, 0x47, 0x05, 0xC3]); // lea eax, [rdi+5]; ret

        let an = analyze_code_section(Isa::X86_64, base, &code, &[seed(base)], &[]);
        assert_eq!(an.entries(), vec![base, mid_va, tail_va]);

        let caller = an.function(base).unwrap();
        assert_eq!(
            an.function(tail_va).unwrap().source,
            EntrySource::TailCallTarget
        );
        assert!(caller.calls.contains(&CallEdge {
            from_va: jmp_va,
            target: Some(tail_va),
            kind: CallKind::TailCall,
        }));
        assert!(caller.span().1 < mid_va);
    }

    #[test]
    fn intra_function_nop_padded_loop_header_is_not_split() {
        let base = 0x40_1000u64;
        let loop_va = 0x40_1020u64;

        // Pattern A: forward unconditional `jmp` to a 16-byte-aligned NOP-padded loop header
        // whose other predecessor falls through after a normal instruction (`xor eax, eax`).
        let mut code = Vec::new();
        code.extend_from_slice(&[0x85, 0xFF]); // test edi, edi
        code.extend_from_slice(&[0x74, 0x0A]); // je +10 -> .Lzero
        code.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00]); // mov eax, 1
        emit_jmp32(&mut code, base, loop_va);
        // .Lzero: normal instruction falling through NOP padding into loop_va
        code.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        pad_to(&mut code, base, loop_va, 0x90);
        // .Lloop (16-byte aligned):
        code.extend_from_slice(&[0x83, 0xC0, 0x01]); // add eax, 1
        code.extend_from_slice(&[0x39, 0xF8]); // cmp eax, edi
        code.extend_from_slice(&[0x7C, 0xF9]); // jl .Lloop (-7)
        code.push(0xC3); // ret

        let an = analyze_code_section(Isa::X86_64, base, &code, &[seed(base)], &[]);
        assert_eq!(an.entries(), vec![base], "Pattern A must not split loop");
        assert!(an.function(base).unwrap().calls.is_empty());

        // Pattern B: fallthrough through NOP padding into a 16-byte-aligned loop header with an
        // unconditional back-edge `jmp` to the loop header.
        let mut code_b = Vec::new();
        code_b.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        pad_to(&mut code_b, base, 0x40_1010, 0x90);
        // .Lloop at 0x40_1010:
        code_b.extend_from_slice(&[0x83, 0xC0, 0x01]); // add eax, 1
        code_b.extend_from_slice(&[0x39, 0xF8]); // cmp eax, edi
        code_b.extend_from_slice(&[0x7D, 0x05]); // jge .Ldone (+5, past jmp32)
        emit_jmp32(&mut code_b, base, 0x40_1010);
        // .Ldone:
        code_b.push(0xC3); // ret

        let an_b = analyze_code_section(Isa::X86_64, base, &code_b, &[seed(base)], &[]);
        assert_eq!(an_b.entries(), vec![base], "Pattern B must not split loop");
        assert!(an_b.function(base).unwrap().calls.is_empty());

        // Pattern C: forward unconditional `jmp` over a NOP-padded loop body to the loop check.
        let mut code_c = Vec::new();
        let body_va = 0x40_1010u64;
        let cond_va = 0x40_1013u64;
        code_c.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        emit_jmp32(&mut code_c, base, cond_va);
        pad_to(&mut code_c, base, body_va, 0x90);
        // .Lbody (16-byte aligned):
        code_c.extend_from_slice(&[0x83, 0xC0, 0x01]); // add eax, 1 (3 bytes -> 0x40_1013)
        // .Lcond:
        code_c.extend_from_slice(&[0x39, 0xF8]); // cmp eax, edi
        code_c.extend_from_slice(&[0x7C, 0xF9]); // jl .Lbody (-7)
        code_c.push(0xC3); // ret

        let an_c = analyze_code_section(Isa::X86_64, base, &code_c, &[seed(base)], &[]);
        assert_eq!(an_c.entries(), vec![base], "Pattern C must not split loop");
        assert!(an_c.function(base).unwrap().calls.is_empty());
    }

    #[test]
    fn aarch64_tail_call_backward_and_forward_past_called_helper() {
        let base = 0x1_0000u64;
        let mut words: Vec<u32> = Vec::new();
        let b_word = |from_idx: usize, to_idx: usize| -> u32 {
            let imm26 = ((to_idx as isize - from_idx as isize) as u32) & 0x03FF_FFFF;
            0x1400_0000 | imm26
        };
        let bl_word = |from_idx: usize, to_idx: usize| -> u32 {
            let imm26 = ((to_idx as isize - from_idx as isize) as u32) & 0x03FF_FFFF;
            0x9400_0000 | imm26
        };
        // idx 0..2: backward leaf helper (no bti, no stp): add x0, x0, #1; ret
        words.push(0x9100_0400); // add x0, x0, #1
        words.push(0xD65F_03C0); // ret
        // idx 2..6: caller (seeded at idx 2):
        //   cbz x0, idx 4
        //   b idx 0 (backward tail call)
        //   bl idx 6 (calls intervening helper)
        //   b idx 8 (forward tail call past intervening helper)
        // idx 6..8: mid helper: add x0, x0, #3; ret
        // idx 8..10: forward leaf helper (no bti, no stp): add x0, x0, #2; ret
        let caller_va = base + 2 * 4;
        let mid_va = base + 6 * 4;
        let fwd_helper_va = base + 8 * 4;
        words.push(0xB400_0040); // cbz x0, +8 (idx 4)
        words.push(b_word(3, 0)); // b idx 0
        words.push(bl_word(4, 6)); // bl idx 6
        words.push(b_word(5, 8)); // b idx 8
        words.push(0x9100_0C00); // add x0, x0, #3
        words.push(0xD65F_03C0); // ret
        words.push(0x9100_0800); // add x0, x0, #2
        words.push(0xD65F_03C0); // ret

        let code: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        let an = analyze_code_section(Isa::Aarch64, base, &code, &[seed(caller_va)], &[]);
        assert_eq!(an.entries(), vec![base, caller_va, mid_va, fwd_helper_va]);
        assert_eq!(
            an.function(base).unwrap().source,
            EntrySource::TailCallTarget
        );
        assert_eq!(
            an.function(fwd_helper_va).unwrap().source,
            EntrySource::TailCallTarget
        );
        let caller = an.function(caller_va).unwrap();
        assert_eq!(
            caller.calls,
            vec![
                CallEdge {
                    from_va: base + 3 * 4,
                    target: Some(base),
                    kind: CallKind::TailCall,
                },
                CallEdge {
                    from_va: base + 4 * 4,
                    target: Some(mid_va),
                    kind: CallKind::Call,
                },
                CallEdge {
                    from_va: base + 5 * 4,
                    target: Some(fwd_helper_va),
                    kind: CallKind::TailCall,
                },
            ]
        );
    }

    #[test]
    fn aarch64_shrink_wrapped_strong_prologue_join_block_is_not_split() {
        let base = 0x1_0000u64;
        // S9 repro (`lua_closeslot` shape): a branch and a fallthrough both reach an interior
        // `stp x29, x30, [sp, #-16]!` shrink-wrapped save point.
        let words: [u32; 8] = [
            0xB400_0040, // cbz x0, +8 -> idx 2 (branch around fast path)
            0x1400_0002, // b +8 -> idx 3 (unconditional branch to shrink-wrapped stp)
            0x9100_0400, // add x0, x0, #1 (falls through into idx 3)
            0xA9BF_7BFD, // stp x29, x30, [sp, #-16]! (Prologue::Strong join block)
            0x9100_03FD, // mov x29, sp
            0x9100_0800, // add x0, x0, #2
            0xA8C1_7BFD, // ldp x29, x30, [sp], #16
            0xD65F_03C0, // ret
        ];
        let code: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        let an = analyze_code_section(Isa::Aarch64, base, &code, &[seed(base)], &[]);
        assert_eq!(an.entries(), vec![base]);
        let func = an.function(base).unwrap();
        assert!(func.calls.is_empty());
        assert!(func.insns().any(|i| i.va == base + 3 * 4));
    }

    #[test]
    fn speculative_gap_after_inferred_noreturn_jumping_back_into_caller_is_rejected() {
        let base = 0x40_1000u64;
        let abort_va = base;
        let caller_va = 0x40_1010u64;

        // Pattern 1 (GapStart): dead code immediately after an inferred no-return call jumps back
        // into an earlier block of `caller`. Speculative descent must follow the jump into
        // `caller`'s return instead of promoting it as a tail call, so the gap candidate is
        // rejected and `caller` is not split.
        let mut code = Vec::new();
        // abort_fn at 0x40_1000: `ud2` (inferred no-return)
        code.extend_from_slice(&[0x0F, 0x0B]);
        pad_to(&mut code, base, caller_va, 0xCC);
        // caller at 0x40_1010:
        //   0x40_1010: test edi, edi
        //   0x40_1012: jne .Lfail (+3 -> 0x40_1017)
        // .Lret (0x40_1014):
        //   0x40_1014: xor eax, eax
        //   0x40_1016: ret
        // .Lfail (0x40_1017):
        //   0x40_1017: call abort_va (ends at 0x40_101C; inferred no-return on refine)
        // dead gap (0x40_101C):
        //   0x40_101C: add eax, 1
        //   0x40_101F: jmp .Lret (0x40_1014)
        code.extend_from_slice(&[0x85, 0xFF]); // test edi, edi
        code.extend_from_slice(&[0x75, 0x03]); // jne +3 -> .Lfail
        let ret_block_va = base + code.len() as u64;
        code.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        code.push(0xC3); // ret
        emit_call32(&mut code, base, abort_va);
        let gap_va = base + code.len() as u64;
        code.extend_from_slice(&[0x83, 0xC0, 0x01]); // add eax, 1
        emit_jmp32(&mut code, base, ret_block_va);

        let an = analyze_code_section(Isa::X86_64, base, &code, &[seed(caller_va)], &[]);
        assert_eq!(an.entries(), vec![abort_va, caller_va]);
        assert!(an.function(gap_va).is_none());
        assert!(an.function(ret_block_va).is_none());
        assert!(an.stats.speculative_rejected > 0);
        assert!(an.function(abort_va).unwrap().noreturn);
        assert!(!an.function(caller_va).unwrap().noreturn);

        // Pattern 2 (Prologue in gap): even if dead gap code contains a frame prologue that
        // `scan_gaps` tries speculatively, promoting a tail call into already-covered bytes of
        // `caller` must reject the candidate.
        let mut code_p = Vec::new();
        code_p.extend_from_slice(&[0x0F, 0x0B]); // abort_fn: ud2
        pad_to(&mut code_p, base, caller_va, 0xCC);
        code_p.extend_from_slice(&[0x85, 0xFF]); // test edi, edi
        code_p.extend_from_slice(&[0x75, 0x03]); // jne +3 -> .Lfail
        let ret_block_p = base + code_p.len() as u64;
        code_p.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        code_p.push(0xC3); // ret
        emit_call32(&mut code_p, base, abort_va);
        code_p.extend_from_slice(&[0x83, 0xC0, 0x01]); // dead insn so `function_after_call` skips
        let gap_p = base + code_p.len() as u64;
        code_p.extend_from_slice(&[0x55, 0x48, 0x89, 0xE5]); // push rbp; mov rbp, rsp
        emit_jmp32(&mut code_p, base, ret_block_p);

        let an_p = analyze_code_section(Isa::X86_64, base, &code_p, &[seed(caller_va)], &[]);
        assert_eq!(an_p.entries(), vec![abort_va, caller_va]);
        assert!(an_p.function(gap_p).is_none());
        assert!(an_p.function(ret_block_p).is_none());
        assert!(an_p.stats.speculative_rejected > 0);
    }

    #[test]
    fn nop_padded_loop_header_with_decoded_code_past_target_is_not_split() {
        let base = 0x40_1000u64;
        let header_va = 0x40_1020u64;
        let exit_va = 0x40_1030u64;

        // Reproduces the `luaK_finish` / `auxsort` layout: an early branch reaches `.Lexit` past
        // `.Lheader`, then `jmp .Lheader` jumps over NOP padding into a 16-byte-aligned loop
        // header that has its own back-edge `jmp .Lheader`.
        let mut code = Vec::new();
        code.extend_from_slice(&[0x85, 0xFF]); // test edi, edi
        code.extend_from_slice(&[0x7E, (exit_va - (base + 4)) as u8]); // jle .Lexit
        emit_jmp32(&mut code, base, header_va);
        pad_to(&mut code, base, header_va, 0x90);
        // .Lheader (16-byte aligned):
        code.extend_from_slice(&[0x83, 0xEF, 0x01]); // sub edi, 1
        let jz_next = base + code.len() as u64 + 2;
        code.extend_from_slice(&[0x74, (exit_va - jz_next) as u8]); // jz .Lexit
        emit_jmp32(&mut code, base, header_va);
        pad_to(&mut code, base, exit_va, 0x90);
        // .Lexit:
        code.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        code.push(0xC3); // ret

        let an = analyze_code_section(Isa::X86_64, base, &code, &[seed(base)], &[]);
        assert_eq!(an.entries(), vec![base]);
        assert!(an.function(header_va).is_none());
        assert!(an.function(base).unwrap().calls.is_empty());
    }

    #[test]
    fn arm32_branch_over_zero_literal_pool_word_is_not_split() {
        let base = 0x1_0000u64;
        // A32 function:
        //   0x10000: ldr r0, [pc, #0]  ; loads literal at 0x10008 (pc = 0x10000 + 8)
        //   0x10004: b 0x1000C         ; skip zero literal-pool word
        //   0x10008: .word 0x00000000  ; all-zero literal-pool word
        //   0x1000C: bx lr             ; return
        let words: [u32; 4] = [
            0xE59F_0000, // ldr r0, [pc, #0]
            0xEA00_0000, // b +8 (pc+8 = 0x1000C)
            0x0000_0000, // zero literal-pool word
            0xE12F_FF1E, // bx lr
        ];
        let code: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        let an = analyze_code_section(Isa::Arm32, base, &code, &[seed(base)], &[]);
        assert_eq!(an.entries(), vec![base]);
        assert!(an.function(base).unwrap().calls.is_empty());
    }

    #[test]
    fn x86_64_exit_block_before_nop_padded_loop_header_is_not_split() {
        let base = 0x40_1000u64;
        let hdr_va = 0x40_1020u64;

        // S2 x86-64 layout:
        //   0x401000: test edi, edi
        //   0x401002: jle .Lexit (0x40100b)
        //   0x401004: xor eax, eax
        //   0x401006: jmp .Lhdr (0x401020)
        // .Lexit (0x40100b):
        //   0x40100b: xor eax, eax
        //   0x40100d: ret
        //   0x40100e..0x401020: NOP pad
        // .Lhdr (0x401020, 16-aligned):
        //   0x401020: add eax, 1
        //   0x401023: sub edi, 1
        //   0x401026: jne .Lhdr (-8)
        //   0x401028: ret
        let mut code = Vec::new();
        code.extend_from_slice(&[0x85, 0xFF]); // test edi, edi
        code.extend_from_slice(&[0x7E, 0x07]); // jle .Lexit (+7 -> 0x40100b)
        code.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        emit_jmp32(&mut code, base, hdr_va);
        code.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        code.push(0xC3); // ret
        pad_to(&mut code, base, hdr_va, 0x90);
        code.extend_from_slice(&[0x83, 0xC0, 0x01]); // add eax, 1
        code.extend_from_slice(&[0x83, 0xEF, 0x01]); // sub edi, 1
        code.extend_from_slice(&[0x75, 0xF8]); // jne .Lhdr (-8)
        code.push(0xC3); // ret

        let an = analyze_code_section(Isa::X86_64, base, &code, &[seed(base)], &[]);
        assert_eq!(an.entries(), vec![base]);
        let func = an.function(base).unwrap();
        assert!(func.calls.is_empty());
        assert!(func.insns().any(|i| i.va == hdr_va));
    }

    #[test]
    fn aarch64_exit_block_before_nop_padded_loop_header_is_not_split() {
        let base = 0x1_0000u64;
        let hdr_va = 0x1_0018u64;

        // S2 AArch64 layout:
        //   0x10000: cbz x0, .Lexit (+12 -> 0x1000c)
        //   0x10004: add x1, x0, #1
        //   0x10008: b .Lhdr (+16 -> 0x10018)
        // .Lexit (0x1000c):
        //   0x1000c: movz x0, #0
        //   0x10010: ret
        //   0x10014: nop
        // .Lhdr (0x10018):
        //   0x10018: add x1, x1, #1
        //   0x1001c: subs x0, x0, #1
        //   0x10020: b.ne .Lhdr (-8 -> 0x10018)
        //   0x10024: ret
        let words: [u32; 10] = [
            0xB400_0060, // cbz x0, +12
            0x9100_0401, // add x1, x0, #1
            0x1400_0004, // b +16
            0xD280_0000, // movz x0, #0
            0xD65F_03C0, // ret
            0xD503_201F, // nop
            0x9100_0421, // add x1, x1, #1
            0xF100_0400, // subs x0, x0, #1
            0x54FF_FFC1, // b.ne -8
            0xD65F_03C0, // ret
        ];
        let code: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();

        let an = analyze_code_section(Isa::Aarch64, base, &code, &[seed(base)], &[]);
        assert_eq!(an.entries(), vec![base]);
        let func = an.function(base).unwrap();
        assert!(func.calls.is_empty());
        assert!(func.insns().any(|i| i.va == hdr_va));
    }

    #[test]
    fn x86_64_loop_header_jumping_back_to_early_exit_block_does_not_cascade_split() {
        let base = 0x40_1000u64;
        let hdr_va = 0x40_1020u64;

        // S7 x86-64 layout: S2 with `jmp .Lexit` at the end of `.Lhdr`.
        let mut code = Vec::new();
        code.extend_from_slice(&[0x85, 0xFF]); // test edi, edi
        code.extend_from_slice(&[0x7E, 0x07]); // jle .Lexit (+7 -> 0x40100b)
        code.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        emit_jmp32(&mut code, base, hdr_va);
        let exit_va = base + code.len() as u64;
        code.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        code.push(0xC3); // ret
        pad_to(&mut code, base, hdr_va, 0x90);
        code.extend_from_slice(&[0x83, 0xC0, 0x01]); // add eax, 1
        code.extend_from_slice(&[0x83, 0xEF, 0x01]); // sub edi, 1
        code.extend_from_slice(&[0x75, 0xF8]); // jne .Lhdr (-8)
        emit_jmp32(&mut code, base, exit_va);

        let an = analyze_code_section(Isa::X86_64, base, &code, &[seed(base)], &[]);
        assert_eq!(an.entries(), vec![base]);
        let func = an.function(base).unwrap();
        assert!(func.calls.is_empty());
        assert!(func.insns().any(|i| i.va == exit_va));
        assert!(func.insns().any(|i| i.va == hdr_va));

        // Non-loop variant: exercises caller-body hit rejection independently of self-loop checks.
        let mut code_noloop = Vec::new();
        code_noloop.extend_from_slice(&[0x85, 0xFF]); // test edi, edi
        code_noloop.extend_from_slice(&[0x7E, 0x07]); // jle .Lexit (+7 -> 0x40100b)
        code_noloop.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        emit_jmp32(&mut code_noloop, base, hdr_va);
        let exit_va_2 = base + code_noloop.len() as u64;
        code_noloop.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        code_noloop.push(0xC3); // ret
        pad_to(&mut code_noloop, base, hdr_va, 0x90);
        code_noloop.extend_from_slice(&[0x83, 0xC0, 0x01]); // add eax, 1
        emit_jmp32(&mut code_noloop, base, exit_va_2);

        let an2 = analyze_code_section(Isa::X86_64, base, &code_noloop, &[seed(base)], &[]);
        assert_eq!(an2.entries(), vec![base]);
        let func2 = an2.function(base).unwrap();
        assert!(func2.calls.is_empty());
        assert!(func2.insns().any(|i| i.va == exit_va_2));
        assert!(func2.insns().any(|i| i.va == hdr_va));

        // S2 70-instruction loop body variant: must not split regardless of loop length.
        let mut code_long = Vec::new();
        code_long.extend_from_slice(&[0x85, 0xFF]); // test edi, edi
        code_long.extend_from_slice(&[0x7E, 0x07]); // jle .Lexit
        code_long.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        emit_jmp32(&mut code_long, base, hdr_va);
        code_long.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        code_long.push(0xC3); // ret
        pad_to(&mut code_long, base, hdr_va, 0x90);
        for _ in 0..70 {
            code_long.extend_from_slice(&[0x83, 0xC0, 0x01]); // add eax, 1
        }
        code_long.extend_from_slice(&[0x83, 0xEF, 0x01]); // sub edi, 1
        let jne_va = base + code_long.len() as u64;
        let rel = (hdr_va as i64 - (jne_va as i64 + 6)) as i32;
        code_long.extend_from_slice(&[0x0F, 0x85]); // jne rel32
        code_long.extend_from_slice(&rel.to_le_bytes());
        code_long.push(0xC3); // ret

        let an_long = analyze_code_section(Isa::X86_64, base, &code_long, &[seed(base)], &[]);
        assert_eq!(an_long.entries(), vec![base]);
        assert!(an_long.function(base).unwrap().calls.is_empty());

        // S7 pending-deferred shared join block: `.Lzero: xor; jmp .Lblk+3`, `.Lblk: add eax,1;
        // add eax,2; ret`. Must stay one function without splitting `.Lblk` or `.Lblk+3`.
        let mut code_join = Vec::new();
        let blk_va = 0x40_1020u64;
        let join_va = blk_va + 3;
        code_join.extend_from_slice(&[0x85, 0xFF]); // test edi, edi
        code_join.extend_from_slice(&[0x7E, 0x07]); // jle .Lzero
        code_join.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        emit_jmp32(&mut code_join, base, blk_va);
        // .Lzero:
        code_join.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
        emit_jmp32(&mut code_join, base, join_va);
        pad_to(&mut code_join, base, blk_va, 0x90);
        // .Lblk:
        code_join.extend_from_slice(&[0x83, 0xC0, 0x01]); // add eax, 1 (3 bytes)
        // .Lblk+3:
        code_join.extend_from_slice(&[0x83, 0xC0, 0x02]); // add eax, 2
        code_join.push(0xC3); // ret

        let an_join = analyze_code_section(Isa::X86_64, base, &code_join, &[seed(base)], &[]);
        assert_eq!(an_join.entries(), vec![base]);
        assert!(an_join.function(base).unwrap().calls.is_empty());
    }

    #[test]
    fn gcc_cold_fragment_jumping_into_parent_join_does_not_split_parent() {
        // S12 forward layout: `foo.cold` at 0x401000 jumps across `foo` (0x401010) to `.Ljoin`
        // inside `foo`. Provisional promotion must see `.Ljoin` is covered by `foo` and skip it.
        let base = 0x40_1000u64;
        let cold_va = base;
        let foo_va = 0x40_1010u64;
        let join_va = foo_va + 8; // test(2) + jne rel32(6)

        let mut code = Vec::new();
        // foo.cold at 0x401000: add edi, 1 (3B); jmp .Ljoin (5B)
        code.extend_from_slice(&[0x83, 0xC7, 0x01]);
        emit_jmp32(&mut code, base, join_va);
        pad_to(&mut code, base, foo_va, 0x90);
        // foo at 0x401010: test edi, edi (2B); jne foo.cold (6B); .Ljoin: xor eax, eax (2B); ret
        code.extend_from_slice(&[0x85, 0xFF]);
        let jne_va = base + code.len() as u64;
        let jne_rel = (cold_va as i64 - (jne_va as i64 + 6)) as i32;
        code.extend_from_slice(&[0x0F, 0x85]);
        code.extend_from_slice(&jne_rel.to_le_bytes());
        assert_eq!(base + code.len() as u64, join_va);
        code.extend_from_slice(&[0x31, 0xC0, 0xC3]);

        let seeds = [
            Seed {
                va: cold_va,
                kind: SeedKind::Unwind,
            },
            Seed {
                va: foo_va,
                kind: SeedKind::Unwind,
            },
        ];
        let an = analyze_code_section(Isa::X86_64, base, &code, &seeds, &[]);
        assert_eq!(an.entries(), vec![cold_va, foo_va]);
        assert_eq!(an.function(foo_va).unwrap().span(), (foo_va, join_va + 3));

        // S12 mirror layout: `foo` at 0x401000, `foo.cold` at 0x401010 jumping backward to `.Ljoin`
        // at 0x401008 inside `foo`.
        let foo2_va = base;
        let join2_va = foo2_va + 8;
        let cold2_va = 0x40_1010u64;
        let mut code2 = Vec::new();
        code2.extend_from_slice(&[0x85, 0xFF]);
        let jne2_va = base + code2.len() as u64;
        let jne2_rel = (cold2_va as i64 - (jne2_va as i64 + 6)) as i32;
        code2.extend_from_slice(&[0x0F, 0x85]);
        code2.extend_from_slice(&jne2_rel.to_le_bytes());
        assert_eq!(base + code2.len() as u64, join2_va);
        code2.extend_from_slice(&[0x31, 0xC0, 0xC3]);
        pad_to(&mut code2, base, cold2_va, 0x90);
        code2.extend_from_slice(&[0x83, 0xC7, 0x01]);
        emit_jmp32(&mut code2, base, join2_va);

        let seeds2 = [
            Seed {
                va: foo2_va,
                kind: SeedKind::Symbol,
            },
            Seed {
                va: cold2_va,
                kind: SeedKind::Symbol,
            },
        ];
        let an2 = analyze_code_section(Isa::X86_64, base, &code2, &seeds2, &[]);
        assert_eq!(an2.entries(), vec![foo2_va, cold2_va]);
        assert_eq!(
            an2.function(foo2_va).unwrap().span(),
            (foo2_va, join2_va + 3)
        );
    }

    #[test]
    fn aarch64_shrink_wrapped_branch_only_strong_prologue_with_unwind_seed_is_not_split() {
        // S13 repro: early return precedes a shrink-wrapped `stp x29, x30, [sp, #-16]!` reached
        // only by unconditional `b`. When `Unwind` seeds are present, it must stay one function.
        let base = 0x1_0000u64;
        let words: [u32; 10] = [
            0xB400_0060, // cbz x0, +12 -> idx 3 (.Lret)
            0x9100_0400, // add x0, x0, #1
            0x1400_0003, // b +12 -> idx 5 (.Lsw)
            0xD280_0000, // .Lret: movz x0, #0
            0xD65F_03C0, // ret
            0xA9BF_7BFD, // .Lsw: stp x29, x30, [sp, #-16]!
            0x9100_03FD, // mov x29, sp
            0x9100_0800, // add x0, x0, #2
            0xA8C1_7BFD, // ldp x29, x30, [sp], #16
            0xD65F_03C0, // ret
        ];
        let code: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        let unwind_seed = Seed {
            va: base,
            kind: SeedKind::Unwind,
        };
        let an = analyze_code_section(Isa::Aarch64, base, &code, &[unwind_seed], &[]);
        assert_eq!(an.entries(), vec![base]);
        let func = an.function(base).unwrap();
        assert!(func.calls.is_empty());
        assert!(func.insns().any(|i| i.va == base + 5 * 4));
    }

    #[test]
    fn cold_block_below_entry_jumping_to_second_cold_block_is_not_split() {
        // S14 repro: `.text.unlikely` sits below `foo` in a binary without entry tables; `foo`
        // reaches `foo.cold` via `jne` and `foo.cold` jumps to a second cold block below `foo`.
        let base = 0x40_1000u64;
        let cold1_va = base;
        let cold2_va = 0x40_1010u64;
        let foo_va = 0x40_1020u64;

        let mut code = Vec::new();
        // cold1 at 0x401000: add edi, 1; jmp cold2
        code.extend_from_slice(&[0x83, 0xC7, 0x01]);
        emit_jmp32(&mut code, base, cold2_va);
        pad_to(&mut code, base, cold2_va, 0x90);
        // cold2 at 0x401010: mov eax, edi; ret
        code.extend_from_slice(&[0x89, 0xF8, 0xC3]);
        pad_to(&mut code, base, foo_va, 0x90);
        // foo at 0x401020: test edi, edi; jne cold1; xor eax, eax; ret
        code.extend_from_slice(&[0x85, 0xFF]);
        let jne_va = base + code.len() as u64;
        let jne_rel = (cold1_va as i64 - (jne_va as i64 + 6)) as i32;
        code.extend_from_slice(&[0x0F, 0x85]);
        code.extend_from_slice(&jne_rel.to_le_bytes());
        code.extend_from_slice(&[0x31, 0xC0, 0xC3]);

        let an = analyze_code_section(Isa::X86_64, base, &code, &[seed(foo_va)], &[]);
        assert_eq!(an.entries(), vec![foo_va]);
        let func = an.function(foo_va).unwrap();
        assert!(func.calls.is_empty());
        assert!(func.insns().any(|i| i.va == cold1_va));
        assert!(func.insns().any(|i| i.va == cold2_va));
    }

    #[test]
    fn cold_fallthrough_into_earlier_provisional_tail_target_keeps_cfg_successor() {
        // S16 repro: `jmp T` (below `foo`) is first recorded as a provisional tail call, then
        // `cold_a` falls through into `T`. `T` must become a block leader so `jmp T` retains its
        // intra-function successor edge in `blocks()`.
        let base = 0x40_1000u64;
        let cold_a_va = base;
        let target_va = base + 3;
        let foo_va = 0x40_1010u64;

        let mut code = Vec::new();
        // 0x401000 cold_a: add edi, 1 (3B), falls through into T
        code.extend_from_slice(&[0x83, 0xC7, 0x01]);
        assert_eq!(base + code.len() as u64, target_va);
        // 0x401003 T: mov eax, edi (2B); ret (1B)
        code.extend_from_slice(&[0x89, 0xF8, 0xC3]);
        pad_to(&mut code, base, foo_va, 0x90);
        // 0x401010 foo: test edi, edi (2B); jne cold_a (6B); jmp T (5B)
        code.extend_from_slice(&[0x85, 0xFF]);
        let jne_va = base + code.len() as u64;
        let jne_rel = (cold_a_va as i64 - (jne_va as i64 + 6)) as i32;
        code.extend_from_slice(&[0x0F, 0x85]);
        code.extend_from_slice(&jne_rel.to_le_bytes());
        let jmp_va = emit_jmp32(&mut code, base, target_va);

        let an = analyze_code_section(Isa::X86_64, base, &code, &[seed(foo_va)], &[]);
        assert_eq!(an.entries(), vec![foo_va]);
        let func = an.function(foo_va).unwrap();
        assert!(func.calls.is_empty());
        assert!(func.blocks.iter().any(|b| b.start_va == target_va));
        let jmp_block = func.block_containing(jmp_va).unwrap();
        assert_eq!(jmp_block.succs, vec![target_va]);
    }
}
