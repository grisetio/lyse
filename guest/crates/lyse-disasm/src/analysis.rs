//! Function boundary, basic-block, call, and data-reference recovery.
//!
//! Discovery runs in rounds until nothing changes:
//!
//! 1. **Recursive descent** from every known entry. Direct call targets become new entries.
//!    Direct jumps to a known entry, to an address outside the code regions, or to an indirect-call
//!    landing pad (`endbr64`, `bti c`) are tail calls. A call followed (after optional padding) by
//!    a frame-setup prologue is treated as a call that does not return, and the prologue becomes a
//!    new entry.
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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use crate::arm64::CALL_CLOBBERS;
use crate::{
    DecodedInsn, Decoder, FlowKind, FnContentHashV1, Isa, MemRef, MemRefKind, PageOp, Prologue,
    decoder_for, fn_content_hash_v1,
};

/// A contiguous range of executable bytes mapped at `va`.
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
    /// Target of a direct jump that lands on an indirect-call landing pad.
    TailCallTarget,
    /// Target of an address-taking instruction.
    CodePointer,
    /// A prologue found after a no-return call or in an uncovered gap.
    Prologue,
    /// The first instruction after padding in an uncovered gap.
    GapStart,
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
    /// Instruction set of every region.
    pub isa: Isa,
    /// Executable regions (sections or segments). Order does not matter.
    pub regions: Vec<CodeRegion<'a>>,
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

/// A recovered function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    /// Entry address (part of the function identity together with the slice).
    pub entry_va: u64,
    /// Why this address is an entry.
    pub source: EntrySource,
    /// Basic blocks sorted by start address.
    pub blocks: Vec<BasicBlock>,
    /// Outgoing calls and tail calls sorted by source address.
    pub calls: Vec<CallEdge>,
    /// Data references sorted by source address.
    pub xrefs: Vec<DataXref>,
    /// `fn_content_hash` v1.
    pub content_hash: FnContentHashV1,
    /// True when no path returns to the caller.
    pub noreturn: bool,
    /// True when descent stopped at bytes that do not decode.
    pub has_invalid: bool,
    /// True when the function has an indirect jump whose targets are not resolved (a jump
    /// table or computed goto).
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
}

impl<'a> Memory<'a> {
    fn new(regions: &[CodeRegion<'a>]) -> Self {
        let mut regions: Vec<_> = regions
            .iter()
            .copied()
            .filter(|r| !r.bytes.is_empty())
            .collect();
        regions.sort_by_key(|r| r.va);
        Memory { regions }
    }

    fn region(&self, va: u64) -> Option<&CodeRegion<'a>> {
        let i = self.regions.partition_point(|r| r.va <= va);
        let r = self.regions.get(i.checked_sub(1)?)?;
        r.contains(va).then_some(r)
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
    tail_targets: Vec<u64>,
    promoted: Vec<(u64, EntrySource)>,
}

struct FnState {
    func: Function,
    meta: Meta,
    span: (u64, u64),
}

struct Ctx<'e, 'm> {
    isa: Isa,
    dec: &'static dyn Decoder,
    mem: &'e Memory<'m>,
    entries: &'e BTreeMap<u64, EntrySource>,
    noreturn: &'e HashSet<u64>,
    relocs: &'e [(u64, u8)],
    max_insns: usize,
}

impl Ctx<'_, '_> {
    fn apply_relocs(&self, insn: &mut DecodedInsn) {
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
            self.dec.mask_relocation(insn, lo, hi);
        }
    }

    /// When the code after a call at `next` is (after padding) a function prologue, the call does
    /// not return and the prologue starts a new function. Returns that function's entry.
    fn function_after_call(&self, next: u64) -> Option<u64> {
        let mut pc = next;
        let mut padded = false;
        for _ in 0..64 {
            let n = self.dec.padding_len(self.mem.slice_at(pc)?);
            if n == 0 {
                break;
            }
            pc = pc.checked_add(n as u64)?;
            padded = true;
        }
        let hit = match self.dec.prologue(self.mem.slice_at(pc)?) {
            // On x86-64 an `endbr64` directly after a call marks a setjmp-style return point.
            Prologue::LandingPad => padded || self.isa == Isa::Aarch64,
            Prologue::Strong => true,
            // A64 compilers emit no stack adjustment right after a returning call, and functions
            // are packed without padding.
            Prologue::Weak => padded || self.isa == Isa::Aarch64,
            Prologue::None => false,
        };
        (hit && pc.is_multiple_of(self.isa.insn_align())).then_some(pc)
    }
}

struct Builder<'c, 'e, 'm> {
    ctx: &'c Ctx<'e, 'm>,
    entry: u64,
    insns: BTreeMap<u64, DecodedInsn>,
    leaders: BTreeSet<u64>,
    stops: HashSet<u64>,
    work: Vec<u64>,
    calls: Vec<CallEdge>,
    meta: Meta,
    has_invalid: bool,
    unresolved: bool,
}

impl Builder<'_, '_, '_> {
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
        if !target.is_multiple_of(ctx.isa.insn_align()) {
            self.has_invalid = true;
            return;
        }
        if !conditional
            && !self.insns.contains_key(&target)
            && ctx
                .mem
                .slice_at(target)
                .is_some_and(|b| ctx.dec.prologue(b) == Prologue::LandingPad)
        {
            self.tail(from, target);
            self.meta
                .promoted
                .push((target, EntrySource::TailCallTarget));
            return;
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
        self.calls.push(CallEdge {
            from_va: pc,
            target,
            kind: if target.is_some() {
                CallKind::Call
            } else {
                CallKind::IndirectCall
            },
        });
        let mut stop = false;
        if let Some(t) = target {
            self.meta.call_targets.push(t);
            stop = ctx.noreturn.contains(&t);
        }
        if !stop && let Some(n) = ctx.function_after_call(next) {
            stop = true;
            self.meta.promoted.push((n, EntrySource::Prologue));
        }
        if stop {
            self.stops.insert(pc);
        }
        stop
    }

    fn descend(&mut self) {
        let ctx = self.ctx;
        let align = ctx.isa.insn_align();
        while let Some(start) = self.work.pop() {
            let mut pc = start;
            let mut prev: Option<u64> = None;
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
                let mut insn = ctx.dec.decode(pc, bytes);
                if !insn.is_valid() {
                    self.has_invalid = true;
                    break;
                }
                ctx.apply_relocs(&mut insn);
                let next = insn.end_va();
                let mut stop = false;
                match insn.flow {
                    FlowKind::Fallthrough => {}
                    // `call $+len`: a get-PC idiom, not a call.
                    FlowKind::Call(Some(t)) if t == next => {}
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
                                && matches!(m.kind, MemRefKind::RipRelative | MemRefKind::Absolute)
                        });
                        if through_slot {
                            self.calls.push(CallEdge {
                                from_va: pc,
                                target: None,
                                kind: CallKind::IndirectTailCall,
                            });
                        } else {
                            self.unresolved = true;
                        }
                        stop = true;
                    }
                    FlowKind::Return => {
                        self.meta.direct_return = true;
                        stop = true;
                    }
                    FlowKind::Trap | FlowKind::Invalid => stop = true,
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
                        _ => {}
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

fn build(ctx: &Ctx<'_, '_>, entry: u64, source: EntrySource) -> FnState {
    let mut b = Builder {
        ctx,
        entry,
        insns: BTreeMap::new(),
        leaders: BTreeSet::from([entry]),
        stops: HashSet::new(),
        work: vec![entry],
        calls: Vec::new(),
        meta: Meta::default(),
        has_invalid: false,
        unresolved: false,
    };
    b.descend();
    let mut blocks = b.blocks();
    if ctx.isa == Isa::Aarch64 && !blocks.is_empty() {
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
        .collect();
    xrefs.sort_unstable();
    xrefs.dedup();

    let mut calls = b.calls;
    calls.sort_unstable();
    calls.dedup();

    let mut meta = b.meta;
    for v in [&mut meta.call_targets, &mut meta.tail_targets] {
        v.sort_unstable();
        v.dedup();
    }

    let uses_fp_simd = blocks.iter().flat_map(|bb| &bb.insns).any(|i| i.is_fp_simd);
    let span = span_of(&blocks);
    FnState {
        func: Function {
            entry_va: entry,
            source,
            blocks,
            calls,
            xrefs,
            content_hash: FnContentHashV1 {
                alg_version: crate::FN_HASH_ALG_V1,
                hash: [0; 32],
            },
            noreturn: false,
            has_invalid: b.has_invalid,
            has_unresolved_indirect: b.unresolved,
            uses_fp_simd,
        },
        meta,
        span,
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
    isa: Isa,
    dec: &'static dyn Decoder,
    mem: Memory<'a>,
    relocs: Vec<(u64, u8)>,
    opts: AnalysisOptions,
    entries: BTreeMap<u64, EntrySource>,
    hints: HashSet<u64>,
    noreturn: HashSet<u64>,
    funcs: BTreeMap<u64, FnState>,
    queue: Vec<u64>,
    stats: AnalysisStats,
    /// Bytes covered by built functions; `None` after a rebuild shrank a function.
    cov: Option<Coverage>,
}

impl<'a> Engine<'a> {
    fn new(input: &AnalysisInput<'a>) -> Self {
        let mem = Memory::new(&input.regions);
        let mut relocs = input.relocs.clone();
        relocs.retain(|r| r.1 > 0);
        relocs.sort_unstable();
        let hints: HashSet<u64> = input.noreturn.iter().copied().collect();
        let mut engine = Engine {
            isa: input.isa,
            dec: decoder_for(input.isa),
            mem,
            relocs,
            opts: input.options,
            entries: BTreeMap::new(),
            noreturn: hints.clone(),
            hints,
            funcs: BTreeMap::new(),
            queue: Vec::new(),
            stats: AnalysisStats::default(),
            cov: None,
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
            if !engine.add_entry(seed.va, EntrySource::Seed(seed.kind))
                && !engine.entries.contains_key(&seed.va)
            {
                engine.stats.seeds_ignored += 1;
            }
        }
        engine.queue.reverse();
        engine
    }

    fn ctx(&self) -> Ctx<'_, 'a> {
        Ctx {
            isa: self.isa,
            dec: self.dec,
            mem: &self.mem,
            entries: &self.entries,
            noreturn: &self.noreturn,
            relocs: &self.relocs,
            max_insns: self.opts.max_fn_insns,
        }
    }

    fn add_entry(&mut self, va: u64, source: EntrySource) -> bool {
        if !self.mem.contains(va)
            || !va.is_multiple_of(self.isa.insn_align())
            || self.entries.contains_key(&va)
        {
            return false;
        }
        self.entries.insert(va, source);
        self.queue.push(va);
        true
    }

    fn absorb(&mut self, meta: &Meta) {
        for &t in &meta.call_targets {
            self.add_entry(t, EntrySource::CallTarget);
        }
        for &(t, src) in &meta.promoted {
            self.add_entry(t, src);
        }
    }

    fn rebuild(&mut self, entry: u64) {
        let source = self.entries[&entry];
        let st = build(&self.ctx(), entry, source);
        self.absorb(&st.meta);
        self.insert_fn(entry, st);
    }

    /// Insert or replace a function and keep the coverage cache consistent.
    fn insert_fn(&mut self, entry: u64, st: FnState) {
        let fresh = !self.funcs.contains_key(&entry);
        match (&mut self.cov, fresh) {
            (Some(cov), true) => {
                for i in st.func.insns() {
                    cov.insert(i);
                }
            }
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
            for i in st.func.insns() {
                cov.insert(i);
            }
        }
        cov
    }

    /// Build a candidate function and keep it only if it decodes cleanly, does not start with a
    /// trap (data words such as jump-table entries decode as `udf`), contains no rare instruction,
    /// and does not clash with covered code (see [`Coverage::conflicts`]).
    fn try_speculative(&mut self, va: u64, source: EntrySource, covered: &mut Coverage) -> bool {
        if self.entries.contains_key(&va) || !self.mem.contains(va) {
            return false;
        }
        let st = build(&self.ctx(), va, source);
        let entry_ok = st
            .func
            .blocks
            .iter()
            .find(|b| b.start_va == va)
            .and_then(|b| b.insns.first())
            .is_some_and(|i| i.flow != FlowKind::Trap);
        let clean = entry_ok
            && !st.func.has_invalid
            && !st.meta.fell_off
            && !st.meta.truncated
            && st.func.insns().all(|i| !i.rare && !covered.conflicts(i));
        if !clean {
            self.stats.speculative_rejected += 1;
            return false;
        }
        for i in st.func.insns() {
            covered.insert(i);
        }
        self.entries.insert(va, source);
        self.absorb(&st.meta);
        // `covered` (taken out of the cache by the caller) already includes the new bytes.
        self.funcs.insert(va, st);
        true
    }

    /// Build a queued (trusted) entry during a scan, updating the scan's coverage.
    fn build_queued(&mut self, va: u64, covered: &mut Coverage) {
        let source = self.entries[&va];
        let st = build(&self.ctx(), va, source);
        for i in st.func.insns() {
            covered.insert(i);
        }
        self.absorb(&st.meta);
        self.funcs.insert(va, st);
    }

    fn scan_code_pointers(&mut self) -> bool {
        let mut covered = self.take_coverage();
        let align = self.isa.insn_align();
        let mut candidates = BTreeSet::new();
        for st in self.funcs.values() {
            for x in st.func.xrefs.iter().filter(|x| x.addr_taken) {
                let t = x.to_va;
                let inside_referrer = st.span.0 <= t && t < st.span.1;
                if !inside_referrer
                    && t % align == 0
                    && self.mem.contains(t)
                    && !self.entries.contains_key(&t)
                    && covered.find(t).is_none()
                {
                    candidates.insert(t);
                }
            }
        }
        let mut found = false;
        for t in candidates {
            if covered.find(t).is_none() {
                found |= self.try_speculative(t, EntrySource::CodePointer, &mut covered);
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
                let unresolved = last.flow == FlowKind::IndirectBranch
                    && last.mem_refs.iter().all(|m| m.addr_taken);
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
        let align = self.isa.insn_align();
        let regions: Vec<(u64, u64)> = self.mem.regions.iter().map(|r| (r.va, r.end())).collect();
        let mut found = false;
        for (rlo, rhi) in regions {
            for (g0, g1) in covered.gaps(rlo, rhi) {
                let interior = match (block_ends.get(&g0), block_starts.get(&g1)) {
                    (Some(a), Some(b)) => a.iter().any(|e| b.contains(e)),
                    _ => false,
                };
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
                    let pad = self.dec.padding_len(bytes);
                    if pad > 0 {
                        pos = (pos + pad as u64).next_multiple_of(align);
                        at_boundary = true;
                        after_padding = true;
                        at_head = false;
                        continue;
                    }
                    let p = self.dec.prologue(bytes);
                    let aligned = self.isa == Isa::Aarch64 || pos % 16 == 0;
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
                                && (self.isa == Isa::Aarch64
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
                        if self.try_speculative(pos, source, &mut covered) {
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
            f.content_hash = fn_content_hash_v1(isa, e, &f.blocks);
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
