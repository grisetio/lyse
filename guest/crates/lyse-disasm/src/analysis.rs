use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use crate::arm64::CALL_CLOBBERS;
use crate::{
    DecodedInsn, Decoder, FlowKind, FnContentHashV1, Isa, MemRef, MemRefKind, PageOp, Prologue,
    arm32, decoder_for, fn_content_hash_v1, jumptable,
};

#[derive(Clone, Copy, Debug)]
pub struct CodeRegion<'a> {
    pub va: u64,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SeedKind {
    Symbol,
    Unwind,
    FunctionStarts,
    EntryPoint,
    Relocation,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Seed {
    pub va: u64,
    pub kind: SeedKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EntrySource {
    Seed(SeedKind),
    CallTarget,
    TailCallTarget,
    CodePointer,
    Prologue,
    GapStart,
}

impl EntrySource {
    fn is_speculative(self) -> bool {
        matches!(self, Self::CodePointer | Self::GapStart)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnalysisOptions {
    pub code_pointer_scan: bool,
    pub gap_prologue_scan: bool,
    pub gap_start_scan: bool,
    pub max_rounds: u32,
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

#[derive(Clone, Debug)]
pub struct AnalysisInput<'a> {
    pub isa: Isa,
    pub regions: Vec<CodeRegion<'a>>,
    pub data_regions: Vec<CodeRegion<'a>>,
    pub seeds: Vec<Seed>,
    pub relocs: Vec<(u64, u8)>,
    pub noreturn: Vec<u64>,
    pub options: AnalysisOptions,
}

impl<'a> AnalysisInput<'a> {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasicBlock {
    pub start_va: u64,
    pub end_va: u64,
    pub insns: Vec<DecodedInsn>,
    pub succs: Vec<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CallKind {
    Call,
    IndirectCall,
    TailCall,
    IndirectTailCall,
    FallthroughTail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CallEdge {
    pub from_va: u64,
    pub target: Option<u64>,
    pub kind: CallKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DataXref {
    pub from_va: u64,
    pub to_va: u64,
    pub kind: MemRefKind,
    pub addr_taken: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JumpTable {
    pub jump_va: u64,
    pub table_va: u64,
    pub entry_size: u8,
    pub is_data: bool,
    pub targets: Vec<u64>,
    pub bounded: bool,
}

impl JumpTable {
    pub fn end_va(&self) -> u64 {
        self.table_va
            .wrapping_add(self.targets.len() as u64 * u64::from(self.entry_size))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub entry_va: u64,
    pub isa: Isa,
    pub source: EntrySource,
    pub blocks: Vec<BasicBlock>,
    pub calls: Vec<CallEdge>,
    pub xrefs: Vec<DataXref>,
    pub jump_tables: Vec<JumpTable>,
    pub content_hash: FnContentHashV1,
    pub noreturn: bool,
    pub has_invalid: bool,
    pub has_unresolved_indirect: bool,
    pub uses_fp_simd: bool,
}

impl Function {
    pub fn insn_count(&self) -> usize {
        self.blocks.iter().map(|b| b.insns.len()).sum()
    }

    pub fn insns(&self) -> impl Iterator<Item = &DecodedInsn> {
        self.blocks.iter().flat_map(|b| b.insns.iter())
    }

    pub fn span(&self) -> (u64, u64) {
        span_of(&self.blocks)
    }

    pub fn block_containing(&self, va: u64) -> Option<&BasicBlock> {
        self.blocks
            .iter()
            .find(|b| b.insns.iter().any(|i| i.va <= va && va < i.end_va()))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnalysisStats {
    pub rounds: u32,
    pub seeds_ignored: usize,
    pub empty_entries: usize,
    pub speculative_rejected: usize,
    pub by_source: BTreeMap<EntrySource, usize>,
    pub covered_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct Analysis {
    pub isa: Isa,
    pub functions: Vec<Function>,
    pub stats: AnalysisStats,
}

impl Analysis {
    pub fn function(&self, entry_va: u64) -> Option<&Function> {
        self.functions
            .binary_search_by_key(&entry_va, |f| f.entry_va)
            .ok()
            .map(|i| &self.functions[i])
    }

    pub fn entries(&self) -> Vec<u64> {
        self.functions.iter().map(|f| f.entry_va).collect()
    }
}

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

fn span_of(blocks: &[BasicBlock]) -> (u64, u64) {
    let lo = blocks.iter().map(|b| b.start_va).min().unwrap_or(0);
    let hi = blocks.iter().map(|b| b.end_va).max().unwrap_or(0);
    (lo, hi)
}

struct Memory<'a> {
    regions: Vec<CodeRegion<'a>>,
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

    fn conflicts(&self, insn: &DecodedInsn) -> bool {
        if !self.bytes.overlaps(insn.va, insn.end_va()) {
            return false;
        }
        !self.starts.contains(&insn.va) || insn.flow == FlowKind::Return
    }
}

#[derive(Clone, Default)]
struct Meta {
    direct_return: bool,
    fell_off: bool,
    truncated: bool,
    indirect_branch: bool,
    call_targets: Vec<u64>,
    target_isas: Vec<(u64, Isa)>,
    tail_targets: Vec<u64>,
    promoted: Vec<(u64, EntrySource)>,
    provisional_tails: Vec<u64>,
}

struct FnState {
    func: Function,
    meta: Meta,
    span: (u64, u64),
    data: Vec<(u64, u64)>,
}

struct Ctx<'e, 'm> {
    mem: &'e Memory<'m>,
    entries: &'e BTreeMap<u64, EntrySource>,
    noreturn: &'e HashSet<u64>,
    relocs: &'e [(u64, u8)],
    max_insns: usize,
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
            Prologue::LandingPad => padded || isa == Isa::Aarch64,
            Prologue::Strong => true,
            Prologue::Weak => padded || isa == Isa::Aarch64,
            Prologue::None => false,
        };
        (hit && pc.is_multiple_of(isa.insn_align())).then_some(pc)
    }
}

struct Builder<'c, 'e, 'm> {
    ctx: &'c Ctx<'e, 'm>,
    isa: Isa,
    dec: &'static dyn Decoder,
    entry: u64,
    speculative: bool,
    insns: BTreeMap<u64, DecodedInsn>,
    leaders: BTreeSet<u64>,
    stops: HashSet<u64>,
    work: Vec<u64>,
    calls: Vec<CallEdge>,
    meta: Meta,
    has_invalid: bool,
    indirect: Vec<u64>,
    tables: BTreeMap<u64, JumpTable>,
    deferred: Vec<(u64, u64)>,
}

impl Builder<'_, '_, '_> {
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

    fn case_addr(&self, raw: u64, interwork: bool) -> Option<u64> {
        match (self.isa, interwork) {
            (Isa::Thumb, true) => (raw & 1 == 1).then_some(raw & !1),
            (Isa::Arm32, true) => (raw & 1 == 0).then_some(raw),
            _ => Some(raw),
        }
    }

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

    fn overlaps_code(&self, lo: u64, hi: u64) -> bool {
        self.insns
            .range(..hi)
            .next_back()
            .is_some_and(|(_, i)| i.end_va() > lo)
    }

    fn recover(&self, jump: u64, plan: &jumptable::Plan) -> Option<JumpTable> {
        let ctx = self.ctx;
        let read = |va: u64, width: u8| ctx.mem.read(va, width);
        let bounded = plan.bounded;
        let count = plan.count;
        let size = u64::from(plan.entry_size());
        let table_va = plan.slot(0);
        let in_code = plan.is_data() && ctx.mem.contains(table_va);
        let full = (table_va, table_va.wrapping_add(count.wrapping_mul(size)));
        if bounded && in_code && self.overlaps_code(full.0, full.1) {
            return None;
        }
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
    mem: Memory<'a>,
    relocs: Vec<(u64, u8)>,
    opts: AnalysisOptions,
    entries: BTreeMap<u64, EntrySource>,
    isas: HashMap<u64, Isa>,
    hints: HashSet<u64>,
    noreturn: HashSet<u64>,
    funcs: BTreeMap<u64, FnState>,
    queue: Vec<u64>,
    stats: AnalysisStats,
    cov: Option<Coverage>,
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

    fn insert_fn(&mut self, entry: u64, st: FnState) {
        let fresh = !self.funcs.contains_key(&entry);
        match (&mut self.cov, fresh) {
            (Some(cov), true) => cov.insert_fn(&st),
            _ => self.cov = None,
        }
        self.funcs.insert(entry, st);
    }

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
        self.funcs.insert(va, st);
        true
    }

    fn build_queued(&mut self, va: u64, covered: &mut Coverage) {
        let source = self.entries[&va];
        let isa = self.entry_isa(va);
        let st = build(&self.ctx(), va, isa, source);
        covered.insert_fn(&st);
        self.absorb(&st.meta, isa);
        self.funcs.insert(va, st);
    }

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

    fn scan_gaps(&mut self, allow_gap_start: bool) -> bool {
        let mut covered = self.take_coverage();
        let mut block_ends: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut block_starts: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut after_indirect: HashSet<u64> = HashSet::new();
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
                let isa = block_ends
                    .get(&g0)
                    .and_then(|owners| owners.first())
                    .and_then(|e| self.funcs.get(e))
                    .map_or(self.isa, |st| st.func.isa);
                let dec = decoder_for(isa);
                let align = isa.insn_align();
                let fixed_width = isa == Isa::Aarch64;
                let mut pos = g0.next_multiple_of(align);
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

        let mut code = Vec::new();
        code.extend_from_slice(&[0x85, 0xFF]);
        code.extend_from_slice(&[0x74, 0x08]);
        code.extend_from_slice(&[0x83, 0xC7, 0x01]);
        let jmp_va = emit_jmp32(&mut code, base, helper_va);
        code.extend_from_slice(&[0x31, 0xC0]);
        code.push(0xC3);
        pad_to(&mut code, base, helper_va, 0x90);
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

        let mut epilogue_code = Vec::new();
        epilogue_code.push(0x53);
        epilogue_code.extend_from_slice(&[0x85, 0xFF]);
        epilogue_code.extend_from_slice(&[0x74, 0x07]);
        epilogue_code.extend_from_slice(&[0x31, 0xC0]);
        emit_jmp32(&mut epilogue_code, base, helper_va);
        epilogue_code.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00]);
        emit_jmp32(&mut epilogue_code, base, helper_va);
        pad_to(&mut epilogue_code, base, helper_va, 0x90);
        epilogue_code.extend_from_slice(&[0x5B, 0xC3]);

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
        code.extend_from_slice(&[0x8D, 0x47, 0x01, 0xC3]);
        pad_to(&mut code, base, caller_va, 0x90);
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
        emit_call32(&mut code, base, mid_va);
        code.extend_from_slice(&[0x89, 0xC7]);
        let jmp_va = emit_jmp32(&mut code, base, tail_va);
        pad_to(&mut code, base, mid_va, 0xCC);
        code.extend_from_slice(&[0x8D, 0x47, 0x02, 0xC3]);
        pad_to(&mut code, base, tail_va, 0xCC);
        code.extend_from_slice(&[0x8D, 0x47, 0x05, 0xC3]);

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

        let mut code = Vec::new();
        code.extend_from_slice(&[0x85, 0xFF]);
        code.extend_from_slice(&[0x74, 0x0A]);
        code.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00]);
        emit_jmp32(&mut code, base, loop_va);
        code.extend_from_slice(&[0x31, 0xC0]);
        pad_to(&mut code, base, loop_va, 0x90);
        code.extend_from_slice(&[0x83, 0xC0, 0x01]);
        code.extend_from_slice(&[0x39, 0xF8]);
        code.extend_from_slice(&[0x7C, 0xF9]);
        code.push(0xC3);

        let an = analyze_code_section(Isa::X86_64, base, &code, &[seed(base)], &[]);
        assert_eq!(an.entries(), vec![base], "Pattern A must not split loop");
        assert!(an.function(base).unwrap().calls.is_empty());

        let mut code_b = Vec::new();
        code_b.extend_from_slice(&[0x31, 0xC0]);
        pad_to(&mut code_b, base, 0x40_1010, 0x90);
        code_b.extend_from_slice(&[0x83, 0xC0, 0x01]);
        code_b.extend_from_slice(&[0x39, 0xF8]);
        code_b.extend_from_slice(&[0x7D, 0x05]);
        emit_jmp32(&mut code_b, base, 0x40_1010);
        code_b.push(0xC3);

        let an_b = analyze_code_section(Isa::X86_64, base, &code_b, &[seed(base)], &[]);
        assert_eq!(an_b.entries(), vec![base], "Pattern B must not split loop");
        assert!(an_b.function(base).unwrap().calls.is_empty());

        let mut code_c = Vec::new();
        let body_va = 0x40_1010u64;
        let cond_va = 0x40_1013u64;
        code_c.extend_from_slice(&[0x31, 0xC0]);
        emit_jmp32(&mut code_c, base, cond_va);
        pad_to(&mut code_c, base, body_va, 0x90);
        code_c.extend_from_slice(&[0x83, 0xC0, 0x01]);
        code_c.extend_from_slice(&[0x39, 0xF8]);
        code_c.extend_from_slice(&[0x7C, 0xF9]);
        code_c.push(0xC3);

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
        words.push(0x9100_0400);
        words.push(0xD65F_03C0);
        let caller_va = base + 2 * 4;
        let mid_va = base + 6 * 4;
        let fwd_helper_va = base + 8 * 4;
        words.push(0xB400_0040);
        words.push(b_word(3, 0));
        words.push(bl_word(4, 6));
        words.push(b_word(5, 8));
        words.push(0x9100_0C00);
        words.push(0xD65F_03C0);
        words.push(0x9100_0800);
        words.push(0xD65F_03C0);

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
        let words: [u32; 8] = [
            0xB400_0040,
            0x1400_0002,
            0x9100_0400,
            0xA9BF_7BFD,
            0x9100_03FD,
            0x9100_0800,
            0xA8C1_7BFD,
            0xD65F_03C0,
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

        let mut code = Vec::new();
        code.extend_from_slice(&[0x0F, 0x0B]);
        pad_to(&mut code, base, caller_va, 0xCC);
        code.extend_from_slice(&[0x85, 0xFF]);
        code.extend_from_slice(&[0x75, 0x03]);
        let ret_block_va = base + code.len() as u64;
        code.extend_from_slice(&[0x31, 0xC0]);
        code.push(0xC3);
        emit_call32(&mut code, base, abort_va);
        let gap_va = base + code.len() as u64;
        code.extend_from_slice(&[0x83, 0xC0, 0x01]);
        emit_jmp32(&mut code, base, ret_block_va);

        let an = analyze_code_section(Isa::X86_64, base, &code, &[seed(caller_va)], &[]);
        assert_eq!(an.entries(), vec![abort_va, caller_va]);
        assert!(an.function(gap_va).is_none());
        assert!(an.function(ret_block_va).is_none());
        assert!(an.stats.speculative_rejected > 0);
        assert!(an.function(abort_va).unwrap().noreturn);
        assert!(!an.function(caller_va).unwrap().noreturn);

        let mut code_p = Vec::new();
        code_p.extend_from_slice(&[0x0F, 0x0B]);
        pad_to(&mut code_p, base, caller_va, 0xCC);
        code_p.extend_from_slice(&[0x85, 0xFF]);
        code_p.extend_from_slice(&[0x75, 0x03]);
        let ret_block_p = base + code_p.len() as u64;
        code_p.extend_from_slice(&[0x31, 0xC0]);
        code_p.push(0xC3);
        emit_call32(&mut code_p, base, abort_va);
        code_p.extend_from_slice(&[0x83, 0xC0, 0x01]);
        let gap_p = base + code_p.len() as u64;
        code_p.extend_from_slice(&[0x55, 0x48, 0x89, 0xE5]);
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

        let mut code = Vec::new();
        code.extend_from_slice(&[0x85, 0xFF]);
        code.extend_from_slice(&[0x7E, (exit_va - (base + 4)) as u8]);
        emit_jmp32(&mut code, base, header_va);
        pad_to(&mut code, base, header_va, 0x90);
        code.extend_from_slice(&[0x83, 0xEF, 0x01]);
        let jz_next = base + code.len() as u64 + 2;
        code.extend_from_slice(&[0x74, (exit_va - jz_next) as u8]);
        emit_jmp32(&mut code, base, header_va);
        pad_to(&mut code, base, exit_va, 0x90);
        code.extend_from_slice(&[0x31, 0xC0]);
        code.push(0xC3);

        let an = analyze_code_section(Isa::X86_64, base, &code, &[seed(base)], &[]);
        assert_eq!(an.entries(), vec![base]);
        assert!(an.function(header_va).is_none());
        assert!(an.function(base).unwrap().calls.is_empty());
    }

    #[test]
    fn arm32_branch_over_zero_literal_pool_word_is_not_split() {
        let base = 0x1_0000u64;
        let words: [u32; 4] = [0xE59F_0000, 0xEA00_0000, 0x0000_0000, 0xE12F_FF1E];
        let code: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        let an = analyze_code_section(Isa::Arm32, base, &code, &[seed(base)], &[]);
        assert_eq!(an.entries(), vec![base]);
        assert!(an.function(base).unwrap().calls.is_empty());
    }

    #[test]
    fn x86_64_exit_block_before_nop_padded_loop_header_is_not_split() {
        let base = 0x40_1000u64;
        let hdr_va = 0x40_1020u64;

        let mut code = Vec::new();
        code.extend_from_slice(&[0x85, 0xFF]);
        code.extend_from_slice(&[0x7E, 0x07]);
        code.extend_from_slice(&[0x31, 0xC0]);
        emit_jmp32(&mut code, base, hdr_va);
        code.extend_from_slice(&[0x31, 0xC0]);
        code.push(0xC3);
        pad_to(&mut code, base, hdr_va, 0x90);
        code.extend_from_slice(&[0x83, 0xC0, 0x01]);
        code.extend_from_slice(&[0x83, 0xEF, 0x01]);
        code.extend_from_slice(&[0x75, 0xF8]);
        code.push(0xC3);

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

        let words: [u32; 10] = [
            0xB400_0060,
            0x9100_0401,
            0x1400_0004,
            0xD280_0000,
            0xD65F_03C0,
            0xD503_201F,
            0x9100_0421,
            0xF100_0400,
            0x54FF_FFC1,
            0xD65F_03C0,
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

        let mut code = Vec::new();
        code.extend_from_slice(&[0x85, 0xFF]);
        code.extend_from_slice(&[0x7E, 0x07]);
        code.extend_from_slice(&[0x31, 0xC0]);
        emit_jmp32(&mut code, base, hdr_va);
        let exit_va = base + code.len() as u64;
        code.extend_from_slice(&[0x31, 0xC0]);
        code.push(0xC3);
        pad_to(&mut code, base, hdr_va, 0x90);
        code.extend_from_slice(&[0x83, 0xC0, 0x01]);
        code.extend_from_slice(&[0x83, 0xEF, 0x01]);
        code.extend_from_slice(&[0x75, 0xF8]);
        emit_jmp32(&mut code, base, exit_va);

        let an = analyze_code_section(Isa::X86_64, base, &code, &[seed(base)], &[]);
        assert_eq!(an.entries(), vec![base]);
        let func = an.function(base).unwrap();
        assert!(func.calls.is_empty());
        assert!(func.insns().any(|i| i.va == exit_va));
        assert!(func.insns().any(|i| i.va == hdr_va));

        let mut code_noloop = Vec::new();
        code_noloop.extend_from_slice(&[0x85, 0xFF]);
        code_noloop.extend_from_slice(&[0x7E, 0x07]);
        code_noloop.extend_from_slice(&[0x31, 0xC0]);
        emit_jmp32(&mut code_noloop, base, hdr_va);
        let exit_va_2 = base + code_noloop.len() as u64;
        code_noloop.extend_from_slice(&[0x31, 0xC0]);
        code_noloop.push(0xC3);
        pad_to(&mut code_noloop, base, hdr_va, 0x90);
        code_noloop.extend_from_slice(&[0x83, 0xC0, 0x01]);
        emit_jmp32(&mut code_noloop, base, exit_va_2);

        let an2 = analyze_code_section(Isa::X86_64, base, &code_noloop, &[seed(base)], &[]);
        assert_eq!(an2.entries(), vec![base]);
        let func2 = an2.function(base).unwrap();
        assert!(func2.calls.is_empty());
        assert!(func2.insns().any(|i| i.va == exit_va_2));
        assert!(func2.insns().any(|i| i.va == hdr_va));

        let mut code_long = Vec::new();
        code_long.extend_from_slice(&[0x85, 0xFF]);
        code_long.extend_from_slice(&[0x7E, 0x07]);
        code_long.extend_from_slice(&[0x31, 0xC0]);
        emit_jmp32(&mut code_long, base, hdr_va);
        code_long.extend_from_slice(&[0x31, 0xC0]);
        code_long.push(0xC3);
        pad_to(&mut code_long, base, hdr_va, 0x90);
        for _ in 0..70 {
            code_long.extend_from_slice(&[0x83, 0xC0, 0x01]);
        }
        code_long.extend_from_slice(&[0x83, 0xEF, 0x01]);
        let jne_va = base + code_long.len() as u64;
        let rel = (hdr_va as i64 - (jne_va as i64 + 6)) as i32;
        code_long.extend_from_slice(&[0x0F, 0x85]);
        code_long.extend_from_slice(&rel.to_le_bytes());
        code_long.push(0xC3);

        let an_long = analyze_code_section(Isa::X86_64, base, &code_long, &[seed(base)], &[]);
        assert_eq!(an_long.entries(), vec![base]);
        assert!(an_long.function(base).unwrap().calls.is_empty());

        let mut code_join = Vec::new();
        let blk_va = 0x40_1020u64;
        let join_va = blk_va + 3;
        code_join.extend_from_slice(&[0x85, 0xFF]);
        code_join.extend_from_slice(&[0x7E, 0x07]);
        code_join.extend_from_slice(&[0x31, 0xC0]);
        emit_jmp32(&mut code_join, base, blk_va);
        code_join.extend_from_slice(&[0x31, 0xC0]);
        emit_jmp32(&mut code_join, base, join_va);
        pad_to(&mut code_join, base, blk_va, 0x90);
        code_join.extend_from_slice(&[0x83, 0xC0, 0x01]);
        code_join.extend_from_slice(&[0x83, 0xC0, 0x02]);
        code_join.push(0xC3);

        let an_join = analyze_code_section(Isa::X86_64, base, &code_join, &[seed(base)], &[]);
        assert_eq!(an_join.entries(), vec![base]);
        assert!(an_join.function(base).unwrap().calls.is_empty());
    }

    #[test]
    fn gcc_cold_fragment_jumping_into_parent_join_does_not_split_parent() {
        let base = 0x40_1000u64;
        let cold_va = base;
        let foo_va = 0x40_1010u64;
        let join_va = foo_va + 8;

        let mut code = Vec::new();
        code.extend_from_slice(&[0x83, 0xC7, 0x01]);
        emit_jmp32(&mut code, base, join_va);
        pad_to(&mut code, base, foo_va, 0x90);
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
        let base = 0x1_0000u64;
        let words: [u32; 10] = [
            0xB400_0060,
            0x9100_0400,
            0x1400_0003,
            0xD280_0000,
            0xD65F_03C0,
            0xA9BF_7BFD,
            0x9100_03FD,
            0x9100_0800,
            0xA8C1_7BFD,
            0xD65F_03C0,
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
        let base = 0x40_1000u64;
        let cold1_va = base;
        let cold2_va = 0x40_1010u64;
        let foo_va = 0x40_1020u64;

        let mut code = Vec::new();
        code.extend_from_slice(&[0x83, 0xC7, 0x01]);
        emit_jmp32(&mut code, base, cold2_va);
        pad_to(&mut code, base, cold2_va, 0x90);
        code.extend_from_slice(&[0x89, 0xF8, 0xC3]);
        pad_to(&mut code, base, foo_va, 0x90);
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
        let base = 0x40_1000u64;
        let cold_a_va = base;
        let target_va = base + 3;
        let foo_va = 0x40_1010u64;

        let mut code = Vec::new();
        code.extend_from_slice(&[0x83, 0xC7, 0x01]);
        assert_eq!(base + code.len() as u64, target_va);
        code.extend_from_slice(&[0x89, 0xF8, 0xC3]);
        pad_to(&mut code, base, foo_va, 0x90);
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
