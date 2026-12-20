#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap, HashSet};

use iced_x86::{
    Decoder as IcedDecoder, DecoderOptions, Instruction as IcedInsn, InstructionInfoFactory,
    Mnemonic as IcedMnemonic, OpAccess, OpKind, Register as IcedReg,
};
use lyse_disasm::{BasicBlock, DecodedInsn, FlowKind, Function, Isa};
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::token::safe_token_name;
use lyse_proto::wire::{
    BoundsGuardKind, BoundsSinkKind, BoundsVerdict, FnBoundsRecord, MAX_BOUNDS_GUARD_ARG,
};
use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv8::a64::{
    InstDecoder as ArmDecoder, Instruction as ArmInsn, Opcode as ArmOpcode, Operand as ArmOperand,
    SIMDSizeCode, ShiftStyle, SizeCode,
};

use crate::t0::RedactedSymMeta;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallConv {
    SysV64,
    Win64,
    Aarch64,
}

impl CallConv {
    fn from_format(format: TargetFormatIsa, isa: Isa) -> Option<Self> {
        match (format, isa) {
            (TargetFormatIsa::ElfX86_64 | TargetFormatIsa::MachoX86_64, Isa::X86_64) => {
                Some(Self::SysV64)
            }
            (TargetFormatIsa::PeX86_64, Isa::X86_64) => Some(Self::Win64),
            (
                TargetFormatIsa::ElfAarch64
                | TargetFormatIsa::MachoArm64
                | TargetFormatIsa::MachoArm64e,
                Isa::Aarch64,
            ) => Some(Self::Aarch64),
            (_, Isa::X86_64) => Some(Self::SysV64),
            (_, Isa::Aarch64) => Some(Self::Aarch64),
            _ => None,
        }
    }

    fn max_reg_args(self) -> u8 {
        match self {
            Self::Win64 => 4,
            Self::SysV64 | Self::Aarch64 => MAX_BOUNDS_GUARD_ARG,
        }
    }

    fn reg_id_for_arg(self, arg: u8) -> Option<u16> {
        match self {
            Self::SysV64 => match arg {
                1 => x86_reg_slot(IcedReg::RDI),
                2 => x86_reg_slot(IcedReg::RSI),
                3 => x86_reg_slot(IcedReg::RDX),
                4 => x86_reg_slot(IcedReg::RCX),
                5 => x86_reg_slot(IcedReg::R8),
                6 => x86_reg_slot(IcedReg::R9),
                _ => None,
            },
            Self::Win64 => match arg {
                1 => x86_reg_slot(IcedReg::RCX),
                2 => x86_reg_slot(IcedReg::RDX),
                3 => x86_reg_slot(IcedReg::R8),
                4 => x86_reg_slot(IcedReg::R9),
                _ => None,
            },
            Self::Aarch64 => (1..=6).contains(&arg).then_some(u16::from(arg - 1)),
        }
    }

    fn initial_args(self) -> Vec<(u16, u8)> {
        (1..=self.max_reg_args())
            .filter_map(|i| self.reg_id_for_arg(i).map(|r| (r, i)))
            .collect()
    }
}

pub(crate) struct BoundsCtx<'a> {
    functions: &'a [Function],
    fn_idx_by_va: HashMap<u64, usize>,
    format: TargetFormatIsa,
    ro_cache: HashMap<u64, u8>,
}

impl<'a> BoundsCtx<'a> {
    pub(crate) fn new(functions: &'a [Function], format: TargetFormatIsa) -> Self {
        let fn_idx_by_va = functions
            .iter()
            .enumerate()
            .map(|(i, f)| (f.entry_va, i))
            .collect();
        Self {
            functions,
            fn_idx_by_va,
            format,
            ro_cache: HashMap::new(),
        }
    }

    fn callee_ro_mask(&mut self, target_va: u64) -> u8 {
        if let Some(&cached) = self.ro_cache.get(&target_va) {
            return cached;
        }
        let mask = self.fn_idx_by_va.get(&target_va).map_or(0, |&idx| {
            compute_callee_readonly_mask(&self.functions[idx], self.format)
        });
        self.ro_cache.insert(target_va, mask);
        mask
    }
}

pub(crate) fn analyze_fn_bounds(
    func: &Function,
    format: TargetFormatIsa,
    is_lib: bool,
    sym_by_va: &HashMap<u64, RedactedSymMeta>,
    ctx: &mut BoundsCtx<'_>,
) -> Option<FnBoundsRecord> {
    if is_lib || func.blocks.is_empty() {
        return None;
    }
    let cc = CallConv::from_format(format, func.isa)?;

    let basic_cfg = BasicCfg::new(func);

    let (guard_chain, guard_dom_block, arg_guards) = extract_entry_guards(func, cc, &basic_cfg);

    let frame = analyze_stack_frame(func, &basic_cfg, &guard_chain);

    if frame.frame_bytes == 0 && !has_nonframe_sink_candidate(func, sym_by_va) {
        let (guard_arg, guard_kind, guard_lo, guard_hi) = pick_guard_without_sinks(&arg_guards);
        if guard_kind == BoundsGuardKind::None {
            return None;
        }
        return Some(FnBoundsRecord {
            fn_va: func.entry_va,
            frame_bytes: 0,
            buf_slot_off: 0,
            buf_slot_bytes: 0,
            guard_arg: guard_arg.min(MAX_BOUNDS_GUARD_ARG),
            guard_kind,
            guard_lo,
            guard_hi,
            sink_kind: BoundsSinkKind::None,
            verdict: BoundsVerdict::Unknown,
        });
    }

    let cfg = CfgInfo::from_basic(func, basic_cfg);

    let sinks = find_write_sinks(
        func,
        cc,
        &cfg,
        &frame,
        sym_by_va,
        guard_dom_block,
        &arg_guards,
        ctx,
    );

    let eval = evaluate_verdict(&sinks, &arg_guards, &frame, &cfg);

    if eval.buf_slot_bytes == 0
        && eval.guard_kind == BoundsGuardKind::None
        && eval.sink_kind == BoundsSinkKind::None
    {
        return None;
    }

    Some(FnBoundsRecord {
        fn_va: func.entry_va,
        frame_bytes: frame.frame_bytes,
        buf_slot_off: eval.buf_slot_off,
        buf_slot_bytes: eval.buf_slot_bytes,
        guard_arg: eval.guard_arg.min(MAX_BOUNDS_GUARD_ARG),
        guard_kind: eval.guard_kind,
        guard_lo: eval.guard_lo,
        guard_hi: eval.guard_hi,
        sink_kind: eval.sink_kind,
        verdict: eval.verdict,
    })
}

fn has_nonframe_sink_candidate(func: &Function, sym_by_va: &HashMap<u64, RedactedSymMeta>) -> bool {
    if func
        .calls
        .iter()
        .filter_map(|e| e.target)
        .any(|t| classify_call_sink(t, sym_by_va).is_some())
    {
        return true;
    }
    if func.isa == Isa::X86_64 {
        for blk in &func.blocks {
            for insn in &blk.insns {
                if !insn.is_valid() {
                    continue;
                }
                if let Ok(m) = IcedMnemonic::try_from(usize::from(insn.mnemonic_id))
                    && matches!(
                        m,
                        IcedMnemonic::Movsb
                            | IcedMnemonic::Movsw
                            | IcedMnemonic::Movsd
                            | IcedMnemonic::Movsq
                            | IcedMnemonic::Stosb
                            | IcedMnemonic::Stosw
                            | IcedMnemonic::Stosd
                            | IcedMnemonic::Stosq
                    )
                {
                    return true;
                }
            }
        }
    }
    false
}

fn compute_callee_readonly_mask(func: &Function, _format: TargetFormatIsa) -> u8 {
    if func.blocks.is_empty() {
        return 0;
    }
    let block_vas: HashSet<u64> = func.blocks.iter().map(|b| b.start_va).collect();

    for blk in &func.blocks {
        for insn in &blk.insns {
            if !insn.is_valid() {
                return 0;
            }
            match insn.flow {
                FlowKind::Call(_) | FlowKind::IndirectCall | FlowKind::IndirectBranch => {
                    return 0;
                }
                FlowKind::UncondBranch(None) | FlowKind::CondBranch(None) => return 0,
                FlowKind::UncondBranch(Some(tgt)) if !block_vas.contains(&tgt) => return 0,
                FlowKind::CondBranch(Some(tgt)) if !block_vas.contains(&tgt) => return 0,
                _ => {}
            }
        }
    }

    match func.isa {
        Isa::X86_64 => callee_readonly_x86(func),
        Isa::Aarch64 => callee_readonly_arm64(func),
        _ => 0,
    }
}

fn callee_readonly_x86(func: &Function) -> u8 {
    let mut x86_info = InstructionInfoFactory::new();
    let mut uses_rbp = false;
    let mut saw_push_rbp = false;
    let mut sub_rsp: i64 = 0;

    if let Some(entry_blk) = func
        .blocks
        .iter()
        .find(|b| b.start_va == func.entry_va)
        .or_else(|| func.blocks.first())
    {
        for insn in &entry_blk.insns {
            let mut dec = IcedDecoder::with_ip(64, insn.raw(), insn.va, DecoderOptions::NONE);
            let ins = dec.decode();
            if ins.is_invalid() {
                return 0;
            }
            match ins.mnemonic() {
                IcedMnemonic::Push
                    if ins.op_count() == 1
                        && ins.op0_kind() == OpKind::Register
                        && ins.op0_register() == IcedReg::RBP
                        && !uses_rbp =>
                {
                    saw_push_rbp = true;
                }
                IcedMnemonic::Mov
                    if saw_push_rbp
                        && ins.op_count() == 2
                        && ins.op0_kind() == OpKind::Register
                        && ins.op0_register() == IcedReg::RBP
                        && ins.op1_kind() == OpKind::Register
                        && ins.op1_register() == IcedReg::RSP =>
                {
                    uses_rbp = true;
                }
                IcedMnemonic::Sub
                    if ins.op_count() == 2
                        && ins.op0_kind() == OpKind::Register
                        && ins.op0_register() == IcedReg::RSP =>
                {
                    if let Some(imm) = x86_op_imm_u64(&ins, 1)
                        && imm <= 16 * 1024 * 1024
                    {
                        sub_rsp = sub_rsp.saturating_add(imm as i64);
                    } else {
                        return 0;
                    }
                }
                _ => {}
            }
        }
    }

    for blk in &func.blocks {
        let mut rsp_modified = false;
        for insn in &blk.insns {
            let mut dec = IcedDecoder::with_ip(64, insn.raw(), insn.va, DecoderOptions::NONE);
            let ins = dec.decode();
            if ins.is_invalid() {
                return 0;
            }
            let m = ins.mnemonic();
            if m == IcedMnemonic::Sub
                && ins.op_count() == 2
                && ins.op0_kind() == OpKind::Register
                && ins.op0_register() == IcedReg::RSP
                && ins.op1_kind() == OpKind::Register
            {
                return 0;
            }
            if m == IcedMnemonic::Push {
                continue;
            }
            let info = x86_info.info(&ins);
            for mem in info.used_memory() {
                if !x86_access_writes(mem.access()) {
                    continue;
                }
                if mem.index() != IcedReg::None || ins.is_ip_rel_memory_operand() {
                    return 0;
                }
                let disp = mem.displacement() as i64;
                let width = mem.memory_size().size() as i64;
                let own_rbp =
                    uses_rbp && mem.base() == IcedReg::RBP && disp < 0 && disp + width <= 0;
                let own_rsp = !rsp_modified
                    && mem.base() == IcedReg::RSP
                    && disp >= 0
                    && disp + width <= sub_rsp;
                if !own_rbp && !own_rsp {
                    return 0;
                }
            }
            if matches!(
                m,
                IcedMnemonic::Add | IcedMnemonic::Lea | IcedMnemonic::Mov | IcedMnemonic::Pop
            ) && ins.op_count() >= 1
                && ins.op0_kind() == OpKind::Register
                && ins.op0_register() == IcedReg::RSP
            {
                rsp_modified = true;
            }
        }
    }

    0b0011_1111
}

fn callee_readonly_arm64(func: &Function) -> u8 {
    let decoder = ArmDecoder::default();
    let mut alloc: i64 = 0;

    if let Some(entry_blk) = func
        .blocks
        .iter()
        .find(|b| b.start_va == func.entry_va)
        .or_else(|| func.blocks.first())
    {
        for insn in &entry_blk.insns {
            if insn.len < 4 {
                return 0;
            }
            let raw = insn.raw();
            let word = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            if (word & 0xFF80_03FF) == 0xD100_03FF {
                let sh = (word >> 22) & 1;
                let imm = i64::from(((word >> 10) & 0xFFF) << (12 * sh));
                alloc = alloc.saturating_add(imm);
            } else if (word & 0xFFC0_03E0) == 0xA980_03E0 {
                let imm7 = (((word >> 15) & 0x7F) as i32) << 25 >> 25;
                let delta = i64::from(imm7) * 8;
                if delta < 0 {
                    alloc = alloc.saturating_add(-delta);
                }
            }
        }
    }

    for blk in &func.blocks {
        let mut sp_increased = false;
        for insn in &blk.insns {
            if insn.len < 4 {
                return 0;
            }
            let raw = insn.raw();
            let word = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            if (word & 0xFFE0_03FF) == 0xCB20_03FF {
                return 0;
            }
            if (word & 0xFF80_03FF) == 0x9100_03FF || (word & 0xFFC0_03E0) == 0xA8C0_03E0 {
                sp_increased = true;
                continue;
            }
            let mut reader = U8Reader::new(raw);
            let Ok(dec) = decoder.decode(&mut reader) else {
                return 0;
            };
            if !arm64_is_any_store(&dec) {
                continue;
            }
            let Some(width) = arm64_store_byte_width(&dec) else {
                return 0;
            };
            let mem_ok = dec.operands.iter().any(|op| match *op {
                ArmOperand::RegPreIndex(31, off, true) => !sp_increased && off < 0,
                ArmOperand::RegPreIndex(31, off, false) => {
                    let o = i64::from(off);
                    !sp_increased && o >= 0 && o + i64::from(width) <= alloc
                }
                _ => false,
            });
            if !mem_ok {
                return 0;
            }
        }
    }

    0b0011_1111
}

struct BasicCfg {
    index: HashMap<u64, usize>,
    entry: usize,
    preds: Vec<Vec<usize>>,
    early_ret: Vec<bool>,
}

impl BasicCfg {
    fn new(func: &Function) -> Self {
        let n = func.blocks.len();
        let index: HashMap<u64, usize> = func
            .blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (b.start_va, i))
            .collect();
        let entry = index.get(&func.entry_va).copied().unwrap_or(0);
        let mut preds = vec![Vec::new(); n];
        for (i, b) in func.blocks.iter().enumerate() {
            for &succ_va in &b.succs {
                if let Some(&j) = index.get(&succ_va) {
                    preds[j].push(i);
                }
            }
        }
        let early_ret = compute_early_returns(func, &index);
        Self {
            index,
            entry,
            preds,
            early_ret,
        }
    }
}

const MAX_LOOP_BODY_BLOCKS: usize = 16;

struct NaturalLoop {
    header: usize,
    latch: usize,
    body: BTreeSet<usize>,
    is_natural: bool,
}

struct CfgInfo {
    index: HashMap<u64, usize>,
    entry: usize,
    preds: Vec<Vec<usize>>,
    rpo: Vec<usize>,
    rpo_pos: Vec<Option<usize>>,
    idom: Vec<usize>,
    loops: Vec<NaturalLoop>,
    has_truncated_loop: bool,
}

impl CfgInfo {
    fn from_basic(func: &Function, basic: BasicCfg) -> Self {
        let n = func.blocks.len();
        let RpoResult {
            rpo,
            rpo_pos,
            back_edges,
        } = compute_rpo_and_retreating_edges(func, &basic.index, basic.entry);
        let idom = compute_idom_chk(&rpo, &rpo_pos, &basic.preds);
        let (loops, has_truncated_loop) = find_loops_linear(
            func,
            &basic.index,
            &basic.preds,
            &rpo,
            &rpo_pos,
            &idom,
            &back_edges,
            n,
        );
        Self {
            index: basic.index,
            entry: basic.entry,
            preds: basic.preds,
            rpo,
            rpo_pos,
            idom,
            loops,
            has_truncated_loop,
        }
    }

    fn dominates(&self, a: usize, b: usize) -> bool {
        let (Some(ra), Some(rb)) = (self.rpo_pos[a], self.rpo_pos[b]) else {
            return false;
        };
        dom_rpo(&self.idom, ra, rb)
    }
}

fn dom_rpo(idom: &[usize], ra: usize, rb: usize) -> bool {
    let mut cur = rb;
    while cur > ra {
        let next = idom[cur];
        if next == usize::MAX || next == cur {
            return false;
        }
        cur = next;
    }
    cur == ra
}

struct RpoResult {
    rpo: Vec<usize>,
    rpo_pos: Vec<Option<usize>>,
    back_edges: Vec<(usize, usize)>,
}

fn compute_rpo_and_retreating_edges(
    func: &Function,
    index: &HashMap<u64, usize>,
    entry: usize,
) -> RpoResult {
    const NEW: u8 = 0;
    const ON_STACK: u8 = 1;
    const DONE: u8 = 2;

    let n = func.blocks.len();
    let mut state = vec![NEW; n];
    let mut postorder = Vec::with_capacity(n);
    let mut back_edges = Vec::new();
    let mut stack: Vec<(usize, usize)> = Vec::new();

    if entry < n {
        state[entry] = ON_STACK;
        stack.push((entry, 0));
        while let Some(top) = stack.last_mut() {
            let (u, next) = *top;
            let succs = &func.blocks[u].succs;
            if next < succs.len() {
                top.1 += 1;
                let Some(&v) = index.get(&succs[next]) else {
                    continue;
                };
                match state[v] {
                    ON_STACK => back_edges.push((u, v)),
                    NEW => {
                        state[v] = ON_STACK;
                        stack.push((v, 0));
                    }
                    _ => {}
                }
            } else {
                state[u] = DONE;
                postorder.push(u);
                stack.pop();
            }
        }
    }

    postorder.reverse();
    let mut rpo_pos = vec![None; n];
    for (pos, &b) in postorder.iter().enumerate() {
        rpo_pos[b] = Some(pos);
    }
    RpoResult {
        rpo: postorder,
        rpo_pos,
        back_edges,
    }
}

fn compute_idom_chk(rpo: &[usize], rpo_pos: &[Option<usize>], preds: &[Vec<usize>]) -> Vec<usize> {
    let m = rpo.len();
    if m == 0 {
        return Vec::new();
    }
    let mut idom = vec![usize::MAX; m];
    idom[0] = 0;

    fn intersect(mut b1: usize, mut b2: usize, idom: &[usize]) -> usize {
        while b1 != b2 {
            while b1 > b2 {
                b1 = idom[b1];
            }
            while b2 > b1 {
                b2 = idom[b2];
            }
        }
        b1
    }

    let mut changed = true;
    while changed {
        changed = false;
        for r in 1..m {
            let u = rpo[r];
            let mut new_idom = usize::MAX;
            for &p in &preds[u] {
                if let Some(pr) = rpo_pos[p]
                    && idom[pr] != usize::MAX
                {
                    if new_idom == usize::MAX {
                        new_idom = pr;
                    } else {
                        new_idom = intersect(pr, new_idom, &idom);
                    }
                }
            }
            if new_idom != usize::MAX && idom[r] != new_idom {
                idom[r] = new_idom;
                changed = true;
            }
        }
    }

    idom
}

fn compute_tarjan_sccs(
    func: &Function,
    index: &HashMap<u64, usize>,
    rpo: &[usize],
    n: usize,
) -> (Vec<usize>, Vec<Vec<usize>>) {
    let mut disc = vec![usize::MAX; n];
    let mut low = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut scc_id = vec![usize::MAX; n];
    let mut sccs: Vec<Vec<usize>> = Vec::new();
    let mut timer = 0usize;
    let mut dfs_stack: Vec<(usize, usize)> = Vec::new();

    for &root in rpo {
        if disc[root] != usize::MAX {
            continue;
        }
        disc[root] = timer;
        low[root] = timer;
        timer += 1;
        on_stack[root] = true;
        tarjan_stack.push(root);
        dfs_stack.push((root, 0));

        while let Some((u, next_idx)) = dfs_stack.last_mut() {
            let u = *u;
            let succs = &func.blocks[u].succs;
            if *next_idx < succs.len() {
                let succ_va = succs[*next_idx];
                *next_idx += 1;
                let Some(&v) = index.get(&succ_va) else {
                    continue;
                };
                if disc[v] == usize::MAX {
                    disc[v] = timer;
                    low[v] = timer;
                    timer += 1;
                    on_stack[v] = true;
                    tarjan_stack.push(v);
                    dfs_stack.push((v, 0));
                } else if on_stack[v] {
                    low[u] = low[u].min(disc[v]);
                }
            } else {
                dfs_stack.pop();
                if let Some(&(parent, _)) = dfs_stack.last() {
                    low[parent] = low[parent].min(low[u]);
                }
                if low[u] == disc[u] {
                    let id = sccs.len();
                    let mut members = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        scc_id[w] = id;
                        members.push(w);
                        if w == u {
                            break;
                        }
                    }
                    sccs.push(members);
                }
            }
        }
    }

    (scc_id, sccs)
}

#[allow(clippy::too_many_arguments)]
fn find_loops_linear(
    func: &Function,
    index: &HashMap<u64, usize>,
    preds: &[Vec<usize>],
    rpo: &[usize],
    rpo_pos: &[Option<usize>],
    idom: &[usize],
    back_edges: &[(usize, usize)],
    n: usize,
) -> (Vec<NaturalLoop>, bool) {
    if back_edges.is_empty() {
        return (Vec::new(), false);
    }

    let mut loops = Vec::new();
    let mut has_truncated_loop = false;
    let mut lazy_sccs: Option<(Vec<usize>, Vec<Vec<usize>>)> = None;

    for &(latch, header) in back_edges {
        let (Some(rh), Some(rl)) = (rpo_pos[header], rpo_pos[latch]) else {
            continue;
        };

        if dom_rpo(idom, rh, rl) {
            let mut body = BTreeSet::new();
            body.insert(header);
            if latch != header {
                body.insert(latch);
                let mut stack = vec![latch];
                'walk: while let Some(cur) = stack.pop() {
                    for &p in &preds[cur] {
                        if rpo_pos[p].is_none() || body.contains(&p) {
                            continue;
                        }
                        if body.len() >= MAX_LOOP_BODY_BLOCKS {
                            has_truncated_loop = true;
                            break 'walk;
                        }
                        body.insert(p);
                        stack.push(p);
                    }
                }
            }
            loops.push(NaturalLoop {
                header,
                latch,
                body,
                is_natural: true,
            });
        } else {
            let (scc_id, sccs) =
                lazy_sccs.get_or_insert_with(|| compute_tarjan_sccs(func, index, rpo, n));
            let sid = scc_id[header];
            if sid != usize::MAX && sid == scc_id[latch] {
                let members = &sccs[sid];
                if members.len() > MAX_LOOP_BODY_BLOCKS {
                    has_truncated_loop = true;
                }
                let body: BTreeSet<usize> =
                    members.iter().copied().take(MAX_LOOP_BODY_BLOCKS).collect();
                loops.push(NaturalLoop {
                    header,
                    latch,
                    body,
                    is_natural: false,
                });
            }
        }
    }

    (loops, has_truncated_loop)
}

fn compute_early_returns(func: &Function, index: &HashMap<u64, usize>) -> Vec<bool> {
    let n = func.blocks.len();
    let mut direct = vec![false; n];
    for (i, blk) in func.blocks.iter().enumerate() {
        let Some(last) = blk.insns.last() else {
            continue;
        };
        let has_call = blk
            .insns
            .iter()
            .any(|ins| matches!(ins.flow, FlowKind::Call(_) | FlowKind::IndirectCall));
        if !has_call && matches!(last.flow, FlowKind::Return | FlowKind::Trap) {
            direct[i] = true;
        }
    }
    let mut early = direct;
    for _ in 0..2 {
        let prev = early.clone();
        for (i, blk) in func.blocks.iter().enumerate() {
            if prev[i] {
                continue;
            }
            let Some(last) = blk.insns.last() else {
                continue;
            };
            let has_call = blk
                .insns
                .iter()
                .any(|ins| matches!(ins.flow, FlowKind::Call(_) | FlowKind::IndirectCall));
            if has_call {
                continue;
            }
            if let FlowKind::UncondBranch(Some(tgt)) = last.flow
                && let Some(&j) = index.get(&tgt)
                && j != i
                && prev[j]
            {
                early[i] = true;
            }
        }
    }
    early
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ValExt {
    Full64,
    ZeroExt(u8),
    SignExt(u8),
}

#[derive(Clone, Copy, Debug, Default)]
struct WidthGuardFacts {
    unsigned_range: Option<(u64, u64)>,
    unsigned_max: Option<u64>,
    signed_max: Option<u64>,
    signed_lo: Option<u64>,
    has_neg_check: bool,
    has_nonzero: bool,
}

impl WidthGuardFacts {
    fn refine_unsigned_range(&mut self, lo: u64, hi: u64) {
        self.unsigned_range = Some(match self.unsigned_range {
            Some((o_lo, o_hi)) => (o_lo.max(lo), o_hi.min(hi)),
            None => (lo, hi),
        });
    }

    fn refine_unsigned_max(&mut self, hi: u64) {
        self.unsigned_max = Some(match self.unsigned_max {
            Some(o_hi) => o_hi.min(hi),
            None => hi,
        });
    }

    fn refine_signed_max(&mut self, hi: u64) {
        self.signed_max = Some(match self.signed_max {
            Some(o_hi) => o_hi.min(hi),
            None => hi,
        });
    }

    fn finalize(self) -> Option<(BoundsGuardKind, u64, u64)> {
        if let Some((lo, hi)) = self.unsigned_range
            && lo <= hi
        {
            if lo == 0 {
                if self.has_nonzero && hi >= 1 {
                    return Some((BoundsGuardKind::UnsignedRange, 1, hi));
                }
                return Some((BoundsGuardKind::UnsignedMax, 0, hi));
            }
            return Some((BoundsGuardKind::UnsignedRange, lo, hi));
        }
        if let Some(hi) = self.unsigned_max {
            if self.has_nonzero && hi >= 1 {
                return Some((BoundsGuardKind::UnsignedRange, 1, hi));
            }
            return Some((BoundsGuardKind::UnsignedMax, 0, hi));
        }
        if let Some(hi) = self.signed_max {
            if self.has_neg_check {
                let lo = self.signed_lo.unwrap_or(0).max(u64::from(self.has_nonzero));
                if lo > 0 && lo <= hi {
                    return Some((BoundsGuardKind::UnsignedRange, lo, hi));
                }
                return Some((BoundsGuardKind::UnsignedMax, 0, hi));
            }
            return Some((BoundsGuardKind::SignedMaxNoNegCheck, 0, hi));
        }
        None
    }
}

const WIDTHS: [u8; 4] = [8, 16, 32, 64];

fn width_slot(bits: u8) -> Option<usize> {
    match bits {
        8 => Some(0),
        16 => Some(1),
        32 => Some(2),
        64 => Some(3),
        _ => None,
    }
}

fn width_mask(bits: u8) -> u64 {
    match bits {
        8 => 0xFF,
        16 => 0xFFFF,
        32 => 0xFFFF_FFFF,
        _ => u64::MAX,
    }
}

fn sign_extend_bits(val: u64, bits: u8) -> i64 {
    match bits {
        8 => i64::from(val as u8 as i8),
        16 => i64::from(val as u16 as i16),
        32 => i64::from(val as u32 as i32),
        _ => val as i64,
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ArgGuardFacts {
    by_width: [WidthGuardFacts; 4],
}

#[derive(Clone, Copy, Debug, Default)]
struct FinalArgGuard {
    by_width: [Option<(BoundsGuardKind, u64, u64)>; 4],
}

impl FinalArgGuard {
    fn any(&self) -> Option<(u8, BoundsGuardKind, u64, u64)> {
        for idx in (0..4).rev() {
            if let Some((k, lo, hi)) = self.by_width[idx] {
                return Some((WIDTHS[idx], k, lo, hi));
            }
        }
        None
    }

    fn matching_unsigned_for_sink(
        &self,
        val_width: u8,
        val_ext: ValExt,
    ) -> Option<(u8, BoundsGuardKind, u64, u64)> {
        let mut best: Option<(u8, BoundsGuardKind, u64, u64)> = None;
        for idx in (0..4).rev() {
            let gw = WIDTHS[idx];
            let Some((kind, lo, hi)) = self.by_width[idx] else {
                continue;
            };
            if !matches!(
                kind,
                BoundsGuardKind::UnsignedRange | BoundsGuardKind::UnsignedMax
            ) {
                continue;
            }
            let sound = match val_ext {
                ValExt::Full64 => gw >= val_width,
                ValExt::ZeroExt(ew) => gw >= ew,
                ValExt::SignExt(ew) => gw >= ew && hi < (1u64 << (ew - 1)),
            };
            if !sound {
                continue;
            }
            if best.is_none_or(|(_, _, _, b_hi)| hi < b_hi) {
                best = Some((gw, kind, lo, hi));
            }
        }
        best
    }

    fn matching_signed_bypass(&self, val_width: u8, val_ext: ValExt) -> Option<(u8, u64, u64)> {
        let req_w = match val_ext {
            ValExt::Full64 => val_width,
            ValExt::ZeroExt(ew) | ValExt::SignExt(ew) => ew,
        };
        for idx in (0..4).rev() {
            let gw = WIDTHS[idx];
            if let Some((BoundsGuardKind::SignedMaxNoNegCheck, lo, hi)) = self.by_width[idx] {
                if self
                    .matching_unsigned_for_sink(val_width, val_ext)
                    .is_some()
                {
                    return None;
                }
                if gw <= req_w || matches!(val_ext, ValExt::SignExt(_)) {
                    return Some((gw, lo, hi));
                }
            }
        }
        None
    }
}

type ArgGuards = [FinalArgGuard; 7];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Ne,
    Below,
    BelowOrEqual,
    Above,
    AboveOrEqual,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
    Sign,
    NotSign,
}

impl CmpOp {
    fn negate(self) -> Self {
        match self {
            Self::Eq => Self::Ne,
            Self::Ne => Self::Eq,
            Self::Below => Self::AboveOrEqual,
            Self::BelowOrEqual => Self::Above,
            Self::Above => Self::BelowOrEqual,
            Self::AboveOrEqual => Self::Below,
            Self::Less => Self::GreaterOrEqual,
            Self::LessOrEqual => Self::Greater,
            Self::Greater => Self::LessOrEqual,
            Self::GreaterOrEqual => Self::Less,
            Self::Sign => Self::NotSign,
            Self::NotSign => Self::Sign,
        }
    }

    fn swap(self) -> Self {
        match self {
            Self::Eq => Self::Eq,
            Self::Ne => Self::Ne,
            Self::Below => Self::Above,
            Self::BelowOrEqual => Self::AboveOrEqual,
            Self::Above => Self::Below,
            Self::AboveOrEqual => Self::BelowOrEqual,
            Self::Less => Self::Greater,
            Self::LessOrEqual => Self::GreaterOrEqual,
            Self::Greater => Self::Less,
            Self::GreaterOrEqual => Self::LessOrEqual,
            Self::Sign => Self::Sign,
            Self::NotSign => Self::NotSign,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct AtomCond {
    arg: u8,
    disp: i64,
    rhs_imm: Option<u64>,
    width: u8,
    op: CmpOp,
}

#[derive(Clone, Debug)]
enum GuardRegExpr {
    Arg {
        arg: u8,
        disp: i64,
        valid_bits: u8,
        ext: ValExt,
    },
    BoolOr {
        atoms: Vec<AtomCond>,
        valid_bits: u8,
    },
}

#[derive(Clone, Debug)]
enum FlagsState {
    None,
    Cmp {
        arg: u8,
        disp: i64,
        rhs_imm: u64,
        width: u8,
    },
    TestSelf {
        arg: u8,
        disp: i64,
        width: u8,
    },
    TestBool(Vec<AtomCond>),
}

fn apply_body_atom(atom: AtomCond, facts: &mut [ArgGuardFacts; 7]) {
    let idx = usize::from(atom.arg);
    if idx == 0 || idx > 6 {
        return;
    }
    let Some(ws) = width_slot(atom.width) else {
        return;
    };
    let f = &mut facts[idx].by_width[ws];
    let mask = width_mask(atom.width);

    match atom.rhs_imm {
        None => {
            if atom.disp != 0 {
                return;
            }
            match atom.op {
                CmpOp::Ne => f.has_nonzero = true,
                CmpOp::NotSign | CmpOp::GreaterOrEqual => f.has_neg_check = true,
                CmpOp::Greater => {
                    f.has_neg_check = true;
                    f.has_nonzero = true;
                }
                _ => {}
            }
        }
        Some(rhs) => {
            let disp_u = (atom.disp as u64) & mask;
            let c = rhs & mask;
            match atom.op {
                CmpOp::BelowOrEqual => {
                    if c < mask {
                        let lo = 0u64.wrapping_sub(disp_u) & mask;
                        let hi = c.wrapping_sub(disp_u) & mask;
                        if lo <= hi && hi < mask {
                            if lo == 0 {
                                f.refine_unsigned_max(hi);
                            } else {
                                f.refine_unsigned_range(lo, hi);
                            }
                        }
                    }
                }
                CmpOp::Below => {
                    if c > 0 {
                        let lo = 0u64.wrapping_sub(disp_u) & mask;
                        let hi = (c - 1).wrapping_sub(disp_u) & mask;
                        if lo <= hi && hi < mask {
                            if lo == 0 {
                                f.refine_unsigned_max(hi);
                            } else {
                                f.refine_unsigned_range(lo, hi);
                            }
                        }
                    }
                }
                CmpOp::AboveOrEqual => {
                    if c > 0 {
                        let lo = c.wrapping_sub(disp_u) & mask;
                        let hi = mask.wrapping_sub(disp_u) & mask;
                        if lo <= hi && hi < mask {
                            if lo == 0 {
                                f.refine_unsigned_max(hi);
                            } else {
                                f.refine_unsigned_range(lo, hi);
                            }
                        }
                    }
                }
                CmpOp::Above => {
                    if c < mask {
                        let lo = (c + 1).wrapping_sub(disp_u) & mask;
                        let hi = mask.wrapping_sub(disp_u) & mask;
                        if lo <= hi && hi < mask {
                            if lo == 0 {
                                f.refine_unsigned_max(hi);
                            } else {
                                f.refine_unsigned_range(lo, hi);
                            }
                        }
                    }
                }
                CmpOp::Ne if atom.disp == 0 && c == 0 => {
                    f.has_nonzero = true;
                }
                CmpOp::LessOrEqual if atom.disp == 0 => {
                    let s = sign_extend_bits(c, atom.width);
                    if s >= 0 {
                        f.refine_signed_max(s as u64);
                    }
                }
                CmpOp::Less if atom.disp == 0 => {
                    let s = sign_extend_bits(c, atom.width);
                    if s > 0 {
                        f.refine_signed_max((s - 1) as u64);
                    }
                }
                CmpOp::GreaterOrEqual if atom.disp == 0 => {
                    let s = sign_extend_bits(c, atom.width);
                    if s >= 0 {
                        f.has_neg_check = true;
                        f.signed_lo = Some(f.signed_lo.unwrap_or(0).max(s as u64));
                    }
                }
                CmpOp::Greater if atom.disp == 0 => {
                    let s = sign_extend_bits(c, atom.width);
                    if s >= 0 {
                        f.has_neg_check = true;
                        f.has_nonzero = true;
                        f.signed_lo = Some(f.signed_lo.unwrap_or(0).max((s as u64) + 1));
                    }
                }
                CmpOp::NotSign if atom.disp == 0 && c == 0 => {
                    f.has_neg_check = true;
                }
                _ => {}
            }
        }
    }
}

fn extract_entry_guards(
    func: &Function,
    cc: CallConv,
    cfg: &BasicCfg,
) -> (Vec<usize>, Option<usize>, ArgGuards) {
    let mut facts = [ArgGuardFacts::default(); 7];
    let mut env: HashMap<u16, GuardRegExpr> = cc
        .initial_args()
        .into_iter()
        .map(|(r, arg)| {
            (
                r,
                GuardRegExpr::Arg {
                    arg,
                    disp: 0,
                    valid_bits: 64,
                    ext: ValExt::Full64,
                },
            )
        })
        .collect();

    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    let mut cur = cfg.entry;
    let mut guard_dom_block: Option<usize> = None;
    let mut x86_info = InstructionInfoFactory::new();

    for _ in 0..8 {
        if !visited.insert(cur) {
            break;
        }
        chain.push(cur);
        let blk = &func.blocks[cur];

        let mut flags = FlagsState::None;
        let step = match func.isa {
            Isa::X86_64 => {
                step_guard_block_x86(blk, cfg, &mut env, &mut flags, &mut facts, &mut x86_info)
            }
            Isa::Aarch64 => step_guard_block_arm64(blk, cfg, &mut env, &mut flags, &mut facts),
            _ => None,
        };

        let Some((next, applied_guard)) = step else {
            break;
        };
        if applied_guard {
            guard_dom_block = Some(next);
        }
        if cfg.preds[next].len() != 1 {
            chain.push(next);
            break;
        }
        cur = next;
    }

    let mut finalized = [FinalArgGuard::default(); 7];
    for i in 1..=6 {
        for w in 0..4 {
            finalized[i].by_width[w] = facts[i].by_width[w].finalize();
        }
    }
    (chain, guard_dom_block, finalized)
}

fn x86_reg_slot(r: IcedReg) -> Option<u16> {
    match r.full_register() {
        IcedReg::RAX => Some(0),
        IcedReg::RCX => Some(1),
        IcedReg::RDX => Some(2),
        IcedReg::RBX => Some(3),
        IcedReg::RSP => Some(4),
        IcedReg::RBP => Some(5),
        IcedReg::RSI => Some(6),
        IcedReg::RDI => Some(7),
        IcedReg::R8 => Some(8),
        IcedReg::R9 => Some(9),
        IcedReg::R10 => Some(10),
        IcedReg::R11 => Some(11),
        IcedReg::R12 => Some(12),
        IcedReg::R13 => Some(13),
        IcedReg::R14 => Some(14),
        IcedReg::R15 => Some(15),
        _ => None,
    }
}

fn x86_reg_key(r: IcedReg) -> u16 {
    x86_reg_slot(r).unwrap_or(31)
}

fn x86_reg_bits(r: IcedReg) -> Option<u8> {
    if matches!(r, IcedReg::AH | IcedReg::BH | IcedReg::CH | IcedReg::DH) {
        return None;
    }
    match r.size() {
        1 => Some(8),
        2 => Some(16),
        4 => Some(32),
        8 => Some(64),
        _ => None,
    }
}

fn effective_cmp_width(
    op_bits: u8,
    valid_bits: u8,
    ext: ValExt,
    disp: i64,
    rhs: Option<u64>,
) -> Option<u8> {
    if op_bits <= valid_bits {
        match ext {
            ValExt::Full64 => Some(op_bits),
            ValExt::ZeroExt(ew) => {
                if op_bits <= ew {
                    Some(op_bits)
                } else if disp == 0 {
                    match rhs {
                        Some(imm) if imm <= width_mask(ew) => Some(ew),
                        None => Some(ew),
                        _ => None,
                    }
                } else {
                    None
                }
            }
            ValExt::SignExt(ew) => {
                if op_bits <= ew {
                    Some(op_bits)
                } else if disp == 0 {
                    match rhs {
                        Some(imm) if imm < (1u64 << (ew - 1)) => Some(ew),
                        None => Some(ew),
                        _ => None,
                    }
                } else {
                    None
                }
            }
        }
    } else {
        match ext {
            ValExt::ZeroExt(ew) if ew == valid_bits && disp == 0 => match rhs {
                Some(imm) if imm <= width_mask(ew) => Some(ew),
                None => Some(ew),
                _ => None,
            },
            ValExt::SignExt(ew) if ew == valid_bits && disp == 0 => match rhs {
                Some(imm) if imm < (1u64 << (ew - 1)) => Some(ew),
                None => Some(ew),
                _ => None,
            },
            _ => None,
        }
    }
}

fn step_guard_block_x86(
    blk: &BasicBlock,
    cfg: &BasicCfg,
    env: &mut HashMap<u16, GuardRegExpr>,
    flags: &mut FlagsState,
    facts: &mut [ArgGuardFacts; 7],
    x86_info: &mut InstructionInfoFactory,
) -> Option<(usize, bool)> {
    let key = x86_reg_key;

    for (idx, insn) in blk.insns.iter().enumerate() {
        if !insn.is_valid() {
            return None;
        }
        let mut dec = IcedDecoder::with_ip(64, insn.raw(), insn.va, DecoderOptions::NONE);
        let ins = dec.decode();
        if ins.is_invalid() {
            return None;
        }
        let is_last = idx + 1 == blk.insns.len();
        let m = ins.mnemonic();

        if matches!(insn.flow, FlowKind::Call(_) | FlowKind::IndirectCall) {
            return None;
        }

        if is_last && let FlowKind::CondBranch(Some(tgt_va)) = insn.flow {
            let cond = x86_jcc_cond(m)?;
            let fall_va = insn.end_va();
            let tgt_idx = cfg.index.get(&tgt_va).copied()?;
            let fall_idx = cfg.index.get(&fall_va).copied()?;
            let tgt_early = cfg.early_ret[tgt_idx];
            let fall_early = cfg.early_ret[fall_idx];
            let (body_cond, next_idx) = match (tgt_early, fall_early) {
                (true, false) => (cond.negate(), fall_idx),
                (false, true) => (cond, tgt_idx),
                _ => return None,
            };
            let applied = apply_x86_branch_flags(flags, body_cond, facts);
            return Some((next_idx, applied));
        }

        if is_last && let FlowKind::UncondBranch(Some(tgt_va)) = insn.flow {
            return cfg.index.get(&tgt_va).copied().map(|n| (n, false));
        }

        match m {
            IcedMnemonic::Cmp if ins.op_count() == 2 => {
                if ins.op0_kind() == OpKind::Register
                    && let Some(op_bits) = x86_reg_bits(ins.op0_register())
                    && let Some(imm) = x86_op_imm_u64(&ins, 1)
                    && let Some(&GuardRegExpr::Arg {
                        arg,
                        disp,
                        valid_bits,
                        ext,
                    }) = env.get(&key(ins.op0_register()))
                    && let Some(width) =
                        effective_cmp_width(op_bits, valid_bits, ext, disp, Some(imm))
                {
                    *flags = FlagsState::Cmp {
                        arg,
                        disp,
                        rhs_imm: imm,
                        width,
                    };
                } else {
                    *flags = FlagsState::None;
                }
            }
            IcedMnemonic::Test if ins.op_count() == 2 => {
                if ins.op0_kind() == OpKind::Register
                    && ins.op1_kind() == OpKind::Register
                    && ins.op0_register() == ins.op1_register()
                    && let Some(op_bits) = x86_reg_bits(ins.op0_register())
                {
                    let r = ins.op0_register();
                    match env.get(&key(r)) {
                        Some(&GuardRegExpr::Arg {
                            arg,
                            disp,
                            valid_bits,
                            ext,
                        }) => {
                            if let Some(width) =
                                effective_cmp_width(op_bits, valid_bits, ext, disp, None)
                            {
                                *flags = FlagsState::TestSelf { arg, disp, width };
                            } else {
                                *flags = FlagsState::None;
                            }
                        }
                        Some(GuardRegExpr::BoolOr { atoms, valid_bits })
                            if op_bits <= *valid_bits =>
                        {
                            *flags = FlagsState::TestBool(atoms.clone());
                        }
                        _ => *flags = FlagsState::None,
                    }
                } else {
                    *flags = FlagsState::None;
                }
            }
            IcedMnemonic::Lea
                if ins.op_count() == 2
                    && ins.op0_kind() == OpKind::Register
                    && ins.op1_kind() == OpKind::Memory
                    && !ins.is_ip_rel_memory_operand()
                    && ins.memory_index() == IcedReg::None
                    && ins.memory_base() != IcedReg::None =>
            {
                let dst = ins.op0_register();
                let base = ins.memory_base();
                let disp = ins.memory_displacement64() as i64;
                if let Some(dst_bits) = x86_reg_bits(dst)
                    && (dst_bits == 32 || dst_bits == 64)
                    && let Some(&GuardRegExpr::Arg {
                        arg,
                        disp: d0,
                        valid_bits,
                        ext,
                    }) = env.get(&key(base))
                    && valid_bits >= dst_bits
                    && (dst_bits == 32 || ext == ValExt::Full64)
                {
                    let new_ext = if dst_bits == 32 {
                        ValExt::ZeroExt(32)
                    } else {
                        ValExt::Full64
                    };
                    env.insert(
                        key(dst),
                        GuardRegExpr::Arg {
                            arg,
                            disp: d0.wrapping_add(disp),
                            valid_bits: dst_bits,
                            ext: new_ext,
                        },
                    );
                } else {
                    env.remove(&key(dst));
                }
            }
            IcedMnemonic::Mov if ins.op_count() == 2 && ins.op0_kind() == OpKind::Register => {
                let dst = ins.op0_register();
                if ins.op1_kind() == OpKind::Register
                    && let Some(dst_bits) = x86_reg_bits(dst)
                    && let Some(src_bits) = x86_reg_bits(ins.op1_register())
                    && dst_bits == src_bits
                {
                    let src = ins.op1_register();
                    if let Some(expr) = env.get(&key(src)).cloned() {
                        match expr {
                            GuardRegExpr::Arg {
                                arg,
                                disp,
                                valid_bits,
                                ext,
                            } => {
                                if dst_bits == 64 {
                                    env.insert(
                                        key(dst),
                                        GuardRegExpr::Arg {
                                            arg,
                                            disp,
                                            valid_bits,
                                            ext,
                                        },
                                    );
                                } else if dst_bits == 32 {
                                    let new_valid = valid_bits.min(32);
                                    let new_ext = match ext {
                                        ValExt::Full64 => ValExt::ZeroExt(32),
                                        ValExt::ZeroExt(w) => ValExt::ZeroExt(w.min(32)),
                                        ValExt::SignExt(w) if w >= 32 => ValExt::ZeroExt(32),
                                        ValExt::SignExt(_) => {
                                            env.remove(&key(dst));
                                            continue;
                                        }
                                    };
                                    env.insert(
                                        key(dst),
                                        GuardRegExpr::Arg {
                                            arg,
                                            disp,
                                            valid_bits: new_valid,
                                            ext: new_ext,
                                        },
                                    );
                                } else if key(dst) != key(src) && valid_bits >= dst_bits {
                                    env.insert(
                                        key(dst),
                                        GuardRegExpr::Arg {
                                            arg,
                                            disp,
                                            valid_bits: dst_bits,
                                            ext: ValExt::Full64,
                                        },
                                    );
                                } else if key(dst) != key(src) {
                                    env.remove(&key(dst));
                                }
                            }
                            GuardRegExpr::BoolOr { atoms, valid_bits }
                                if dst_bits <= valid_bits =>
                            {
                                let new_valid = if dst_bits == 32 { 64 } else { dst_bits };
                                env.insert(
                                    key(dst),
                                    GuardRegExpr::BoolOr {
                                        atoms,
                                        valid_bits: new_valid,
                                    },
                                );
                            }
                            _ => {
                                env.remove(&key(dst));
                            }
                        }
                    } else {
                        env.remove(&key(dst));
                    }
                } else {
                    env.remove(&key(dst));
                }
            }
            IcedMnemonic::Movzx if ins.op_count() == 2 && ins.op0_kind() == OpKind::Register => {
                let dst = ins.op0_register();
                if ins.op1_kind() == OpKind::Register
                    && let Some(dst_bits) = x86_reg_bits(dst)
                    && let Some(src_bits) = x86_reg_bits(ins.op1_register())
                    && dst_bits >= 32
                {
                    let src = ins.op1_register();
                    match env.get(&key(src)).cloned() {
                        Some(GuardRegExpr::Arg {
                            arg,
                            disp,
                            valid_bits,
                            ext,
                        }) if valid_bits >= src_bits => {
                            let ew = match ext {
                                ValExt::ZeroExt(w) => w.min(src_bits),
                                _ => src_bits,
                            };
                            env.insert(
                                key(dst),
                                GuardRegExpr::Arg {
                                    arg,
                                    disp,
                                    valid_bits: ew,
                                    ext: ValExt::ZeroExt(ew),
                                },
                            );
                        }
                        Some(GuardRegExpr::BoolOr { atoms, valid_bits })
                            if src_bits <= valid_bits =>
                        {
                            env.insert(
                                key(dst),
                                GuardRegExpr::BoolOr {
                                    atoms,
                                    valid_bits: 64,
                                },
                            );
                        }
                        _ => {
                            env.remove(&key(dst));
                        }
                    }
                } else {
                    env.remove(&key(dst));
                }
            }
            IcedMnemonic::Movsxd | IcedMnemonic::Movsx
                if ins.op_count() == 2 && ins.op0_kind() == OpKind::Register =>
            {
                let dst = ins.op0_register();
                if ins.op1_kind() == OpKind::Register
                    && let Some(dst_bits) = x86_reg_bits(dst)
                    && let Some(src_bits) = x86_reg_bits(ins.op1_register())
                    && dst_bits == 64
                    && let Some(&GuardRegExpr::Arg {
                        arg,
                        disp,
                        valid_bits,
                        ..
                    }) = env.get(&key(ins.op1_register()))
                    && valid_bits >= src_bits
                {
                    env.insert(
                        key(dst),
                        GuardRegExpr::Arg {
                            arg,
                            disp,
                            valid_bits: src_bits,
                            ext: ValExt::SignExt(src_bits),
                        },
                    );
                } else {
                    env.remove(&key(dst));
                }
            }
            IcedMnemonic::Sub | IcedMnemonic::Add
                if ins.op_count() == 2 && ins.op0_kind() == OpKind::Register =>
            {
                let dst = ins.op0_register();
                if let Some(op_bits) = x86_reg_bits(dst)
                    && let Some(imm) = x86_op_imm_u64(&ins, 1)
                    && let Some(&GuardRegExpr::Arg {
                        arg,
                        disp,
                        valid_bits,
                        ext,
                    }) = env.get(&key(dst))
                    && let Some(width) =
                        effective_cmp_width(op_bits, valid_bits, ext, disp, Some(imm))
                {
                    let delta = if m == IcedMnemonic::Sub {
                        (imm as i64).wrapping_neg()
                    } else {
                        imm as i64
                    };
                    if m == IcedMnemonic::Sub {
                        *flags = FlagsState::Cmp {
                            arg,
                            disp,
                            rhs_imm: imm,
                            width,
                        };
                    } else {
                        *flags = FlagsState::None;
                    }
                    let new_ext = if op_bits > width {
                        ValExt::Full64
                    } else if op_bits == 32 {
                        ValExt::ZeroExt(width.min(32))
                    } else if matches!(ext, ValExt::SignExt(_)) {
                        ValExt::Full64
                    } else {
                        ext
                    };
                    env.insert(
                        key(dst),
                        GuardRegExpr::Arg {
                            arg,
                            disp: disp.wrapping_add(delta),
                            valid_bits: width,
                            ext: new_ext,
                        },
                    );
                } else {
                    env.remove(&key(dst));
                    *flags = FlagsState::None;
                }
            }
            IcedMnemonic::Or
                if ins.op_count() == 2
                    && ins.op0_kind() == OpKind::Register
                    && ins.op1_kind() == OpKind::Register =>
            {
                let dst = ins.op0_register();
                let src = ins.op1_register();
                let dst_bits = x86_reg_bits(dst);
                let src_bits = x86_reg_bits(src);
                if let (Some(db), Some(sb)) = (dst_bits, src_bits)
                    && db == sb
                {
                    if dst == src {
                        if let Some(GuardRegExpr::BoolOr { atoms, valid_bits }) = env.get(&key(dst))
                            && db <= *valid_bits
                        {
                            *flags = FlagsState::TestBool(atoms.clone());
                        } else {
                            env.remove(&key(dst));
                            *flags = FlagsState::None;
                        }
                    } else if let (
                        Some(GuardRegExpr::BoolOr {
                            atoms: a,
                            valid_bits: va,
                        }),
                        Some(GuardRegExpr::BoolOr {
                            atoms: b,
                            valid_bits: vb,
                        }),
                    ) = (env.get(&key(dst)), env.get(&key(src)))
                        && db <= *va
                        && sb <= *vb
                    {
                        let mut atoms = Vec::with_capacity(a.len() + b.len());
                        atoms.extend_from_slice(a);
                        atoms.extend_from_slice(b);
                        let new_valid = if db == 32 { 64 } else { db };
                        *flags = FlagsState::TestBool(atoms.clone());
                        env.insert(
                            key(dst),
                            GuardRegExpr::BoolOr {
                                atoms,
                                valid_bits: new_valid,
                            },
                        );
                    } else {
                        env.remove(&key(dst));
                        *flags = FlagsState::None;
                    }
                } else {
                    env.remove(&key(dst));
                    *flags = FlagsState::None;
                }
            }
            _ => {
                if let Some(set_cond) = x86_setcc_cond(m)
                    && ins.op_count() >= 1
                    && ins.op0_kind() == OpKind::Register
                {
                    let dst = ins.op0_register();
                    if x86_reg_bits(dst) == Some(8)
                        && let Some(atom) = flags_to_atom(flags, set_cond)
                    {
                        env.insert(
                            key(dst),
                            GuardRegExpr::BoolOr {
                                atoms: vec![atom],
                                valid_bits: 8,
                            },
                        );
                    } else {
                        env.remove(&key(dst));
                    }
                } else {
                    let info = x86_info.info(&ins);
                    for r in info.used_registers() {
                        if x86_access_writes(r.access()) {
                            env.remove(&key(r.register()));
                        }
                    }
                    if ins.rflags_modified() != 0 {
                        *flags = FlagsState::None;
                    }
                }
            }
        }
    }
    None
}

fn flags_to_atom(flags: &FlagsState, cond: CmpOp) -> Option<AtomCond> {
    match *flags {
        FlagsState::Cmp {
            arg,
            disp,
            rhs_imm,
            width,
        } => Some(AtomCond {
            arg,
            disp,
            rhs_imm: Some(rhs_imm),
            width,
            op: cond,
        }),
        FlagsState::TestSelf { arg, disp, width } => Some(AtomCond {
            arg,
            disp,
            rhs_imm: None,
            width,
            op: cond,
        }),
        FlagsState::None | FlagsState::TestBool(_) => None,
    }
}

fn apply_x86_branch_flags(
    flags: &FlagsState,
    body_cond: CmpOp,
    facts: &mut [ArgGuardFacts; 7],
) -> bool {
    match flags {
        FlagsState::TestBool(atoms) => {
            if body_cond == CmpOp::Eq {
                for &atom in atoms {
                    apply_body_atom(
                        AtomCond {
                            op: atom.op.negate(),
                            ..atom
                        },
                        facts,
                    );
                }
                !atoms.is_empty()
            } else if body_cond == CmpOp::Ne && atoms.len() == 1 {
                apply_body_atom(atoms[0], facts);
                true
            } else {
                false
            }
        }
        _ => {
            if let Some(atom) = flags_to_atom(flags, body_cond) {
                apply_body_atom(atom, facts);
                true
            } else {
                false
            }
        }
    }
}

fn arm64_opcode_preserves_nzcv(op: ArmOpcode) -> bool {
    matches!(
        op,
        ArmOpcode::ADD
            | ArmOpcode::SUB
            | ArmOpcode::AND
            | ArmOpcode::ORR
            | ArmOpcode::ORN
            | ArmOpcode::EOR
            | ArmOpcode::EON
            | ArmOpcode::BIC
            | ArmOpcode::MOVZ
            | ArmOpcode::MOVK
            | ArmOpcode::MOVN
            | ArmOpcode::ADR
            | ArmOpcode::ADRP
            | ArmOpcode::HINT
            | ArmOpcode::UBFM
            | ArmOpcode::SBFM
            | ArmOpcode::BFM
            | ArmOpcode::EXTR
            | ArmOpcode::LSLV
            | ArmOpcode::LSRV
            | ArmOpcode::ASRV
            | ArmOpcode::RORV
            | ArmOpcode::MADD
            | ArmOpcode::MSUB
            | ArmOpcode::UDIV
            | ArmOpcode::SDIV
            | ArmOpcode::CSEL
            | ArmOpcode::CSINC
            | ArmOpcode::CSINV
            | ArmOpcode::CSNEG
            | ArmOpcode::LDR
            | ArmOpcode::LDRB
            | ArmOpcode::LDRH
            | ArmOpcode::LDRSB
            | ArmOpcode::LDRSH
            | ArmOpcode::LDRSW
            | ArmOpcode::LDUR
            | ArmOpcode::LDURB
            | ArmOpcode::LDURH
            | ArmOpcode::LDURSB
            | ArmOpcode::LDURSH
            | ArmOpcode::LDURSW
            | ArmOpcode::LDP
            | ArmOpcode::LDNP
            | ArmOpcode::STR
            | ArmOpcode::STRB
            | ArmOpcode::STRH
            | ArmOpcode::STUR
            | ArmOpcode::STURB
            | ArmOpcode::STURH
            | ArmOpcode::STP
            | ArmOpcode::STNP
    )
}

fn step_guard_block_arm64(
    blk: &BasicBlock,
    cfg: &BasicCfg,
    env: &mut HashMap<u16, GuardRegExpr>,
    flags: &mut FlagsState,
    facts: &mut [ArgGuardFacts; 7],
) -> Option<(usize, bool)> {
    let decoder = ArmDecoder::default();
    for (idx, insn) in blk.insns.iter().enumerate() {
        if !insn.is_valid() || insn.len < 4 {
            return None;
        }
        if matches!(insn.flow, FlowKind::Call(_) | FlowKind::IndirectCall) {
            return None;
        }
        let raw = insn.raw();
        let word = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let is_last = idx + 1 == blk.insns.len();

        if is_last && let FlowKind::CondBranch(Some(tgt_va)) = insn.flow {
            let fall_va = insn.end_va();
            let tgt_idx = cfg.index.get(&tgt_va).copied()?;
            let fall_idx = cfg.index.get(&fall_va).copied()?;
            let tgt_early = cfg.early_ret[tgt_idx];
            let fall_early = cfg.early_ret[fall_idx];
            let (take_body, next_idx) = match (tgt_early, fall_early) {
                (true, false) => (false, fall_idx),
                (false, true) => (true, tgt_idx),
                _ => return None,
            };

            if (word & 0xFF00_0010) == 0x5400_0000 {
                let cond = arm64_cond_from_bits(word & 0xF)?;
                let body_cond = if take_body { cond } else { cond.negate() };
                let applied = apply_x86_branch_flags(flags, body_cond, facts);
                return Some((next_idx, applied));
            }
            if (word & 0x7E00_0000) == 0x3400_0000 {
                let is_cbnz = ((word >> 24) & 1) != 0;
                let op_bits = if (word >> 31) == 0 { 32u8 } else { 64u8 };
                let rt = (word & 0x1F) as u16;
                let mut applied = false;
                if let Some(&GuardRegExpr::Arg {
                    arg,
                    disp: 0,
                    valid_bits,
                    ext,
                }) = env.get(&rt)
                    && let Some(width) = effective_cmp_width(op_bits, valid_bits, ext, 0, None)
                {
                    let body_is_nonzero = is_cbnz == take_body;
                    if body_is_nonzero {
                        apply_body_atom(
                            AtomCond {
                                arg,
                                disp: 0,
                                rhs_imm: None,
                                width,
                                op: CmpOp::Ne,
                            },
                            facts,
                        );
                        applied = true;
                    }
                }
                return Some((next_idx, applied));
            }
            if (word & 0x7E00_0000) == 0x3600_0000 {
                let is_tbnz = ((word >> 24) & 1) != 0;
                let bit = (((word >> 31) & 1) << 5) | ((word >> 19) & 0x1F);
                let rt = (word & 0x1F) as u16;
                let mut applied = false;
                if let Some(&GuardRegExpr::Arg {
                    arg,
                    disp: 0,
                    valid_bits,
                    ext,
                }) = env.get(&rt)
                {
                    let body_sign_clear = is_tbnz != take_body;
                    if body_sign_clear {
                        if bit == 63 && valid_bits == 64 && ext == ValExt::Full64 {
                            facts[usize::from(arg)].by_width[3].has_neg_check = true;
                            applied = true;
                        } else if bit == 31 && valid_bits >= 32 {
                            facts[usize::from(arg)].by_width[2].has_neg_check = true;
                            applied = true;
                        }
                    }
                }
                return Some((next_idx, applied));
            }
            return None;
        }

        if is_last && let FlowKind::UncondBranch(Some(tgt_va)) = insn.flow {
            return cfg.index.get(&tgt_va).copied().map(|n| (n, false));
        }

        let rd = (word & 0x1F) as u16;
        let rn = ((word >> 5) & 0x1F) as u16;
        let op_bits: u8 = if (word >> 31) == 0 { 32 } else { 64 };

        if (word & 0x1F80_0000) == 0x1100_0000 {
            let is_sub = ((word >> 30) & 1) != 0;
            let sets_flags = ((word >> 29) & 1) != 0;
            let sh = (word >> 22) & 1;
            let imm = u64::from((word >> 10) & 0xFFF) << (12 * sh);
            if rn == 31 {
                if sets_flags {
                    *flags = FlagsState::None;
                }
                if rd < 31 {
                    env.remove(&rd);
                }
                continue;
            }
            if let Some(&GuardRegExpr::Arg {
                arg,
                disp,
                valid_bits,
                ext,
            }) = env.get(&rn)
                && let Some(width) = effective_cmp_width(op_bits, valid_bits, ext, disp, Some(imm))
            {
                if sets_flags {
                    if is_sub {
                        *flags = FlagsState::Cmp {
                            arg,
                            disp,
                            rhs_imm: imm,
                            width,
                        };
                    } else {
                        let neg_imm = 0u64.wrapping_sub(imm);
                        if let Some(add_w) =
                            effective_cmp_width(op_bits, valid_bits, ext, disp, Some(neg_imm))
                        {
                            *flags = FlagsState::Cmp {
                                arg,
                                disp,
                                rhs_imm: neg_imm,
                                width: add_w,
                            };
                        } else {
                            *flags = FlagsState::None;
                        }
                    }
                }
                if rd < 31 {
                    let delta = if is_sub {
                        (imm as i64).wrapping_neg()
                    } else {
                        imm as i64
                    };
                    let new_ext = if op_bits > width {
                        ValExt::Full64
                    } else if op_bits == 32 {
                        ValExt::ZeroExt(width.min(32))
                    } else if matches!(ext, ValExt::SignExt(_)) {
                        ValExt::Full64
                    } else {
                        ext
                    };
                    env.insert(
                        rd,
                        GuardRegExpr::Arg {
                            arg,
                            disp: disp.wrapping_add(delta),
                            valid_bits: width,
                            ext: new_ext,
                        },
                    );
                }
            } else {
                if sets_flags {
                    *flags = FlagsState::None;
                }
                if rd < 31 {
                    env.remove(&rd);
                }
            }
            continue;
        }

        if (word & 0x7FE0_FFE0) == 0x2A00_03E0 && rd < 31 {
            let rm = ((word >> 16) & 0x1F) as u16;
            if let Some(expr) = env.get(&rm).cloned() {
                match expr {
                    GuardRegExpr::Arg {
                        arg,
                        disp,
                        valid_bits,
                        ext,
                    } => {
                        if op_bits == 32 {
                            let new_ext = match ext {
                                ValExt::Full64 => ValExt::ZeroExt(32),
                                ValExt::ZeroExt(w) => ValExt::ZeroExt(w.min(32)),
                                ValExt::SignExt(w) if w >= 32 => ValExt::ZeroExt(32),
                                ValExt::SignExt(_) => {
                                    env.remove(&rd);
                                    continue;
                                }
                            };
                            env.insert(
                                rd,
                                GuardRegExpr::Arg {
                                    arg,
                                    disp,
                                    valid_bits: valid_bits.min(32),
                                    ext: new_ext,
                                },
                            );
                        } else {
                            env.insert(
                                rd,
                                GuardRegExpr::Arg {
                                    arg,
                                    disp,
                                    valid_bits,
                                    ext,
                                },
                            );
                        }
                    }
                    other => {
                        env.insert(rd, other);
                    }
                }
            } else {
                env.remove(&rd);
            }
            continue;
        }

        if ((word & 0xFFFF_FC00) == 0x5300_1C00 || (word & 0xFFFF_FC00) == 0x5300_3C00) && rd < 31 {
            let ew: u8 = if (word & 0xFFFF_FC00) == 0x5300_1C00 {
                8
            } else {
                16
            };
            if let Some(&GuardRegExpr::Arg {
                arg,
                disp,
                valid_bits,
                ext,
            }) = env.get(&rn)
                && valid_bits >= ew
            {
                let eff = match ext {
                    ValExt::ZeroExt(w) => w.min(ew),
                    _ => ew,
                };
                env.insert(
                    rd,
                    GuardRegExpr::Arg {
                        arg,
                        disp,
                        valid_bits: eff,
                        ext: ValExt::ZeroExt(eff),
                    },
                );
            } else {
                env.remove(&rd);
            }
            continue;
        }

        if ((word & 0xFFFF_FC00) == 0x9340_1C00
            || (word & 0xFFFF_FC00) == 0x9340_3C00
            || (word & 0xFFFF_FC00) == 0x9340_7C00)
            && rd < 31
        {
            let ew: u8 = match word & 0xFFFF_FC00 {
                0x9340_1C00 => 8,
                0x9340_3C00 => 16,
                _ => 32,
            };
            if let Some(&GuardRegExpr::Arg {
                arg,
                disp,
                valid_bits,
                ..
            }) = env.get(&rn)
                && valid_bits >= ew
            {
                env.insert(
                    rd,
                    GuardRegExpr::Arg {
                        arg,
                        disp,
                        valid_bits: ew,
                        ext: ValExt::SignExt(ew),
                    },
                );
            } else {
                env.remove(&rd);
            }
            continue;
        }

        if (word & 0x7FE0_FC1F) == 0x6A00_001F {
            let rm = ((word >> 16) & 0x1F) as u16;
            if rm == rn
                && let Some(&GuardRegExpr::Arg {
                    arg,
                    disp,
                    valid_bits,
                    ext,
                }) = env.get(&rn)
                && let Some(width) = effective_cmp_width(op_bits, valid_bits, ext, disp, None)
            {
                *flags = FlagsState::TestSelf { arg, disp, width };
            } else {
                *flags = FlagsState::None;
            }
            continue;
        }

        let mut reader = U8Reader::new(raw);
        let decoded = decoder.decode(&mut reader).ok();
        let writes = arm64_real_gpr_writes(insn, decoded.as_ref());
        for r in 0..31u16 {
            if writes & (1u32 << r) != 0 {
                env.remove(&r);
            }
        }
        let preserves = decoded
            .as_ref()
            .is_some_and(|dec| arm64_opcode_preserves_nzcv(dec.opcode));
        if !preserves {
            *flags = FlagsState::None;
        }
    }
    None
}

#[derive(Debug, Default)]
struct FrameInfo {
    frame_bytes: u32,
    uses_rbp: bool,
    rsp_rel_origin: i32,
    entry_rsp_canon: i32,
    entry_sp_canon: i32,
    arm64_fp_rel_sp: Option<i32>,
    local_top: i32,
    boundary_slots: BTreeSet<i32>,
    has_dynamic_alloca: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum X86StackOff {
    NotFrame,
    Known(i32),
    UnknownRsp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arm64StackOff {
    NotFrame,
    Known(i32),
    UnknownSp,
}

impl FrameInfo {
    fn x86_canonical_off(&self, base: IcedReg, disp: i64) -> Option<i32> {
        let disp = i32::try_from(disp).ok()?;
        match base.full_register() {
            IcedReg::RBP if self.uses_rbp => Some(disp),
            IcedReg::RSP => self.rsp_rel_origin.checked_add(disp),
            _ => None,
        }
    }

    fn x86_canonical_off_state(&self, base: IcedReg, disp: i64, state: &ValMap) -> X86StackOff {
        match base.full_register() {
            IcedReg::RBP if self.uses_rbp => match i32::try_from(disp) {
                Ok(d) => X86StackOff::Known(d),
                Err(_) => X86StackOff::NotFrame,
            },
            IcedReg::RSP => {
                let Some(delta) = state.rsp_delta else {
                    return X86StackOff::UnknownRsp;
                };
                let Some(rsp_canon) = self.entry_rsp_canon.checked_add(delta) else {
                    return X86StackOff::UnknownRsp;
                };
                let Ok(d) = i32::try_from(disp) else {
                    return X86StackOff::UnknownRsp;
                };
                match rsp_canon.checked_add(d) {
                    Some(off) => X86StackOff::Known(off),
                    None => X86StackOff::UnknownRsp,
                }
            }
            _ => X86StackOff::NotFrame,
        }
    }

    fn arm64_sp_canon_off_state(&self, base: u16, disp: i64, state: &ValMap) -> Arm64StackOff {
        if base == 31 {
            let Some(delta) = state.rsp_delta else {
                return Arm64StackOff::UnknownSp;
            };
            let Some(sp_canon) = self.entry_sp_canon.checked_add(delta) else {
                return Arm64StackOff::UnknownSp;
            };
            if sp_canon < 0 {
                return Arm64StackOff::UnknownSp;
            }
            let Ok(d) = i32::try_from(disp) else {
                return Arm64StackOff::UnknownSp;
            };
            match sp_canon.checked_add(d) {
                Some(off) if off >= 0 => Arm64StackOff::Known(off),
                _ => Arm64StackOff::UnknownSp,
            }
        } else if base == 29 {
            let Some(fp_rel) = self.arm64_fp_rel_sp else {
                return Arm64StackOff::NotFrame;
            };
            let Ok(d) = i32::try_from(disp) else {
                return Arm64StackOff::UnknownSp;
            };
            match fp_rel.checked_add(d) {
                Some(off) if off >= 0 => Arm64StackOff::Known(off),
                _ => Arm64StackOff::UnknownSp,
            }
        } else {
            Arm64StackOff::NotFrame
        }
    }
}

fn analyze_stack_frame(func: &Function, cfg: &BasicCfg, guard_chain: &[usize]) -> FrameInfo {
    match func.isa {
        Isa::X86_64 => analyze_frame_x86(func, cfg, guard_chain),
        Isa::Aarch64 => analyze_frame_arm64(func, cfg, guard_chain),
        _ => FrameInfo::default(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum X86CanaryState {
    RipLoad,
    CanaryVal,
}

fn analyze_frame_x86(func: &Function, cfg: &BasicCfg, guard_chain: &[usize]) -> FrameInfo {
    let mut info = FrameInfo::default();

    let mut candidate_blocks: Vec<usize> = guard_chain
        .iter()
        .copied()
        .filter(|&b| !cfg.early_ret[b])
        .collect();
    if candidate_blocks.is_empty() {
        candidate_blocks.push(cfg.entry);
    }

    let key = |r: IcedReg| r.full_register() as u16;
    let mut prior_pushed: u32 = 0;

    for &b_idx in &candidate_blocks {
        let blk = &func.blocks[b_idx];
        let mut saw_push_rbp = false;
        let mut uses_rbp = false;
        let mut pushed_after_rbp: u32 = 0;
        let mut pushed_before_sub: u32 = prior_pushed;
        let mut prologue_pushes_open = true;
        let mut sub_rsp: u32 = 0;
        let mut canary_regs: HashMap<u16, X86CanaryState> = HashMap::new();

        for insn in &blk.insns {
            if !insn.is_valid() {
                continue;
            }
            let mut dec = IcedDecoder::with_ip(64, insn.raw(), insn.va, DecoderOptions::NONE);
            let ins = dec.decode();
            if ins.is_invalid() {
                continue;
            }
            match ins.mnemonic() {
                IcedMnemonic::Push if ins.op_count() == 1 && ins.op0_kind() == OpKind::Register => {
                    let push_bytes = {
                        let inc = ins.stack_pointer_increment();
                        if inc < 0 { (-inc) as u32 } else { 8 }
                    };
                    if prologue_pushes_open && sub_rsp == 0 {
                        pushed_before_sub = pushed_before_sub.saturating_add(push_bytes);
                    }
                    if ins.op0_register() == IcedReg::RBP && !uses_rbp {
                        saw_push_rbp = true;
                    } else if uses_rbp && sub_rsp == 0 && prologue_pushes_open {
                        pushed_after_rbp = pushed_after_rbp.saturating_add(push_bytes);
                    }
                }
                IcedMnemonic::Mov
                    if ins.op_count() == 2
                        && ins.op0_kind() == OpKind::Register
                        && ins.op0_register() == IcedReg::RBP
                        && ins.op1_kind() == OpKind::Register
                        && ins.op1_register() == IcedReg::RSP
                        && saw_push_rbp =>
                {
                    uses_rbp = true;
                }
                IcedMnemonic::Sub
                    if ins.op_count() == 2
                        && ins.op0_kind() == OpKind::Register
                        && ins.op0_register() == IcedReg::RSP =>
                {
                    prologue_pushes_open = false;
                    if let Some(imm) = x86_op_imm_u64(&ins, 1)
                        && let Ok(n) = u32::try_from(imm)
                        && n <= 16 * 1024 * 1024
                    {
                        sub_rsp = sub_rsp.saturating_add(n);
                    } else {
                        info.has_dynamic_alloca = true;
                    }
                }
                IcedMnemonic::Add
                    if ins.op_count() == 2
                        && ins.op0_kind() == OpKind::Register
                        && ins.op0_register() == IcedReg::RSP =>
                {
                    prologue_pushes_open = false;
                    if let Some(imm) = x86_op_imm_u64(&ins, 1) {
                        let signed = imm as i64;
                        if signed < 0
                            && let Ok(n) = u32::try_from(signed.unsigned_abs())
                            && n <= 16 * 1024 * 1024
                        {
                            sub_rsp = sub_rsp.saturating_add(n);
                        }
                    }
                }
                IcedMnemonic::Mov if ins.op_count() == 2 => {
                    if ins.op0_kind() == OpKind::Register && ins.op1_kind() == OpKind::Memory {
                        let dst = key(ins.op0_register());
                        if matches!(ins.memory_segment(), IcedReg::FS | IcedReg::GS)
                            && matches!(ins.memory_displacement64(), 0x28 | 0x30)
                        {
                            canary_regs.insert(dst, X86CanaryState::CanaryVal);
                        } else if ins.is_ip_rel_memory_operand() {
                            canary_regs.insert(dst, X86CanaryState::RipLoad);
                        } else if ins.memory_index() == IcedReg::None
                            && ins.memory_displacement64() == 0
                            && canary_regs.get(&key(ins.memory_base()))
                                == Some(&X86CanaryState::RipLoad)
                        {
                            canary_regs.insert(dst, X86CanaryState::CanaryVal);
                        } else {
                            canary_regs.remove(&dst);
                        }
                    } else if ins.op0_kind() == OpKind::Memory
                        && ins.op1_kind() == OpKind::Register
                        && canary_regs.get(&key(ins.op1_register()))
                            == Some(&X86CanaryState::CanaryVal)
                    {
                        prologue_pushes_open = false;
                        let base = ins.memory_base();
                        let disp = ins.memory_displacement64() as i64;
                        if let Ok(d) = i32::try_from(disp) {
                            if (base == IcedReg::RBP && uses_rbp)
                                || (base == IcedReg::RSP && !uses_rbp)
                            {
                                info.boundary_slots.insert(d);
                            } else if base == IcedReg::RSP && uses_rbp {
                                let top = -(pushed_after_rbp as i32);
                                let origin = top.saturating_sub(sub_rsp as i32);
                                if let Some(off) = origin.checked_add(d) {
                                    info.boundary_slots.insert(off);
                                }
                            }
                        }
                    } else if ins.op0_kind() == OpKind::Register {
                        let dst = key(ins.op0_register());
                        if ins.op1_kind() == OpKind::Register
                            && let Some(&st) = canary_regs.get(&key(ins.op1_register()))
                        {
                            canary_regs.insert(dst, st);
                        } else {
                            canary_regs.remove(&dst);
                        }
                    }
                }
                IcedMnemonic::Xor
                    if ins.op_count() == 2
                        && ins.op0_kind() == OpKind::Register
                        && ins.op1_kind() == OpKind::Register =>
                {
                    let dst = key(ins.op0_register());
                    let src = ins.op1_register();
                    if canary_regs.get(&dst) == Some(&X86CanaryState::RipLoad)
                        && matches!(src, IcedReg::RSP | IcedReg::RBP)
                    {
                        canary_regs.insert(dst, X86CanaryState::CanaryVal);
                    } else {
                        canary_regs.remove(&dst);
                    }
                }
                _ => {
                    if matches!(
                        ins.mnemonic(),
                        IcedMnemonic::Pop
                            | IcedMnemonic::Call
                            | IcedMnemonic::Lea
                            | IcedMnemonic::Leave
                    ) || (ins.op_count() >= 1 && ins.op0_kind() == OpKind::Memory)
                    {
                        prologue_pushes_open = false;
                    }
                    if ins.op_count() >= 1 && ins.op0_kind() == OpKind::Register {
                        canary_regs.remove(&key(ins.op0_register()));
                    }
                }
            }
        }

        if sub_rsp > 0 || uses_rbp {
            info.frame_bytes = sub_rsp;
            info.uses_rbp = uses_rbp;
            if uses_rbp {
                let top = -(pushed_after_rbp as i32);
                info.local_top = top;
                info.rsp_rel_origin = top.saturating_sub(sub_rsp as i32);
                info.entry_rsp_canon = 8;
                info.boundary_slots.insert(top);
                info.boundary_slots.insert(0);
            } else {
                info.local_top = sub_rsp as i32;
                info.rsp_rel_origin = 0;
                info.entry_rsp_canon = (pushed_before_sub as i32).saturating_add(sub_rsp as i32);
                info.boundary_slots.insert(sub_rsp as i32);
            }
            break;
        }
        prior_pushed = pushed_before_sub;
    }

    for blk in &func.blocks {
        let mut canary_regs: HashMap<u16, X86CanaryState> = HashMap::new();
        for insn in &blk.insns {
            if !insn.is_valid() {
                continue;
            }
            let Ok(m) = IcedMnemonic::try_from(usize::from(insn.mnemonic_id)) else {
                continue;
            };
            if !matches!(m, IcedMnemonic::Sub | IcedMnemonic::Mov | IcedMnemonic::Xor) {
                continue;
            }
            let mut dec = IcedDecoder::with_ip(64, insn.raw(), insn.va, DecoderOptions::NONE);
            let ins = dec.decode();
            if ins.is_invalid() {
                continue;
            }
            match m {
                IcedMnemonic::Sub
                    if ins.op_count() == 2
                        && ins.op0_kind() == OpKind::Register
                        && ins.op0_register() == IcedReg::RSP
                        && ins.op1_kind() == OpKind::Register =>
                {
                    info.has_dynamic_alloca = true;
                }
                IcedMnemonic::Mov if ins.op_count() == 2 => {
                    if ins.op0_kind() == OpKind::Register && ins.op1_kind() == OpKind::Memory {
                        let dst = key(ins.op0_register());
                        if matches!(ins.memory_segment(), IcedReg::FS | IcedReg::GS)
                            && matches!(ins.memory_displacement64(), 0x28 | 0x30)
                        {
                            canary_regs.insert(dst, X86CanaryState::CanaryVal);
                        } else if ins.is_ip_rel_memory_operand() {
                            canary_regs.insert(dst, X86CanaryState::RipLoad);
                        } else if ins.memory_index() == IcedReg::None
                            && ins.memory_displacement64() == 0
                            && canary_regs.get(&key(ins.memory_base()))
                                == Some(&X86CanaryState::RipLoad)
                        {
                            canary_regs.insert(dst, X86CanaryState::CanaryVal);
                        } else {
                            canary_regs.remove(&dst);
                        }
                    } else if ins.op0_kind() == OpKind::Memory
                        && ins.op1_kind() == OpKind::Register
                        && canary_regs.get(&key(ins.op1_register()))
                            == Some(&X86CanaryState::CanaryVal)
                    {
                        if let Some(off) = info.x86_canonical_off(
                            ins.memory_base(),
                            ins.memory_displacement64() as i64,
                        ) {
                            info.boundary_slots.insert(off);
                        }
                        canary_regs.remove(&key(ins.op1_register()));
                    } else if ins.op0_kind() == OpKind::Register {
                        canary_regs.remove(&key(ins.op0_register()));
                    }
                }
                IcedMnemonic::Xor
                    if ins.op_count() == 2
                        && ins.op0_kind() == OpKind::Register
                        && ins.op1_kind() == OpKind::Register =>
                {
                    let dst = key(ins.op0_register());
                    if canary_regs.get(&dst) == Some(&X86CanaryState::RipLoad)
                        && matches!(ins.op1_register(), IcedReg::RSP | IcedReg::RBP)
                    {
                        canary_regs.insert(dst, X86CanaryState::CanaryVal);
                    } else {
                        canary_regs.remove(&dst);
                    }
                }
                _ => {}
            }
        }
    }

    info
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArmCanaryState {
    Base,
    GuardAddr,
    CanaryVal,
}

fn analyze_frame_arm64(func: &Function, cfg: &BasicCfg, guard_chain: &[usize]) -> FrameInfo {
    let mut info = FrameInfo::default();
    let mut candidate_blocks: Vec<usize> = guard_chain
        .iter()
        .copied()
        .filter(|&b| !cfg.early_ret[b])
        .collect();
    if candidate_blocks.is_empty() {
        candidate_blocks.push(cfg.entry);
    }

    let decoder = ArmDecoder::default();

    for &b_idx in &candidate_blocks {
        let blk = &func.blocks[b_idx];
        let mut sp_state = ValMap::default();
        let mut min_sp_delta: i32 = 0;
        let mut fp_entry_rel: Option<i32> = None;
        let mut saved_entry_rels: Vec<i32> = Vec::new();
        let mut frame_started = false;
        let mut canary_regs: HashMap<u16, ArmCanaryState> = HashMap::new();

        for insn in &blk.insns {
            if !insn.is_valid() || insn.len < 4 {
                continue;
            }
            let raw = insn.raw();
            let word = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let rd = (word & 0x1F) as u16;
            let rn = ((word >> 5) & 0x1F) as u16;

            let is_ls_word = (word & 0x0A00_0000) == 0x0800_0000;
            let is_wb_word = (word & 0x3B20_0400) == 0x3800_0400
                || (word & 0x3A80_0000) == 0x2880_0000
                || (word & 0xBE80_0000) == 0x0C80_0000
                || (word & 0xFF20_0400) == 0xD920_0400;

            if is_ls_word && is_wb_word && rn == 31 {
                let mut reader = U8Reader::new(raw);
                if let Ok(dec) = decoder.decode(&mut reader) {
                    let prev_delta = sp_state.rsp_delta;
                    let is_preindex_sp_store = arm64_is_any_store(&dec)
                        && dec.operands.iter().any(|op| {
                            matches!(op, ArmOperand::RegPreIndex(31, delta, true) if *delta < 0)
                        });
                    let tmp_frame = FrameInfo {
                        arm64_fp_rel_sp: fp_entry_rel,
                        ..FrameInfo::default()
                    };
                    arm64_update_sp_delta(word, Some(&dec), &tmp_frame, &mut sp_state);
                    if let (Some(prev), Some(next)) = (prev_delta, sp_state.rsp_delta)
                        && next < prev
                    {
                        if next < min_sp_delta {
                            min_sp_delta = next;
                        }
                        if is_preindex_sp_store {
                            saved_entry_rels.push(next);
                        }
                        frame_started = true;
                    }
                } else {
                    sp_state.rsp_delta = None;
                }
                for r in 0..31u16 {
                    if insn.gpr_writes & (1u32 << r) != 0 {
                        canary_regs.remove(&r);
                    }
                }
                continue;
            }

            if !is_ls_word && arm64_writes_sp(word, None) {
                let prev_delta = sp_state.rsp_delta;
                let tmp_frame = FrameInfo {
                    arm64_fp_rel_sp: fp_entry_rel,
                    ..FrameInfo::default()
                };
                arm64_update_sp_delta(word, None, &tmp_frame, &mut sp_state);
                if let (Some(prev), Some(next)) = (prev_delta, sp_state.rsp_delta)
                    && next < prev
                {
                    if next < min_sp_delta {
                        min_sp_delta = next;
                    }
                    frame_started = true;
                }
                continue;
            }

            if frame_started
                && ((word & 0xFFC0_03E0) == 0xA900_03E0 || (word & 0xFFC0_03E0) == 0x6D00_03E0)
            {
                let imm7 = (((word >> 15) & 0x7F) as i32) << 25 >> 25;
                let off = imm7 * 8;
                let rt1 = word & 0x1F;
                let rt2 = (word >> 10) & 0x1F;
                let is_callee_save = if (word & 0xFFC0_03E0) == 0xA900_03E0 {
                    (19..=30).contains(&rt1) || (19..=30).contains(&rt2)
                } else {
                    (8..=15).contains(&rt1) || (8..=15).contains(&rt2)
                };
                if off > 0
                    && is_callee_save
                    && let Some(sp_d) = sp_state.rsp_delta
                    && let Some(entry_rel) = sp_d.checked_add(off)
                {
                    saved_entry_rels.push(entry_rel);
                }
                continue;
            }
            if (word & 0xFF80_03FF) == 0x9100_03FD {
                let sh = (word >> 22) & 1;
                let imm = (((word >> 10) & 0xFFF) << (12 * sh)) as i32;
                if let Some(sp_d) = sp_state.rsp_delta
                    && let Some(entry_rel) = sp_d.checked_add(imm)
                {
                    fp_entry_rel = Some(entry_rel);
                    if imm > 0 {
                        saved_entry_rels.push(entry_rel);
                    }
                }
                continue;
            }

            if (word & 0x9F00_0000) == 0x9000_0000 && rd < 31 {
                canary_regs.insert(rd, ArmCanaryState::Base);
                continue;
            }
            if (word & 0xFFFF_FFE0) == 0xD53B_D040 && rd < 31 {
                canary_regs.insert(rd, ArmCanaryState::GuardAddr);
                continue;
            }
            if (word & 0xFF00_0000) == 0x5800_0000 && rd < 31 {
                canary_regs.insert(rd, ArmCanaryState::GuardAddr);
                continue;
            }
            if (word & 0xFF80_0000) == 0x9100_0000 && rd < 31 && rn < 31 {
                if canary_regs.get(&rn) == Some(&ArmCanaryState::Base) {
                    canary_regs.insert(rd, ArmCanaryState::GuardAddr);
                } else {
                    canary_regs.remove(&rd);
                }
                continue;
            }
            if (word & 0xFFC0_0000) == 0xF940_0000 && rd < 31 && rn < 31 {
                match canary_regs.get(&rn).copied() {
                    Some(ArmCanaryState::Base) => {
                        canary_regs.insert(rd, ArmCanaryState::GuardAddr);
                    }
                    Some(ArmCanaryState::GuardAddr) => {
                        canary_regs.insert(rd, ArmCanaryState::CanaryVal);
                    }
                    _ => {
                        canary_regs.remove(&rd);
                    }
                }
                continue;
            }
            if (word & 0xFF20_0000) == 0xCA00_0000 && rd < 31 {
                let rm = ((word >> 16) & 0x1F) as u16;
                if canary_regs.get(&rn) == Some(&ArmCanaryState::CanaryVal)
                    || canary_regs.get(&rm) == Some(&ArmCanaryState::CanaryVal)
                {
                    canary_regs.insert(rd, ArmCanaryState::CanaryVal);
                } else {
                    canary_regs.remove(&rd);
                }
                continue;
            }
            if frame_started && canary_regs.get(&rd) == Some(&ArmCanaryState::CanaryVal) {
                let mut reader = U8Reader::new(raw);
                if let Ok(dec) = decoder.decode(&mut reader)
                    && matches!(dec.opcode, ArmOpcode::STR | ArmOpcode::STUR)
                    && let Some(ArmOperand::RegPreIndex(base, off, false)) =
                        dec.operands.get(1).copied()
                {
                    let entry_rel = if base == 31 {
                        sp_state.rsp_delta.and_then(|sp_d| sp_d.checked_add(off))
                    } else if base == 29 {
                        fp_entry_rel.and_then(|fp| fp.checked_add(off))
                    } else {
                        None
                    };
                    if let Some(rel) = entry_rel {
                        saved_entry_rels.push(rel);
                    }
                    continue;
                }
            }
            for r in 0..31u16 {
                if insn.gpr_writes & (1u32 << r) != 0 {
                    canary_regs.remove(&r);
                }
            }
        }

        if min_sp_delta < 0
            && let Some(alloc_i32) = min_sp_delta.checked_neg()
        {
            let alloc = alloc_i32 as u32;
            info.frame_bytes = alloc;
            info.entry_sp_canon = alloc_i32;
            info.arm64_fp_rel_sp = fp_entry_rel.and_then(|r| alloc_i32.checked_add(r));
            info.local_top = alloc_i32;
            info.boundary_slots.insert(alloc_i32);
            for rel in saved_entry_rels {
                if let Some(off) = alloc_i32.checked_add(rel)
                    && off > 0
                    && off <= alloc_i32
                {
                    info.boundary_slots.insert(off);
                }
            }
            break;
        }
    }

    for blk in &func.blocks {
        for insn in &blk.insns {
            if !insn.is_valid() || insn.len < 4 {
                continue;
            }
            let raw = insn.raw();
            let word = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            if (word & 0xFFE0_03FF) == 0xCB20_03FF {
                info.has_dynamic_alloca = true;
            }
        }
    }

    info
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ValState {
    Arg {
        arg: u8,
        ext: ValExt,
    },
    LeqArg {
        arg: u8,
        mask: Option<u64>,
        ext: ValExt,
    },
    StackPtr {
        base: i32,
        off: i32,
    },
    StackPtrUnknown(Option<i32>),
    Const(u64),
}

const MAX_SPILL_SLOTS: usize = 8;
const MAX_PUSH_DEPTH: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpillPtr {
    Exact { base: i32, off: i32 },
    Unknown(Option<i32>),
}

impl SpillPtr {
    fn from_val_state(v: ValState) -> Option<Self> {
        match v {
            ValState::StackPtr { base, off } => Some(Self::Exact { base, off }),
            ValState::StackPtrUnknown(b) => Some(Self::Unknown(b)),
            _ => None,
        }
    }

    fn to_val_state(self) -> ValState {
        match self {
            Self::Exact { base, off } => ValState::StackPtr { base, off },
            Self::Unknown(b) => ValState::StackPtrUnknown(b),
        }
    }

    fn base(self) -> Option<i32> {
        match self {
            Self::Exact { base, .. } => Some(base),
            Self::Unknown(b) => b,
        }
    }

    fn widen_unknown(self) -> Self {
        Self::Unknown(self.base())
    }

    fn meet(self, other: Self) -> Self {
        if self == other {
            return self;
        }
        let b = match (self.base(), other.base()) {
            (Some(a), Some(b)) if a == b => Some(a),
            _ => None,
        };
        Self::Unknown(b)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ValMap {
    regs: [Option<ValState>; 32],
    rsp_delta: Option<i32>,
    spills: [(i32, SpillPtr); MAX_SPILL_SLOTS],
    spill_len: u8,
    spill_overflow: bool,
    push_stack: [Option<SpillPtr>; MAX_PUSH_DEPTH],
    push_len: u8,
    push_tainted: bool,
}

impl Default for ValMap {
    fn default() -> Self {
        Self {
            regs: [None; 32],
            rsp_delta: Some(0),
            spills: [(0, SpillPtr::Unknown(None)); MAX_SPILL_SLOTS],
            spill_len: 0,
            spill_overflow: false,
            push_stack: [None; MAX_PUSH_DEPTH],
            push_len: 0,
            push_tainted: false,
        }
    }
}

impl ValMap {
    #[inline]
    fn get(&self, r: &u16) -> Option<&ValState> {
        let idx = usize::from(*r);
        if idx < 31 {
            self.regs[idx].as_ref()
        } else {
            None
        }
    }

    #[inline]
    fn insert(&mut self, r: u16, v: ValState) {
        let idx = usize::from(r);
        if idx < 31 {
            self.regs[idx] = Some(v);
        }
    }

    #[inline]
    fn remove(&mut self, r: &u16) {
        let idx = usize::from(*r);
        if idx < 31 {
            self.regs[idx] = None;
        }
    }

    #[inline]
    fn retain(&mut self, mut pred: impl FnMut(&u16, &mut ValState) -> bool) {
        for (i, slot) in self.regs.iter_mut().take(31).enumerate() {
            if let Some(v) = slot.as_mut() {
                let r = i as u16;
                if !pred(&r, v) {
                    *slot = None;
                }
            }
        }
    }

    #[inline]
    fn is_stack_ptr(&self, r: u16) -> bool {
        matches!(
            self.get(&r),
            Some(ValState::StackPtr { .. } | ValState::StackPtrUnknown(_))
        )
    }

    #[inline]
    fn stack_ptr_mask(&self) -> u32 {
        let mut mask = 0u32;
        for (i, slot) in self.regs.iter().take(31).enumerate() {
            if matches!(
                slot,
                Some(ValState::StackPtr { .. } | ValState::StackPtrUnknown(_))
            ) {
                mask |= 1u32 << i;
            }
        }
        mask
    }

    #[inline]
    fn has_spills(&self) -> bool {
        self.spill_len > 0 || self.spill_overflow
    }

    fn set_spill_overflow(&mut self) {
        self.spill_overflow = true;
        self.spill_len = 0;
        self.spills = [(0, SpillPtr::Unknown(None)); MAX_SPILL_SLOTS];
    }

    fn record_spill(&mut self, slot_off: i32, ptr: SpillPtr) -> bool {
        if self.spill_overflow {
            return false;
        }
        let st_end = slot_off.saturating_add(8);
        let len = usize::from(self.spill_len);
        let mut new_len = 0usize;
        let mut updated = false;
        for i in 0..len {
            let (s_off, s_ptr) = self.spills[i];
            if s_off == slot_off {
                self.spills[new_len] = (slot_off, ptr);
                new_len += 1;
                updated = true;
            } else {
                let s_end = s_off.saturating_add(8);
                if !(slot_off < s_end && st_end > s_off) {
                    self.spills[new_len] = (s_off, s_ptr);
                    new_len += 1;
                }
            }
        }
        for slot in &mut self.spills[new_len..MAX_SPILL_SLOTS] {
            *slot = (0, SpillPtr::Unknown(None));
        }
        self.spill_len = new_len as u8;
        if updated {
            return true;
        }
        if new_len >= MAX_SPILL_SLOTS {
            self.set_spill_overflow();
            return false;
        }
        let pos = self.spills[..new_len].partition_point(|&(o, _)| o < slot_off);
        for i in (pos..new_len).rev() {
            self.spills[i + 1] = self.spills[i];
        }
        self.spills[pos] = (slot_off, ptr);
        self.spill_len = (new_len + 1) as u8;
        true
    }

    fn invalidate_spill_range(&mut self, st_off: i32, width: u32) {
        if self.spill_len == 0 || width == 0 {
            return;
        }
        let st_end = st_off.saturating_add(width as i32);
        let len = usize::from(self.spill_len);
        let mut new_len = 0usize;
        for i in 0..len {
            let (s_off, s_ptr) = self.spills[i];
            let s_end = s_off.saturating_add(8);
            if st_off <= s_off && st_end >= s_end {
                continue;
            } else if st_off < s_end && st_end > s_off {
                self.spills[new_len] = (s_off, s_ptr.widen_unknown());
                new_len += 1;
            } else {
                self.spills[new_len] = (s_off, s_ptr);
                new_len += 1;
            }
        }
        for slot in &mut self.spills[new_len..MAX_SPILL_SLOTS] {
            *slot = (0, SpillPtr::Unknown(None));
        }
        self.spill_len = new_len as u8;
    }

    fn lookup_spill(&self, ld_off: i32, width: u32) -> Option<ValState> {
        if self.spill_len == 0 && !self.spill_overflow {
            return None;
        }
        let ld_end = ld_off.saturating_add(width as i32);
        for &(s_off, ptr) in &self.spills[..usize::from(self.spill_len)] {
            if s_off == ld_off && width == 8 {
                return Some(ptr.to_val_state());
            }
            let s_end = s_off.saturating_add(8);
            if ld_off < s_end && ld_end > s_off {
                return Some(ValState::StackPtrUnknown(ptr.base()));
            }
        }
        if self.spill_overflow && width >= 8 {
            return Some(ValState::StackPtrUnknown(None));
        }
        None
    }

    #[inline]
    fn has_pushed_stack_ptr(&self) -> bool {
        self.push_tainted || self.push_len > 0
    }

    fn find_spill_in_copy_range(
        &self,
        src_val: Option<ValState>,
        copy_len: SinkLen,
    ) -> Option<ValState> {
        if !self.has_spills() && !self.has_pushed_stack_ptr() {
            return None;
        }
        if matches!(copy_len, SinkLen::Const(0)) {
            return None;
        }
        match src_val {
            Some(ValState::StackPtr { off: src_off, .. }) => {
                if self.spill_overflow || self.has_pushed_stack_ptr() {
                    return Some(ValState::StackPtrUnknown(None));
                }
                let src_start = i64::from(src_off);
                let src_end = match copy_len {
                    SinkLen::Const(n) => {
                        Some(src_start.saturating_add(i64::try_from(n).unwrap_or(i64::MAX)))
                    }
                    _ => None,
                };
                for &(s_off, ptr) in &self.spills[..usize::from(self.spill_len)] {
                    let s_start = i64::from(s_off);
                    let s_end = s_start.saturating_add(8);
                    let overlaps = match src_end {
                        Some(end) => src_start < s_end && end > s_start,
                        None => src_start < s_end,
                    };
                    if overlaps {
                        return Some(ptr.to_val_state());
                    }
                }
                None
            }
            Some(ValState::StackPtrUnknown(b)) => Some(ValState::StackPtrUnknown(b)),
            _ => None,
        }
    }

    fn set_push_tainted(&mut self) {
        self.push_tainted = true;
        self.push_len = 0;
        self.push_stack = [None; MAX_PUSH_DEPTH];
    }

    fn push_ptr(&mut self, ptr: Option<SpillPtr>) {
        if self.push_tainted {
            return;
        }
        if ptr.is_none() && self.push_len == 0 {
            return;
        }
        let len = usize::from(self.push_len);
        if len < MAX_PUSH_DEPTH {
            self.push_stack[len] = ptr;
            self.push_len += 1;
        } else {
            self.set_push_tainted();
        }
    }

    fn pop_ptr(&mut self) -> Option<SpillPtr> {
        if self.push_tainted {
            return Some(SpillPtr::Unknown(None));
        }
        if self.push_len == 0 {
            return None;
        }
        self.push_len -= 1;
        let idx = usize::from(self.push_len);
        let top = self.push_stack[idx];
        self.push_stack[idx] = None;
        top
    }

    fn lookup_push_rsp_disp(&self, disp: i64) -> Option<ValState> {
        if self.push_tainted {
            return Some(ValState::StackPtrUnknown(None));
        }
        if self.push_len == 0 || disp < 0 {
            return None;
        }
        if disp % 8 == 0 {
            let depth = (disp / 8) as usize;
            let len = usize::from(self.push_len);
            if depth < len {
                return self.push_stack[len - 1 - depth].map(SpillPtr::to_val_state);
            }
        }
        None
    }

    fn adjust_rsp_add(&mut self, imm: u64) {
        if self.push_tainted || self.push_len == 0 {
            return;
        }
        if imm.is_multiple_of(8) {
            let count = (imm / 8) as usize;
            for _ in 0..count.min(usize::from(self.push_len)) {
                let _ = self.pop_ptr();
            }
        } else {
            self.set_push_tainted();
        }
    }

    fn adjust_rsp_sub(&mut self, imm: u64) {
        if self.push_tainted || self.push_len == 0 {
            return;
        }
        if imm.is_multiple_of(8) {
            let count = (imm / 8) as usize;
            if usize::from(self.push_len).saturating_add(count) > MAX_PUSH_DEPTH {
                self.set_push_tainted();
            } else {
                for _ in 0..count {
                    self.push_ptr(None);
                }
            }
        } else {
            self.set_push_tainted();
        }
    }
}

fn meet_ext(a: ValExt, b: ValExt) -> Option<ValExt> {
    if a == b {
        return Some(a);
    }
    match (a, b) {
        (ValExt::ZeroExt(w1), ValExt::ZeroExt(w2)) => Some(ValExt::ZeroExt(w1.max(w2))),
        (ValExt::Full64, ValExt::ZeroExt(_)) | (ValExt::ZeroExt(_), ValExt::Full64) => {
            Some(ValExt::Full64)
        }
        _ => None,
    }
}

fn meet_val_maps(a: &ValMap, b: &ValMap) -> ValMap {
    let mut out = ValMap::default();
    for i in 0..31 {
        out.regs[i] = match (a.regs[i], b.regs[i]) {
            (None, None) => None,
            (Some(ValState::StackPtr { base, .. }), None)
            | (None, Some(ValState::StackPtr { base, .. })) => {
                Some(ValState::StackPtrUnknown(Some(base)))
            }
            (Some(ValState::StackPtrUnknown(base)), None)
            | (None, Some(ValState::StackPtrUnknown(base))) => {
                Some(ValState::StackPtrUnknown(base))
            }
            (Some(_), None) | (None, Some(_)) => None,
            (Some(va), Some(vb)) => meet_val_state(va, vb),
        };
    }

    if a.spill_overflow || b.spill_overflow {
        out.set_spill_overflow();
    } else if a.spill_len > 0 || b.spill_len > 0 {
        let alen = usize::from(a.spill_len);
        let blen = usize::from(b.spill_len);
        let mut ia = 0usize;
        let mut ib = 0usize;
        while ia < alen || ib < blen {
            let entry = if ia < alen && (ib >= blen || a.spills[ia].0 < b.spills[ib].0) {
                let (off, ptr) = a.spills[ia];
                ia += 1;
                (off, ptr.widen_unknown())
            } else if ib < blen && (ia >= alen || b.spills[ib].0 < a.spills[ia].0) {
                let (off, ptr) = b.spills[ib];
                ib += 1;
                (off, ptr.widen_unknown())
            } else {
                let (off, pa) = a.spills[ia];
                let (_, pb) = b.spills[ib];
                ia += 1;
                ib += 1;
                (off, pa.meet(pb))
            };
            let olen = usize::from(out.spill_len);
            if olen < MAX_SPILL_SLOTS {
                out.spills[olen] = entry;
                out.spill_len += 1;
            } else {
                out.set_spill_overflow();
                break;
            }
        }
    }

    if a.push_tainted || b.push_tainted || a.push_len != b.push_len {
        out.set_push_tainted();
    } else if a.push_len > 0 {
        out.push_len = a.push_len;
        for k in 0..usize::from(a.push_len) {
            out.push_stack[k] = match (a.push_stack[k], b.push_stack[k]) {
                (None, None) => None,
                (Some(x), None) | (None, Some(x)) => Some(x.widen_unknown()),
                (Some(x), Some(y)) => Some(x.meet(y)),
            };
        }
    }

    out.rsp_delta = if a.rsp_delta == b.rsp_delta {
        a.rsp_delta
    } else {
        None
    };

    out
}

fn meet_val_state(va: ValState, vb: ValState) -> Option<ValState> {
    if va == vb {
        return Some(va);
    }
    match (va, vb) {
        (ValState::StackPtr { base: b1, .. }, ValState::StackPtr { base: b2, .. }) => {
            Some(ValState::StackPtrUnknown((b1 == b2).then_some(b1)))
        }
        (ValState::StackPtrUnknown(b1), ValState::StackPtrUnknown(b2)) => {
            Some(ValState::StackPtrUnknown(if b1 == b2 { b1 } else { None }))
        }
        (ValState::StackPtr { base, .. }, ValState::StackPtrUnknown(ob))
        | (ValState::StackPtrUnknown(ob), ValState::StackPtr { base, .. }) => {
            Some(ValState::StackPtrUnknown(if ob == Some(base) {
                Some(base)
            } else {
                None
            }))
        }
        (ValState::StackPtr { base, .. }, _) | (_, ValState::StackPtr { base, .. }) => {
            Some(ValState::StackPtrUnknown(Some(base)))
        }
        (ValState::StackPtrUnknown(b), _) | (_, ValState::StackPtrUnknown(b)) => {
            Some(ValState::StackPtrUnknown(b))
        }
        (ValState::Const(0), ValState::LeqArg { arg, mask, ext })
        | (ValState::LeqArg { arg, mask, ext }, ValState::Const(0)) => {
            Some(ValState::LeqArg { arg, mask, ext })
        }
        (ValState::Const(0), ValState::Arg { arg, ext })
        | (ValState::Arg { arg, ext }, ValState::Const(0)) => Some(ValState::LeqArg {
            arg,
            mask: None,
            ext,
        }),
        (
            ValState::Arg { arg: a1, ext: e1 },
            ValState::LeqArg {
                arg: a2,
                mask: _,
                ext: e2,
            },
        )
        | (
            ValState::LeqArg {
                arg: a1,
                mask: _,
                ext: e1,
            },
            ValState::Arg { arg: a2, ext: e2 },
        ) if a1 == a2 => meet_ext(e1, e2).map(|ext| ValState::LeqArg {
            arg: a1,
            mask: None,
            ext,
        }),
        (
            ValState::LeqArg {
                arg: a1,
                mask: m1,
                ext: e1,
            },
            ValState::LeqArg {
                arg: a2,
                mask: m2,
                ext: e2,
            },
        ) if a1 == a2 => {
            let mask = match (m1, m2) {
                (Some(x), Some(y)) => Some(x | y),
                _ => None,
            };
            meet_ext(e1, e2).map(|ext| ValState::LeqArg { arg: a1, mask, ext })
        }
        (ValState::Arg { arg: a1, ext: e1 }, ValState::Arg { arg: a2, ext: e2 }) if a1 == a2 => {
            meet_ext(e1, e2).map(|ext| ValState::Arg { arg: a1, ext })
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Debug)]
enum SinkDst {
    Stack { base_slot: i32, off: i32 },
    StackUnknown(Option<i32>),
    NonStack,
}

#[derive(Clone, Copy, Debug)]
enum SinkLen {
    Unbounded,
    Arg {
        arg: u8,
        scale: u64,
        extra_bytes: u64,
        min_bytes: u64,
        val_width: u8,
        val_ext: ValExt,
    },
    LeqArg {
        arg: u8,
        scale: u64,
        extra_bytes: u64,
        min_bytes: u64,
        val_width: u8,
        val_ext: ValExt,
    },
    Const(u64),
    Unknown,
}

#[derive(Clone, Copy, Debug)]
struct SinkSite {
    dst: SinkDst,
    sink_kind: BoundsSinkKind,
    len: SinkLen,
    unsigned_len: bool,
    dominated_by_guards: bool,
}

#[derive(Default)]
struct SinkDiscovery {
    sites: Vec<SinkSite>,
    addr_taken_slots: BTreeSet<i32>,
    static_stores: Vec<(i32, u32)>,
    direct_stack_loads: BTreeSet<i32>,
    dataflow_incomplete: bool,
}

const DATAFLOW_VISITS_PER_BLOCK: usize = 32;

struct DecodedX86Fn {
    blocks: Vec<Vec<Option<IcedInsn>>>,
}

impl DecodedX86Fn {
    fn decode(func: &Function) -> Self {
        let blocks = func
            .blocks
            .iter()
            .map(|blk| {
                blk.insns
                    .iter()
                    .map(|insn| {
                        if !insn.is_valid() {
                            return None;
                        }
                        let mut dec =
                            IcedDecoder::with_ip(64, insn.raw(), insn.va, DecoderOptions::NONE);
                        let ins = dec.decode();
                        (!ins.is_invalid()).then_some(ins)
                    })
                    .collect()
            })
            .collect();
        Self { blocks }
    }
}

#[allow(clippy::too_many_arguments)]
fn find_write_sinks(
    func: &Function,
    cc: CallConv,
    cfg: &CfgInfo,
    frame: &FrameInfo,
    sym_by_va: &HashMap<u64, RedactedSymMeta>,
    guard_dom_block: Option<usize>,
    arg_guards: &ArgGuards,
    ctx: &mut BoundsCtx<'_>,
) -> SinkDiscovery {
    let n = func.blocks.len();
    let decoded_x86 = (func.isa == Isa::X86_64).then(|| DecodedX86Fn::decode(func));
    let mut entry_states: Vec<Option<ValMap>> = vec![None; n];
    let mut exit_states: Vec<Option<ValMap>> = vec![None; n];

    let mut init_map = ValMap::default();
    for (r, arg) in cc.initial_args() {
        init_map.insert(
            r,
            ValState::Arg {
                arg,
                ext: ValExt::Full64,
            },
        );
    }
    entry_states[cfg.entry] = Some(init_map);

    let mut in_work = vec![false; n];
    in_work[cfg.entry] = true;
    let budget = n.saturating_mul(DATAFLOW_VISITS_PER_BLOCK);
    let mut visits = 0usize;
    let mut dataflow_incomplete = false;
    let mut x86_info = InstructionInfoFactory::new();
    let empty_covered: HashSet<u64> = HashSet::new();

    loop {
        let mut any = false;
        for &b in &cfg.rpo {
            if !in_work[b] {
                continue;
            }
            in_work[b] = false;
            if visits >= budget {
                dataflow_incomplete = true;
                break;
            }
            visits += 1;
            any = true;

            let Some(mut state) = entry_states[b] else {
                continue;
            };
            run_val_block(
                func.isa,
                cc,
                &func.blocks[b],
                decoded_x86.as_ref().map(|d| d.blocks[b].as_slice()),
                cfg,
                frame,
                sym_by_va,
                &mut state,
                None,
                &empty_covered,
                false,
                &mut x86_info,
                ctx,
            );
            exit_states[b] = Some(state);

            for &succ_va in &func.blocks[b].succs {
                let Some(&j) = cfg.index.get(&succ_va) else {
                    continue;
                };
                let merged = match &entry_states[j] {
                    None => state,
                    Some(cur) => meet_val_maps(cur, &state),
                };
                if entry_states[j].as_ref() != Some(&merged) {
                    entry_states[j] = Some(merged);
                    in_work[j] = true;
                }
            }
        }
        if !any || dataflow_incomplete {
            break;
        }
    }

    let mut out = SinkDiscovery {
        dataflow_incomplete,
        ..SinkDiscovery::default()
    };

    let mut loop_covered_store_vas: HashSet<u64> = HashSet::new();
    for lp in &cfg.loops {
        let header_state = entry_states[lp.header].unwrap_or_default();
        let pre_header_state = compute_loop_entry_state(lp, cfg, &exit_states);
        let dom_by_guards = guard_dom_block.is_some_and(|g| cfg.dominates(g, lp.header));
        let loop_has_skip = loop_has_skip_branch(lp, cfg, guard_dom_block);
        match func.isa {
            Isa::X86_64 => analyze_loop_x86(
                func,
                decoded_x86.as_ref(),
                lp,
                cfg,
                frame,
                &header_state,
                &pre_header_state,
                dom_by_guards,
                loop_has_skip,
                arg_guards,
                &mut out,
                &mut loop_covered_store_vas,
                &mut x86_info,
            ),
            Isa::Aarch64 => analyze_loop_arm64(
                func,
                lp,
                cfg,
                frame,
                &header_state,
                &pre_header_state,
                dom_by_guards,
                loop_has_skip,
                arg_guards,
                &mut out,
                &mut loop_covered_store_vas,
            ),
            _ => {}
        }
    }

    for (i, blk) in func.blocks.iter().enumerate() {
        let mut state = entry_states[i].unwrap_or_default();
        let dom_by_guards = guard_dom_block.is_some_and(|g| cfg.dominates(g, i));
        run_val_block(
            func.isa,
            cc,
            blk,
            decoded_x86.as_ref().map(|d| d.blocks[i].as_slice()),
            cfg,
            frame,
            sym_by_va,
            &mut state,
            Some(&mut out),
            &loop_covered_store_vas,
            dom_by_guards,
            &mut x86_info,
            ctx,
        );
    }

    out
}

fn compute_loop_entry_state(
    lp: &NaturalLoop,
    cfg: &CfgInfo,
    exit_states: &[Option<ValMap>],
) -> ValMap {
    let mut acc: Option<ValMap> = None;
    for &b in &lp.body {
        for &p in &cfg.preds[b] {
            if lp.body.contains(&p) {
                continue;
            }
            let Some(st) = exit_states[p].as_ref() else {
                continue;
            };
            acc = Some(match acc {
                None => *st,
                Some(cur) => meet_val_maps(&cur, st),
            });
        }
    }
    acc.unwrap_or_default()
}

fn loop_has_skip_branch(lp: &NaturalLoop, cfg: &CfgInfo, guard_dom_block: Option<usize>) -> bool {
    let start = guard_dom_block.unwrap_or(cfg.entry);
    for &b in &lp.body {
        for &p in &cfg.preds[b] {
            if lp.body.contains(&p) {
                continue;
            }
            if p == start {
                continue;
            }
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn run_val_block(
    isa: Isa,
    cc: CallConv,
    blk: &BasicBlock,
    predecoded_x86: Option<&[Option<IcedInsn>]>,
    cfg: &CfgInfo,
    frame: &FrameInfo,
    sym_by_va: &HashMap<u64, RedactedSymMeta>,
    state: &mut ValMap,
    mut sink_out: Option<&mut SinkDiscovery>,
    loop_covered_store_vas: &HashSet<u64>,
    dom_by_guards: bool,
    x86_info: &mut InstructionInfoFactory,
    ctx: &mut BoundsCtx<'_>,
) {
    let is_indirect_tail_blk = blk.succs.is_empty();
    match isa {
        Isa::X86_64 => {
            for (idx, insn) in blk.insns.iter().enumerate() {
                let pre = predecoded_x86.and_then(|s| s.get(idx)).copied().flatten();
                step_val_x86(
                    cc,
                    insn,
                    pre,
                    cfg,
                    frame,
                    sym_by_va,
                    state,
                    sink_out.as_deref_mut(),
                    loop_covered_store_vas,
                    dom_by_guards,
                    is_indirect_tail_blk,
                    x86_info,
                    ctx,
                );
            }
        }
        Isa::Aarch64 => {
            for insn in &blk.insns {
                step_val_arm64(
                    cc,
                    insn,
                    cfg,
                    frame,
                    sym_by_va,
                    state,
                    sink_out.as_deref_mut(),
                    loop_covered_store_vas,
                    dom_by_guards,
                    is_indirect_tail_blk,
                    ctx,
                );
            }
        }
        _ => {}
    }
}

fn normalized_import_name(
    target: u64,
    sym_by_va: &HashMap<u64, RedactedSymMeta>,
) -> Option<&'static str> {
    let meta = sym_by_va.get(&target)?;
    let tok = meta.safe_token?;
    let raw = safe_token_name(tok)?;
    let mut name = raw.trim_start_matches('_');
    if let Some(rest) = name.strip_prefix("isoc99_") {
        name = rest;
    }
    if let Some(rest) = name.strip_suffix("_chk") {
        name = rest;
    }
    Some(name)
}

fn classify_call_sink(
    target: u64,
    sym_by_va: &HashMap<u64, RedactedSymMeta>,
) -> Option<(BoundsSinkKind, u8, Option<u8>)> {
    let name = normalized_import_name(target, sym_by_va)?;
    match name {
        "memcpy" | "memmove" | "strncpy" => Some((BoundsSinkKind::Memcpy, 1, Some(3))),
        "read" | "recv" => Some((BoundsSinkKind::Memcpy, 2, Some(3))),
        "snprintf" => Some((BoundsSinkKind::Memcpy, 1, Some(2))),
        "strcpy" | "strcat" => Some((BoundsSinkKind::Strcpy, 1, None)),
        "sprintf" | "vsprintf" => Some((BoundsSinkKind::Sprintf, 1, None)),
        _ => None,
    }
}

fn call_sink_src_arg(target: u64, sym_by_va: &HashMap<u64, RedactedSymMeta>) -> Option<u8> {
    let name = normalized_import_name(target, sym_by_va)?;
    match name {
        "memcpy" | "memmove" | "strncpy" | "strcpy" | "strcat" => Some(2),
        _ => None,
    }
}

fn is_readonly_import(target: u64, sym_by_va: &HashMap<u64, RedactedSymMeta>) -> bool {
    let Some(name) = normalized_import_name(target, sym_by_va) else {
        return false;
    };
    matches!(
        name,
        "strlen"
            | "strnlen"
            | "puts"
            | "fputs"
            | "printf"
            | "fprintf"
            | "strcmp"
            | "strncmp"
            | "memcmp"
            | "memchr"
            | "bcmp"
            | "write"
            | "send"
            | "sendto"
    )
}

fn val_to_sink_len(v: Option<ValState>, scale: u64, extra_bytes: u64, min_bytes: u64) -> SinkLen {
    match v {
        Some(ValState::Arg { arg, ext }) => SinkLen::Arg {
            arg,
            scale,
            extra_bytes,
            min_bytes,
            val_width: 64,
            val_ext: ext,
        },
        Some(ValState::LeqArg { arg, ext, .. }) => SinkLen::LeqArg {
            arg,
            scale,
            extra_bytes,
            min_bytes,
            val_width: 64,
            val_ext: ext,
        },
        Some(ValState::Const(c)) => SinkLen::Const(
            c.saturating_mul(scale)
                .saturating_add(extra_bytes)
                .max(min_bytes),
        ),
        _ => SinkLen::Unknown,
    }
}

fn val_to_sink_dst(v: Option<ValState>) -> SinkDst {
    match v {
        Some(ValState::StackPtr { base, off }) => SinkDst::Stack {
            base_slot: base,
            off,
        },
        Some(ValState::StackPtrUnknown(base)) => SinkDst::StackUnknown(base),
        _ => SinkDst::NonStack,
    }
}

#[allow(clippy::too_many_arguments)]
fn record_call_sink(
    cc: CallConv,
    target: u64,
    sym_by_va: &HashMap<u64, RedactedSymMeta>,
    state: &ValMap,
    dom_by_guards: bool,
    out: &mut SinkDiscovery,
    ctx: &mut BoundsCtx<'_>,
) {
    if let Some((sink_kind, dst_arg, len_arg)) = classify_call_sink(target, sym_by_va) {
        let dst_val = cc
            .reg_id_for_arg(dst_arg)
            .and_then(|r| state.get(&r).copied());
        let dst = val_to_sink_dst(dst_val);
        let len = match len_arg {
            None => SinkLen::Unbounded,
            Some(la) => {
                let lv = cc.reg_id_for_arg(la).and_then(|r| state.get(&r).copied());
                val_to_sink_len(lv, 1, 0, 0)
            }
        };
        out.sites.push(SinkSite {
            dst,
            sink_kind,
            len,
            unsigned_len: true,
            dominated_by_guards: dom_by_guards,
        });
        return;
    }

    let ro_import = is_readonly_import(target, sym_by_va);
    let mut ro_mask_cache: Option<u8> = None;

    for arg in 1..=cc.max_reg_args() {
        let Some(reg) = cc.reg_id_for_arg(arg) else {
            continue;
        };
        let Some(val) = state.get(&reg).copied() else {
            continue;
        };
        let dst = match val {
            ValState::StackPtr { base, off } => SinkDst::Stack {
                base_slot: base,
                off,
            },
            ValState::StackPtrUnknown(base) => SinkDst::StackUnknown(base),
            _ => continue,
        };
        if ro_import {
            continue;
        }
        let mask = *ro_mask_cache.get_or_insert_with(|| ctx.callee_ro_mask(target));
        if (mask & (1u8 << (arg - 1))) != 0 {
            continue;
        }
        out.sites.push(SinkSite {
            dst,
            sink_kind: BoundsSinkKind::None,
            len: SinkLen::Unknown,
            unsigned_len: true,
            dominated_by_guards: false,
        });
    }
}

fn call_stack_ptr_return_taint(cc: CallConv, state: &ValMap) -> Option<ValState> {
    let mut found = false;
    let mut common_base: Option<i32> = None;
    for arg in 1..=cc.max_reg_args() {
        let Some(reg) = cc.reg_id_for_arg(arg) else {
            continue;
        };
        let base = match state.get(&reg).copied() {
            Some(ValState::StackPtr { base, .. }) => Some(base),
            Some(ValState::StackPtrUnknown(b)) => b,
            _ => continue,
        };
        if !found {
            found = true;
            common_base = base;
        } else if common_base != base {
            common_base = None;
        }
    }
    found.then_some(ValState::StackPtrUnknown(common_base))
}

fn record_stack_ptr_escape(val: ValState, out: &mut SinkDiscovery) {
    out.sites.push(SinkSite {
        dst: val_to_sink_dst(Some(val)),
        sink_kind: BoundsSinkKind::None,
        len: SinkLen::Unknown,
        unsigned_len: true,
        dominated_by_guards: false,
    });
}

fn handle_mem_copy_spill(
    dst_val: Option<ValState>,
    src_val: Option<ValState>,
    copy_len: SinkLen,
    state: &mut ValMap,
    sink_out: Option<&mut SinkDiscovery>,
) {
    let Some(escaped) = state.find_spill_in_copy_range(src_val, copy_len) else {
        return;
    };
    match dst_val {
        Some(ValState::StackPtr { .. }) => {
            state.set_spill_overflow();
        }
        Some(ValState::StackPtrUnknown(_)) => {
            state.set_spill_overflow();
            if let Some(out) = sink_out {
                record_stack_ptr_escape(escaped, out);
            }
        }
        _ => {
            if let Some(out) = sink_out {
                record_stack_ptr_escape(escaped, out);
            }
        }
    }
}

fn propagate_call_copy_spills(
    cc: CallConv,
    target: u64,
    sym_by_va: &HashMap<u64, RedactedSymMeta>,
    state: &mut ValMap,
    sink_out: Option<&mut SinkDiscovery>,
) {
    if !state.has_spills() && !state.has_pushed_stack_ptr() {
        return;
    }
    let Some(src_arg) = call_sink_src_arg(target, sym_by_va) else {
        return;
    };
    let Some((_, dst_arg, len_arg)) = classify_call_sink(target, sym_by_va) else {
        return;
    };
    let dst_val = cc
        .reg_id_for_arg(dst_arg)
        .and_then(|r| state.get(&r).copied());
    let src_val = cc
        .reg_id_for_arg(src_arg)
        .and_then(|r| state.get(&r).copied());
    let copy_len = match len_arg {
        None => SinkLen::Unbounded,
        Some(la) => {
            let lv = cc.reg_id_for_arg(la).and_then(|r| state.get(&r).copied());
            val_to_sink_len(lv, 1, 0, 0)
        }
    };
    handle_mem_copy_spill(dst_val, src_val, copy_len, state, sink_out);
}

fn record_unknown_rsp_access(out: &mut SinkDiscovery, sink_kind: BoundsSinkKind) {
    out.sites.push(SinkSite {
        dst: SinkDst::StackUnknown(None),
        sink_kind,
        len: SinkLen::Unknown,
        unsigned_len: true,
        dominated_by_guards: false,
    });
}

fn record_indirect_call_escapes(cc: CallConv, state: &ValMap, out: &mut SinkDiscovery) {
    for arg in 1..=cc.max_reg_args() {
        let Some(reg) = cc.reg_id_for_arg(arg) else {
            continue;
        };
        let Some(val) = state.get(&reg).copied() else {
            continue;
        };
        let dst = match val {
            ValState::StackPtr { base, off } => SinkDst::Stack {
                base_slot: base,
                off,
            },
            ValState::StackPtrUnknown(base) => SinkDst::StackUnknown(base),
            _ => continue,
        };
        out.sites.push(SinkSite {
            dst,
            sink_kind: BoundsSinkKind::None,
            len: SinkLen::Unknown,
            unsigned_len: true,
            dominated_by_guards: false,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn step_val_x86(
    cc: CallConv,
    insn: &DecodedInsn,
    predecoded: Option<IcedInsn>,
    cfg: &CfgInfo,
    frame: &FrameInfo,
    sym_by_va: &HashMap<u64, RedactedSymMeta>,
    state: &mut ValMap,
    mut sink_out: Option<&mut SinkDiscovery>,
    loop_covered_store_vas: &HashSet<u64>,
    dom_by_guards: bool,
    is_indirect_tail_blk: bool,
    x86_info: &mut InstructionInfoFactory,
    ctx: &mut BoundsCtx<'_>,
) {
    if !insn.is_valid() {
        return;
    }
    let ins = match predecoded {
        Some(i) => i,
        None => {
            let mut dec = IcedDecoder::with_ip(64, insn.raw(), insn.va, DecoderOptions::NONE);
            let i = dec.decode();
            if i.is_invalid() {
                return;
            }
            i
        }
    };
    let key = x86_reg_key;
    let m = ins.mnemonic();

    match insn.flow {
        FlowKind::Call(Some(target)) => {
            let ret_taint = call_stack_ptr_return_taint(cc, state);
            propagate_call_copy_spills(cc, target, sym_by_va, state, sink_out.as_deref_mut());
            if let Some(out) = sink_out {
                record_call_sink(cc, target, sym_by_va, state, dom_by_guards, out, ctx);
            }
            x86_clobber_call(cc, state);
            if let Some(t) = ret_taint {
                state.insert(x86_reg_key(IcedReg::RAX), t);
            }
            return;
        }
        FlowKind::UncondBranch(Some(target)) if !cfg.index.contains_key(&target) => {
            propagate_call_copy_spills(cc, target, sym_by_va, state, sink_out.as_deref_mut());
            if let Some(out) = sink_out {
                record_call_sink(cc, target, sym_by_va, state, dom_by_guards, out, ctx);
            }
            return;
        }
        FlowKind::IndirectCall | FlowKind::Call(None) => {
            let ret_taint = call_stack_ptr_return_taint(cc, state);
            if let Some(out) = sink_out {
                record_indirect_call_escapes(cc, state, out);
            }
            x86_clobber_call(cc, state);
            if let Some(t) = ret_taint {
                state.insert(x86_reg_key(IcedReg::RAX), t);
            }
            return;
        }
        FlowKind::IndirectBranch if is_indirect_tail_blk => {
            if let Some(out) = sink_out {
                record_indirect_call_escapes(cc, state, out);
            }
            return;
        }
        _ => {}
    }

    if let Some((elem, is_copy)) = match m {
        IcedMnemonic::Movsb => Some((1u64, true)),
        IcedMnemonic::Movsw => Some((2, true)),
        IcedMnemonic::Movsd if ins.op0_kind() == OpKind::MemoryESRDI => Some((4, true)),
        IcedMnemonic::Movsq => Some((8, true)),
        IcedMnemonic::Stosb => Some((1, false)),
        IcedMnemonic::Stosw => Some((2, false)),
        IcedMnemonic::Stosd => Some((4, false)),
        IcedMnemonic::Stosq => Some((8, false)),
        _ => None,
    } {
        let rdi_k = x86_reg_key(IcedReg::RDI);
        let rsi_k = x86_reg_key(IcedReg::RSI);
        let rcx_k = x86_reg_key(IcedReg::RCX);
        let copy_len = if ins.has_rep_prefix() {
            val_to_sink_len(state.get(&rcx_k).copied(), elem, 0, 0)
        } else {
            SinkLen::Const(elem)
        };
        if is_copy {
            handle_mem_copy_spill(
                state.get(&rdi_k).copied(),
                state.get(&rsi_k).copied(),
                copy_len,
                state,
                sink_out.as_deref_mut(),
            );
        }
        if let Some(out) = sink_out {
            let dst = val_to_sink_dst(state.get(&rdi_k).copied());
            let sink_kind = if is_copy {
                BoundsSinkKind::InlineCopyLoop
            } else {
                BoundsSinkKind::StackIndexedWrite
            };
            out.sites.push(SinkSite {
                dst,
                sink_kind,
                len: copy_len,
                unsigned_len: true,
                dominated_by_guards: dom_by_guards,
            });
            if m == IcedMnemonic::Stosq
                && let Some(v) = state.get(&x86_reg_key(IcedReg::RAX)).copied()
                && matches!(v, ValState::StackPtr { .. } | ValState::StackPtrUnknown(_))
            {
                record_stack_ptr_escape(v, out);
            }
        }
        if ins.has_rep_prefix() {
            state.remove(&rdi_k);
            state.remove(&rsi_k);
            state.remove(&rcx_k);
        } else {
            if let Some(ValState::StackPtr { base, off }) = state.get(&rdi_k).copied() {
                if let Some(next_off) = off.checked_add(elem as i32) {
                    state.insert(
                        rdi_k,
                        ValState::StackPtr {
                            base,
                            off: next_off,
                        },
                    );
                } else {
                    state.insert(rdi_k, ValState::StackPtrUnknown(Some(base)));
                }
            }
            if is_copy && let Some(ValState::StackPtr { base, off }) = state.get(&rsi_k).copied() {
                if let Some(next_off) = off.checked_add(elem as i32) {
                    state.insert(
                        rsi_k,
                        ValState::StackPtr {
                            base,
                            off: next_off,
                        },
                    );
                } else {
                    state.insert(rsi_k, ValState::StackPtrUnknown(Some(base)));
                }
            }
        }
        return;
    }

    if m == IcedMnemonic::Push && ins.op_count() == 1 {
        let pushed = match ins.op0_kind() {
            OpKind::Register => {
                if x86_reg_bits(ins.op0_register()) == Some(64) {
                    state
                        .get(&key(ins.op0_register()))
                        .copied()
                        .and_then(SpillPtr::from_val_state)
                } else {
                    None
                }
            }
            OpKind::Memory => {
                if !ins.is_ip_rel_memory_operand()
                    && ins.memory_index() == IcedReg::None
                    && matches!(
                        frame.x86_canonical_off_state(
                            ins.memory_base(),
                            ins.memory_displacement64() as i64,
                            state,
                        ),
                        X86StackOff::UnknownRsp
                    )
                    && let Some(out) = sink_out.as_deref_mut()
                {
                    record_unknown_rsp_access(out, BoundsSinkKind::None);
                }
                x86_lookup_mem_spill(&ins, frame, state).and_then(SpillPtr::from_val_state)
            }
            _ => None,
        };
        let sp_inc = ins.stack_pointer_increment();
        let push_bytes = if sp_inc < 0 { -sp_inc } else { 8 };
        state.rsp_delta = state.rsp_delta.and_then(|d| d.checked_sub(push_bytes));
        if push_bytes == 8 {
            state.push_ptr(pushed);
        } else if pushed.is_some() || state.push_len > 0 {
            state.set_push_tainted();
        }
        return;
    }
    if m == IcedMnemonic::Pop && ins.op_count() == 1 {
        let sp_inc = ins.stack_pointer_increment();
        let pop_bytes = if sp_inc > 0 { sp_inc } else { 8 };
        let popped = if pop_bytes == 8 {
            let p = state.pop_ptr();
            if p.is_none() && state.rsp_delta.is_none() && state.has_spills() {
                Some(SpillPtr::Unknown(None))
            } else {
                p
            }
        } else {
            if state.push_len > 0 {
                state.set_push_tainted();
            }
            None
        };
        state.rsp_delta = state.rsp_delta.and_then(|d| d.checked_add(pop_bytes));
        match ins.op0_kind() {
            OpKind::Register => {
                let dst_reg = ins.op0_register();
                let dst = key(dst_reg);
                state.remove(&dst);
                if dst_reg.full_register() == IcedReg::RSP {
                    state.rsp_delta = None;
                    if state.push_len > 0 {
                        state.set_push_tainted();
                    }
                } else if let Some(sp) = popped
                    && x86_reg_bits(dst_reg) == Some(64)
                    && dst_reg.full_register() != IcedReg::RBP
                {
                    state.insert(dst, sp.to_val_state());
                }
            }
            OpKind::Memory => {
                let off_res =
                    if !ins.is_ip_rel_memory_operand() && ins.memory_index() == IcedReg::None {
                        frame.x86_canonical_off_state(
                            ins.memory_base(),
                            ins.memory_displacement64() as i64,
                            state,
                        )
                    } else {
                        X86StackOff::NotFrame
                    };
                if off_res == X86StackOff::UnknownRsp
                    && let Some(out) = sink_out.as_deref_mut()
                {
                    record_unknown_rsp_access(out, BoundsSinkKind::StackIndexedWrite);
                }
                if let Some(sp) = popped {
                    if let X86StackOff::Known(off) = off_res
                        && off < frame.local_top
                        && off >= frame.rsp_rel_origin
                        && !frame.boundary_slots.contains(&off)
                    {
                        if !state.record_spill(off, sp)
                            && let Some(out) = sink_out
                        {
                            record_stack_ptr_escape(sp.to_val_state(), out);
                        }
                    } else if let Some(out) = sink_out {
                        record_stack_ptr_escape(sp.to_val_state(), out);
                    }
                } else if let X86StackOff::Known(off) = off_res {
                    state.invalidate_spill_range(off, pop_bytes as u32);
                } else if off_res == X86StackOff::UnknownRsp && state.has_spills() {
                    state.set_spill_overflow();
                }
            }
            _ => {}
        }
        return;
    }

    if let Some(out) = sink_out.as_deref_mut() {
        let is_loop_covered = loop_covered_store_vas.contains(&insn.va);

        if m == IcedMnemonic::Lea
            && ins.op_count() == 2
            && ins.op0_kind() == OpKind::Register
            && ins.op0_register().full_register() != IcedReg::RSP
            && ins.op1_kind() == OpKind::Memory
            && !ins.is_ip_rel_memory_operand()
        {
            match frame.x86_canonical_off_state(
                ins.memory_base(),
                ins.memory_displacement64() as i64,
                state,
            ) {
                X86StackOff::Known(off) if off < frame.local_top && off >= frame.rsp_rel_origin => {
                    out.addr_taken_slots.insert(off);
                }
                X86StackOff::UnknownRsp => {
                    record_unknown_rsp_access(out, BoundsSinkKind::None);
                }
                _ => {}
            }
        }

        if !matches!(m, IcedMnemonic::Lea | IcedMnemonic::Pop)
            && !ins.is_ip_rel_memory_operand()
            && ins.memory_index() == IcedReg::None
            && matches!(
                ins.memory_base().full_register(),
                IcedReg::RBP | IcedReg::RSP
            )
            && (0..ins.op_count()).any(|op| ins.op_kind(op) == OpKind::Memory)
        {
            let info = x86_info.info(&ins);
            let reads_mem = (0..ins.op_count()).any(|op| {
                ins.op_kind(op) == OpKind::Memory && x86_access_reads(info.op_access(op))
            });
            if reads_mem {
                match frame.x86_canonical_off_state(
                    ins.memory_base(),
                    ins.memory_displacement64() as i64,
                    state,
                ) {
                    X86StackOff::Known(off)
                        if off < frame.local_top
                            && off >= frame.rsp_rel_origin
                            && !frame.boundary_slots.contains(&off) =>
                    {
                        out.direct_stack_loads.insert(off);
                    }
                    X86StackOff::UnknownRsp => {
                        record_unknown_rsp_access(out, BoundsSinkKind::None);
                    }
                    _ => {}
                }
            }
        }

        if !is_loop_covered
            && !matches!(m, IcedMnemonic::Push | IcedMnemonic::Lea)
            && ins.op_count() >= 1
            && ins.op0_kind() == OpKind::Memory
            && !ins.is_ip_rel_memory_operand()
        {
            let info = x86_info.info(&ins);
            if x86_access_writes(info.op_access(0)) {
                let width = ins.memory_size().size() as u32;
                if width > 0 {
                    record_x86_mem_store(&ins, width, frame, state, dom_by_guards, out);
                }
            }
        }
    }

    let has_mem_op = (0..ins.op_count()).any(|op| ins.op_kind(op) == OpKind::Memory);
    if has_mem_op && m != IcedMnemonic::Lea {
        let info = x86_info.info(&ins);
        let writes_mem = (0..ins.op_count())
            .any(|op| ins.op_kind(op) == OpKind::Memory && x86_access_writes(info.op_access(op)));
        if writes_mem {
            let mut stored_sp: Option<ValState> = None;
            for op in 0..ins.op_count() {
                if ins.op_kind(op) == OpKind::Register
                    && x86_access_reads(info.op_access(op))
                    && x86_reg_bits(ins.op_register(op)) == Some(64)
                    && let Some(v) = state.get(&key(ins.op_register(op))).copied()
                    && matches!(v, ValState::StackPtr { .. } | ValState::StackPtrUnknown(_))
                {
                    stored_sp = Some(match stored_sp {
                        None => v,
                        Some(prev) => {
                            meet_val_state(prev, v).unwrap_or(ValState::StackPtrUnknown(None))
                        }
                    });
                }
            }
            let width = ins.memory_size().size() as u32;
            let stack_off_res =
                if !ins.is_ip_rel_memory_operand() && ins.memory_index() == IcedReg::None {
                    frame.x86_canonical_off_state(
                        ins.memory_base(),
                        ins.memory_displacement64() as i64,
                        state,
                    )
                } else {
                    X86StackOff::NotFrame
                };
            let const_stack_off = match stack_off_res {
                X86StackOff::Known(off)
                    if off < frame.local_top
                        && off >= frame.rsp_rel_origin
                        && !frame.boundary_slots.contains(&off) =>
                {
                    Some(off)
                }
                _ => None,
            };
            if let Some(sp_val) = stored_sp {
                if m == IcedMnemonic::Mov
                    && width == 8
                    && let Some(off) = const_stack_off
                    && let Some(sp) = SpillPtr::from_val_state(sp_val)
                {
                    if !state.record_spill(off, sp)
                        && let Some(out) = sink_out.as_deref_mut()
                    {
                        record_stack_ptr_escape(sp_val, out);
                    }
                } else {
                    if width == 8
                        && let Some(off) = const_stack_off
                        && let Some(sp) = SpillPtr::from_val_state(sp_val)
                    {
                        let _ = state.record_spill(off, sp.widen_unknown());
                    }
                    if let Some(out) = sink_out.as_deref_mut() {
                        record_stack_ptr_escape(sp_val, out);
                    }
                }
            } else if let Some(off) = const_stack_off {
                state.invalidate_spill_range(off, width);
            } else if stack_off_res == X86StackOff::UnknownRsp && state.has_spills() {
                state.set_spill_overflow();
            }
        }
    }

    let mut modeled = true;
    let new_val: Option<(u16, ValState)> = match m {
        IcedMnemonic::Lea
            if ins.op_count() == 2
                && ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Memory
                && !ins.is_ip_rel_memory_operand() =>
        {
            let dst_reg = ins.op0_register();
            let dst = key(dst_reg);
            let base = ins.memory_base();
            let idx = ins.memory_index();
            let scale = ins.memory_index_scale();
            let disp = ins.memory_displacement64() as i64;

            if dst_reg.full_register() == IcedReg::RSP {
                None
            } else if idx == IcedReg::None {
                match frame.x86_canonical_off_state(base, disp, state) {
                    X86StackOff::Known(off)
                        if off < frame.local_top && off >= frame.rsp_rel_origin =>
                    {
                        Some((dst, ValState::StackPtr { base: off, off }))
                    }
                    X86StackOff::UnknownRsp => Some((dst, ValState::StackPtrUnknown(None))),
                    _ => {
                        if let Some(&ValState::StackPtr {
                            base: slot_base,
                            off: ptr_off,
                        }) = state.get(&key(base))
                        {
                            if let Ok(d) = i32::try_from(disp)
                                && let Some(off) = ptr_off.checked_add(d)
                            {
                                Some((
                                    dst,
                                    ValState::StackPtr {
                                        base: slot_base,
                                        off,
                                    },
                                ))
                            } else {
                                Some((dst, ValState::StackPtrUnknown(Some(slot_base))))
                            }
                        } else if let Some(&ValState::StackPtrUnknown(slot_base)) =
                            state.get(&key(base))
                        {
                            Some((dst, ValState::StackPtrUnknown(slot_base)))
                        } else {
                            None
                        }
                    }
                }
            } else {
                match frame.x86_canonical_off_state(base, disp, state) {
                    X86StackOff::Known(off) => {
                        let b_opt =
                            (off < frame.local_top && off >= frame.rsp_rel_origin).then_some(off);
                        Some((dst, ValState::StackPtrUnknown(b_opt)))
                    }
                    X86StackOff::UnknownRsp => Some((dst, ValState::StackPtrUnknown(None))),
                    X86StackOff::NotFrame => {
                        if let Some(
                            ValState::StackPtr { base: b, .. } | ValState::StackPtrUnknown(Some(b)),
                        ) = state.get(&key(base)).copied()
                        {
                            Some((dst, ValState::StackPtrUnknown(Some(b))))
                        } else if matches!(
                            state.get(&key(base)),
                            Some(ValState::StackPtrUnknown(None))
                        ) {
                            Some((dst, ValState::StackPtrUnknown(None)))
                        } else if scale == 1 {
                            match frame.x86_canonical_off_state(idx, disp, state) {
                                X86StackOff::Known(off) => {
                                    let b_opt = (off < frame.local_top
                                        && off >= frame.rsp_rel_origin)
                                        .then_some(off);
                                    Some((dst, ValState::StackPtrUnknown(b_opt)))
                                }
                                X86StackOff::UnknownRsp => {
                                    Some((dst, ValState::StackPtrUnknown(None)))
                                }
                                X86StackOff::NotFrame => {
                                    if let Some(
                                        ValState::StackPtr { base: b, .. }
                                        | ValState::StackPtrUnknown(Some(b)),
                                    ) = state.get(&key(idx)).copied()
                                    {
                                        Some((dst, ValState::StackPtrUnknown(Some(b))))
                                    } else if matches!(
                                        state.get(&key(idx)),
                                        Some(ValState::StackPtrUnknown(None))
                                    ) {
                                        Some((dst, ValState::StackPtrUnknown(None)))
                                    } else {
                                        None
                                    }
                                }
                            }
                        } else {
                            None
                        }
                    }
                }
            }
        }
        IcedMnemonic::Add | IcedMnemonic::Sub
            if ins.op_count() == 2 && ins.op0_kind() == OpKind::Register =>
        {
            let dst = key(ins.op0_register());
            match state.get(&dst).copied() {
                Some(ValState::StackPtr { base, off }) => {
                    if let Some(imm) = x86_op_imm_u64(&ins, 1) {
                        let delta = if m == IcedMnemonic::Sub {
                            (imm as i64).wrapping_neg()
                        } else {
                            imm as i64
                        };
                        if let Ok(d) = i32::try_from(delta)
                            && let Some(new_off) = off.checked_add(d)
                        {
                            Some((dst, ValState::StackPtr { base, off: new_off }))
                        } else {
                            Some((dst, ValState::StackPtrUnknown(Some(base))))
                        }
                    } else {
                        Some((dst, ValState::StackPtrUnknown(Some(base))))
                    }
                }
                Some(ValState::StackPtrUnknown(base)) => {
                    Some((dst, ValState::StackPtrUnknown(base)))
                }
                _ => {
                    if m == IcedMnemonic::Add && ins.op1_kind() == OpKind::Register {
                        match state.get(&key(ins.op1_register())).copied() {
                            Some(ValState::StackPtr { base, .. }) => {
                                Some((dst, ValState::StackPtrUnknown(Some(base))))
                            }
                            Some(ValState::StackPtrUnknown(base)) => {
                                Some((dst, ValState::StackPtrUnknown(base)))
                            }
                            _ => None,
                        }
                    } else {
                        None
                    }
                }
            }
        }
        IcedMnemonic::Mov if ins.op_count() == 2 && ins.op0_kind() == OpKind::Register => {
            let dst_reg = ins.op0_register();
            let dst = key(dst_reg);
            let dst_bits = x86_reg_bits(dst_reg);
            if ins.op1_kind() == OpKind::Register {
                let src = ins.op1_register();
                if matches!(src.full_register(), IcedReg::RSP)
                    && dst_reg.full_register() != IcedReg::RBP
                    && dst_bits == Some(64)
                {
                    match frame.x86_canonical_off_state(src, 0, state) {
                        X86StackOff::Known(off)
                            if off < frame.local_top && off >= frame.rsp_rel_origin =>
                        {
                            Some((dst, ValState::StackPtr { base: off, off }))
                        }
                        X86StackOff::UnknownRsp => Some((dst, ValState::StackPtrUnknown(None))),
                        _ => None,
                    }
                } else {
                    match (dst_bits, state.get(&key(src)).copied()) {
                        (Some(64), Some(v)) => Some((dst, v)),
                        (Some(32), Some(ValState::Arg { arg, ext })) => {
                            let new_ext = match ext {
                                ValExt::Full64 => ValExt::ZeroExt(32),
                                ValExt::ZeroExt(w) => ValExt::ZeroExt(w.min(32)),
                                ValExt::SignExt(w) if w >= 32 => ValExt::ZeroExt(32),
                                ValExt::SignExt(_) => {
                                    clobber_written_x86(&ins, state, x86_info);
                                    x86_update_rsp_delta(&ins, frame, state, x86_info);
                                    return;
                                }
                            };
                            Some((dst, ValState::Arg { arg, ext: new_ext }))
                        }
                        (Some(32), Some(ValState::LeqArg { arg, mask, ext })) => {
                            let new_ext = match ext {
                                ValExt::Full64 => ValExt::ZeroExt(32),
                                ValExt::ZeroExt(w) => ValExt::ZeroExt(w.min(32)),
                                ValExt::SignExt(_) => ValExt::ZeroExt(32),
                            };
                            Some((
                                dst,
                                ValState::LeqArg {
                                    arg,
                                    mask: mask.map(|m| m & 0xFFFF_FFFF),
                                    ext: new_ext,
                                },
                            ))
                        }
                        (Some(32), Some(ValState::Const(c))) => {
                            Some((dst, ValState::Const(c & 0xFFFF_FFFF)))
                        }
                        (Some(8 | 16), _) => match state.get(&dst).copied() {
                            Some(ValState::StackPtr { base, .. }) => {
                                Some((dst, ValState::StackPtrUnknown(Some(base))))
                            }
                            Some(ValState::StackPtrUnknown(b)) => {
                                Some((dst, ValState::StackPtrUnknown(b)))
                            }
                            _ => None,
                        },
                        _ => None,
                    }
                }
            } else if ins.op1_kind() == OpKind::Memory {
                if dst_bits == Some(64) {
                    x86_lookup_mem_spill(&ins, frame, state).map(|v| (dst, v))
                } else if matches!(dst_bits, Some(8 | 16)) {
                    match state.get(&dst).copied() {
                        Some(ValState::StackPtr { base, .. }) => {
                            Some((dst, ValState::StackPtrUnknown(Some(base))))
                        }
                        Some(ValState::StackPtrUnknown(b)) => {
                            Some((dst, ValState::StackPtrUnknown(b)))
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            } else {
                x86_op_imm_u64(&ins, 1)
                    .and_then(|c| match dst_bits {
                        Some(64) => Some((dst, ValState::Const(c))),
                        Some(32) => Some((dst, ValState::Const(c & 0xFFFF_FFFF))),
                        _ => None,
                    })
                    .or_else(|| {
                        if matches!(dst_bits, Some(8 | 16)) {
                            match state.get(&dst).copied() {
                                Some(ValState::StackPtr { base, .. }) => {
                                    Some((dst, ValState::StackPtrUnknown(Some(base))))
                                }
                                Some(ValState::StackPtrUnknown(b)) => {
                                    Some((dst, ValState::StackPtrUnknown(b)))
                                }
                                _ => None,
                            }
                        } else {
                            None
                        }
                    })
            }
        }
        IcedMnemonic::Movzx
            if ins.op_count() == 2
                && ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Register =>
        {
            let dst_reg = ins.op0_register();
            let src_reg = ins.op1_register();
            let dst = key(dst_reg);
            let src = key(src_reg);
            if let (Some(db), Some(sb)) = (x86_reg_bits(dst_reg), x86_reg_bits(src_reg))
                && db >= 32
            {
                let smask = width_mask(sb);
                match state.get(&src).copied() {
                    Some(ValState::Arg { arg, ext }) => {
                        let ew = match ext {
                            ValExt::ZeroExt(w) => w.min(sb),
                            _ => sb,
                        };
                        Some((
                            dst,
                            ValState::Arg {
                                arg,
                                ext: ValExt::ZeroExt(ew),
                            },
                        ))
                    }
                    Some(ValState::LeqArg { arg, mask, ext }) => {
                        let ew = match ext {
                            ValExt::ZeroExt(w) => w.min(sb),
                            _ => sb,
                        };
                        Some((
                            dst,
                            ValState::LeqArg {
                                arg,
                                mask: mask.map(|m| m & smask).or(Some(smask)),
                                ext: ValExt::ZeroExt(ew),
                            },
                        ))
                    }
                    Some(ValState::Const(c)) => Some((dst, ValState::Const(c & smask))),
                    _ => None,
                }
            } else {
                None
            }
        }
        IcedMnemonic::Movsxd | IcedMnemonic::Movsx
            if ins.op_count() == 2
                && ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Register =>
        {
            let dst_reg = ins.op0_register();
            let src_reg = ins.op1_register();
            let dst = key(dst_reg);
            let src = key(src_reg);
            if x86_reg_bits(dst_reg) == Some(64)
                && let Some(sb) = x86_reg_bits(src_reg)
            {
                match state.get(&src).copied() {
                    Some(ValState::Arg { arg, .. }) => Some((
                        dst,
                        ValState::Arg {
                            arg,
                            ext: ValExt::SignExt(sb),
                        },
                    )),
                    _ => None,
                }
            } else {
                None
            }
        }
        IcedMnemonic::And
            if ins.op_count() == 2
                && ins.op0_kind() == OpKind::Register
                && x86_op_imm_u64(&ins, 1).is_some() =>
        {
            let dst_reg = ins.op0_register();
            let dst = key(dst_reg);
            let mask_imm = x86_op_imm_u64(&ins, 1).unwrap_or(u64::MAX);
            match x86_reg_bits(dst_reg) {
                Some(64) => match state.get(&dst).copied() {
                    Some(ValState::Arg { arg, ext }) => Some((
                        dst,
                        ValState::LeqArg {
                            arg,
                            mask: Some(mask_imm),
                            ext,
                        },
                    )),
                    Some(ValState::LeqArg { arg, mask, ext }) => Some((
                        dst,
                        ValState::LeqArg {
                            arg,
                            mask: Some(mask.unwrap_or(u64::MAX) & mask_imm),
                            ext,
                        },
                    )),
                    Some(ValState::StackPtr { base, .. }) => {
                        Some((dst, ValState::StackPtrUnknown(Some(base))))
                    }
                    Some(ValState::StackPtrUnknown(b)) => Some((dst, ValState::StackPtrUnknown(b))),
                    Some(ValState::Const(c)) => Some((dst, ValState::Const(c & mask_imm))),
                    _ => None,
                },
                Some(32) => {
                    let m32 = mask_imm & 0xFFFF_FFFF;
                    match state.get(&dst).copied() {
                        Some(ValState::Arg { arg, ext }) => {
                            let new_ext = match ext {
                                ValExt::ZeroExt(w) => ValExt::ZeroExt(w.min(32)),
                                _ => ValExt::ZeroExt(32),
                            };
                            Some((
                                dst,
                                ValState::LeqArg {
                                    arg,
                                    mask: Some(m32),
                                    ext: new_ext,
                                },
                            ))
                        }
                        Some(ValState::LeqArg { arg, mask, ext }) => {
                            let new_ext = match ext {
                                ValExt::ZeroExt(w) => ValExt::ZeroExt(w.min(32)),
                                _ => ValExt::ZeroExt(32),
                            };
                            Some((
                                dst,
                                ValState::LeqArg {
                                    arg,
                                    mask: Some(mask.unwrap_or(0xFFFF_FFFF) & m32),
                                    ext: new_ext,
                                },
                            ))
                        }
                        Some(ValState::Const(c)) => {
                            Some((dst, ValState::Const((c & m32) & 0xFFFF_FFFF)))
                        }
                        _ => None,
                    }
                }
                _ => None,
            }
        }
        IcedMnemonic::Xor
            if ins.op_count() == 2
                && ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Register
                && ins.op0_register() == ins.op1_register()
                && matches!(x86_reg_bits(ins.op0_register()), Some(32 | 64)) =>
        {
            Some((key(ins.op0_register()), ValState::Const(0)))
        }
        _ => {
            modeled = false;
            None
        }
    };

    if !modeled {
        let mut taint_val: Option<ValState> = None;
        let info = x86_info.info(&ins);
        for op in 0..ins.op_count() {
            if ins.op_kind(op) == OpKind::Register
                && x86_access_reads(info.op_access(op))
                && let Some(v) = state.get(&key(ins.op_register(op))).copied()
                && matches!(v, ValState::StackPtr { .. } | ValState::StackPtrUnknown(_))
            {
                let base = match v {
                    ValState::StackPtr { base, .. } => Some(base),
                    ValState::StackPtrUnknown(b) => b,
                    _ => None,
                };
                taint_val = Some(match taint_val {
                    None => ValState::StackPtrUnknown(base),
                    Some(prev) => meet_val_state(prev, ValState::StackPtrUnknown(base))
                        .unwrap_or(ValState::StackPtrUnknown(None)),
                });
            } else if ins.op_kind(op) == OpKind::Memory
                && x86_access_reads(info.op_access(op))
                && let Some(v) = x86_lookup_mem_spill(&ins, frame, state)
            {
                let base = match v {
                    ValState::StackPtr { base, .. } => Some(base),
                    ValState::StackPtrUnknown(b) => b,
                    _ => None,
                };
                taint_val = Some(match taint_val {
                    None => ValState::StackPtrUnknown(base),
                    Some(prev) => meet_val_state(prev, ValState::StackPtrUnknown(base))
                        .unwrap_or(ValState::StackPtrUnknown(None)),
                });
            }
        }
        let mem_base = ins.memory_base().full_register();
        let mem_idx = ins.memory_index().full_register();
        for r in info.used_registers() {
            if !x86_access_reads(r.access()) {
                continue;
            }
            let full = r.register().full_register();
            if matches!(full, IcedReg::RSP | IcedReg::RBP)
                || (has_mem_op && (full == mem_base || full == mem_idx))
            {
                continue;
            }
            if let Some(v) = state.get(&key(full)).copied()
                && matches!(v, ValState::StackPtr { .. } | ValState::StackPtrUnknown(_))
            {
                let base = match v {
                    ValState::StackPtr { base, .. } => Some(base),
                    ValState::StackPtrUnknown(b) => b,
                    _ => None,
                };
                taint_val = Some(match taint_val {
                    None => ValState::StackPtrUnknown(base),
                    Some(prev) => meet_val_state(prev, ValState::StackPtrUnknown(base))
                        .unwrap_or(ValState::StackPtrUnknown(None)),
                });
            }
        }

        let mut writes: Vec<(u16, Option<ValState>)> = Vec::new();
        let mut writes_non_gpr = false;
        for r in info.used_registers() {
            if !x86_access_writes(r.access()) {
                continue;
            }
            let reg = r.register();
            let full = reg.full_register();
            if matches!(full, IcedReg::RSP | IcedReg::RBP) {
                continue;
            }
            let Some(k) = x86_reg_slot(full) else {
                if reg != IcedReg::None {
                    writes_non_gpr = true;
                }
                continue;
            };
            let sz = reg.size();
            let next = if sz == 8 {
                taint_val
            } else if sz > 0 && sz < 4 {
                match state.get(&k).copied() {
                    Some(ValState::StackPtr { base, .. }) => {
                        Some(ValState::StackPtrUnknown(Some(base)))
                    }
                    Some(ValState::StackPtrUnknown(b)) => Some(ValState::StackPtrUnknown(b)),
                    _ => None,
                }
            } else {
                None
            };
            writes.push((k, next));
        }
        if writes_non_gpr
            && let Some(tv) = taint_val
            && let Some(out) = sink_out
        {
            record_stack_ptr_escape(tv, out);
        }
        for (k, next) in writes {
            if let Some(v) = next {
                state.insert(k, v);
            } else {
                state.remove(&k);
            }
        }
        x86_update_rsp_delta(&ins, frame, state, x86_info);
        return;
    }

    clobber_written_x86(&ins, state, x86_info);
    if let Some((r, v)) = new_val {
        state.insert(r, v);
    }
    x86_update_rsp_delta(&ins, frame, state, x86_info);
}

fn x86_update_rsp_delta(
    ins: &IcedInsn,
    frame: &FrameInfo,
    state: &mut ValMap,
    x86_info: &mut InstructionInfoFactory,
) {
    match ins.mnemonic() {
        IcedMnemonic::Add
            if ins.op_count() == 2
                && ins.op0_kind() == OpKind::Register
                && ins.op0_register() == IcedReg::RSP =>
        {
            if let Some(imm) = x86_op_imm_u64(ins, 1)
                && let Ok(d) = i32::try_from(imm as i64)
            {
                state.rsp_delta = state.rsp_delta.and_then(|cur| cur.checked_add(d));
                if d >= 0 {
                    state.adjust_rsp_add(d as u64);
                } else {
                    state.adjust_rsp_sub(u64::from(d.unsigned_abs()));
                }
            } else {
                state.rsp_delta = None;
                if state.push_len > 0 {
                    state.set_push_tainted();
                }
            }
            return;
        }
        IcedMnemonic::Sub
            if ins.op_count() == 2
                && ins.op0_kind() == OpKind::Register
                && ins.op0_register() == IcedReg::RSP =>
        {
            if let Some(imm) = x86_op_imm_u64(ins, 1)
                && let Ok(d) = i32::try_from(imm as i64)
            {
                state.rsp_delta = state.rsp_delta.and_then(|cur| cur.checked_sub(d));
                if d >= 0 {
                    state.adjust_rsp_sub(d as u64);
                } else {
                    state.adjust_rsp_add(u64::from(d.unsigned_abs()));
                }
            } else {
                state.rsp_delta = None;
                if state.push_len > 0 {
                    state.set_push_tainted();
                }
            }
            return;
        }
        IcedMnemonic::Lea
            if ins.op_count() == 2
                && ins.op0_kind() == OpKind::Register
                && ins.op0_register() == IcedReg::RSP
                && ins.op1_kind() == OpKind::Memory
                && !ins.is_ip_rel_memory_operand()
                && ins.memory_index() == IcedReg::None =>
        {
            let disp = ins.memory_displacement64() as i64;
            match ins.memory_base().full_register() {
                IcedReg::RSP => {
                    if let Ok(d) = i32::try_from(disp) {
                        state.rsp_delta = state.rsp_delta.and_then(|cur| cur.checked_add(d));
                        if d >= 0 {
                            state.adjust_rsp_add(d as u64);
                        } else {
                            state.adjust_rsp_sub(u64::from(d.unsigned_abs()));
                        }
                    } else {
                        state.rsp_delta = None;
                        if state.push_len > 0 {
                            state.set_push_tainted();
                        }
                    }
                    return;
                }
                IcedReg::RBP if frame.uses_rbp => {
                    if let Ok(d) = i32::try_from(disp) {
                        state.rsp_delta = d.checked_sub(frame.entry_rsp_canon);
                    } else {
                        state.rsp_delta = None;
                    }
                    if state.push_len > 0 {
                        state.set_push_tainted();
                    }
                    return;
                }
                _ => {}
            }
        }
        IcedMnemonic::Mov
            if ins.op_count() == 2
                && ins.op0_kind() == OpKind::Register
                && ins.op0_register() == IcedReg::RSP
                && ins.op1_kind() == OpKind::Register
                && ins.op1_register() == IcedReg::RBP
                && frame.uses_rbp =>
        {
            state.rsp_delta = 0i32.checked_sub(frame.entry_rsp_canon);
            if state.push_len > 0 {
                state.set_push_tainted();
            }
            return;
        }
        IcedMnemonic::Leave if frame.uses_rbp => {
            state.rsp_delta = 8i32.checked_sub(frame.entry_rsp_canon);
            if state.push_len > 0 {
                state.set_push_tainted();
            }
            return;
        }
        _ => {}
    }

    let info = x86_info.info(ins);
    for r in info.used_registers() {
        if x86_access_writes(r.access()) && r.register().full_register() == IcedReg::RSP {
            state.rsp_delta = None;
            if state.push_len > 0 {
                state.set_push_tainted();
            }
            break;
        }
    }
}

fn x86_lookup_mem_spill(ins: &IcedInsn, frame: &FrameInfo, state: &ValMap) -> Option<ValState> {
    if ins.is_ip_rel_memory_operand() {
        return None;
    }
    let base = ins.memory_base();
    let idx = ins.memory_index();
    let disp = ins.memory_displacement64() as i64;
    let width = ins.memory_size().size() as u32;

    if idx == IcedReg::None {
        if base.full_register() == IcedReg::RSP
            && (state.push_len > 0 || state.push_tainted)
            && let Some(v) = state.lookup_push_rsp_disp(disp)
        {
            return Some(v);
        }
        if !state.has_spills() {
            return None;
        }
        match frame.x86_canonical_off_state(base, disp, state) {
            X86StackOff::Known(off) => return state.lookup_spill(off, width),
            X86StackOff::UnknownRsp => return Some(ValState::StackPtrUnknown(None)),
            X86StackOff::NotFrame => {}
        }
        match state.get(&x86_reg_key(base)).copied() {
            Some(ValState::StackPtr { off: ptr_off, .. }) => {
                if let Ok(d) = i32::try_from(disp)
                    && let Some(off) = ptr_off.checked_add(d)
                {
                    state.lookup_spill(off, width)
                } else {
                    Some(ValState::StackPtrUnknown(None))
                }
            }
            Some(ValState::StackPtrUnknown(_)) => Some(ValState::StackPtrUnknown(None)),
            _ => None,
        }
    } else if state.has_spills()
        && (matches!(base.full_register(), IcedReg::RBP | IcedReg::RSP)
            || state.is_stack_ptr(x86_reg_key(base)))
    {
        Some(ValState::StackPtrUnknown(None))
    } else {
        None
    }
}

fn clobber_written_x86(ins: &IcedInsn, state: &mut ValMap, x86_info: &mut InstructionInfoFactory) {
    let info = x86_info.info(ins);
    for r in info.used_registers() {
        if x86_access_writes(r.access()) {
            state.remove(&x86_reg_key(r.register()));
        }
    }
}

fn record_x86_mem_store(
    ins: &IcedInsn,
    width: u32,
    frame: &FrameInfo,
    state: &ValMap,
    dom_by_guards: bool,
    out: &mut SinkDiscovery,
) {
    let key = x86_reg_key;
    let base = ins.memory_base();
    let idx = ins.memory_index();
    let scale = u64::from(ins.memory_index_scale().max(1));
    let disp = ins.memory_displacement64() as i64;

    if idx == IcedReg::None {
        if matches!(base.full_register(), IcedReg::RBP | IcedReg::RSP) {
            match frame.x86_canonical_off_state(base, disp, state) {
                X86StackOff::Known(off)
                    if off < frame.local_top
                        && off >= frame.rsp_rel_origin
                        && !frame.boundary_slots.contains(&off) =>
                {
                    out.static_stores.push((off, width));
                }
                X86StackOff::UnknownRsp => {
                    record_unknown_rsp_access(out, BoundsSinkKind::StackIndexedWrite);
                }
                _ => {}
            }
            return;
        }
        match state.get(&key(base)).copied() {
            Some(ValState::StackPtr {
                base: slot_base,
                off: ptr_off,
            }) => {
                let dst = if let Ok(d) = i32::try_from(disp)
                    && let Some(target_off) = ptr_off.checked_add(d)
                {
                    SinkDst::Stack {
                        base_slot: slot_base,
                        off: target_off,
                    }
                } else {
                    SinkDst::StackUnknown(Some(slot_base))
                };
                out.sites.push(SinkSite {
                    dst,
                    sink_kind: BoundsSinkKind::StackIndexedWrite,
                    len: SinkLen::Const(u64::from(width)),
                    unsigned_len: true,
                    dominated_by_guards: true,
                });
            }
            Some(ValState::StackPtrUnknown(slot_base)) => {
                out.sites.push(SinkSite {
                    dst: SinkDst::StackUnknown(slot_base),
                    sink_kind: BoundsSinkKind::StackIndexedWrite,
                    len: SinkLen::Unknown,
                    unsigned_len: true,
                    dominated_by_guards: false,
                });
            }
            _ => {}
        }
        return;
    }

    let resolved: Option<(SinkDst, IcedReg, u64)> =
        if matches!(base.full_register(), IcedReg::RBP | IcedReg::RSP) {
            let dst = match frame.x86_canonical_off_state(base, disp, state) {
                X86StackOff::Known(off) if off < frame.local_top && off >= frame.rsp_rel_origin => {
                    SinkDst::Stack {
                        base_slot: off,
                        off,
                    }
                }
                _ => SinkDst::StackUnknown(None),
            };
            Some((dst, idx, scale))
        } else if let Some(ValState::StackPtr {
            base: slot_base,
            off: ptr_off,
        }) = state.get(&key(base)).copied()
        {
            let dst = if let Ok(d) = i32::try_from(disp)
                && let Some(target_off) = ptr_off.checked_add(d)
            {
                SinkDst::Stack {
                    base_slot: slot_base,
                    off: target_off,
                }
            } else {
                SinkDst::StackUnknown(Some(slot_base))
            };
            Some((dst, idx, scale))
        } else if let Some(ValState::StackPtrUnknown(slot_base)) = state.get(&key(base)).copied() {
            Some((SinkDst::StackUnknown(slot_base), idx, scale))
        } else if scale == 1 && matches!(idx.full_register(), IcedReg::RBP | IcedReg::RSP) {
            let dst = match frame.x86_canonical_off_state(idx, disp, state) {
                X86StackOff::Known(off) if off < frame.local_top && off >= frame.rsp_rel_origin => {
                    SinkDst::Stack {
                        base_slot: off,
                        off,
                    }
                }
                _ => SinkDst::StackUnknown(None),
            };
            Some((dst, base, 1))
        } else if scale == 1
            && let Some(ValState::StackPtr {
                base: slot_base,
                off: ptr_off,
            }) = state.get(&key(idx)).copied()
        {
            let dst = if let Ok(d) = i32::try_from(disp)
                && let Some(target_off) = ptr_off.checked_add(d)
            {
                SinkDst::Stack {
                    base_slot: slot_base,
                    off: target_off,
                }
            } else {
                SinkDst::StackUnknown(Some(slot_base))
            };
            Some((dst, base, 1))
        } else if scale == 1
            && let Some(ValState::StackPtrUnknown(slot_base)) = state.get(&key(idx)).copied()
        {
            Some((SinkDst::StackUnknown(slot_base), base, 1))
        } else {
            None
        };

    let Some((dst, index_reg, eff_scale)) = resolved else {
        return;
    };

    let len = if matches!(dst, SinkDst::StackUnknown(_)) {
        SinkLen::Unknown
    } else {
        val_to_sink_len(
            state.get(&key(index_reg)).copied(),
            eff_scale,
            u64::from(width),
            u64::from(width),
        )
    };
    out.sites.push(SinkSite {
        dst,
        sink_kind: BoundsSinkKind::StackIndexedWrite,
        len,
        unsigned_len: true,
        dominated_by_guards: dom_by_guards,
    });
}

fn x86_clobber_call(cc: CallConv, state: &mut ValMap) {
    let callee_saved: &[IcedReg] = match cc {
        CallConv::SysV64 => &[
            IcedReg::RBX,
            IcedReg::RBP,
            IcedReg::R12,
            IcedReg::R13,
            IcedReg::R14,
            IcedReg::R15,
        ],
        CallConv::Win64 => &[
            IcedReg::RBX,
            IcedReg::RBP,
            IcedReg::RDI,
            IcedReg::RSI,
            IcedReg::R12,
            IcedReg::R13,
            IcedReg::R14,
            IcedReg::R15,
        ],
        CallConv::Aarch64 => &[],
    };
    state.retain(|&r, _| callee_saved.iter().any(|&cs| x86_reg_key(cs) == r));
}

#[inline]
fn arm64_word_writes_zero_gprs(word: u32) -> bool {
    if (word & 0x3B00_0000) == 0x3900_0000 {
        let opc = (word >> 22) & 3;
        let v = (word >> 26) & 1;
        let size = (word >> 30) & 3;
        if opc == 0 || (v == 1 && size == 0 && opc == 2) {
            return true;
        }
    }
    if (word & 0x3B40_0000) == 0x2900_0000 || (word & 0x3BC0_0000) == 0x2800_0000 {
        return true;
    }
    if (word & 0x3BC0_0000) == 0x3800_0000 {
        let bit21 = (word >> 21) & 1;
        let mode = (word >> 10) & 3;
        if (bit21 == 0 && mode == 0) || (bit21 == 1 && mode == 2) {
            return true;
        }
    }
    if (word & 0x1F) == 31
        && ((word & 0x3F80_0000) == 0x3100_0000
            || (word & 0x3F00_0000) == 0x2B00_0000
            || (word & 0x7F00_0000) == 0x6A00_0000)
    {
        return true;
    }
    false
}

#[inline]
fn arm64_fast_gpr_writes(insn: &DecodedInsn, word: u32, ls_decoded: Option<&ArmInsn>) -> u32 {
    if arm64_word_writes_zero_gprs(word) {
        return 0;
    }
    arm64_real_gpr_writes(insn, ls_decoded)
}

fn arm64_real_gpr_writes(insn: &DecodedInsn, dec: Option<&ArmInsn>) -> u32 {
    if matches!(
        insn.flow,
        FlowKind::CondBranch(_) | FlowKind::UncondBranch(_) | FlowKind::Return | FlowKind::Trap
    ) {
        return 0;
    }
    if let Some(d) = dec {
        if matches!(
            d.opcode,
            ArmOpcode::STR
                | ArmOpcode::STRB
                | ArmOpcode::STRH
                | ArmOpcode::STRW
                | ArmOpcode::STUR
                | ArmOpcode::STURB
                | ArmOpcode::STURH
                | ArmOpcode::STP
                | ArmOpcode::STNP
                | ArmOpcode::STLR
                | ArmOpcode::STLLR
                | ArmOpcode::STLRB
                | ArmOpcode::STLLRB
                | ArmOpcode::STLRH
                | ArmOpcode::STLLRH
                | ArmOpcode::STLUR
                | ArmOpcode::STLURB
                | ArmOpcode::STLURH
                | ArmOpcode::STTR
                | ArmOpcode::STTRB
                | ArmOpcode::STTRH
                | ArmOpcode::STG
                | ArmOpcode::STZG
                | ArmOpcode::ST2G
                | ArmOpcode::STZ2G
                | ArmOpcode::STGM
                | ArmOpcode::STZGM
                | ArmOpcode::ST1
                | ArmOpcode::ST2
                | ArmOpcode::ST3
                | ArmOpcode::ST4
                | ArmOpcode::SYS(_)
        ) {
            let mut wb = 0u32;
            for op in d.operands {
                match op {
                    ArmOperand::RegPreIndex(n, _, true)
                    | ArmOperand::RegPostIndex(n, _)
                    | ArmOperand::RegPostIndexReg(n, _)
                        if n < 31 =>
                    {
                        wb |= 1u32 << n;
                    }
                    _ => {}
                }
            }
            return wb;
        }
        if matches!(
            d.opcode,
            ArmOpcode::SUBS | ArmOpcode::ADDS | ArmOpcode::ANDS
        ) && matches!(d.operands[0], ArmOperand::Register(_, 31))
        {
            return 0;
        }
    }
    insn.gpr_writes
}

fn arm64_is_any_store(dec: &ArmInsn) -> bool {
    matches!(
        dec.opcode,
        ArmOpcode::STR
            | ArmOpcode::STRB
            | ArmOpcode::STRH
            | ArmOpcode::STRW
            | ArmOpcode::STUR
            | ArmOpcode::STURB
            | ArmOpcode::STURH
            | ArmOpcode::STP
            | ArmOpcode::STNP
            | ArmOpcode::STLR
            | ArmOpcode::STLLR
            | ArmOpcode::STLRB
            | ArmOpcode::STLLRB
            | ArmOpcode::STLRH
            | ArmOpcode::STLLRH
            | ArmOpcode::STLUR
            | ArmOpcode::STLURB
            | ArmOpcode::STLURH
            | ArmOpcode::STXR
            | ArmOpcode::STXRB
            | ArmOpcode::STXRH
            | ArmOpcode::STLXR
            | ArmOpcode::STLXRB
            | ArmOpcode::STLXRH
            | ArmOpcode::STXP
            | ArmOpcode::STLXP
            | ArmOpcode::ST1
            | ArmOpcode::ST2
            | ArmOpcode::ST3
            | ArmOpcode::ST4
            | ArmOpcode::STTR
            | ArmOpcode::STTRB
            | ArmOpcode::STTRH
            | ArmOpcode::STG
            | ArmOpcode::STZG
            | ArmOpcode::ST2G
            | ArmOpcode::STZ2G
            | ArmOpcode::STGM
            | ArmOpcode::STZGM
            | ArmOpcode::SWP(_)
            | ArmOpcode::SWPB(_)
            | ArmOpcode::SWPH(_)
            | ArmOpcode::CAS(_)
            | ArmOpcode::CASH(_)
            | ArmOpcode::CASB(_)
            | ArmOpcode::CASP(_)
            | ArmOpcode::LDADD(_)
            | ArmOpcode::LDADDB(_)
            | ArmOpcode::LDADDH(_)
            | ArmOpcode::LDCLR(_)
            | ArmOpcode::LDCLRB(_)
            | ArmOpcode::LDCLRH(_)
            | ArmOpcode::LDEOR(_)
            | ArmOpcode::LDEORB(_)
            | ArmOpcode::LDEORH(_)
            | ArmOpcode::LDSET(_)
            | ArmOpcode::LDSETB(_)
            | ArmOpcode::LDSETH(_)
            | ArmOpcode::LDSMAX(_)
            | ArmOpcode::LDSMAXB(_)
            | ArmOpcode::LDSMAXH(_)
            | ArmOpcode::LDSMIN(_)
            | ArmOpcode::LDSMINB(_)
            | ArmOpcode::LDSMINH(_)
            | ArmOpcode::LDUMAX(_)
            | ArmOpcode::LDUMAXB(_)
            | ArmOpcode::LDUMAXH(_)
            | ArmOpcode::LDUMIN(_)
            | ArmOpcode::LDUMINB(_)
            | ArmOpcode::LDUMINH(_)
            | ArmOpcode::SYS(_)
    )
}

fn arm64_store_byte_width(dec: &ArmInsn) -> Option<u32> {
    match dec.opcode {
        ArmOpcode::STRB
        | ArmOpcode::STURB
        | ArmOpcode::STLRB
        | ArmOpcode::STXRB
        | ArmOpcode::STLXRB
        | ArmOpcode::STTRB => Some(1),
        ArmOpcode::STRH
        | ArmOpcode::STURH
        | ArmOpcode::STLRH
        | ArmOpcode::STXRH
        | ArmOpcode::STLXRH
        | ArmOpcode::STTRH => Some(2),
        ArmOpcode::STR
        | ArmOpcode::STUR
        | ArmOpcode::STLR
        | ArmOpcode::STXR
        | ArmOpcode::STLXR
        | ArmOpcode::STTR => {
            let val_op = if matches!(dec.opcode, ArmOpcode::STXR | ArmOpcode::STLXR) {
                dec.operands[1]
            } else {
                dec.operands[0]
            };
            match val_op {
                ArmOperand::Register(SizeCode::W, _) => Some(4),
                ArmOperand::Register(SizeCode::X, _) => Some(8),
                ArmOperand::SIMDRegister(SIMDSizeCode::B, _) => Some(1),
                ArmOperand::SIMDRegister(SIMDSizeCode::H, _) => Some(2),
                ArmOperand::SIMDRegister(SIMDSizeCode::S, _) => Some(4),
                ArmOperand::SIMDRegister(SIMDSizeCode::D, _) => Some(8),
                ArmOperand::SIMDRegister(SIMDSizeCode::Q, _) => Some(16),
                _ => None,
            }
        }
        ArmOpcode::STP | ArmOpcode::STNP => {
            let elem = match dec.operands[0] {
                ArmOperand::Register(SizeCode::W, _) => Some(4u32),
                ArmOperand::Register(SizeCode::X, _) => Some(8),
                ArmOperand::SIMDRegister(SIMDSizeCode::S, _) => Some(4),
                ArmOperand::SIMDRegister(SIMDSizeCode::D, _) => Some(8),
                ArmOperand::SIMDRegister(SIMDSizeCode::Q, _) => Some(16),
                _ => None,
            }?;
            Some(elem * 2)
        }
        ArmOpcode::STXP | ArmOpcode::STLXP => {
            let elem = match dec.operands[1] {
                ArmOperand::Register(SizeCode::W, _) => Some(4u32),
                ArmOperand::Register(SizeCode::X, _) => Some(8),
                _ => None,
            }?;
            Some(elem * 2)
        }
        _ => None,
    }
}

fn arm64_is_any_load(dec: &ArmInsn) -> bool {
    matches!(
        dec.opcode,
        ArmOpcode::LDR
            | ArmOpcode::LDRB
            | ArmOpcode::LDRH
            | ArmOpcode::LDRSB
            | ArmOpcode::LDRSH
            | ArmOpcode::LDRSW
            | ArmOpcode::LDUR
            | ArmOpcode::LDURB
            | ArmOpcode::LDURH
            | ArmOpcode::LDURSB
            | ArmOpcode::LDURSH
            | ArmOpcode::LDURSW
            | ArmOpcode::LDP
            | ArmOpcode::LDNP
    )
}

#[allow(clippy::too_many_arguments)]
fn step_val_arm64(
    cc: CallConv,
    insn: &DecodedInsn,
    cfg: &CfgInfo,
    frame: &FrameInfo,
    sym_by_va: &HashMap<u64, RedactedSymMeta>,
    state: &mut ValMap,
    mut sink_out: Option<&mut SinkDiscovery>,
    loop_covered_store_vas: &HashSet<u64>,
    dom_by_guards: bool,
    is_indirect_tail_blk: bool,
    ctx: &mut BoundsCtx<'_>,
) {
    if !insn.is_valid() || insn.len < 4 {
        return;
    }
    match insn.flow {
        FlowKind::Call(Some(target)) => {
            let ret_taint = call_stack_ptr_return_taint(cc, state);
            propagate_call_copy_spills(cc, target, sym_by_va, state, sink_out.as_deref_mut());
            if let Some(out) = sink_out {
                record_call_sink(cc, target, sym_by_va, state, dom_by_guards, out, ctx);
            }
            state.retain(|&r, _| (19..=29).contains(&r));
            if let Some(t) = ret_taint {
                state.insert(0, t);
            }
            return;
        }
        FlowKind::UncondBranch(Some(target)) if !cfg.index.contains_key(&target) => {
            propagate_call_copy_spills(cc, target, sym_by_va, state, sink_out.as_deref_mut());
            if let Some(out) = sink_out {
                record_call_sink(cc, target, sym_by_va, state, dom_by_guards, out, ctx);
            }
            return;
        }
        FlowKind::IndirectCall | FlowKind::Call(None) => {
            let ret_taint = call_stack_ptr_return_taint(cc, state);
            if let Some(out) = sink_out {
                record_indirect_call_escapes(cc, state, out);
            }
            state.retain(|&r, _| (19..=29).contains(&r));
            if let Some(t) = ret_taint {
                state.insert(0, t);
            }
            return;
        }
        FlowKind::IndirectBranch if is_indirect_tail_blk => {
            if let Some(out) = sink_out {
                record_indirect_call_escapes(cc, state, out);
            }
            return;
        }
        FlowKind::CondBranch(_) | FlowKind::UncondBranch(_) | FlowKind::Return | FlowKind::Trap => {
            return;
        }
        _ => {}
    }

    let raw = insn.raw();
    let word = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let rd = (word & 0x1F) as u16;
    let rn = ((word >> 5) & 0x1F) as u16;
    let rt2 = ((word >> 10) & 0x1F) as u16;
    let rs = ((word >> 16) & 0x1F) as u16;
    let is_32bit = (word >> 31) == 0;

    let is_ls_word = (word & 0x0A00_0000) == 0x0800_0000;
    let is_sys_word = (word & 0xFFF8_0000) == 0xD508_0000;
    let is_wb_word = (word & 0x3B20_0400) == 0x3800_0400
        || (word & 0x3A80_0000) == 0x2880_0000
        || (word & 0xBE80_0000) == 0x0C80_0000
        || (word & 0xFF20_0400) == 0xD920_0400;
    let is_atomic_rs_word =
        (word & 0x3B20_0C00) == 0x3820_0000 || (word & 0x3E00_0000) == 0x0800_0000;
    let needs_ls_decode = (sink_out.is_some() && (is_ls_word || is_sys_word))
        || (is_ls_word
            && (state.has_spills()
                || (is_wb_word && (rn == 31 || state.is_stack_ptr(rn)))
                || (rd < 31 && state.is_stack_ptr(rd))
                || (rt2 < 31 && state.is_stack_ptr(rt2))
                || (is_atomic_rs_word && rs < 31 && state.is_stack_ptr(rs))));
    let ls_decoded: Option<ArmInsn> = if needs_ls_decode {
        let decoder = ArmDecoder::default();
        let mut reader = U8Reader::new(raw);
        decoder.decode(&mut reader).ok()
    } else {
        None
    };

    if let Some(out) = sink_out.as_deref_mut()
        && let Some(ref dec) = ls_decoded
    {
        let is_loop_covered = loop_covered_store_vas.contains(&insn.va);
        if arm64_is_any_load(dec) {
            for op in dec.operands {
                match op {
                    ArmOperand::RegPreIndex(base, off, wb) => {
                        match frame.arm64_sp_canon_off_state(base, i64::from(off), state) {
                            Arm64StackOff::Known(canon)
                                if !wb
                                    && canon >= 0
                                    && canon < frame.local_top
                                    && !frame.boundary_slots.contains(&canon) =>
                            {
                                out.direct_stack_loads.insert(canon);
                            }
                            Arm64StackOff::UnknownSp => {
                                record_unknown_rsp_access(out, BoundsSinkKind::None);
                            }
                            _ => {}
                        }
                    }
                    ArmOperand::RegPostIndex(base, _) => {
                        if frame.arm64_sp_canon_off_state(base, 0, state)
                            == Arm64StackOff::UnknownSp
                        {
                            record_unknown_rsp_access(out, BoundsSinkKind::None);
                        }
                    }
                    ArmOperand::RegRegOffset(31, _, _, _, _)
                    | ArmOperand::RegPostIndexReg(31, _)
                        if state.rsp_delta.is_none() =>
                    {
                        record_unknown_rsp_access(out, BoundsSinkKind::None);
                    }
                    _ => {}
                }
            }
        } else if !is_loop_covered && arm64_is_any_store(dec) {
            record_arm64_mem_store(word, dec, frame, state, dom_by_guards, out);
        }
    }

    if let Some(ref dec) = ls_decoded {
        let mut wb_update: Option<(u16, ValState)> = None;
        for op in dec.operands {
            match op {
                ArmOperand::RegPreIndex(base, delta, true)
                | ArmOperand::RegPostIndex(base, delta)
                    if base < 31 =>
                {
                    match state.get(&base).copied() {
                        Some(ValState::StackPtr {
                            base: slot_base,
                            off,
                        }) => {
                            let next = off.checked_add(delta).map_or(
                                ValState::StackPtrUnknown(Some(slot_base)),
                                |next_off| ValState::StackPtr {
                                    base: slot_base,
                                    off: next_off,
                                },
                            );
                            wb_update = Some((base, next));
                        }
                        Some(ValState::StackPtrUnknown(slot_base)) => {
                            wb_update = Some((base, ValState::StackPtrUnknown(slot_base)));
                        }
                        _ => {}
                    }
                }
                ArmOperand::RegPostIndexReg(base, _) if base < 31 => {
                    match state.get(&base).copied() {
                        Some(ValState::StackPtr {
                            base: slot_base, ..
                        }) => {
                            wb_update = Some((base, ValState::StackPtrUnknown(Some(slot_base))));
                        }
                        Some(ValState::StackPtrUnknown(slot_base)) => {
                            wb_update = Some((base, ValState::StackPtrUnknown(slot_base)));
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }

        let mut load_reloads: [(u16, ValState); 2] = [(31, ValState::Const(0)); 2];
        let mut load_reload_len = 0usize;
        if arm64_is_any_load(dec) && state.has_spills() {
            let mut mem_off: Option<Option<i32>> = None;
            for op in dec.operands {
                match op {
                    ArmOperand::RegPreIndex(base, off, _) => {
                        match frame.arm64_sp_canon_off_state(base, i64::from(off), state) {
                            Arm64StackOff::Known(c) => mem_off = Some(Some(c)),
                            Arm64StackOff::UnknownSp => mem_off = Some(None),
                            Arm64StackOff::NotFrame => {
                                if let Some(&ValState::StackPtr { off: ptr_off, .. }) =
                                    state.get(&base)
                                {
                                    mem_off = Some(ptr_off.checked_add(off));
                                } else if matches!(
                                    state.get(&base),
                                    Some(ValState::StackPtrUnknown(_))
                                ) {
                                    mem_off = Some(None);
                                }
                            }
                        }
                    }
                    ArmOperand::RegPostIndex(base, _) => {
                        match frame.arm64_sp_canon_off_state(base, 0, state) {
                            Arm64StackOff::Known(c) => mem_off = Some(Some(c)),
                            Arm64StackOff::UnknownSp => mem_off = Some(None),
                            Arm64StackOff::NotFrame => {
                                if let Some(&ValState::StackPtr { off: ptr_off, .. }) =
                                    state.get(&base)
                                {
                                    mem_off = Some(Some(ptr_off));
                                } else if matches!(
                                    state.get(&base),
                                    Some(ValState::StackPtrUnknown(_))
                                ) {
                                    mem_off = Some(None);
                                }
                            }
                        }
                    }
                    ArmOperand::RegRegOffset(base, _, _, _, _)
                        if base == 31
                            || (base == 29 && frame.arm64_fp_rel_sp.is_some())
                            || state.is_stack_ptr(base) =>
                    {
                        mem_off = Some(None);
                    }
                    _ => {}
                }
            }
            if let Some(off_opt) = mem_off {
                match dec.opcode {
                    ArmOpcode::LDR | ArmOpcode::LDUR => match dec.operands[0] {
                        ArmOperand::Register(SizeCode::X, rt) if rt < 31 => {
                            let val = match off_opt {
                                Some(c) => state.lookup_spill(c, 8),
                                None => Some(ValState::StackPtrUnknown(None)),
                            };
                            if let Some(v) = val {
                                load_reloads[load_reload_len] = (rt, v);
                                load_reload_len += 1;
                            }
                        }
                        ArmOperand::SIMDRegister(sz, _) => {
                            let w = match sz {
                                SIMDSizeCode::B => 1u32,
                                SIMDSizeCode::H => 2,
                                SIMDSizeCode::S => 4,
                                SIMDSizeCode::D => 8,
                                SIMDSizeCode::Q => 16,
                            };
                            let val = match off_opt {
                                Some(c) => state.lookup_spill(c, w),
                                None => Some(ValState::StackPtrUnknown(None)),
                            };
                            if let Some(v) = val
                                && let Some(out) = sink_out.as_deref_mut()
                            {
                                record_stack_ptr_escape(v, out);
                            }
                        }
                        _ => {}
                    },
                    ArmOpcode::LDP | ArmOpcode::LDNP => {
                        match dec.operands[0] {
                            ArmOperand::Register(SizeCode::X, r0) if r0 < 31 => {
                                let val = match off_opt {
                                    Some(c) => state.lookup_spill(c, 8),
                                    None => Some(ValState::StackPtrUnknown(None)),
                                };
                                if let Some(v) = val {
                                    load_reloads[load_reload_len] = (r0, v);
                                    load_reload_len += 1;
                                }
                            }
                            ArmOperand::SIMDRegister(sz, _) => {
                                let elem = match sz {
                                    SIMDSizeCode::B => 1u32,
                                    SIMDSizeCode::H => 2,
                                    SIMDSizeCode::S => 4,
                                    SIMDSizeCode::D => 8,
                                    SIMDSizeCode::Q => 16,
                                };
                                let val = match off_opt {
                                    Some(c) => state.lookup_spill(c, elem * 2),
                                    None => Some(ValState::StackPtrUnknown(None)),
                                };
                                if let Some(v) = val
                                    && let Some(out) = sink_out.as_deref_mut()
                                {
                                    record_stack_ptr_escape(v, out);
                                }
                            }
                            _ => {}
                        }
                        if let ArmOperand::Register(SizeCode::X, r1) = dec.operands[1]
                            && r1 < 31
                        {
                            let val = match off_opt.and_then(|c| c.checked_add(8)) {
                                Some(c) => state.lookup_spill(c, 8),
                                None => Some(ValState::StackPtrUnknown(None)),
                            };
                            if let Some(v) = val {
                                load_reloads[load_reload_len] = (r1, v);
                                load_reload_len += 1;
                            }
                        }
                    }
                    _ => {}
                }
            }
        } else if matches!(
            dec.opcode,
            ArmOpcode::LD1 | ArmOpcode::LD2 | ArmOpcode::LD3 | ArmOpcode::LD4
        ) && state.has_spills()
        {
            let from_stack = dec.operands.iter().any(|op| match *op {
                ArmOperand::RegPreIndex(base, _, _)
                | ArmOperand::RegPostIndex(base, _)
                | ArmOperand::RegPostIndexReg(base, _) => {
                    base == 31
                        || (base == 29 && frame.arm64_fp_rel_sp.is_some())
                        || (base < 31 && state.is_stack_ptr(base))
                }
                _ => false,
            });
            if from_stack && let Some(out) = sink_out.as_deref_mut() {
                record_stack_ptr_escape(ValState::StackPtrUnknown(None), out);
            }
        } else if arm64_is_any_store(dec) && !matches!(dec.opcode, ArmOpcode::SYS(_)) {
            arm64_handle_store_spills(dec, frame, state, sink_out.as_deref_mut());
        }

        let writes = arm64_fast_gpr_writes(insn, word, Some(dec));
        for r in 0..31u16 {
            if writes & (1u32 << r) != 0 {
                state.remove(&r);
            }
        }
        if let Some((r, v)) = wb_update {
            state.insert(r, v);
        }
        for &(r, v) in &load_reloads[..load_reload_len] {
            state.insert(r, v);
        }
        arm64_update_sp_delta(word, Some(dec), frame, state);
        return;
    }

    let mut modeled = true;
    let mut new_val: Option<(u16, ValState)> = None;

    if (word & 0x9F80_0000) == 0x9100_0000 && rd < 31 {
        let is_sub = (word & 0x4000_0000) != 0;
        let sh = (word >> 22) & 1;
        let imm = i64::from(((word >> 10) & 0xFFF) << (12 * sh));
        let signed = if is_sub { -imm } else { imm };
        if rn == 31 {
            if !(rd == 29 && frame.arm64_fp_rel_sp.is_some()) {
                match frame.arm64_sp_canon_off_state(31, signed, state) {
                    Arm64StackOff::Known(off) if off >= 0 && off < frame.local_top => {
                        if let Some(out) = sink_out.as_deref_mut() {
                            out.addr_taken_slots.insert(off);
                        }
                        new_val = Some((rd, ValState::StackPtr { base: off, off }));
                    }
                    Arm64StackOff::UnknownSp => {
                        if let Some(out) = sink_out.as_deref_mut() {
                            record_unknown_rsp_access(out, BoundsSinkKind::None);
                        }
                        new_val = Some((rd, ValState::StackPtrUnknown(None)));
                    }
                    _ => {}
                }
            }
        } else if rn == 29 && frame.arm64_fp_rel_sp.is_some() {
            match frame.arm64_sp_canon_off_state(29, signed, state) {
                Arm64StackOff::Known(off) if off >= 0 && off < frame.local_top => {
                    if let Some(out) = sink_out.as_deref_mut() {
                        out.addr_taken_slots.insert(off);
                    }
                    new_val = Some((rd, ValState::StackPtr { base: off, off }));
                }
                Arm64StackOff::UnknownSp => {
                    if let Some(out) = sink_out.as_deref_mut() {
                        record_unknown_rsp_access(out, BoundsSinkKind::None);
                    }
                    new_val = Some((rd, ValState::StackPtrUnknown(None)));
                }
                _ => {}
            }
        } else if let Some(&ValState::StackPtr { base, off }) = state.get(&rn) {
            if let Ok(d) = i32::try_from(signed)
                && let Some(next_off) = off.checked_add(d)
            {
                new_val = Some((
                    rd,
                    ValState::StackPtr {
                        base,
                        off: next_off,
                    },
                ));
            } else {
                new_val = Some((rd, ValState::StackPtrUnknown(Some(base))));
            }
        } else if let Some(&ValState::StackPtrUnknown(base)) = state.get(&rn) {
            new_val = Some((rd, ValState::StackPtrUnknown(base)));
        }
    } else if ((word & 0x9F20_0000) == 0x8B00_0000 || (word & 0x9F20_0000) == 0x8B20_0000)
        && rd < 31
    {
        let is_ext = (word & 0x0020_0000) != 0;
        let is_sub = (word & 0x4000_0000) != 0;
        let rm = ((word >> 16) & 0x1F) as u16;
        if is_ext && rn == 31 {
            let base = match frame.arm64_sp_canon_off_state(31, 0, state) {
                Arm64StackOff::Known(off) if off >= 0 && off < frame.local_top => Some(off),
                _ => None,
            };
            new_val = Some((rd, ValState::StackPtrUnknown(base)));
        } else if let Some(
            ValState::StackPtr { base, .. } | ValState::StackPtrUnknown(Some(base)),
        ) = state.get(&rn).copied()
        {
            new_val = Some((rd, ValState::StackPtrUnknown(Some(base))));
        } else if matches!(state.get(&rn), Some(ValState::StackPtrUnknown(None))) {
            new_val = Some((rd, ValState::StackPtrUnknown(None)));
        } else if !is_sub
            && rm < 31
            && let Some(ValState::StackPtr { base, .. } | ValState::StackPtrUnknown(Some(base))) =
                state.get(&rm).copied()
        {
            new_val = Some((rd, ValState::StackPtrUnknown(Some(base))));
        } else if !is_sub
            && rm < 31
            && matches!(state.get(&rm), Some(ValState::StackPtrUnknown(None)))
        {
            new_val = Some((rd, ValState::StackPtrUnknown(None)));
        }
    } else if (word & 0x9F80_0000) == 0x9200_0000 && rd < 31 {
        if rn < 31 {
            match state.get(&rn).copied() {
                Some(ValState::StackPtr { base, .. } | ValState::StackPtrUnknown(Some(base))) => {
                    new_val = Some((rd, ValState::StackPtrUnknown(Some(base))));
                }
                Some(ValState::StackPtrUnknown(None)) => {
                    new_val = Some((rd, ValState::StackPtrUnknown(None)));
                }
                _ => {}
            }
        }
    } else if (word & 0x7FE0_FFE0) == 0x2A00_03E0 && rd < 31 {
        let rm = ((word >> 16) & 0x1F) as u16;
        if let Some(&v) = state.get(&rm) {
            if is_32bit {
                new_val = match v {
                    ValState::Arg { arg, ext } => match ext {
                        ValExt::Full64 => Some((
                            rd,
                            ValState::Arg {
                                arg,
                                ext: ValExt::ZeroExt(32),
                            },
                        )),
                        ValExt::ZeroExt(w) => Some((
                            rd,
                            ValState::Arg {
                                arg,
                                ext: ValExt::ZeroExt(w.min(32)),
                            },
                        )),
                        ValExt::SignExt(w) if w >= 32 => Some((
                            rd,
                            ValState::Arg {
                                arg,
                                ext: ValExt::ZeroExt(32),
                            },
                        )),
                        ValExt::SignExt(_) => None,
                    },
                    ValState::LeqArg { arg, mask, ext } => {
                        let new_ext = match ext {
                            ValExt::ZeroExt(w) => ValExt::ZeroExt(w.min(32)),
                            _ => ValExt::ZeroExt(32),
                        };
                        Some((
                            rd,
                            ValState::LeqArg {
                                arg,
                                mask: mask.map(|m| m & 0xFFFF_FFFF),
                                ext: new_ext,
                            },
                        ))
                    }
                    ValState::Const(c) => Some((rd, ValState::Const(c & 0xFFFF_FFFF))),
                    _ => None,
                };
            } else {
                new_val = Some((rd, v));
            }
        }
    } else if ((word & 0xFFFF_FC00) == 0x5300_1C00 || (word & 0xFFFF_FC00) == 0x5300_3C00)
        && rd < 31
    {
        let ew: u8 = if (word & 0xFFFF_FC00) == 0x5300_1C00 {
            8
        } else {
            16
        };
        let smask = width_mask(ew);
        new_val = match state.get(&rn).copied() {
            Some(ValState::Arg { arg, ext }) => {
                let eff = match ext {
                    ValExt::ZeroExt(w) => w.min(ew),
                    _ => ew,
                };
                Some((
                    rd,
                    ValState::Arg {
                        arg,
                        ext: ValExt::ZeroExt(eff),
                    },
                ))
            }
            Some(ValState::LeqArg { arg, mask, ext }) => {
                let eff = match ext {
                    ValExt::ZeroExt(w) => w.min(ew),
                    _ => ew,
                };
                Some((
                    rd,
                    ValState::LeqArg {
                        arg,
                        mask: Some(mask.unwrap_or(smask) & smask),
                        ext: ValExt::ZeroExt(eff),
                    },
                ))
            }
            Some(ValState::Const(c)) => Some((rd, ValState::Const(c & smask))),
            _ => None,
        };
    } else if ((word & 0xFFFF_FC00) == 0x9340_1C00
        || (word & 0xFFFF_FC00) == 0x9340_3C00
        || (word & 0xFFFF_FC00) == 0x9340_7C00)
        && rd < 31
    {
        let ew: u8 = match word & 0xFFFF_FC00 {
            0x9340_1C00 => 8,
            0x9340_3C00 => 16,
            _ => 32,
        };
        if let Some(&ValState::Arg { arg, .. }) = state.get(&rn) {
            new_val = Some((
                rd,
                ValState::Arg {
                    arg,
                    ext: ValExt::SignExt(ew),
                },
            ));
        }
    } else if (word & 0x7F80_0000) == 0x5280_0000 && rd < 31 {
        let shift = ((word >> 21) & 3) * 16;
        let imm = u64::from((word >> 5) & 0xFFFF) << shift;
        new_val = Some((rd, ValState::Const(imm)));
    } else if (word & 0xBFC0_0000) == 0x9180_0000 && rd < 31 {
        if rn == 31 || (rn == 29 && frame.arm64_fp_rel_sp.is_some()) {
            new_val = Some((rd, ValState::StackPtrUnknown(None)));
        } else if let Some(
            ValState::StackPtr { base, .. } | ValState::StackPtrUnknown(Some(base)),
        ) = state.get(&rn).copied()
        {
            new_val = Some((rd, ValState::StackPtrUnknown(Some(base))));
        } else if matches!(state.get(&rn), Some(ValState::StackPtrUnknown(None))) {
            new_val = Some((rd, ValState::StackPtrUnknown(None)));
        }
    } else {
        modeled = false;
    }

    let writes = arm64_fast_gpr_writes(insn, word, ls_decoded.as_ref());

    if !modeled
        && (state.stack_ptr_mask() != 0 || rn == 31 || rs == 31)
        && !is_ls_word
        && (writes != 0 || (sink_out.is_some() && insn.is_fp_simd))
    {
        let decoder = ArmDecoder::default();
        let mut reader = U8Reader::new(raw);
        match decoder.decode(&mut reader) {
            Ok(dec) => {
                let writes_x_gpr = writes != 0
                    && matches!(
                        dec.operands[0],
                        ArmOperand::Register(SizeCode::X, rd0)
                            | ArmOperand::RegisterOrSP(SizeCode::X, rd0)
                            if rd0 < 31
                    );
                let writes_simd =
                    arm64_is_simd_operand(dec.operands[0]) || (insn.is_fp_simd && writes == 0);
                if writes_x_gpr || writes_simd {
                    let is_self_eor =
                        dec.opcode == ArmOpcode::EOR && dec.operands[1] == dec.operands[2];
                    if !is_self_eor {
                        let mut taint: Option<ValState> = None;
                        for op in &dec.operands[1..] {
                            let src_val = match *op {
                                ArmOperand::Register(_, r)
                                | ArmOperand::RegisterOrSP(_, r)
                                | ArmOperand::RegShift(_, _, _, r)
                                    if r < 31 =>
                                {
                                    state.get(&r).copied()
                                }
                                ArmOperand::RegisterOrSP(_, 31) => {
                                    Some(ValState::StackPtrUnknown(None))
                                }
                                _ => None,
                            };
                            if let Some(v) = src_val
                                && matches!(
                                    v,
                                    ValState::StackPtr { .. } | ValState::StackPtrUnknown(_)
                                )
                            {
                                let base = match v {
                                    ValState::StackPtr { base, .. } => Some(base),
                                    ValState::StackPtrUnknown(b) => b,
                                    _ => None,
                                };
                                taint = Some(match taint {
                                    None => ValState::StackPtrUnknown(base),
                                    Some(prev) => {
                                        meet_val_state(prev, ValState::StackPtrUnknown(base))
                                            .unwrap_or(ValState::StackPtrUnknown(None))
                                    }
                                });
                            }
                        }
                        if let Some(t) = taint {
                            if writes_simd && let Some(out) = sink_out.as_deref_mut() {
                                record_stack_ptr_escape(t, out);
                            }
                            if writes_x_gpr {
                                for r in 0..31u16 {
                                    if writes & (1u32 << r) != 0 {
                                        state.insert(r, t);
                                    }
                                }
                                arm64_update_sp_delta(word, None, frame, state);
                                return;
                            }
                        }
                    }
                }
            }
            Err(_) if insn.is_fp_simd => {
                if rn < 31
                    && let Some(v) = state.get(&rn).copied()
                    && matches!(v, ValState::StackPtr { .. } | ValState::StackPtrUnknown(_))
                    && let Some(out) = sink_out
                {
                    record_stack_ptr_escape(v, out);
                }
            }
            Err(_) => {}
        }
    }

    for r in 0..31u16 {
        if writes & (1u32 << r) != 0 {
            state.remove(&r);
        }
    }
    if let Some((r, v)) = new_val {
        state.insert(r, v);
    }
    if is_ls_word && is_wb_word && rn == 31 {
        state.rsp_delta = None;
    } else {
        arm64_update_sp_delta(word, None, frame, state);
    }
}

fn arm64_writes_sp(word: u32, dec: Option<&ArmInsn>) -> bool {
    if let Some(d) = dec {
        for op in d.operands {
            if matches!(
                op,
                ArmOperand::RegPreIndex(31, _, true)
                    | ArmOperand::RegPostIndex(31, _)
                    | ArmOperand::RegPostIndexReg(31, _)
            ) {
                return true;
            }
        }
    }
    if (word & 0x1F) != 31 {
        return false;
    }
    (word & 0x3F80_0000) == 0x1100_0000
        || (word & 0x3FE0_0000) == 0x0B20_0000
        || ((word & 0x1F80_0000) == 0x1200_0000 && (word & 0x6000_0000) != 0x6000_0000)
        || (word & 0xBFC0_0000) == 0x9180_0000
}

fn arm64_update_sp_delta(
    word: u32,
    ls_decoded: Option<&ArmInsn>,
    frame: &FrameInfo,
    state: &mut ValMap,
) {
    if let Some(dec) = ls_decoded {
        for op in dec.operands {
            match op {
                ArmOperand::RegPreIndex(31, delta, true) | ArmOperand::RegPostIndex(31, delta) => {
                    state.rsp_delta = state.rsp_delta.and_then(|d| d.checked_add(delta));
                    return;
                }
                ArmOperand::RegPostIndexReg(31, _) => {
                    state.rsp_delta = None;
                    return;
                }
                _ => {}
            }
        }
        return;
    }
    let rd = (word & 0x1F) as u16;
    if rd != 31 {
        return;
    }
    let rn = ((word >> 5) & 0x1F) as u16;
    if (word & 0xBF80_0000) == 0x9100_0000 {
        let is_sub = (word & 0x4000_0000) != 0;
        let sh = (word >> 22) & 1;
        let imm = i64::from(((word >> 10) & 0xFFF) << (12 * sh));
        let signed = if is_sub { -imm } else { imm };
        if rn == 31 {
            state.rsp_delta = state
                .rsp_delta
                .and_then(|cur| i32::try_from(signed).ok().and_then(|d| cur.checked_add(d)));
        } else if rn == 29 && frame.arm64_fp_rel_sp.is_some() {
            state.rsp_delta = frame
                .arm64_fp_rel_sp
                .and_then(|fp| i32::try_from(signed).ok().and_then(|d| fp.checked_add(d)))
                .and_then(|canon| canon.checked_sub(frame.entry_sp_canon));
        } else {
            state.rsp_delta = None;
        }
        return;
    }
    if arm64_writes_sp(word, None) {
        state.rsp_delta = None;
    }
}

fn arm64_is_simd_operand(op: ArmOperand) -> bool {
    matches!(
        op,
        ArmOperand::SIMDRegister(..)
            | ArmOperand::SIMDRegisterElements(..)
            | ArmOperand::SIMDRegisterElementsLane(..)
            | ArmOperand::SIMDRegisterElementsMultipleLane(..)
            | ArmOperand::SIMDRegisterGroup(..)
            | ArmOperand::SIMDRegisterGroupLane(..)
    )
}

fn arm64_handle_store_spills(
    dec: &ArmInsn,
    frame: &FrameInfo,
    state: &mut ValMap,
    mut sink_out: Option<&mut SinkDiscovery>,
) {
    let mut stored_regs: [(u16, u32); 2] = [(31, 0); 2];
    let mut stored_len = 0usize;
    match dec.opcode {
        ArmOpcode::STR
        | ArmOpcode::STUR
        | ArmOpcode::STLR
        | ArmOpcode::STLLR
        | ArmOpcode::STLUR
        | ArmOpcode::STTR => {
            if let ArmOperand::Register(SizeCode::X, rt) = dec.operands[0]
                && rt < 31
            {
                stored_regs[0] = (rt, 0);
                stored_len = 1;
            }
        }
        ArmOpcode::STP | ArmOpcode::STNP => {
            if let ArmOperand::Register(SizeCode::X, r0) = dec.operands[0]
                && r0 < 31
            {
                stored_regs[stored_len] = (r0, 0);
                stored_len += 1;
            }
            if let ArmOperand::Register(SizeCode::X, r1) = dec.operands[1]
                && r1 < 31
            {
                stored_regs[stored_len] = (r1, 8);
                stored_len += 1;
            }
        }
        ArmOpcode::STXR | ArmOpcode::STLXR => {
            if let ArmOperand::Register(SizeCode::X, rt) = dec.operands[1]
                && rt < 31
            {
                stored_regs[0] = (rt, 0);
                stored_len = 1;
            }
        }
        ArmOpcode::STXP | ArmOpcode::STLXP => {
            if let ArmOperand::Register(SizeCode::X, r0) = dec.operands[1]
                && r0 < 31
            {
                stored_regs[stored_len] = (r0, 0);
                stored_len += 1;
            }
            if let ArmOperand::Register(SizeCode::X, r1) = dec.operands[2]
                && r1 < 31
            {
                stored_regs[stored_len] = (r1, 8);
                stored_len += 1;
            }
        }
        ArmOpcode::CAS(_) | ArmOpcode::CASH(_) | ArmOpcode::CASB(_) => {
            if let ArmOperand::Register(SizeCode::X, rt) = dec.operands[1]
                && rt < 31
            {
                stored_regs[0] = (rt, 0);
                stored_len = 1;
            }
        }
        ArmOpcode::CASP(_) => {
            if let ArmOperand::RegisterPair(SizeCode::X, rt) = dec.operands[1] {
                if rt < 31 {
                    stored_regs[stored_len] = (rt, 0);
                    stored_len += 1;
                }
                if rt + 1 < 31 && stored_len < 2 {
                    stored_regs[stored_len] = (rt + 1, 8);
                    stored_len += 1;
                }
            }
        }
        _ => {
            if let ArmOperand::Register(SizeCode::X, rs) = dec.operands[0]
                && rs < 31
            {
                stored_regs[0] = (rs, 0);
                stored_len = 1;
            }
        }
    }

    let mut unknown_sp_store = false;
    let clean_stack_off = if matches!(
        dec.opcode,
        ArmOpcode::STR | ArmOpcode::STUR | ArmOpcode::STP | ArmOpcode::STNP
    ) {
        dec.operands.iter().find_map(|op| {
            if let ArmOperand::RegPreIndex(base, off, false) = *op {
                match frame.arm64_sp_canon_off_state(base, i64::from(off), state) {
                    Arm64StackOff::Known(c)
                        if c >= 0 && c < frame.local_top && !frame.boundary_slots.contains(&c) =>
                    {
                        Some(c)
                    }
                    Arm64StackOff::UnknownSp => {
                        unknown_sp_store = true;
                        None
                    }
                    _ => None,
                }
            } else {
                None
            }
        })
    } else {
        None
    };

    if !unknown_sp_store && state.rsp_delta.is_none() {
        unknown_sp_store = dec.operands.iter().any(|op| {
            matches!(
                op,
                ArmOperand::RegPreIndex(31, _, _)
                    | ArmOperand::RegPostIndex(31, _)
                    | ArmOperand::RegRegOffset(31, _, _, _, _)
                    | ArmOperand::RegPostIndexReg(31, _)
            )
        });
    }

    if let Some(base_canon) = clean_stack_off {
        let mut any_sp = false;
        for &(rt, delta) in &stored_regs[..stored_len] {
            if let Some(off) = base_canon.checked_add(delta as i32) {
                if let Some(v) = state.get(&rt).copied()
                    && let Some(sp) = SpillPtr::from_val_state(v)
                {
                    any_sp = true;
                    if !state.record_spill(off, sp)
                        && let Some(out) = sink_out.as_deref_mut()
                    {
                        record_stack_ptr_escape(v, out);
                    }
                } else {
                    state.invalidate_spill_range(off, 8);
                }
            }
        }
        if !any_sp
            && stored_len == 0
            && let Some(w) = arm64_store_byte_width(dec)
        {
            state.invalidate_spill_range(base_canon, w);
        }
    } else {
        if unknown_sp_store && state.has_spills() {
            state.set_spill_overflow();
        }
        for &(rt, _) in &stored_regs[..stored_len] {
            if let Some(v) = state.get(&rt).copied()
                && matches!(v, ValState::StackPtr { .. } | ValState::StackPtrUnknown(_))
                && let Some(out) = sink_out.as_deref_mut()
            {
                record_stack_ptr_escape(v, out);
            }
        }
    }
}

fn record_arm64_mem_store(
    word: u32,
    dec: &ArmInsn,
    frame: &FrameInfo,
    state: &ValMap,
    dom_by_guards: bool,
    out: &mut SinkDiscovery,
) {
    if matches!(dec.opcode, ArmOpcode::STP | ArmOpcode::STR)
        && let Some(off) = dec.operands.iter().find_map(|op| match *op {
            ArmOperand::RegPreIndex(31, off, true) if off < 0 => Some(off),
            _ => None,
        })
        && matches!(
            frame.arm64_sp_canon_off_state(31, i64::from(off), state),
            Arm64StackOff::Known(canon) if canon == 0 || frame.boundary_slots.contains(&canon)
        )
    {
        return;
    }
    if (word & 0xFFC0_03E0) == 0xA900_03E0 || (word & 0xFFC0_03E0) == 0x6D00_03E0 {
        let imm7 = (((word >> 15) & 0x7F) as i32) << 25 >> 25;
        let off = imm7 * 8;
        let rt1 = word & 0x1F;
        let rt2 = (word >> 10) & 0x1F;
        let is_callee_save = if (word & 0xFFC0_03E0) == 0xA900_03E0 {
            (19..=30).contains(&rt1) || (19..=30).contains(&rt2)
        } else {
            (8..=15).contains(&rt1) || (8..=15).contains(&rt2)
        };
        if let Arm64StackOff::Known(canon) =
            frame.arm64_sp_canon_off_state(31, i64::from(off), state)
            && frame.boundary_slots.contains(&canon)
            && is_callee_save
        {
            return;
        }
    }

    if matches!(dec.opcode, ArmOpcode::SYS(_)) {
        if let ArmOperand::Register(_, reg) = dec.operands[0] {
            let dst = if reg == 31 {
                let base = match frame.arm64_sp_canon_off_state(31, 0, state) {
                    Arm64StackOff::Known(off) if off >= 0 && off < frame.local_top => Some(off),
                    _ => None,
                };
                Some(SinkDst::StackUnknown(base))
            } else {
                match state.get(&reg).copied() {
                    Some(ValState::StackPtr { base, .. }) => {
                        Some(SinkDst::StackUnknown(Some(base)))
                    }
                    Some(ValState::StackPtrUnknown(b)) => Some(SinkDst::StackUnknown(b)),
                    _ => None,
                }
            };
            if let Some(dst) = dst {
                out.sites.push(SinkSite {
                    dst,
                    sink_kind: BoundsSinkKind::StackIndexedWrite,
                    len: SinkLen::Unknown,
                    unsigned_len: true,
                    dominated_by_guards: false,
                });
            }
        }
        return;
    }

    let width = arm64_store_byte_width(dec);

    for op in dec.operands {
        match op {
            ArmOperand::RegPreIndex(base, off, _wb) => {
                match frame.arm64_sp_canon_off_state(base, i64::from(off), state) {
                    Arm64StackOff::Known(canon) => {
                        if canon >= 0
                            && canon < frame.local_top
                            && !frame.boundary_slots.contains(&canon)
                        {
                            if let Some(w) = width {
                                out.static_stores.push((canon, w));
                            } else {
                                out.sites.push(SinkSite {
                                    dst: SinkDst::Stack {
                                        base_slot: canon,
                                        off: canon,
                                    },
                                    sink_kind: BoundsSinkKind::StackIndexedWrite,
                                    len: SinkLen::Unknown,
                                    unsigned_len: true,
                                    dominated_by_guards: false,
                                });
                            }
                        }
                        return;
                    }
                    Arm64StackOff::UnknownSp => {
                        record_unknown_rsp_access(out, BoundsSinkKind::StackIndexedWrite);
                        return;
                    }
                    Arm64StackOff::NotFrame => {}
                }
                match state.get(&base).copied() {
                    Some(ValState::StackPtr {
                        base: slot_base,
                        off: ptr_off,
                    }) => {
                        let dst = ptr_off.checked_add(off).map_or(
                            SinkDst::StackUnknown(Some(slot_base)),
                            |target_off| SinkDst::Stack {
                                base_slot: slot_base,
                                off: target_off,
                            },
                        );
                        let len = width.map_or(SinkLen::Unknown, |w| SinkLen::Const(u64::from(w)));
                        out.sites.push(SinkSite {
                            dst,
                            sink_kind: BoundsSinkKind::StackIndexedWrite,
                            len,
                            unsigned_len: true,
                            dominated_by_guards: true,
                        });
                        return;
                    }
                    Some(ValState::StackPtrUnknown(slot_base)) => {
                        out.sites.push(SinkSite {
                            dst: SinkDst::StackUnknown(slot_base),
                            sink_kind: BoundsSinkKind::StackIndexedWrite,
                            len: SinkLen::Unknown,
                            unsigned_len: true,
                            dominated_by_guards: false,
                        });
                        return;
                    }
                    _ => {}
                }
            }
            ArmOperand::RegPostIndex(base, _step) => {
                match frame.arm64_sp_canon_off_state(base, 0, state) {
                    Arm64StackOff::Known(canon) => {
                        if canon >= 0
                            && canon < frame.local_top
                            && !frame.boundary_slots.contains(&canon)
                        {
                            if let Some(w) = width {
                                out.static_stores.push((canon, w));
                            } else {
                                out.sites.push(SinkSite {
                                    dst: SinkDst::Stack {
                                        base_slot: canon,
                                        off: canon,
                                    },
                                    sink_kind: BoundsSinkKind::StackIndexedWrite,
                                    len: SinkLen::Unknown,
                                    unsigned_len: true,
                                    dominated_by_guards: false,
                                });
                            }
                        }
                        return;
                    }
                    Arm64StackOff::UnknownSp => {
                        record_unknown_rsp_access(out, BoundsSinkKind::StackIndexedWrite);
                        return;
                    }
                    Arm64StackOff::NotFrame => {}
                }
                match state.get(&base).copied() {
                    Some(ValState::StackPtr {
                        base: slot_base,
                        off: ptr_off,
                    }) => {
                        let len = width.map_or(SinkLen::Unknown, |w| SinkLen::Const(u64::from(w)));
                        out.sites.push(SinkSite {
                            dst: SinkDst::Stack {
                                base_slot: slot_base,
                                off: ptr_off,
                            },
                            sink_kind: BoundsSinkKind::StackIndexedWrite,
                            len,
                            unsigned_len: true,
                            dominated_by_guards: true,
                        });
                        return;
                    }
                    Some(ValState::StackPtrUnknown(slot_base)) => {
                        out.sites.push(SinkSite {
                            dst: SinkDst::StackUnknown(slot_base),
                            sink_kind: BoundsSinkKind::StackIndexedWrite,
                            len: SinkLen::Unknown,
                            unsigned_len: true,
                            dominated_by_guards: false,
                        });
                        return;
                    }
                    _ => {}
                }
            }
            ArmOperand::RegRegOffset(base, idx, _idx_sz, style, shift) => {
                let dst = match frame.arm64_sp_canon_off_state(base, 0, state) {
                    Arm64StackOff::Known(off) if off >= 0 && off < frame.local_top => {
                        SinkDst::Stack {
                            base_slot: off,
                            off,
                        }
                    }
                    Arm64StackOff::Known(_) | Arm64StackOff::UnknownSp => {
                        SinkDst::StackUnknown(None)
                    }
                    Arm64StackOff::NotFrame => match state.get(&base).copied() {
                        Some(ValState::StackPtr {
                            base: slot_base,
                            off: ptr_off,
                        }) => SinkDst::Stack {
                            base_slot: slot_base,
                            off: ptr_off,
                        },
                        Some(ValState::StackPtrUnknown(slot_base)) => {
                            SinkDst::StackUnknown(slot_base)
                        }
                        _ => return,
                    },
                };

                let scale = 1u64 << u32::from(shift);
                let idx_val = apply_arm64_index_extend(state.get(&idx).copied(), style);
                let len = match (dst, width) {
                    (SinkDst::StackUnknown(_), _) | (_, None) => SinkLen::Unknown,
                    (_, Some(w)) => val_to_sink_len(idx_val, scale, u64::from(w), u64::from(w)),
                };
                out.sites.push(SinkSite {
                    dst,
                    sink_kind: BoundsSinkKind::StackIndexedWrite,
                    len,
                    unsigned_len: true,
                    dominated_by_guards: dom_by_guards,
                });
                return;
            }
            ArmOperand::RegPostIndexReg(base, _idx)
                if base == 31
                    || matches!(
                        state.get(&base),
                        Some(ValState::StackPtr { .. } | ValState::StackPtrUnknown(_))
                    ) =>
            {
                let dst = val_to_sink_dst(state.get(&base).copied());
                out.sites.push(SinkSite {
                    dst: if base == 31 {
                        SinkDst::StackUnknown(Some(0))
                    } else {
                        dst
                    },
                    sink_kind: BoundsSinkKind::StackIndexedWrite,
                    len: SinkLen::Unknown,
                    unsigned_len: true,
                    dominated_by_guards: false,
                });
                return;
            }
            _ => {}
        }
    }
}

fn apply_arm64_index_extend(val: Option<ValState>, style: ShiftStyle) -> Option<ValState> {
    let v = val?;
    match style {
        ShiftStyle::UXTW => match v {
            ValState::Arg { arg, ext } => Some(ValState::Arg {
                arg,
                ext: match ext {
                    ValExt::ZeroExt(w) => ValExt::ZeroExt(w.min(32)),
                    _ => ValExt::ZeroExt(32),
                },
            }),
            ValState::LeqArg { arg, mask, ext } => Some(ValState::LeqArg {
                arg,
                mask: mask.map(|m| m & 0xFFFF_FFFF),
                ext: match ext {
                    ValExt::ZeroExt(w) => ValExt::ZeroExt(w.min(32)),
                    _ => ValExt::ZeroExt(32),
                },
            }),
            ValState::Const(c) => Some(ValState::Const(c & 0xFFFF_FFFF)),
            _ => None,
        },
        ShiftStyle::SXTW => match v {
            ValState::Arg { arg, .. } => Some(ValState::Arg {
                arg,
                ext: ValExt::SignExt(32),
            }),
            ValState::Const(c) => Some(ValState::Const(sign_extend_bits(c, 32) as u64)),
            _ => None,
        },
        _ => Some(v),
    }
}

fn loop_branch_continuation_cond(
    blk: &BasicBlock,
    lp: &NaturalLoop,
    cfg: &CfgInfo,
    raw_cond: CmpOp,
) -> Option<CmpOp> {
    let last = blk.insns.last()?;
    let FlowKind::CondBranch(Some(tgt_va)) = last.flow else {
        return None;
    };
    let fall_va = last.end_va();
    let tgt_idx = cfg.index.get(&tgt_va).copied()?;
    let fall_idx = cfg.index.get(&fall_va).copied()?;
    let tgt_in = lp.body.contains(&tgt_idx);
    let fall_in = lp.body.contains(&fall_idx);
    match (tgt_in, fall_in) {
        (true, false) => Some(raw_cond),
        (false, true) => Some(raw_cond.negate()),
        _ => None,
    }
}

fn verify_loop_start_and_alignment(
    start_val: Option<ValState>,
    bound_val: Option<ValState>,
    step: u64,
) -> (bool, bool) {
    if step == 0 {
        return (false, false);
    }
    let step_pow2 = step.is_power_of_two();
    match start_val {
        Some(ValState::Const(0)) => {
            let bound_div = match bound_val {
                _ if step == 1 => true,
                Some(ValState::Const(c)) => c % step == 0,
                Some(ValState::LeqArg { mask: Some(m), .. }) if step_pow2 => (m & (step - 1)) == 0,
                _ => false,
            };
            (true, bound_div)
        }
        Some(ValState::LeqArg {
            arg: a_start,
            mask: Some(m_start),
            ..
        }) => {
            let (leq_ok, m_bound) = match bound_val {
                Some(ValState::Arg { arg: a_b, .. }) if a_b == a_start => (true, u64::MAX),
                Some(ValState::LeqArg {
                    arg: a_b,
                    mask: Some(mb),
                    ..
                }) if a_b == a_start && (m_start & !mb) == 0 => (true, mb),
                _ => (false, 0),
            };
            if !leq_ok {
                return (false, false);
            }
            let aligned = step == 1
                || (step_pow2 && (m_start & (step - 1)) == 0 && (m_bound & (step - 1)) == 0);
            (true, aligned)
        }
        _ => (false, false),
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_loop_sink_len(
    cont_cond: CmpOp,
    is_pretested: bool,
    start_val: Option<ValState>,
    bound_val: Option<ValState>,
    step: u64,
    scale: u64,
    access_bytes: u64,
    cmp_width: u8,
    loop_has_skip: bool,
    arg_guards: &ArgGuards,
) -> (SinkLen, bool) {
    let unsigned_len = !matches!(
        cont_cond,
        CmpOp::Less | CmpOp::LessOrEqual | CmpOp::Greater | CmpOp::GreaterOrEqual
    );

    let (start_ok, div_by_step) = verify_loop_start_and_alignment(start_val, bound_val, step);
    if !start_ok {
        return (SinkLen::Unknown, unsigned_len);
    }

    let narrowed_bound = bound_val.and_then(|v| narrow_val_to_width(v, cmp_width));

    match cont_cond {
        CmpOp::Below | CmpOp::Less => {
            let dec = if div_by_step { step } else { 1 };
            let extra = access_bytes.saturating_sub(dec.saturating_mul(scale));
            let min_b = if is_pretested { 0 } else { access_bytes };
            let len = match narrowed_bound {
                Some(ValState::Const(imm)) => {
                    if imm == 0 {
                        SinkLen::Const(min_b)
                    } else {
                        let max_i = imm.saturating_sub(dec);
                        SinkLen::Const(
                            max_i
                                .saturating_mul(scale)
                                .saturating_add(access_bytes)
                                .max(min_b),
                        )
                    }
                }
                other => val_to_sink_len(other, scale, extra, min_b),
            };
            (len, unsigned_len)
        }
        CmpOp::Ne => {
            if !div_by_step {
                return (SinkLen::Unknown, unsigned_len);
            }
            let zero_trip_safe = is_pretested || loop_has_skip || match narrowed_bound {
                Some(ValState::Const(c)) => c > 0,
                Some(ValState::Arg { arg, .. }) => {
                    arg_guards[usize::from(arg)].by_width.iter().any(
                        |g| matches!(g, Some((BoundsGuardKind::UnsignedRange, lo, _)) if *lo >= 1),
                    )
                }
                _ => false,
            };
            if !zero_trip_safe {
                return (SinkLen::Unknown, unsigned_len);
            }
            let extra = access_bytes.saturating_sub(step.saturating_mul(scale));
            let min_b = if is_pretested { 0 } else { access_bytes };
            let len = match narrowed_bound {
                Some(ValState::Const(imm)) => {
                    if imm == 0 {
                        SinkLen::Const(0)
                    } else {
                        let max_i = imm.saturating_sub(step);
                        SinkLen::Const(
                            max_i
                                .saturating_mul(scale)
                                .saturating_add(access_bytes)
                                .max(min_b),
                        )
                    }
                }
                other => val_to_sink_len(other, scale, extra, min_b),
            };
            (len, unsigned_len)
        }
        CmpOp::BelowOrEqual | CmpOp::LessOrEqual => {
            let len = match narrowed_bound {
                Some(ValState::Const(imm)) => {
                    SinkLen::Const(imm.saturating_mul(scale).saturating_add(access_bytes))
                }
                other => val_to_sink_len(other, scale, access_bytes, access_bytes),
            };
            (len, unsigned_len)
        }
        _ => (SinkLen::Unknown, unsigned_len),
    }
}

fn narrow_val_to_width(v: ValState, cmp_width: u8) -> Option<ValState> {
    if cmp_width == 64 {
        return Some(v);
    }
    let mask = width_mask(cmp_width);
    match v {
        ValState::Const(c) => Some(ValState::Const(c & mask)),
        ValState::Arg { arg, ext } => match ext {
            ValExt::ZeroExt(w) if w <= cmp_width => Some(ValState::Arg { arg, ext }),
            _ => None,
        },
        ValState::LeqArg { arg, mask: m, ext } => match ext {
            ValExt::ZeroExt(w) if w <= cmp_width => Some(ValState::LeqArg { arg, mask: m, ext }),
            _ => None,
        },
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct LoopCmpInfo {
    r0: u16,
    r1: Option<u16>,
    imm: Option<u64>,
    cmp_width: u8,
    cont_cond: CmpOp,
    is_pretested: bool,
    cmp_blk: usize,
    cmp_idx: usize,
}

#[derive(Clone, Copy)]
struct LoopStore {
    va: u64,
    blk_idx: usize,
    insn_idx: usize,
    dst: SinkDst,
    base_reg: Option<u16>,
    idx_reg: u16,
    scale: u64,
    access_bytes: u32,
    is_ptr_walk: bool,
    ptr_start_off: Option<i32>,
    is_post_index: bool,
}

#[allow(clippy::too_many_arguments)]
fn loop_cmp_order_valid(
    func: &Function,
    lp: &NaturalLoop,
    cfg: &CfgInfo,
    ci: LoopCmpInfo,
    st_blk: usize,
    st_idx: usize,
    inc_blk: usize,
    inc_idx: usize,
    is_post_index: bool,
) -> bool {
    if ci.is_pretested {
        return st_blk != lp.header;
    }

    if !lp.is_natural {
        if st_blk != inc_blk {
            return false;
        }
        let st_before_inc = if is_post_index {
            st_idx == inc_idx
        } else {
            st_idx < inc_idx
        };
        if !st_before_inc {
            return false;
        }
        if inc_blk == ci.cmp_blk {
            return inc_idx < ci.cmp_idx;
        }
        let mut visited: BTreeSet<usize> = BTreeSet::new();
        let mut stack: Vec<usize> = Vec::new();
        for &succ_va in &func.blocks[inc_blk].succs {
            if let Some(&s) = cfg.index.get(&succ_va)
                && lp.body.contains(&s)
                && s != ci.cmp_blk
                && visited.insert(s)
            {
                stack.push(s);
            }
        }
        while let Some(cur) = stack.pop() {
            if cur == st_blk || cur == lp.header {
                return false;
            }
            for &succ_va in &func.blocks[cur].succs {
                if let Some(&s) = cfg.index.get(&succ_va)
                    && lp.body.contains(&s)
                    && s != ci.cmp_blk
                    && visited.insert(s)
                {
                    stack.push(s);
                }
            }
        }
        return true;
    }

    if st_blk == ci.cmp_blk {
        if inc_blk != ci.cmp_blk {
            return false;
        }
        let st_before_inc = if is_post_index {
            st_idx == inc_idx
        } else {
            st_idx < inc_idx
        };
        return st_before_inc && inc_idx < ci.cmp_idx;
    }

    if inc_blk == ci.cmp_blk && inc_idx >= ci.cmp_idx {
        return false;
    }

    if st_blk == inc_blk {
        let mut visited: BTreeSet<usize> = BTreeSet::new();
        let mut stack: Vec<usize> = Vec::new();
        for &succ_va in &func.blocks[inc_blk].succs {
            if let Some(&s) = cfg.index.get(&succ_va)
                && lp.body.contains(&s)
                && s != ci.cmp_blk
                && visited.insert(s)
            {
                stack.push(s);
            }
        }
        while let Some(cur) = stack.pop() {
            if cur == lp.header {
                return false;
            }
            for &succ_va in &func.blocks[cur].succs {
                if let Some(&s) = cfg.index.get(&succ_va)
                    && lp.body.contains(&s)
                    && s != ci.cmp_blk
                    && visited.insert(s)
                {
                    stack.push(s);
                }
            }
        }
        return true;
    }

    let mut visited: BTreeSet<usize> = BTreeSet::new();
    let mut stack: Vec<usize> = Vec::new();
    for &succ_va in &func.blocks[st_blk].succs {
        if let Some(&s) = cfg.index.get(&succ_va)
            && lp.body.contains(&s)
            && s != inc_blk
            && visited.insert(s)
        {
            stack.push(s);
        }
    }
    while let Some(cur) = stack.pop() {
        if cur == ci.cmp_blk || cur == lp.header {
            return false;
        }
        for &succ_va in &func.blocks[cur].succs {
            if let Some(&s) = cfg.index.get(&succ_va)
                && lp.body.contains(&s)
                && s != inc_blk
                && visited.insert(s)
            {
                stack.push(s);
            }
        }
    }

    if inc_blk != ci.cmp_blk {
        let mut visited2: BTreeSet<usize> = BTreeSet::new();
        let mut stack2: Vec<usize> = Vec::new();
        for &succ_va in &func.blocks[inc_blk].succs {
            if let Some(&s) = cfg.index.get(&succ_va)
                && lp.body.contains(&s)
                && s != ci.cmp_blk
                && visited2.insert(s)
            {
                stack2.push(s);
            }
        }
        while let Some(cur) = stack2.pop() {
            if cur == lp.header {
                return false;
            }
            for &succ_va in &func.blocks[cur].succs {
                if let Some(&s) = cfg.index.get(&succ_va)
                    && lp.body.contains(&s)
                    && s != ci.cmp_blk
                    && visited2.insert(s)
                {
                    stack2.push(s);
                }
            }
        }
    }

    true
}

#[allow(clippy::too_many_arguments)]
fn loop_inc_can_precede_store(
    func: &Function,
    lp: &NaturalLoop,
    cfg: &CfgInfo,
    inc_blk: usize,
    inc_idx: usize,
    st_blk: usize,
    st_idx: usize,
    is_post_index: bool,
) -> bool {
    if !lp.is_natural {
        if inc_blk != st_blk {
            return true;
        }
        return if is_post_index {
            inc_idx != st_idx
        } else {
            st_idx >= inc_idx
        };
    }

    if inc_blk == st_blk {
        if is_post_index {
            if inc_idx < st_idx {
                return true;
            }
        } else if inc_idx <= st_idx {
            return true;
        }
    }

    let mut visited: BTreeSet<usize> = BTreeSet::new();
    let mut stack: Vec<usize> = Vec::new();
    for &succ_va in &func.blocks[inc_blk].succs {
        if let Some(&s) = cfg.index.get(&succ_va)
            && lp.body.contains(&s)
            && s != lp.header
            && visited.insert(s)
        {
            stack.push(s);
        }
    }
    while let Some(cur) = stack.pop() {
        if cur == st_blk {
            return true;
        }
        for &succ_va in &func.blocks[cur].succs {
            if let Some(&s) = cfg.index.get(&succ_va)
                && lp.body.contains(&s)
                && s != lp.header
                && visited.insert(s)
            {
                stack.push(s);
            }
        }
    }
    false
}

fn compute_ptr_walk_sink_len(
    cont_cond: CmpOp,
    is_pretested: bool,
    loop_has_skip: bool,
    start_off: i32,
    end_off: i32,
    step: u64,
    access_bytes: u32,
) -> (SinkLen, bool) {
    if end_off < start_off
        || step == 0
        || !matches!(cont_cond, CmpOp::Below | CmpOp::Ne | CmpOp::BelowOrEqual)
    {
        return (SinkLen::Unknown, true);
    }
    let span = (end_off - start_off) as u64;
    if cont_cond == CmpOp::Ne
        && (!span.is_multiple_of(step) || !(is_pretested || loop_has_skip || span > 0))
    {
        return (SinkLen::Unknown, true);
    }
    let min_b = if is_pretested {
        0
    } else {
        u64::from(access_bytes)
    };
    let extra = match cont_cond {
        CmpOp::BelowOrEqual => u64::from(access_bytes),
        CmpOp::Ne => u64::from(access_bytes).saturating_sub(step),
        CmpOp::Below => {
            let dec = if span.is_multiple_of(step) { step } else { 1 };
            u64::from(access_bytes).saturating_sub(dec)
        }
        _ => return (SinkLen::Unknown, true),
    };
    (SinkLen::Const(span.saturating_add(extra).max(min_b)), true)
}

#[allow(clippy::too_many_arguments)]
fn analyze_loop_x86(
    func: &Function,
    decoded_x86: Option<&DecodedX86Fn>,
    lp: &NaturalLoop,
    cfg: &CfgInfo,
    frame: &FrameInfo,
    header_state: &ValMap,
    pre_header_state: &ValMap,
    dom_by_guards: bool,
    loop_has_skip: bool,
    arg_guards: &ArgGuards,
    out: &mut SinkDiscovery,
    loop_covered_store_vas: &mut HashSet<u64>,
    x86_info: &mut InstructionInfoFactory,
) {
    let key = x86_reg_key;
    let mut written_regs: HashSet<u16> = HashSet::new();
    let mut write_count: HashMap<u16, u32> = HashMap::new();
    let mut has_nonstack_load = false;
    let mut stack_stores: Vec<LoopStore> = Vec::new();
    let mut idx_steps: HashMap<u16, (u64, usize, usize)> = HashMap::new();

    for &b_idx in &lp.body {
        for (i_idx, insn) in func.blocks[b_idx].insns.iter().enumerate() {
            if !insn.is_valid() {
                continue;
            }
            let ins = match decoded_x86.and_then(|d| d.blocks[b_idx][i_idx]) {
                Some(i) => i,
                None => {
                    let mut dec =
                        IcedDecoder::with_ip(64, insn.raw(), insn.va, DecoderOptions::NONE);
                    let i = dec.decode();
                    if i.is_invalid() {
                        continue;
                    }
                    i
                }
            };
            let info = x86_info.info(&ins);
            for r in info.used_registers() {
                if x86_access_writes(r.access()) {
                    let k = key(r.register());
                    written_regs.insert(k);
                    *write_count.entry(k).or_insert(0) += 1;
                }
            }

            for op in 0..ins.op_count() {
                if ins.op_kind(op) == OpKind::Memory
                    && !matches!(ins.mnemonic(), IcedMnemonic::Lea)
                    && x86_access_reads(info.op_access(op))
                    && !matches!(
                        ins.memory_base().full_register(),
                        IcedReg::RBP | IcedReg::RSP
                    )
                {
                    has_nonstack_load = true;
                }
            }

            match ins.mnemonic() {
                IcedMnemonic::Inc if ins.op_count() == 1 && ins.op0_kind() == OpKind::Register => {
                    idx_steps.insert(key(ins.op0_register()), (1, b_idx, i_idx));
                }
                IcedMnemonic::Add if ins.op_count() == 2 && ins.op0_kind() == OpKind::Register => {
                    if let Some(step) = x86_op_imm_u64(&ins, 1)
                        && (1..=64).contains(&step)
                    {
                        idx_steps.insert(key(ins.op0_register()), (step, b_idx, i_idx));
                    }
                }
                IcedMnemonic::Lea
                    if ins.op_count() == 2
                        && ins.op0_kind() == OpKind::Register
                        && ins.op1_kind() == OpKind::Memory
                        && !ins.is_ip_rel_memory_operand()
                        && ins.memory_index() == IcedReg::None
                        && key(ins.op0_register()) == key(ins.memory_base()) =>
                {
                    let disp = ins.memory_displacement64() as i64;
                    if (1..=64).contains(&disp) {
                        idx_steps.insert(key(ins.op0_register()), (disp as u64, b_idx, i_idx));
                    }
                }
                _ => {}
            }
        }
    }

    for &b_idx in &lp.body {
        for (i_idx, insn) in func.blocks[b_idx].insns.iter().enumerate() {
            if !insn.is_valid() {
                continue;
            }
            let ins = match decoded_x86.and_then(|d| d.blocks[b_idx][i_idx]) {
                Some(i) => i,
                None => {
                    let mut dec =
                        IcedDecoder::with_ip(64, insn.raw(), insn.va, DecoderOptions::NONE);
                    let i = dec.decode();
                    if i.is_invalid() {
                        continue;
                    }
                    i
                }
            };
            if ins.op_count() < 1
                || ins.op0_kind() != OpKind::Memory
                || ins.is_ip_rel_memory_operand()
            {
                continue;
            }
            let info = x86_info.info(&ins);
            if !x86_access_writes(info.op_access(0)) {
                continue;
            }
            let base = ins.memory_base();
            let idx = ins.memory_index();
            let scale = u64::from(ins.memory_index_scale().max(1));
            let disp = ins.memory_displacement64() as i64;
            let access_bytes = ins.memory_size().size() as u32;
            if access_bytes == 0 {
                continue;
            }

            if idx != IcedReg::None {
                let dst = match frame.x86_canonical_off_state(base, disp, header_state) {
                    X86StackOff::Known(off)
                        if off < frame.local_top && off >= frame.rsp_rel_origin =>
                    {
                        Some(SinkDst::Stack {
                            base_slot: off,
                            off,
                        })
                    }
                    X86StackOff::UnknownRsp => Some(SinkDst::StackUnknown(None)),
                    _ => {
                        if let Some(&ValState::StackPtr {
                            base: slot_base,
                            off: ptr_off,
                        }) = pre_header_state
                            .get(&key(base))
                            .or_else(|| header_state.get(&key(base)))
                        {
                            if let Ok(d) = i32::try_from(disp)
                                && let Some(off) = ptr_off.checked_add(d)
                            {
                                Some(SinkDst::Stack {
                                    base_slot: slot_base,
                                    off,
                                })
                            } else {
                                Some(SinkDst::StackUnknown(Some(slot_base)))
                            }
                        } else {
                            None
                        }
                    }
                };
                if let Some(d) = dst {
                    stack_stores.push(LoopStore {
                        va: insn.va,
                        blk_idx: b_idx,
                        insn_idx: i_idx,
                        dst: d,
                        base_reg: (base != IcedReg::None).then(|| key(base)),
                        idx_reg: key(idx),
                        scale,
                        access_bytes,
                        is_ptr_walk: false,
                        ptr_start_off: None,
                        is_post_index: false,
                    });
                }
            } else if base != IcedReg::None
                && let Some(&ValState::StackPtr {
                    base: slot_base,
                    off: ptr_off,
                }) = pre_header_state.get(&key(base))
                && written_regs.contains(&key(base))
            {
                let dst = if let Ok(d) = i32::try_from(disp)
                    && let Some(off) = ptr_off.checked_add(d)
                {
                    SinkDst::Stack {
                        base_slot: slot_base,
                        off,
                    }
                } else {
                    SinkDst::StackUnknown(Some(slot_base))
                };
                stack_stores.push(LoopStore {
                    va: insn.va,
                    blk_idx: b_idx,
                    insn_idx: i_idx,
                    dst,
                    base_reg: None,
                    idx_reg: key(base),
                    scale: 1,
                    access_bytes,
                    is_ptr_walk: true,
                    ptr_start_off: Some(ptr_off),
                    is_post_index: false,
                });
            }
        }
    }

    if stack_stores.is_empty() {
        return;
    }

    let cmp_info = extract_x86_loop_cmp(func, decoded_x86, lp.latch, lp, cfg, false, x86_info)
        .or_else(|| {
            (lp.header != lp.latch)
                .then(|| {
                    extract_x86_loop_cmp(func, decoded_x86, lp.header, lp, cfg, true, x86_info)
                })
                .flatten()
        });

    let sink_kind = if has_nonstack_load {
        BoundsSinkKind::InlineCopyLoop
    } else {
        BoundsSinkKind::StackIndexedWrite
    };

    for LoopStore {
        va: store_va,
        blk_idx: st_blk,
        insn_idx: st_idx,
        dst,
        base_reg,
        idx_reg,
        scale,
        access_bytes,
        is_ptr_walk,
        ptr_start_off,
        is_post_index,
    } in stack_stores
    {
        loop_covered_store_vas.insert(store_va);

        let base_mutated = !is_ptr_walk && base_reg.is_some_and(|br| written_regs.contains(&br));

        let verified_inc = if !base_mutated && write_count.get(&idx_reg).copied() == Some(1) {
            idx_steps
                .get(&idx_reg)
                .copied()
                .filter(|&(_, inc_blk, inc_idx)| {
                    !loop_inc_can_precede_store(
                        func,
                        lp,
                        cfg,
                        inc_blk,
                        inc_idx,
                        st_blk,
                        st_idx,
                        is_post_index,
                    )
                })
        } else {
            None
        };

        let valid_cmp_step = if let (Some(ci), Some((step, inc_blk, inc_idx))) =
            (cmp_info, verified_inc)
            && loop_cmp_order_valid(
                func,
                lp,
                cfg,
                ci,
                st_blk,
                st_idx,
                inc_blk,
                inc_idx,
                is_post_index,
            ) {
            Some((ci, step))
        } else {
            None
        };

        let (len, unsigned_len) = if is_ptr_walk {
            if let (Some((ci, step)), Some(start_off), SinkDst::Stack { .. }) =
                (valid_cmp_step, ptr_start_off, dst)
                && ci.cmp_width == 64
                && let Some(r1) = ci.r1
            {
                let (bound_reg, cont_cond) = if ci.r0 == idx_reg && !written_regs.contains(&r1) {
                    (Some(r1), ci.cont_cond)
                } else if r1 == idx_reg && !written_regs.contains(&ci.r0) {
                    (Some(ci.r0), ci.cont_cond.swap())
                } else {
                    (None, ci.cont_cond)
                };
                if let Some(br) = bound_reg
                    && let Some(&ValState::StackPtr { off: end_off, .. }) =
                        pre_header_state.get(&br).or_else(|| header_state.get(&br))
                {
                    compute_ptr_walk_sink_len(
                        cont_cond,
                        ci.is_pretested,
                        loop_has_skip,
                        start_off,
                        end_off,
                        step,
                        access_bytes,
                    )
                } else {
                    (SinkLen::Unknown, true)
                }
            } else {
                (SinkLen::Unknown, true)
            }
        } else if let Some((ci, step)) = valid_cmp_step {
            let start_val = pre_header_state.get(&idx_reg).copied();
            if let Some(r1) = ci.r1 {
                let (bound_reg, norm_cond) = if ci.r0 == idx_reg && !written_regs.contains(&r1) {
                    (Some(r1), ci.cont_cond)
                } else if r1 == idx_reg && !written_regs.contains(&ci.r0) {
                    (Some(ci.r0), ci.cont_cond.swap())
                } else {
                    (None, ci.cont_cond)
                };
                if let Some(br) = bound_reg {
                    let bound_val = header_state
                        .get(&br)
                        .copied()
                        .or_else(|| pre_header_state.get(&br).copied());
                    compute_loop_sink_len(
                        norm_cond,
                        ci.is_pretested,
                        start_val,
                        bound_val,
                        step,
                        scale,
                        u64::from(access_bytes),
                        ci.cmp_width,
                        loop_has_skip,
                        arg_guards,
                    )
                } else {
                    (SinkLen::Unknown, true)
                }
            } else if let Some(imm) = ci.imm
                && ci.r0 == idx_reg
            {
                compute_loop_sink_len(
                    ci.cont_cond,
                    ci.is_pretested,
                    start_val,
                    Some(ValState::Const(imm)),
                    step,
                    scale,
                    u64::from(access_bytes),
                    ci.cmp_width,
                    loop_has_skip,
                    arg_guards,
                )
            } else {
                (SinkLen::Unknown, true)
            }
        } else {
            (SinkLen::Unknown, true)
        };

        out.sites.push(SinkSite {
            dst,
            sink_kind,
            len,
            unsigned_len,
            dominated_by_guards: dom_by_guards,
        });
    }
}

fn extract_x86_loop_cmp(
    func: &Function,
    decoded_x86: Option<&DecodedX86Fn>,
    blk_idx: usize,
    lp: &NaturalLoop,
    cfg: &CfgInfo,
    is_pretested: bool,
    x86_info: &mut InstructionInfoFactory,
) -> Option<LoopCmpInfo> {
    let key = x86_reg_key;
    let blk = &func.blocks[blk_idx];
    let mut cmp_reg_reg: Option<(u16, u16, u8, usize)> = None;
    let mut cmp_reg_imm: Option<(u16, u64, u8, usize)> = None;
    let mut raw_cond: Option<CmpOp> = None;

    for (i_idx, insn) in blk.insns.iter().enumerate() {
        if !insn.is_valid() {
            continue;
        }
        let ins = match decoded_x86.and_then(|d| d.blocks[blk_idx][i_idx]) {
            Some(i) => i,
            None => {
                let mut dec = IcedDecoder::with_ip(64, insn.raw(), insn.va, DecoderOptions::NONE);
                let i = dec.decode();
                if i.is_invalid() {
                    continue;
                }
                i
            }
        };
        match ins.mnemonic() {
            IcedMnemonic::Cmp if ins.op_count() == 2 && ins.op0_kind() == OpKind::Register => {
                let Some(w) = x86_reg_bits(ins.op0_register()) else {
                    cmp_reg_reg = None;
                    cmp_reg_imm = None;
                    continue;
                };
                if ins.op1_kind() == OpKind::Register {
                    cmp_reg_reg =
                        Some((key(ins.op0_register()), key(ins.op1_register()), w, i_idx));
                    cmp_reg_imm = None;
                } else if let Some(imm) = x86_op_imm_u64(&ins, 1) {
                    cmp_reg_imm = Some((key(ins.op0_register()), imm, w, i_idx));
                    cmp_reg_reg = None;
                } else {
                    cmp_reg_reg = None;
                    cmp_reg_imm = None;
                }
            }
            m => {
                if let Some(c) = x86_jcc_cond(m) {
                    raw_cond = Some(c);
                } else if ins.rflags_modified() != 0 {
                    cmp_reg_reg = None;
                    cmp_reg_imm = None;
                } else if cmp_reg_reg.is_some() || cmp_reg_imm.is_some() {
                    let info = x86_info.info(&ins);
                    for r in info.used_registers() {
                        if !x86_access_writes(r.access()) {
                            continue;
                        }
                        let rk = key(r.register());
                        if let Some((r0, r1, _, _)) = cmp_reg_reg
                            && (rk == r0 || rk == r1)
                        {
                            cmp_reg_reg = None;
                        }
                        if let Some((r0, _, _, _)) = cmp_reg_imm
                            && rk == r0
                        {
                            cmp_reg_imm = None;
                        }
                    }
                }
            }
        }
    }

    let cont_cond = loop_branch_continuation_cond(blk, lp, cfg, raw_cond?)?;
    if let Some((r0, r1, cmp_width, cmp_idx)) = cmp_reg_reg {
        Some(LoopCmpInfo {
            r0,
            r1: Some(r1),
            imm: None,
            cmp_width,
            cont_cond,
            is_pretested,
            cmp_blk: blk_idx,
            cmp_idx,
        })
    } else if let Some((r0, imm, cmp_width, cmp_idx)) = cmp_reg_imm {
        Some(LoopCmpInfo {
            r0,
            r1: None,
            imm: Some(imm),
            cmp_width,
            cont_cond,
            is_pretested,
            cmp_blk: blk_idx,
            cmp_idx,
        })
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn analyze_loop_arm64(
    func: &Function,
    lp: &NaturalLoop,
    cfg: &CfgInfo,
    frame: &FrameInfo,
    header_state: &ValMap,
    pre_header_state: &ValMap,
    dom_by_guards: bool,
    loop_has_skip: bool,
    arg_guards: &ArgGuards,
    out: &mut SinkDiscovery,
    loop_covered_store_vas: &mut HashSet<u64>,
) {
    let decoder = ArmDecoder::default();
    let mut written_regs: HashSet<u16> = HashSet::new();
    let mut write_count: HashMap<u16, u32> = HashMap::new();
    let mut has_nonstack_load = false;
    let mut sp_written_in_loop = false;
    let mut stack_stores: Vec<LoopStore> = Vec::new();
    let mut idx_steps: HashMap<u16, (u64, usize, usize)> = HashMap::new();
    let mut decoded_stores: Vec<(usize, usize, u64, ArmInsn)> = Vec::new();

    for &b_idx in &lp.body {
        for (i_idx, insn) in func.blocks[b_idx].insns.iter().enumerate() {
            if !insn.is_valid() || insn.len < 4 {
                continue;
            }
            let raw = insn.raw();
            let word = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let mut reader = U8Reader::new(raw);
            let decoded = decoder.decode(&mut reader).ok();
            if arm64_writes_sp(word, decoded.as_ref()) {
                sp_written_in_loop = true;
            }
            let writes = arm64_real_gpr_writes(insn, decoded.as_ref());
            for r in 0..31u16 {
                if writes & (1u32 << r) != 0 {
                    written_regs.insert(r);
                    *write_count.entry(r).or_insert(0) += 1;
                }
            }

            if (word & 0x7F80_0000) == 0x1100_0000 {
                let rd = (word & 0x1F) as u16;
                let rn = ((word >> 5) & 0x1F) as u16;
                let sh = (word >> 22) & 1;
                let imm = u64::from((word >> 10) & 0xFFF) << (12 * sh);
                if rd < 31 && rd == rn && (1..=64).contains(&imm) {
                    idx_steps.insert(rd, (imm, b_idx, i_idx));
                }
            }

            let Some(dec) = decoded else {
                continue;
            };
            if arm64_is_any_load(&dec) {
                has_nonstack_load = true;
            }
            if arm64_is_any_store(&dec) {
                for op in dec.operands {
                    if let ArmOperand::RegPostIndex(base, step) = op
                        && base < 31
                        && step > 0
                    {
                        idx_steps.insert(base, (step as u64, b_idx, i_idx));
                    }
                }
                decoded_stores.push((b_idx, i_idx, insn.va, dec));
            }
        }
    }

    for (b_idx, i_idx, va, dec) in decoded_stores {
        let Some(access_bytes) = arm64_store_byte_width(&dec) else {
            continue;
        };
        for op in dec.operands {
            match op {
                ArmOperand::RegRegOffset(base, idx, _, _, shift) => {
                    let dst = if base == 31 {
                        if sp_written_in_loop {
                            None
                        } else {
                            match frame.arm64_sp_canon_off_state(31, 0, header_state) {
                                Arm64StackOff::Known(off) if off >= 0 && off < frame.local_top => {
                                    Some(SinkDst::Stack {
                                        base_slot: off,
                                        off,
                                    })
                                }
                                _ => None,
                            }
                        }
                    } else if base == 29 && frame.arm64_fp_rel_sp.is_some() {
                        match frame.arm64_sp_canon_off_state(29, 0, header_state) {
                            Arm64StackOff::Known(off) if off >= 0 && off < frame.local_top => {
                                Some(SinkDst::Stack {
                                    base_slot: off,
                                    off,
                                })
                            }
                            _ => None,
                        }
                    } else if let Some(&ValState::StackPtr {
                        base: slot_base,
                        off: ptr_off,
                    }) = pre_header_state
                        .get(&base)
                        .or_else(|| header_state.get(&base))
                    {
                        Some(SinkDst::Stack {
                            base_slot: slot_base,
                            off: ptr_off,
                        })
                    } else {
                        None
                    };
                    if let Some(d) = dst {
                        let scale = 1u64 << u32::from(shift);
                        stack_stores.push(LoopStore {
                            va,
                            blk_idx: b_idx,
                            insn_idx: i_idx,
                            dst: d,
                            base_reg: (base < 31).then_some(base),
                            idx_reg: idx,
                            scale: scale.max(1),
                            access_bytes,
                            is_ptr_walk: false,
                            ptr_start_off: None,
                            is_post_index: false,
                        });
                    }
                }
                ArmOperand::RegPostIndex(base, step) if step > 0 => {
                    if let Some(&ValState::StackPtr {
                        base: slot_base,
                        off: ptr_off,
                    }) = pre_header_state.get(&base)
                    {
                        stack_stores.push(LoopStore {
                            va,
                            blk_idx: b_idx,
                            insn_idx: i_idx,
                            dst: SinkDst::Stack {
                                base_slot: slot_base,
                                off: ptr_off,
                            },
                            base_reg: None,
                            idx_reg: base,
                            scale: 1,
                            access_bytes,
                            is_ptr_walk: true,
                            ptr_start_off: Some(ptr_off),
                            is_post_index: true,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    if stack_stores.is_empty() {
        return;
    }

    let cmp_info = extract_arm64_loop_cmp(func, lp.latch, lp, cfg, false).or_else(|| {
        (lp.header != lp.latch)
            .then(|| extract_arm64_loop_cmp(func, lp.header, lp, cfg, true))
            .flatten()
    });

    let sink_kind = if has_nonstack_load {
        BoundsSinkKind::InlineCopyLoop
    } else {
        BoundsSinkKind::StackIndexedWrite
    };

    for LoopStore {
        va: store_va,
        blk_idx: st_blk,
        insn_idx: st_idx,
        dst,
        base_reg,
        idx_reg,
        scale,
        access_bytes,
        is_ptr_walk,
        ptr_start_off,
        is_post_index,
    } in stack_stores
    {
        loop_covered_store_vas.insert(store_va);

        let base_mutated = !is_ptr_walk && base_reg.is_some_and(|br| written_regs.contains(&br));

        let verified_inc = if !base_mutated && write_count.get(&idx_reg).copied() == Some(1) {
            idx_steps
                .get(&idx_reg)
                .copied()
                .filter(|&(_, inc_blk, inc_idx)| {
                    !loop_inc_can_precede_store(
                        func,
                        lp,
                        cfg,
                        inc_blk,
                        inc_idx,
                        st_blk,
                        st_idx,
                        is_post_index,
                    )
                })
        } else {
            None
        };

        let valid_cmp_step = if let (Some(ci), Some((step, inc_blk, inc_idx))) =
            (cmp_info, verified_inc)
            && loop_cmp_order_valid(
                func,
                lp,
                cfg,
                ci,
                st_blk,
                st_idx,
                inc_blk,
                inc_idx,
                is_post_index,
            ) {
            Some((ci, step))
        } else {
            None
        };

        let (len, unsigned_len) = if is_ptr_walk {
            if let (Some((ci, step)), Some(start_off), SinkDst::Stack { .. }) =
                (valid_cmp_step, ptr_start_off, dst)
                && ci.cmp_width == 64
                && let Some(r1) = ci.r1
            {
                let (bound_reg, cont_cond) = if ci.r0 == idx_reg && !written_regs.contains(&r1) {
                    (Some(r1), ci.cont_cond)
                } else if r1 == idx_reg && !written_regs.contains(&ci.r0) {
                    (Some(ci.r0), ci.cont_cond.swap())
                } else {
                    (None, ci.cont_cond)
                };
                if let Some(br) = bound_reg
                    && let Some(&ValState::StackPtr { off: end_off, .. }) =
                        pre_header_state.get(&br).or_else(|| header_state.get(&br))
                {
                    compute_ptr_walk_sink_len(
                        cont_cond,
                        ci.is_pretested,
                        loop_has_skip,
                        start_off,
                        end_off,
                        step,
                        access_bytes,
                    )
                } else {
                    (SinkLen::Unknown, true)
                }
            } else {
                (SinkLen::Unknown, true)
            }
        } else if let Some((ci, step)) = valid_cmp_step {
            let start_val = pre_header_state.get(&idx_reg).copied();
            if let Some(r1) = ci.r1 {
                let (bound_reg, norm_cond) = if ci.r0 == idx_reg && !written_regs.contains(&r1) {
                    (Some(r1), ci.cont_cond)
                } else if r1 == idx_reg && !written_regs.contains(&ci.r0) {
                    (Some(ci.r0), ci.cont_cond.swap())
                } else {
                    (None, ci.cont_cond)
                };
                if let Some(br) = bound_reg {
                    let bound_val = header_state
                        .get(&br)
                        .copied()
                        .or_else(|| pre_header_state.get(&br).copied());
                    compute_loop_sink_len(
                        norm_cond,
                        ci.is_pretested,
                        start_val,
                        bound_val,
                        step,
                        scale,
                        u64::from(access_bytes),
                        ci.cmp_width,
                        loop_has_skip,
                        arg_guards,
                    )
                } else {
                    (SinkLen::Unknown, true)
                }
            } else if let Some(imm) = ci.imm
                && ci.r0 == idx_reg
            {
                compute_loop_sink_len(
                    ci.cont_cond,
                    ci.is_pretested,
                    start_val,
                    Some(ValState::Const(imm)),
                    step,
                    scale,
                    u64::from(access_bytes),
                    ci.cmp_width,
                    loop_has_skip,
                    arg_guards,
                )
            } else {
                (SinkLen::Unknown, true)
            }
        } else {
            (SinkLen::Unknown, true)
        };

        out.sites.push(SinkSite {
            dst,
            sink_kind,
            len,
            unsigned_len,
            dominated_by_guards: dom_by_guards,
        });
    }
}

fn extract_arm64_loop_cmp(
    func: &Function,
    blk_idx: usize,
    lp: &NaturalLoop,
    cfg: &CfgInfo,
    is_pretested: bool,
) -> Option<LoopCmpInfo> {
    let decoder = ArmDecoder::default();
    let blk = &func.blocks[blk_idx];
    let mut cmp_reg_reg: Option<(u16, u16, u8, usize)> = None;
    let mut cmp_reg_imm: Option<(u16, u64, u8, usize)> = None;
    let mut raw_cond: Option<CmpOp> = None;

    for (i_idx, insn) in blk.insns.iter().enumerate() {
        if !insn.is_valid() || insn.len < 4 {
            continue;
        }
        let raw = insn.raw();
        let word = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let cmp_width: u8 = if (word >> 31) == 0 { 32 } else { 64 };

        if (word & 0x7FE0_001F) == 0x6B00_001F {
            let imm6 = (word >> 10) & 0x3F;
            if imm6 == 0 {
                let rn = ((word >> 5) & 0x1F) as u16;
                let rm = ((word >> 16) & 0x1F) as u16;
                cmp_reg_reg = Some((rn, rm, cmp_width, i_idx));
                cmp_reg_imm = None;
            } else {
                cmp_reg_reg = None;
                cmp_reg_imm = None;
            }
            continue;
        }
        if (word & 0x7F80_001F) == 0x7100_001F {
            let rn = ((word >> 5) & 0x1F) as u16;
            let sh = (word >> 22) & 1;
            let imm = u64::from((word >> 10) & 0xFFF) << (12 * sh);
            if rn < 31 {
                cmp_reg_imm = Some((rn, imm, cmp_width, i_idx));
                cmp_reg_reg = None;
            } else {
                cmp_reg_reg = None;
                cmp_reg_imm = None;
            }
            continue;
        }
        if (word & 0xFF00_0010) == 0x5400_0000 {
            raw_cond = arm64_cond_from_bits(word & 0xF);
            continue;
        }
        let mut reader = U8Reader::new(raw);
        let decoded = decoder.decode(&mut reader).ok();
        if !decoded
            .as_ref()
            .is_some_and(|dec| arm64_opcode_preserves_nzcv(dec.opcode))
        {
            cmp_reg_reg = None;
            cmp_reg_imm = None;
        } else if cmp_reg_reg.is_some() || cmp_reg_imm.is_some() {
            let writes = arm64_real_gpr_writes(insn, decoded.as_ref());
            if let Some((r0, r1, _, _)) = cmp_reg_reg
                && ((r0 < 31 && (writes & (1u32 << r0)) != 0)
                    || (r1 < 31 && (writes & (1u32 << r1)) != 0))
            {
                cmp_reg_reg = None;
            }
            if let Some((r0, _, _, _)) = cmp_reg_imm
                && r0 < 31
                && (writes & (1u32 << r0)) != 0
            {
                cmp_reg_imm = None;
            }
        }
    }

    let cont_cond = loop_branch_continuation_cond(blk, lp, cfg, raw_cond?)?;
    if let Some((r0, r1, cmp_width, cmp_idx)) = cmp_reg_reg {
        Some(LoopCmpInfo {
            r0,
            r1: Some(r1),
            imm: None,
            cmp_width,
            cont_cond,
            is_pretested,
            cmp_blk: blk_idx,
            cmp_idx,
        })
    } else if let Some((r0, imm, cmp_width, cmp_idx)) = cmp_reg_imm {
        Some(LoopCmpInfo {
            r0,
            r1: None,
            imm: Some(imm),
            cmp_width,
            cont_cond,
            is_pretested,
            cmp_blk: blk_idx,
            cmp_idx,
        })
    } else {
        None
    }
}

fn compute_slot_bytes(frame: &FrameInfo, slot_off: i32, all_slot_starts: &BTreeSet<i32>) -> u32 {
    if frame.frame_bytes == 0 || slot_off >= frame.local_top {
        return 0;
    }
    let mut upper = frame.local_top;
    if let Some(&b) = frame.boundary_slots.range((slot_off + 1)..).next() {
        upper = upper.min(b);
    }
    if let Some(&other) = all_slot_starts.range((slot_off + 1)..).next() {
        upper = upper.min(other);
    }
    let dist = upper.saturating_sub(slot_off);
    if dist <= 0 {
        return 0;
    }
    (dist as u32).min(frame.frame_bytes)
}

fn conservative_within_slot_bytes(
    slot_off: i32,
    hard_slot_bytes: u32,
    direct_stack_loads: &BTreeSet<i32>,
    static_stores: &[(i32, u32)],
) -> u32 {
    let hard_end = slot_off.saturating_add(hard_slot_bytes as i32);
    let mut stores_in_slot: Vec<(i32, u32)> = static_stores
        .iter()
        .copied()
        .filter(|&(st_off, _)| st_off >= slot_off && st_off < hard_end)
        .collect();
    stores_in_slot.sort_unstable_by_key(|&(o, _)| o);

    let mut cover_end = slot_off;
    for &(st_off, st_width) in &stores_in_slot {
        if st_off <= cover_end {
            let end = st_off.saturating_add(st_width as i32);
            if end > cover_end {
                cover_end = end;
            }
        }
    }

    let mut cons_upper = hard_end;
    if let Some(&ld_off) = direct_stack_loads.range((slot_off + 1)..hard_end).next() {
        cons_upper = cons_upper.min(ld_off);
    }
    for &(st_off, _) in &stores_in_slot {
        if st_off > slot_off && st_off >= cover_end {
            cons_upper = cons_upper.min(st_off);
            break;
        }
    }

    cons_upper.saturating_sub(slot_off).max(0) as u32
}

struct VerdictResult {
    buf_slot_off: i32,
    buf_slot_bytes: u32,
    guard_arg: u8,
    guard_kind: BoundsGuardKind,
    guard_lo: u64,
    guard_hi: u64,
    sink_kind: BoundsSinkKind,
    verdict: BoundsVerdict,
}

fn pick_guard_without_sinks(arg_guards: &ArgGuards) -> (u8, BoundsGuardKind, u64, u64) {
    for i in 1..=6u8 {
        if let Some((_, kind, lo, hi)) = arg_guards[usize::from(i)].any() {
            return (i, kind, lo, hi);
        }
    }
    (0, BoundsGuardKind::None, 0, 0)
}

fn evaluate_verdict(
    sinks: &SinkDiscovery,
    arg_guards: &ArgGuards,
    frame: &FrameInfo,
    cfg: &CfgInfo,
) -> VerdictResult {
    let mut all_slots: BTreeSet<i32> = sinks.addr_taken_slots.clone();
    for s in &sinks.sites {
        match s.dst {
            SinkDst::Stack { base_slot, .. }
                if base_slot < frame.local_top && base_slot >= frame.rsp_rel_origin =>
            {
                all_slots.insert(base_slot);
            }
            SinkDst::StackUnknown(Some(base_slot))
                if base_slot < frame.local_top && base_slot >= frame.rsp_rel_origin =>
            {
                all_slots.insert(base_slot);
            }
            _ => {}
        }
    }

    let stack_sinks: Vec<&SinkSite> = sinks
        .sites
        .iter()
        .filter(|s| !matches!(s.dst, SinkDst::NonStack))
        .collect();

    let chosen_arg = stack_sinks
        .iter()
        .copied()
        .chain(sinks.sites.iter())
        .find_map(|s| match s.len {
            SinkLen::Arg { arg, .. } | SinkLen::LeqArg { arg, .. }
                if arg_guards[usize::from(arg)].any().is_some() =>
            {
                Some(arg)
            }
            _ => None,
        })
        .or_else(|| (1..=6u8).find(|&i| arg_guards[usize::from(i)].any().is_some()))
        .unwrap_or(0);

    let (guard_kind, guard_lo, guard_hi) = if chosen_arg != 0 {
        arg_guards[usize::from(chosen_arg)]
            .any()
            .map_or((BoundsGuardKind::None, 0, 0), |(_, k, lo, hi)| (k, lo, hi))
    } else {
        (BoundsGuardKind::None, 0, 0)
    };
    let guard_arg = if guard_kind == BoundsGuardKind::None {
        0
    } else {
        chosen_arg
    };

    let sink_kind = stack_sinks
        .iter()
        .copied()
        .find(|s| s.sink_kind != BoundsSinkKind::None)
        .or_else(|| {
            sinks
                .sites
                .iter()
                .find(|s| s.sink_kind != BoundsSinkKind::None)
        })
        .map_or(BoundsSinkKind::None, |s| s.sink_kind);

    let primary_slot = all_slots
        .iter()
        .copied()
        .find(|&slot| {
            stack_sinks.iter().any(|s| match s.dst {
                SinkDst::Stack { base_slot, .. } => base_slot == slot,
                SinkDst::StackUnknown(Some(b)) => b == slot,
                _ => false,
            })
        })
        .or_else(|| all_slots.iter().next().copied());

    let (mut buf_slot_off, mut buf_slot_bytes) = if frame.has_dynamic_alloca {
        (0i32, 0u32)
    } else if let Some(slot) = primary_slot {
        let sz = compute_slot_bytes(frame, slot, &all_slots);
        if sz > 0 { (slot, sz) } else { (0, 0) }
    } else {
        (0, 0)
    };

    if cfg.has_truncated_loop
        || sinks.dataflow_incomplete
        || frame.has_dynamic_alloca
        || buf_slot_bytes == 0
        || (stack_sinks.is_empty() && sinks.static_stores.is_empty())
    {
        return VerdictResult {
            buf_slot_off,
            buf_slot_bytes,
            guard_arg,
            guard_kind,
            guard_lo,
            guard_hi,
            sink_kind,
            verdict: BoundsVerdict::Unknown,
        };
    }

    let mut any_exceeds = false;
    let mut any_signed_bypass = false;
    let mut all_proven_within = !stack_sinks.is_empty();
    let mut any_guarded_by_chosen_arg = false;
    let mut offending_slot: Option<(i32, u32)> = None;

    for s in &stack_sinks {
        let (slot_off, slot_hard_bytes, rem_hard_cap, rem_cons_cap) = match s.dst {
            SinkDst::NonStack => continue,
            SinkDst::StackUnknown(_) => {
                all_proven_within = false;
                continue;
            }
            SinkDst::Stack { base_slot, off } => {
                let encl_slot = if base_slot < frame.local_top && base_slot >= frame.rsp_rel_origin
                {
                    base_slot
                } else if let Some(&prev) = all_slots.range(..=off).next_back() {
                    prev
                } else {
                    all_proven_within = false;
                    continue;
                };
                let hard_bytes = compute_slot_bytes(frame, encl_slot, &all_slots);
                if hard_bytes == 0 {
                    all_proven_within = false;
                    continue;
                }
                let hard_end = encl_slot.saturating_add(hard_bytes as i32);
                let cons_bytes = conservative_within_slot_bytes(
                    encl_slot,
                    hard_bytes,
                    &sinks.direct_stack_loads,
                    &sinks.static_stores,
                );
                let cons_end = encl_slot.saturating_add(cons_bytes as i32);

                if off < encl_slot || off >= hard_end {
                    let writes_nonzero = !matches!(s.len, SinkLen::Const(0));
                    if writes_nonzero {
                        any_exceeds = true;
                        offending_slot.get_or_insert((encl_slot, hard_bytes));
                    }
                    all_proven_within = false;
                    continue;
                }

                let rem_hard = (hard_end - off) as u64;
                let rem_cons = cons_end.saturating_sub(off).max(0) as u64;
                (encl_slot, hard_bytes, rem_hard, rem_cons)
            }
        };

        match s.len {
            SinkLen::Unbounded => {
                any_exceeds = true;
                all_proven_within = false;
                offending_slot.get_or_insert((slot_off, slot_hard_bytes));
            }
            SinkLen::Const(n) => {
                if n > rem_hard_cap {
                    any_exceeds = true;
                    all_proven_within = false;
                    offending_slot.get_or_insert((slot_off, slot_hard_bytes));
                } else if n > rem_cons_cap {
                    all_proven_within = false;
                }
            }
            SinkLen::Arg {
                arg,
                scale,
                extra_bytes,
                min_bytes,
                val_width,
                val_ext,
            } => {
                if !s.dominated_by_guards {
                    all_proven_within = false;
                    continue;
                }
                let g = &arg_guards[usize::from(arg)];
                if let Some((_gw, _gk, _lo, hi)) = g.matching_unsigned_for_sink(val_width, val_ext)
                {
                    let max_bytes = hi
                        .saturating_mul(scale)
                        .saturating_add(extra_bytes)
                        .max(min_bytes);
                    if max_bytes > rem_hard_cap {
                        any_exceeds = true;
                        all_proven_within = false;
                        offending_slot.get_or_insert((slot_off, slot_hard_bytes));
                    } else if max_bytes > rem_cons_cap {
                        all_proven_within = false;
                    } else if arg == guard_arg {
                        any_guarded_by_chosen_arg = true;
                    }
                } else if g.matching_signed_bypass(val_width, val_ext).is_some() {
                    if s.unsigned_len || matches!(val_ext, ValExt::SignExt(_)) {
                        any_signed_bypass = true;
                        offending_slot.get_or_insert((slot_off, slot_hard_bytes));
                    }
                    all_proven_within = false;
                } else {
                    all_proven_within = false;
                }
            }
            SinkLen::LeqArg {
                arg,
                scale,
                extra_bytes,
                min_bytes,
                val_width,
                val_ext,
            } => {
                if !s.dominated_by_guards {
                    all_proven_within = false;
                    continue;
                }
                let g = &arg_guards[usize::from(arg)];
                if let Some((_gw, _gk, _lo, hi)) = g.matching_unsigned_for_sink(val_width, val_ext)
                {
                    let max_bytes = hi
                        .saturating_mul(scale)
                        .saturating_add(extra_bytes)
                        .max(min_bytes);
                    if max_bytes > rem_hard_cap || max_bytes > rem_cons_cap {
                        all_proven_within = false;
                    } else if arg == guard_arg {
                        any_guarded_by_chosen_arg = true;
                    }
                } else if g.matching_signed_bypass(val_width, val_ext).is_some() {
                    if s.unsigned_len {
                        any_signed_bypass = true;
                        offending_slot.get_or_insert((slot_off, slot_hard_bytes));
                    }
                    all_proven_within = false;
                } else {
                    all_proven_within = false;
                }
            }
            SinkLen::Unknown => {
                all_proven_within = false;
            }
        }
    }

    for &(st_off, st_width) in &sinks.static_stores {
        let st_end = st_off.saturating_add(st_width as i32);
        let hard_upper = frame
            .boundary_slots
            .range((st_off + 1)..)
            .next()
            .copied()
            .unwrap_or(frame.local_top)
            .min(frame.local_top);
        if st_end > hard_upper {
            any_exceeds = true;
            all_proven_within = false;
            if let Some(&slot_off) = all_slots.range(..=st_off).next_back() {
                let hard_bytes = compute_slot_bytes(frame, slot_off, &all_slots);
                if hard_bytes > 0 {
                    offending_slot.get_or_insert((slot_off, hard_bytes));
                }
            }
        } else if let Some(&slot_off) = all_slots.range(..=st_off).next_back() {
            let hard_bytes = compute_slot_bytes(frame, slot_off, &all_slots);
            let slot_end = slot_off.saturating_add(hard_bytes as i32);
            if hard_bytes > 0 && st_off < slot_end && st_end > slot_end {
                all_proven_within = false;
            }
        }
    }

    if let Some((off_slot, off_bytes)) = offending_slot {
        buf_slot_off = off_slot;
        buf_slot_bytes = off_bytes;
    }

    let verdict = if any_exceeds {
        BoundsVerdict::ExceedsStackSlot
    } else if any_signed_bypass {
        BoundsVerdict::SignedGuardBypass
    } else if all_proven_within && any_guarded_by_chosen_arg {
        BoundsVerdict::WithinStackSlot
    } else {
        BoundsVerdict::Unknown
    };

    VerdictResult {
        buf_slot_off,
        buf_slot_bytes,
        guard_arg,
        guard_kind,
        guard_lo,
        guard_hi,
        sink_kind,
        verdict,
    }
}

fn x86_access_reads(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn x86_access_writes(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn x86_op_imm_u64(ins: &IcedInsn, op: u32) -> Option<u64> {
    match ins.op_kind(op) {
        OpKind::Immediate8 => Some(u64::from(ins.immediate8())),
        OpKind::Immediate16 => Some(u64::from(ins.immediate16())),
        OpKind::Immediate32 => Some(u64::from(ins.immediate32())),
        OpKind::Immediate64 => Some(ins.immediate64()),
        OpKind::Immediate8to16 => Some(u64::from(ins.immediate8to16() as u16)),
        OpKind::Immediate8to32 => Some(u64::from(ins.immediate8to32() as u32)),
        OpKind::Immediate8to64 => Some(ins.immediate8to64() as u64),
        OpKind::Immediate32to64 => Some(ins.immediate32to64() as u64),
        _ => None,
    }
}

fn x86_jcc_cond(m: IcedMnemonic) -> Option<CmpOp> {
    match m {
        IcedMnemonic::Je => Some(CmpOp::Eq),
        IcedMnemonic::Jne => Some(CmpOp::Ne),
        IcedMnemonic::Jb => Some(CmpOp::Below),
        IcedMnemonic::Jae => Some(CmpOp::AboveOrEqual),
        IcedMnemonic::Jbe => Some(CmpOp::BelowOrEqual),
        IcedMnemonic::Ja => Some(CmpOp::Above),
        IcedMnemonic::Jl => Some(CmpOp::Less),
        IcedMnemonic::Jge => Some(CmpOp::GreaterOrEqual),
        IcedMnemonic::Jle => Some(CmpOp::LessOrEqual),
        IcedMnemonic::Jg => Some(CmpOp::Greater),
        IcedMnemonic::Js => Some(CmpOp::Sign),
        IcedMnemonic::Jns => Some(CmpOp::NotSign),
        _ => None,
    }
}

fn x86_setcc_cond(m: IcedMnemonic) -> Option<CmpOp> {
    match m {
        IcedMnemonic::Sete => Some(CmpOp::Eq),
        IcedMnemonic::Setne => Some(CmpOp::Ne),
        IcedMnemonic::Setb => Some(CmpOp::Below),
        IcedMnemonic::Setae => Some(CmpOp::AboveOrEqual),
        IcedMnemonic::Setbe => Some(CmpOp::BelowOrEqual),
        IcedMnemonic::Seta => Some(CmpOp::Above),
        IcedMnemonic::Setl => Some(CmpOp::Less),
        IcedMnemonic::Setge => Some(CmpOp::GreaterOrEqual),
        IcedMnemonic::Setle => Some(CmpOp::LessOrEqual),
        IcedMnemonic::Setg => Some(CmpOp::Greater),
        IcedMnemonic::Sets => Some(CmpOp::Sign),
        IcedMnemonic::Setns => Some(CmpOp::NotSign),
        _ => None,
    }
}

fn arm64_cond_from_bits(bits: u32) -> Option<CmpOp> {
    match bits & 0xF {
        0x0 => Some(CmpOp::Eq),
        0x1 => Some(CmpOp::Ne),
        0x2 => Some(CmpOp::AboveOrEqual),
        0x3 => Some(CmpOp::Below),
        0x4 => Some(CmpOp::Sign),
        0x5 => Some(CmpOp::NotSign),
        0x8 => Some(CmpOp::Above),
        0x9 => Some(CmpOp::BelowOrEqual),
        0xA => Some(CmpOp::GreaterOrEqual),
        0xB => Some(CmpOp::Less),
        0xC => Some(CmpOp::Greater),
        0xD => Some(CmpOp::LessOrEqual),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_disasm::{AnalysisInput, Seed, SeedKind, analyze};
    use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
    use lyse_proto::token::lookup_safe_token;

    fn make_import_sym(va: u64, name: &str) -> (u64, RedactedSymMeta) {
        (
            va,
            RedactedSymMeta {
                handle: Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::Va(va), name.as_bytes()),
                safe_token: lookup_safe_token(name),
                is_import: true,
                is_noreturn: false,
                name_file_off: 0,
                name_len: 0,
            },
        )
    }

    fn run_bounds_x86(code: &[u8], syms: &HashMap<u64, RedactedSymMeta>) -> Option<FnBoundsRecord> {
        let va = 0x401000u64;
        let mut input = AnalysisInput::new(Isa::X86_64, va, code);
        input.seeds.push(Seed {
            va,
            kind: SeedKind::Symbol,
        });
        let a = analyze(&input);
        let mut ctx = BoundsCtx::new(&a.functions, TargetFormatIsa::ElfX86_64);
        let func = a
            .functions
            .iter()
            .find(|f| f.entry_va == va)
            .expect("function recovered");
        analyze_fn_bounds(func, TargetFormatIsa::ElfX86_64, false, syms, &mut ctx)
    }

    fn run_bounds_arm64(
        words: &[u32],
        syms: &HashMap<u64, RedactedSymMeta>,
    ) -> Option<FnBoundsRecord> {
        let mut code = Vec::with_capacity(words.len() * 4);
        for &w in words {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let va = 0x400000u64;
        let mut input = AnalysisInput::new(Isa::Aarch64, va, &code);
        input.seeds.push(Seed {
            va,
            kind: SeedKind::Symbol,
        });
        let a = analyze(&input);
        let mut ctx = BoundsCtx::new(&a.functions, TargetFormatIsa::ElfAarch64);
        let func = a
            .functions
            .iter()
            .find(|f| f.entry_va == va)
            .expect("arm64 function recovered");
        analyze_fn_bounds(func, TargetFormatIsa::ElfAarch64, false, syms, &mut ctx)
    }

    fn push_rel32_call(code: &mut Vec<u8>, base_va: u64, target_va: u64) {
        let call_va = base_va + code.len() as u64;
        let rel = (target_va as i64 - (call_va as i64 + 5)) as i32;
        code.push(0xe8);
        code.extend_from_slice(&rel.to_le_bytes());
    }

    fn build_x86_memcpy_fn(guard: &[u8]) -> (Vec<u8>, HashMap<u64, RedactedSymMeta>) {
        let mut code = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x40];
        code.extend_from_slice(guard);
        code.extend_from_slice(&[0x48, 0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x8d, 0x7d, 0xc0]);
        push_rel32_call(&mut code, 0x401000, 0x402000);
        code.extend_from_slice(&[0xc9, 0xc3]);
        code.extend_from_slice(&[0xb8, 0xff, 0xff, 0xff, 0xff, 0xc9, 0xc3]);

        let syms = HashMap::from([make_import_sym(0x402000, "memcpy")]);
        (code, syms)
    }

    #[test]
    fn clean_guarded_stack_copy_within_stack_slot() {
        let guard = [0x48, 0x83, 0xfe, 0x40, 0x77, 17];
        let (code, syms) = build_x86_memcpy_fn(&guard);
        let rec = run_bounds_x86(&code, &syms).expect("bounds emitted");
        assert_eq!(rec.frame_bytes, 64);
        assert_eq!(rec.buf_slot_off, -64);
        assert_eq!(rec.buf_slot_bytes, 64);
        assert_eq!(rec.guard_arg, 2);
        assert_eq!(rec.guard_kind, BoundsGuardKind::UnsignedMax);
        assert_eq!(rec.guard_lo, 0);
        assert_eq!(rec.guard_hi, 64);
        assert_eq!(rec.sink_kind, BoundsSinkKind::Memcpy);
        assert_eq!(rec.verdict, BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn off_by_one_guard_exceeds_stack_slot() {
        let guard = [0x48, 0x83, 0xfe, 0x41, 0x77, 17];
        let (code, syms) = build_x86_memcpy_fn(&guard);
        let rec = run_bounds_x86(&code, &syms).expect("bounds emitted");
        assert_eq!(rec.buf_slot_bytes, 64);
        assert_eq!(rec.guard_arg, 2);
        assert_eq!(rec.guard_kind, BoundsGuardKind::UnsignedMax);
        assert_eq!(rec.guard_hi, 65);
        assert_eq!(rec.verdict, BoundsVerdict::ExceedsStackSlot);
    }

    #[test]
    fn signed_jg_without_negative_check_is_signed_guard_bypass() {
        let guard = [0x83, 0xfe, 0x40, 0x7f, 17];
        let (code, syms) = build_x86_memcpy_fn(&guard);
        let rec = run_bounds_x86(&code, &syms).expect("bounds emitted");
        assert_eq!(rec.buf_slot_bytes, 64);
        assert_eq!(rec.guard_arg, 2);
        assert_eq!(rec.guard_kind, BoundsGuardKind::SignedMaxNoNegCheck);
        assert_eq!(rec.guard_hi, 64);
        assert_eq!(rec.verdict, BoundsVerdict::SignedGuardBypass);
    }

    #[test]
    fn unbounded_strcpy_exceeds_stack_slot() {
        let mut code = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x40, 0x48, 0x89, 0xfe, 0x48, 0x8d, 0x7d,
            0xc0,
        ];
        push_rel32_call(&mut code, 0x401000, 0x402000);
        code.extend_from_slice(&[0xc9, 0xc3]);

        let syms = HashMap::from([make_import_sym(0x402000, "strcpy")]);
        let rec = run_bounds_x86(&code, &syms).expect("bounds emitted");
        assert_eq!(rec.buf_slot_bytes, 64);
        assert_eq!(rec.sink_kind, BoundsSinkKind::Strcpy);
        assert_eq!(rec.verdict, BoundsVerdict::ExceedsStackSlot);
    }

    #[test]
    fn heap_or_caller_buffer_stays_unknown() {
        let mut code = vec![0x48, 0x83, 0xfa, 0x40, 0x77, 6];
        push_rel32_call(&mut code, 0x401000, 0x402000);
        code.push(0xc3);
        code.extend_from_slice(&[0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3]);

        let syms = HashMap::from([make_import_sym(0x402000, "memcpy")]);
        let rec = run_bounds_x86(&code, &syms).expect("bounds emitted");
        assert_eq!(rec.buf_slot_bytes, 0);
        assert_eq!(rec.guard_arg, 3);
        assert_eq!(rec.guard_kind, BoundsGuardKind::UnsignedMax);
        assert_eq!(rec.sink_kind, BoundsSinkKind::Memcpy);
        assert_eq!(rec.verdict, BoundsVerdict::Unknown);
    }

    #[test]
    fn inverted_branch_direction_never_claims_within_stack_slot() {
        let mut code = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x40, 0x48, 0x83, 0xfe, 0x40, 0x77, 7, 0xb8,
            0xff, 0xff, 0xff, 0xff, 0xc9, 0xc3, 0x48, 0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x8d,
            0x7d, 0xc0,
        ];
        push_rel32_call(&mut code, 0x401000, 0x402000);
        code.extend_from_slice(&[0xc9, 0xc3]);

        let syms = HashMap::from([make_import_sym(0x402000, "memcpy")]);
        let rec = run_bounds_x86(&code, &syms).expect("bounds emitted");
        assert_eq!(rec.guard_kind, BoundsGuardKind::None);
        assert_ne!(rec.verdict, BoundsVerdict::WithinStackSlot);
        assert_eq!(rec.verdict, BoundsVerdict::Unknown);
    }

    #[test]
    fn lea_sub_range_guard_and_two_step_range_guard() {
        let guard_lea = [0x48, 0x8d, 0x46, 0xff, 0x48, 0x83, 0xf8, 0x3f, 0x77, 17];
        let (code, syms) = build_x86_memcpy_fn(&guard_lea);
        let rec = run_bounds_x86(&code, &syms).expect("bounds emitted");
        assert_eq!(rec.guard_arg, 2);
        assert_eq!(rec.guard_kind, BoundsGuardKind::UnsignedRange);
        assert_eq!(rec.guard_lo, 1);
        assert_eq!(rec.guard_hi, 64);
        assert_eq!(rec.verdict, BoundsVerdict::WithinStackSlot);

        let guard_two = [0x48, 0x85, 0xf6, 0x74, 23, 0x48, 0x83, 0xfe, 0x40, 0x77, 17];
        let (code2, syms2) = build_x86_memcpy_fn(&guard_two);
        let rec2 = run_bounds_x86(&code2, &syms2).expect("bounds emitted");
        assert_eq!(rec2.guard_arg, 2);
        assert_eq!(rec2.guard_kind, BoundsGuardKind::UnsignedRange);
        assert_eq!(rec2.guard_lo, 1);
        assert_eq!(rec2.guard_hi, 64);
        assert_eq!(rec2.verdict, BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn aarch64_guarded_memcpy_within_and_signed_bypass() {
        let syms = HashMap::from([make_import_sym(0x401000, "memcpy")]);
        let mk = |branch_word: u32| {
            let words: [u32; 9] = [
                0xd101_03ff,
                0xf101_003f,
                branch_word,
                0xaa01_03e2,
                0xaa00_03e1,
                0x9100_03e0,
                0x9400_03fa,
                0xd65f_03c0,
                0xd65f_03c0,
            ];
            run_bounds_arm64(&words, &syms).expect("arm64 bounds emitted")
        };

        let ok = mk(0x5400_00c8);
        assert_eq!(ok.frame_bytes, 64);
        assert_eq!(ok.buf_slot_off, 0);
        assert_eq!(ok.buf_slot_bytes, 64);
        assert_eq!(ok.guard_arg, 2);
        assert_eq!(ok.guard_kind, BoundsGuardKind::UnsignedMax);
        assert_eq!(ok.guard_hi, 64);
        assert_eq!(ok.sink_kind, BoundsSinkKind::Memcpy);
        assert_eq!(ok.verdict, BoundsVerdict::WithinStackSlot);

        let bypass = mk(0x5400_00cc);
        assert_eq!(bypass.guard_arg, 2);
        assert_eq!(bypass.guard_kind, BoundsGuardKind::SignedMaxNoNegCheck);
        assert_eq!(bypass.verdict, BoundsVerdict::SignedGuardBypass);
    }

    #[test]
    fn s1_unmodeled_gets_and_memset_after_guarded_memcpy_block_within() {
        for bad_import in ["gets", "memset"] {
            let mut code = vec![
                0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x40, 0x48, 0x83, 0xfe, 0x40, 0x77, 26,
                0x48, 0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x8d, 0x7d, 0xc0,
            ];
            push_rel32_call(&mut code, 0x401000, 0x402000);
            code.extend_from_slice(&[0x48, 0x8d, 0x7d, 0xc0]);
            push_rel32_call(&mut code, 0x401000, 0x402010);
            code.extend_from_slice(&[0xc9, 0xc3]);
            code.extend_from_slice(&[0xb8, 0xff, 0xff, 0xff, 0xff, 0xc9, 0xc3]);

            let syms = HashMap::from([
                make_import_sym(0x402000, "memcpy"),
                make_import_sym(0x402010, bad_import),
            ]);
            let rec = run_bounds_x86(&code, &syms).expect("bounds emitted");
            assert_ne!(
                rec.verdict,
                BoundsVerdict::WithinStackSlot,
                "S1: unmodeled {bad_import}(buf) must NEVER return WithinStackSlot"
            );
            assert_eq!(rec.verdict, BoundsVerdict::Unknown);
        }
    }

    #[test]
    fn s1_internal_writing_helper_blocked_while_readonly_helper_allowed() {
        let build_pair = |helper_code: &[u8]| -> FnBoundsRecord {
            let mut code = vec![
                0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x40, 0x48, 0x83, 0xfe, 0x40, 0x77, 26,
                0x48, 0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x8d, 0x7d, 0xc0,
            ];
            push_rel32_call(&mut code, 0x401000, 0x402000);
            code.extend_from_slice(&[0x48, 0x8d, 0x7d, 0xc0]);
            push_rel32_call(&mut code, 0x401000, 0x401040);
            code.extend_from_slice(&[0xc9, 0xc3]);
            code.extend_from_slice(&[0xb8, 0xff, 0xff, 0xff, 0xff, 0xc9, 0xc3]);
            while code.len() < 0x40 {
                code.push(0x90);
            }
            code.extend_from_slice(helper_code);

            let mut input = AnalysisInput::new(Isa::X86_64, 0x401000, &code);
            input.seeds.push(Seed {
                va: 0x401000,
                kind: SeedKind::Symbol,
            });
            input.seeds.push(Seed {
                va: 0x401040,
                kind: SeedKind::Symbol,
            });
            let a = analyze(&input);
            let syms = HashMap::from([make_import_sym(0x402000, "memcpy")]);
            let mut ctx = BoundsCtx::new(&a.functions, TargetFormatIsa::ElfX86_64);
            let func = a
                .functions
                .iter()
                .find(|f| f.entry_va == 0x401000)
                .expect("caller");
            analyze_fn_bounds(func, TargetFormatIsa::ElfX86_64, false, &syms, &mut ctx)
                .expect("bounds")
        };

        let ro_rec = build_pair(&[0x0f, 0xb6, 0x07, 0xc3]);
        assert_eq!(ro_rec.verdict, BoundsVerdict::WithinStackSlot);

        let wr_rec = build_pair(&[0xc6, 0x47, 0x48, 0x00, 0xc3]);
        assert_ne!(wr_rec.verdict, BoundsVerdict::WithinStackSlot);
        assert_eq!(wr_rec.verdict, BoundsVerdict::Unknown);
    }

    #[test]
    fn s2_non_loop_indexed_oob_and_stack_ptr_oob_store() {
        let mut code = vec![
            0x55, 0x48, 0x89, 0xe5, 0x53, 0x48, 0x83, 0xec, 0x40, 0x48, 0x83, 0xfe, 0x40, 0x77, 26,
            0x48, 0x89, 0xf3, 0x48, 0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x8d, 0x7d, 0xb8,
        ];
        push_rel32_call(&mut code, 0x401000, 0x402000);
        code.extend_from_slice(&[0xc6, 0x44, 0x1d, 0xb8, 0x00]);
        code.extend_from_slice(&[0x5b, 0xc9, 0xc3]);
        code.extend_from_slice(&[0xb8, 0xff, 0xff, 0xff, 0xff, 0x5b, 0xc9, 0xc3]);

        let syms = HashMap::from([make_import_sym(0x402000, "memcpy")]);
        let rec = run_bounds_x86(&code, &syms).expect("bounds emitted");
        assert_eq!(rec.verdict, BoundsVerdict::ExceedsStackSlot);

        let mut code2 = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x40, 0x48, 0x83, 0xfe, 0x40, 0x77, 25, 0x48,
            0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x8d, 0x7d, 0xc0,
        ];
        push_rel32_call(&mut code2, 0x401000, 0x402000);
        code2.extend_from_slice(&[0x48, 0x8d, 0x7d, 0xc0, 0x48, 0x89, 0x47, 0x48]);
        code2.extend_from_slice(&[0xc9, 0xc3]);
        code2.extend_from_slice(&[0xb8, 0xff, 0xff, 0xff, 0xff, 0xc9, 0xc3]);

        let rec2 = run_bounds_x86(&code2, &syms).expect("bounds emitted");
        assert_eq!(rec2.verdict, BoundsVerdict::ExceedsStackSlot);
    }

    #[test]
    fn s3_interior_offset_buf_plus_8_memcpy_exceeds_stack_slot() {
        let mut code = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x40, 0x48, 0x83, 0xfe, 0x40, 0x77, 22, 0x48,
            0x89, 0xf2, 0x48, 0x89, 0xfe, 0x4c, 0x8d, 0x65, 0xc0, 0x49, 0x8d, 0x7c, 0x24, 0x08,
        ];
        push_rel32_call(&mut code, 0x401000, 0x402000);
        code.extend_from_slice(&[0xc9, 0xc3]);
        code.extend_from_slice(&[0xb8, 0xff, 0xff, 0xff, 0xff, 0xc9, 0xc3]);

        let syms = HashMap::from([make_import_sym(0x402000, "memcpy")]);
        let rec = run_bounds_x86(&code, &syms).expect("bounds emitted");
        assert_eq!(rec.verdict, BoundsVerdict::ExceedsStackSlot);
    }

    #[test]
    fn s4_loop_jbe_off_by_one_exceeds_stack_slot() {
        let code = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x40, 0x48, 0x83, 0xfe, 0x40, 0x77, 20, 0x48,
            0x31, 0xc0, 0x8a, 0x14, 0x07, 0x88, 0x54, 0x05, 0xc0, 0x48, 0xff, 0xc0, 0x48, 0x39,
            0xf0, 0x76, 0xf1, 0xc9, 0xc3, 0xb8, 0xff, 0xff, 0xff, 0xff, 0xc9, 0xc3,
        ];
        let rec = run_bounds_x86(&code, &HashMap::new()).expect("bounds emitted");
        assert_eq!(rec.verdict, BoundsVerdict::ExceedsStackSlot);
    }

    #[test]
    fn s5_compare_width_truncation_bypass_8bit_and_32bit_never_within() {
        let guard_8 = [0x40, 0x80, 0xfe, 0x40, 0x77, 17];
        let (code8, syms8) = build_x86_memcpy_fn(&guard_8);
        let rec8 = run_bounds_x86(&code8, &syms8).expect("bounds emitted");
        assert_ne!(
            rec8.verdict,
            BoundsVerdict::WithinStackSlot,
            "S5: 8-bit guard must NOT prove 64-bit memcpy WithinStackSlot"
        );
        assert_eq!(rec8.verdict, BoundsVerdict::Unknown);

        let guard_32 = [0x83, 0xfe, 0x40, 0x77, 17];
        let (code32, syms32) = build_x86_memcpy_fn(&guard_32);
        let rec32 = run_bounds_x86(&code32, &syms32).expect("bounds emitted");
        assert_ne!(
            rec32.verdict,
            BoundsVerdict::WithinStackSlot,
            "S5: 32-bit guard must NOT prove 64-bit memcpy WithinStackSlot"
        );
        assert_eq!(rec32.verdict, BoundsVerdict::Unknown);
    }

    #[test]
    fn s6_or_with_unknown_operand_never_claims_within_stack_slot() {
        let guard = [
            0x48, 0x83, 0xfe, 0x40, 0x0f, 0x96, 0xc0, 0x08, 0xd0, 0x74, 17,
        ];
        let (code, syms) = build_x86_memcpy_fn(&guard);
        let rec = run_bounds_x86(&code, &syms).expect("bounds emitted");
        assert_ne!(
            rec.verdict,
            BoundsVerdict::WithinStackSlot,
            "S6: `or al, dl` with unknown `dl` must NOT claim WithinStackSlot"
        );
        assert_eq!(rec.guard_kind, BoundsGuardKind::None);
        assert_eq!(rec.verdict, BoundsVerdict::Unknown);
    }

    #[test]
    fn s7_overflow_inside_early_return_block_blocks_within() {
        let mut code = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x40, 0x48, 0x83, 0xfe, 0x40, 0x77, 17, 0x48,
            0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x8d, 0x7d, 0xc0,
        ];
        push_rel32_call(&mut code, 0x401000, 0x402000);
        code.extend_from_slice(&[0xc9, 0xc3]);
        code.extend_from_slice(&[
            0x48, 0x89, 0xf1, 0x48, 0x89, 0xfe, 0x48, 0x8d, 0x7d, 0xc0, 0xf3, 0xa4, 0xc9, 0xc3,
        ]);

        let syms = HashMap::from([make_import_sym(0x402000, "memcpy")]);
        let rec = run_bounds_x86(&code, &syms).expect("bounds emitted");
        assert_ne!(
            rec.verdict,
            BoundsVerdict::WithinStackSlot,
            "S7: overflow in early-return block must block WithinStackSlot"
        );
        assert_eq!(rec.verdict, BoundsVerdict::Unknown);
    }

    #[test]
    fn s8_truncated_loop_body_forces_unknown() {
        let mut code = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x40, 0x48, 0x83, 0xfe, 0x40, 0x0f, 0x87, 0,
            0, 0, 0,
        ];
        let ja_patch = code.len() - 4;
        code.extend_from_slice(&[0x48, 0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x8d, 0x7d, 0xc0]);
        push_rel32_call(&mut code, 0x401000, 0x402000);

        let loop_header_off = code.len();
        let mut exit_patches = Vec::new();
        for _ in 0..17 {
            code.extend_from_slice(&[0x85, 0xc0, 0x0f, 0x84, 0, 0, 0, 0]);
            exit_patches.push(code.len() - 4);
        }
        let back_from = code.len() + 5;
        let back_rel = (loop_header_off as i64 - back_from as i64) as i32;
        code.push(0xe9);
        code.extend_from_slice(&back_rel.to_le_bytes());

        let exit_off = code.len();
        for p in exit_patches {
            let rel = (exit_off as i64 - (p as i64 + 4)) as i32;
            code[p..p + 4].copy_from_slice(&rel.to_le_bytes());
        }
        code.extend_from_slice(&[0xc9, 0xc3]);

        let early_off = code.len();
        let ja_rel = (early_off as i64 - (ja_patch as i64 + 4)) as i32;
        code[ja_patch..ja_patch + 4].copy_from_slice(&ja_rel.to_le_bytes());
        code.extend_from_slice(&[0xb8, 0xff, 0xff, 0xff, 0xff, 0xc9, 0xc3]);

        let syms = HashMap::from([make_import_sym(0x402000, "memcpy")]);
        let rec = run_bounds_x86(&code, &syms).expect("bounds emitted");
        assert_eq!(
            rec.verdict,
            BoundsVerdict::Unknown,
            "S8: >16-block truncated loop must force Unknown"
        );
    }

    #[test]
    fn s9_aarch64_stack_chk_guard_canary_bounds_slot() {
        let words: [u32; 13] = [
            0xd101_43ff,
            0x9000_0008,
            0xf940_0908,
            0xf940_0108,
            0xf900_23e8,
            0xf101_203f,
            0x5400_00c8,
            0xaa01_03e2,
            0xaa00_03e1,
            0x9100_03e0,
            0x9400_03f6,
            0xd65f_03c0,
            0xd65f_03c0,
        ];
        let syms = HashMap::from([make_import_sym(0x401000, "memcpy")]);
        let rec = run_bounds_arm64(&words, &syms).expect("arm64 bounds emitted");
        assert_eq!(
            rec.buf_slot_bytes, 64,
            "S9: canary at [sp+0x40] must cap slot to 64B"
        );
        assert_eq!(rec.verdict, BoundsVerdict::ExceedsStackSlot);
    }

    #[test]
    fn s12_aarch64_fcmp_clears_nzcv_flags() {
        let words: [u32; 10] = [
            0xd101_03ff,
            0xf101_003f,
            0x1e61_2000,
            0x5400_00c8,
            0xaa01_03e2,
            0xaa00_03e1,
            0x9100_03e0,
            0x9400_03f9,
            0xd65f_03c0,
            0xd65f_03c0,
        ];
        let syms = HashMap::from([make_import_sym(0x401000, "memcpy")]);
        let rec = run_bounds_arm64(&words, &syms).expect("arm64 bounds emitted");
        assert_eq!(rec.guard_kind, BoundsGuardKind::None);
        assert_ne!(
            rec.verdict,
            BoundsVerdict::WithinStackSlot,
            "S12: fcmp must clear NZCV flags and prevent WithinStackSlot"
        );
        assert_eq!(rec.verdict, BoundsVerdict::Unknown);
    }

    #[test]
    fn s2_s4_s5_aarch64_indexed_store_stp_shifted_cmp_and_tbnz31() {
        let syms = HashMap::from([make_import_sym(0x401000, "memcpy")]);

        let words_strb: [u32; 11] = [
            0xd101_03ff,
            0xf101_003f,
            0x5400_0108,
            0xaa01_03f3,
            0xaa01_03e2,
            0xaa00_03e1,
            0x9100_03e0,
            0x9400_03f9,
            0x3833_6bff,
            0xd65f_03c0,
            0xd65f_03c0,
        ];
        let rec_strb = run_bounds_arm64(&words_strb, &syms).expect("arm64 strb");
        assert_eq!(rec_strb.verdict, BoundsVerdict::ExceedsStackSlot);

        let words_stp: [u32; 10] = [
            0xd101_03ff,
            0xf101_003f,
            0x5400_00e8,
            0xaa01_03e2,
            0xaa00_03e1,
            0x9100_03e0,
            0x9400_03fa,
            0xad01_87e0,
            0xd65f_03c0,
            0xd65f_03c0,
        ];
        let rec_stp = run_bounds_arm64(&words_stp, &syms).expect("arm64 stp");
        assert_eq!(rec_stp.verdict, BoundsVerdict::ExceedsStackSlot);

        let words_shift: [u32; 10] = [
            0xd101_03ff,
            0xf101_003f,
            0x5400_00e8,
            0xd280_0008,
            0x3828_6bff,
            0x9100_0508,
            0xeb01_091f,
            0x54ff_ffa3,
            0xd65f_03c0,
            0xd65f_03c0,
        ];
        let rec_shift = run_bounds_arm64(&words_shift, &HashMap::new()).expect("arm64 shift loop");
        assert_ne!(rec_shift.verdict, BoundsVerdict::WithinStackSlot);
        assert_eq!(rec_shift.verdict, BoundsVerdict::Unknown);

        let words_tbnz31: [u32; 10] = [
            0xd101_03ff,
            0x37f8_0101,
            0xf101_003f,
            0x5400_00cc,
            0xaa01_03e2,
            0xaa00_03e1,
            0x9100_03e0,
            0x9400_03f9,
            0xd65f_03c0,
            0xd65f_03c0,
        ];
        let rec_tbnz = run_bounds_arm64(&words_tbnz31, &syms).expect("arm64 tbnz31");
        assert_ne!(rec_tbnz.verdict, BoundsVerdict::WithinStackSlot);
        assert_eq!(rec_tbnz.verdict, BoundsVerdict::SignedGuardBypass);
    }

    #[test]
    fn s3_secondary_slot_overflow_and_stack_ptr_plus_unknown_block_within() {
        let mut code = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x81, 0xec, 0x80, 0x00, 0x00, 0x00, 0x48, 0x83, 0xfe,
            0x40, 0x77, 0, 0x48, 0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x8d, 0xbd, 0x80, 0xff, 0xff,
            0xff,
        ];
        push_rel32_call(&mut code, 0x401000, 0x402000);
        code.extend_from_slice(&[0x48, 0x8d, 0x7d, 0xc0]);
        push_rel32_call(&mut code, 0x401000, 0x402010);
        code.extend_from_slice(&[0xc9, 0xc3]);
        let ja_pos = 16;
        let early_off = code.len();
        code[ja_pos] = (early_off - (ja_pos + 1)) as u8;
        code.extend_from_slice(&[0xb8, 0xff, 0xff, 0xff, 0xff, 0xc9, 0xc3]);

        let syms = HashMap::from([
            make_import_sym(0x402000, "memcpy"),
            make_import_sym(0x402010, "strcpy"),
        ]);
        let rec = run_bounds_x86(&code, &syms).expect("bounds emitted");
        assert_eq!(rec.verdict, BoundsVerdict::ExceedsStackSlot);

        let mut code2 = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x40, 0x48, 0x83, 0xfe, 0x40, 0x77, 20, 0x48,
            0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x8d, 0x7d, 0xc0, 0x48, 0x01, 0xcf,
        ];
        push_rel32_call(&mut code2, 0x401000, 0x402000);
        code2.extend_from_slice(&[0xc9, 0xc3]);
        code2.extend_from_slice(&[0xb8, 0xff, 0xff, 0xff, 0xff, 0xc9, 0xc3]);

        let rec2 = run_bounds_x86(&code2, &syms).expect("bounds emitted");
        assert_ne!(rec2.verdict, BoundsVerdict::WithinStackSlot);
        assert_eq!(rec2.verdict, BoundsVerdict::Unknown);
    }

    #[test]
    fn s9_macho_got_canary_pe_gs_cookie_and_scalar_local_boundary() {
        let syms = HashMap::from([make_import_sym(0x402000, "memcpy")]);

        let mut code_macho = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x48, 0x48, 0x8b, 0x05, 0x00, 0x01, 0x00,
            0x00, 0x48, 0x8b, 0x00, 0x48, 0x89, 0x45, 0xf8, 0x48, 0x83, 0xfe, 0x44, 0x77, 17, 0x48,
            0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x8d, 0x7d, 0xb8,
        ];
        push_rel32_call(&mut code_macho, 0x401000, 0x402000);
        code_macho.extend_from_slice(&[0xc9, 0xc3]);
        code_macho.extend_from_slice(&[0xb8, 0xff, 0xff, 0xff, 0xff, 0xc9, 0xc3]);
        let rec_macho = run_bounds_x86(&code_macho, &syms).expect("macho canary bounds");
        assert_eq!(rec_macho.buf_slot_bytes, 64);
        assert_eq!(rec_macho.verdict, BoundsVerdict::ExceedsStackSlot);

        let mut code_pe = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x48, 0x48, 0x8b, 0x05, 0x00, 0x01, 0x00,
            0x00, 0x48, 0x31, 0xe0, 0x48, 0x89, 0x45, 0xf8, 0x48, 0x83, 0xfe, 0x44, 0x77, 17, 0x48,
            0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x8d, 0x7d, 0xb8,
        ];
        push_rel32_call(&mut code_pe, 0x401000, 0x402000);
        code_pe.extend_from_slice(&[0xc9, 0xc3]);
        code_pe.extend_from_slice(&[0xb8, 0xff, 0xff, 0xff, 0xff, 0xc9, 0xc3]);
        let rec_pe = run_bounds_x86(&code_pe, &syms).expect("pe gs cookie bounds");
        assert_eq!(rec_pe.buf_slot_bytes, 64);
        assert_eq!(rec_pe.verdict, BoundsVerdict::ExceedsStackSlot);

        let mut code_scalar = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x40, 0xc7, 0x45, 0xf0, 0x00, 0x00, 0x00,
            0x00, 0x48, 0x83, 0xfe, 0x40, 0x77, 20, 0x48, 0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x8d,
            0x7d, 0xc0,
        ];
        push_rel32_call(&mut code_scalar, 0x401000, 0x402000);
        code_scalar.extend_from_slice(&[0x8b, 0x45, 0xf0]);
        code_scalar.extend_from_slice(&[0xc9, 0xc3]);
        code_scalar.extend_from_slice(&[0xb8, 0xff, 0xff, 0xff, 0xff, 0xc9, 0xc3]);
        let rec_scalar = run_bounds_x86(&code_scalar, &syms).expect("scalar local bounds");
        assert_eq!(
            rec_scalar.verdict,
            BoundsVerdict::Unknown,
            "S9: scalar local above slot must block WithinStackSlot without falsely claiming ExceedsStackSlot"
        );
    }

    #[test]
    fn verify_fast_canaries_end_to_end() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target/eval/fast-canary");
        if !dir.is_dir() {
            return;
        }
        use crate::flirt::FlirtBank;
        use crate::t0::index_t0;
        use crate::t1::analyze_t1;
        use lyse_proto::wire::{AlgoTag, MAX_FRAME_LEN, WireCodec, WorkerResponse};

        for name in [
            "canary-locate-large",
            "canary-pktparse",
            "canary-crypto-flag",
            "canary-transfer-v1",
        ] {
            let path = dir.join(name);
            let bytes = std::fs::read(&path).expect("read canary");
            let t0 = index_t0(&bytes, 0).expect("t0");
            let t1 = analyze_t1(t0, &bytes, &FlirtBank::empty());
            let f = &t1.facts;
            let resp = WorkerResponse::T0T1Result(Box::new(f.clone()));
            let frame = resp.encode_frame().expect("wire encode");
            let decoded = WorkerResponse::decode_frame(&frame, MAX_FRAME_LEN).expect("wire decode");
            assert_eq!(resp, decoded, "wire roundtrip mismatch on {name}");
            if name == "canary-locate-large" {
                let xxh: Vec<_> = f
                    .fn_algos
                    .iter()
                    .filter(|a| a.tag == AlgoTag::XxHash64)
                    .collect();
                assert_eq!(xxh.len(), 1, "expected sole XxHash64 match: {xxh:?}");
                assert_eq!(xxh[0].fn_va, 0x411320);
                assert_eq!(xxh[0].hits, 5);
                assert_eq!(xxh[0].total, 5);
            }
            if name == "canary-pktparse" {
                let b = f
                    .fn_bounds
                    .iter()
                    .find(|b| b.fn_va == 0x401000)
                    .expect("bounds for canary-pktparse 0x401000");
                assert_eq!(b.buf_slot_bytes, 64);
                assert_eq!(b.guard_arg, 2);
                assert_eq!(b.guard_kind, BoundsGuardKind::UnsignedRange);
                assert_eq!(b.guard_lo, 1);
                assert_eq!(b.guard_hi, 64);
                assert_eq!(b.sink_kind, BoundsSinkKind::InlineCopyLoop);
                assert_eq!(b.verdict, BoundsVerdict::WithinStackSlot);
            }
        }
    }

    const R2_BASE: u64 = 0x401000;

    fn r2_prologue_guarded_memcpy(frame: u8) -> (Vec<u8>, usize) {
        let mut c = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, frame];
        c.extend_from_slice(&[0x48, 0x83, 0xfe, 0x40, 0x77, 0x00]);
        let ja = c.len() - 1;
        c.extend_from_slice(&[0x48, 0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x8d, 0x7d, 0xc0]);
        push_rel32_call(&mut c, R2_BASE, 0x402000);
        (c, ja)
    }

    fn r2_epilogue(mut c: Vec<u8>, ja: usize) -> Vec<u8> {
        c.extend_from_slice(&[0xc9, 0xc3]);
        let early = c.len();
        c[ja] = (early - (ja + 1)) as u8;
        c.extend_from_slice(&[0xb8, 0xff, 0xff, 0xff, 0xff, 0xc9, 0xc3]);
        c
    }

    fn r2_syms() -> HashMap<u64, RedactedSymMeta> {
        HashMap::from([
            make_import_sym(0x402000, "memcpy"),
            make_import_sym(0x402010, "memchr"),
            make_import_sym(0x402020, "strcpy"),
        ])
    }

    #[test]
    fn r2_baseline_guarded_memcpy_within() {
        let (c, ja) = r2_prologue_guarded_memcpy(0x40);
        let rec = run_bounds_x86(&r2_epilogue(c, ja), &r2_syms()).expect("bounds");
        assert_eq!(rec.verdict, BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r2_s16_a1_memchr_return_taints_stack_ptr() {
        let (mut c, ja) = r2_prologue_guarded_memcpy(0x40);
        c.extend_from_slice(&[
            0x48, 0x8d, 0x7d, 0xc0, 0xbe, 0x3a, 0, 0, 0, 0xba, 0x40, 0, 0, 0,
        ]);
        push_rel32_call(&mut c, R2_BASE, 0x402010);
        c.extend_from_slice(&[0x48, 0x89, 0xc7, 0x48, 0x89, 0xde]);
        push_rel32_call(&mut c, R2_BASE, 0x402020);
        let rec = run_bounds_x86(&r2_epilogue(c, ja), &r2_syms()).expect("bounds");
        assert_ne!(rec.verdict, BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r2_s16_a2_push_pop_preserves_stack_ptr() {
        let (mut c, ja) = r2_prologue_guarded_memcpy(0x40);
        c.extend_from_slice(&[0x48, 0x8d, 0x45, 0xc0, 0x50, 0x5f, 0xba, 0x00, 0x01, 0, 0]);
        push_rel32_call(&mut c, R2_BASE, 0x402000);
        let rec = run_bounds_x86(&r2_epilogue(c, ja), &r2_syms()).expect("bounds");
        assert_ne!(rec.verdict, BoundsVerdict::WithinStackSlot);
        assert_eq!(rec.verdict, BoundsVerdict::ExceedsStackSlot);
    }

    #[test]
    fn r2_s16_a3_cmov_preserves_stack_ptr_taint() {
        let (mut c, ja) = r2_prologue_guarded_memcpy(0x40);
        c.extend_from_slice(&[
            0x48, 0x8d, 0x45, 0xc0, 0x48, 0x85, 0xc9, 0x48, 0x0f, 0x45, 0xf8, 0xba, 0x00, 0x01, 0,
            0,
        ]);
        push_rel32_call(&mut c, R2_BASE, 0x402000);
        let rec = run_bounds_x86(&r2_epilogue(c, ja), &r2_syms()).expect("bounds");
        assert_ne!(rec.verdict, BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r2_s16_a4_spill_reload_preserves_stack_ptr() {
        let (mut c, ja) = r2_prologue_guarded_memcpy(0x50);
        c.extend_from_slice(&[
            0x48, 0x8d, 0x45, 0xc0, 0x48, 0x89, 0x45, 0xb8, 0x48, 0x8b, 0x7d, 0xb8, 0xba, 0x00,
            0x01, 0, 0,
        ]);
        push_rel32_call(&mut c, R2_BASE, 0x402000);
        let rec = run_bounds_x86(&r2_epilogue(c, ja), &r2_syms()).expect("bounds");
        assert_ne!(rec.verdict, BoundsVerdict::WithinStackSlot);
        assert_eq!(rec.verdict, BoundsVerdict::ExceedsStackSlot);
    }

    #[test]
    fn r2_s4_b_cross_block_pre_increment_loop() {
        let mut c = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10];
        c.extend_from_slice(&[0x48, 0x83, 0xfe, 0x10, 0x77, 0x00]);
        let ja = c.len() - 1;
        c.extend_from_slice(&[0x48, 0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x8d, 0x7d, 0xf0]);
        push_rel32_call(&mut c, R2_BASE, 0x402000);
        c.extend_from_slice(&[0x31, 0xc9]);
        let h = c.len();
        c.extend_from_slice(&[0x48, 0x83, 0xf9, 0x10, 0x73, 0x00]);
        let jae = c.len() - 1;
        c.extend_from_slice(&[0x48, 0xff, 0xc1]);
        c.extend_from_slice(&[0x45, 0x84, 0xc0, 0x74, 0x00]);
        let je = c.len() - 1;
        c.extend_from_slice(&[0xc6, 0x44, 0x0d, 0xf0, 0x41]);
        let latch = c.len();
        c[je] = (latch - (je + 1)) as u8;
        c.extend_from_slice(&[0xeb, 0x00]);
        let jmp = c.len() - 1;
        c[jmp] = (h as i64 - (jmp as i64 + 1)) as i8 as u8;
        let exit = c.len();
        c[jae] = (exit - (jae + 1)) as u8;
        let rec = run_bounds_x86(&r2_epilogue(c, ja), &r2_syms()).expect("bounds");
        assert_ne!(rec.verdict, BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r2_s5_c_zeroext_cmp_imm_out_of_range() {
        let mut c = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x40];
        c.extend_from_slice(&[0x40, 0x0f, 0xb6, 0xc6, 0x3d, 0x2c, 0x01, 0, 0, 0x77, 0x00]);
        let ja = c.len() - 1;
        c.extend_from_slice(&[0x89, 0xc2, 0x48, 0x89, 0xfe, 0x48, 0x8d, 0x7d, 0xc0]);
        push_rel32_call(&mut c, R2_BASE, 0x402000);
        let rec = run_bounds_x86(&r2_epilogue(c, ja), &r2_syms()).expect("bounds");
        assert_ne!(rec.verdict, BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r2_s5_c2_zeroext_add_then_cmp() {
        let mut c = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x40];
        c.extend_from_slice(&[
            0x40, 0x0f, 0xb6, 0xc6, 0x89, 0xc2, 0x83, 0xc0, 0x0a, 0x83, 0xf8, 0x14, 0x72, 0x00,
        ]);
        let ja = c.len() - 1;
        c.extend_from_slice(&[0x48, 0x89, 0xfe, 0x48, 0x8d, 0x7d, 0xc0]);
        push_rel32_call(&mut c, R2_BASE, 0x402000);
        let rec = run_bounds_x86(&r2_epilogue(c, ja), &r2_syms()).expect("bounds");
        assert_ne!(rec.verdict, BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r2_s17_d_loop_indexed_store_base_advances() {
        let (mut c, ja) = r2_prologue_guarded_memcpy(0x40);
        c.extend_from_slice(&[0x48, 0x8d, 0x45, 0xc0, 0x31, 0xc9]);
        let h = c.len();
        c.extend_from_slice(&[
            0xc6, 0x04, 0x08, 0x41, 0x48, 0x83, 0xc0, 0x08, 0x48, 0xff, 0xc1, 0x48, 0x83, 0xf9,
            0x10, 0x72, 0x00,
        ]);
        let jb = c.len() - 1;
        c[jb] = (h as i64 - (jb as i64 + 1)) as i8 as u8;
        let rec = run_bounds_x86(&r2_epilogue(c, ja), &r2_syms()).expect("bounds");
        assert_ne!(rec.verdict, BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r2_s18_e_ptr_walk_ne_span_not_divisible() {
        let (mut c, ja) = r2_prologue_guarded_memcpy(0x40);
        c.extend_from_slice(&[
            0x48, 0x8d, 0x45, 0xc0, 0x48, 0x89, 0xc2, 0x48, 0x83, 0xc2, 0x0f,
        ]);
        let h = c.len();
        c.extend_from_slice(&[
            0x66, 0xc7, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc0, 0x02, 0x48, 0x39, 0xd0, 0x75, 0x00,
        ]);
        let j = c.len() - 1;
        c[j] = (h as i64 - (j as i64 + 1)) as i8 as u8;
        let rec = run_bounds_x86(&r2_epilogue(c, ja), &r2_syms()).expect("bounds");
        assert_ne!(rec.verdict, BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r2_s19_f_ptr_walk_multiblock_deterministic() {
        let (mut c, ja) = r2_prologue_guarded_memcpy(0x40);
        c.extend_from_slice(&[
            0x48, 0x8d, 0x45, 0xc0, 0x48, 0x89, 0xc2, 0x48, 0x83, 0xc2, 0x0f,
        ]);
        let h = c.len();
        c.extend_from_slice(&[0x66, 0xc7, 0x00, 0x00, 0x00, 0x45, 0x84, 0xc0, 0x74, 0x00]);
        let je = c.len() - 1;
        c.extend_from_slice(&[0x41, 0xb9, 0x01, 0, 0, 0]);
        let l = c.len();
        c[je] = (l - (je + 1)) as u8;
        c.extend_from_slice(&[0x48, 0x83, 0xc0, 0x02, 0x48, 0x39, 0xd0, 0x75, 0x00]);
        let j = c.len() - 1;
        c[j] = (h as i64 - (j as i64 + 1)) as i8 as u8;
        let code = r2_epilogue(c, ja);
        let syms = r2_syms();
        let first = run_bounds_x86(&code, &syms).expect("bounds").verdict;
        assert_ne!(first, BoundsVerdict::WithinStackSlot);
        for _ in 0..64 {
            let v = run_bounds_x86(&code, &syms).expect("bounds").verdict;
            assert_eq!(v, first, "S19: loop analysis verdict must be deterministic");
        }
    }

    #[test]
    fn r2_s16_non_stack_store_escape_and_arm64_csel_s20_atomics() {
        let (mut c, ja) = r2_prologue_guarded_memcpy(0x40);
        c.extend_from_slice(&[0x48, 0x8d, 0x45, 0xc0, 0x49, 0x89, 0x00]);
        let rec = run_bounds_x86(&r2_epilogue(c, ja), &r2_syms()).expect("bounds");
        assert_ne!(rec.verdict, BoundsVerdict::WithinStackSlot);

        let syms_arm = HashMap::from([make_import_sym(0x401000, "memcpy")]);
        let make_csel_words = |second: u32| -> [u32; 16] {
            [
                0xd101_03ff,
                0xf101_003f,
                0x5400_0188,
                0xaa01_03e2,
                0xaa00_03e1,
                0x9100_03e0,
                0x9400_03fa,
                0x9100_03e8,
                second,
                0xd503_201f,
                0xd280_2002,
                0x9400_03f5,
                0x9101_03ff,
                0xd65f_03c0,
                0x9101_03ff,
                0xd65f_03c0,
            ]
        };
        let rec_ctrl =
            run_bounds_arm64(&make_csel_words(0xaa09_03e0), &syms_arm).expect("arm64 csel ctrl");
        assert_eq!(rec_ctrl.verdict, BoundsVerdict::WithinStackSlot);
        let rec_csel =
            run_bounds_arm64(&make_csel_words(0x9a89_1100), &syms_arm).expect("arm64 csel");
        assert_eq!(rec_csel.verdict, BoundsVerdict::Unknown);

        let decoder = ArmDecoder::default();
        for &w in &[0xf821_0002u32, 0xc8a1_7c02u32, 0xd50b_7420u32] {
            let bytes = w.to_le_bytes();
            let mut reader = U8Reader::new(&bytes);
            let dec = decoder.decode(&mut reader).expect("decode arm64 store");
            assert!(
                arm64_is_any_store(&dec),
                "S20: expected {dec:?} (word {w:#x}) to be classified as store"
            );
        }
        assert!(!arm64_word_writes_zero_gprs(0xf821_0002u32));
        for &w in &[0xf821_0002u32, 0xd50b_7420u32] {
            let helper_words: &[u32] = &[w, 0xd65f_03c0];
            let mut bytes = Vec::new();
            for &hw in helper_words {
                bytes.extend_from_slice(&hw.to_le_bytes());
            }
            let mut input = AnalysisInput::new(Isa::Aarch64, 0x401000, &bytes);
            input.seeds.push(Seed {
                va: 0x401000,
                kind: SeedKind::Symbol,
            });
            let analysis = analyze(&input);
            let func = analysis
                .functions
                .iter()
                .find(|f| f.entry_va == 0x401000)
                .expect("helper fn");
            assert_eq!(
                compute_callee_readonly_mask(func, TargetFormatIsa::ElfAarch64),
                0,
                "S20: helper with {w:#x} must NOT be proven read-only"
            );
        }
    }

    fn r3_rel8(c: &mut [u8], at: usize, target: usize) {
        c[at] = (target as i64 - (at as i64 + 1)) as i8 as u8;
    }

    fn r3_x86(c: Vec<u8>, ja: usize) -> BoundsVerdict {
        run_bounds_x86(&r2_epilogue(c, ja), &r2_syms())
            .expect("bounds")
            .verdict
    }

    fn r3_arm_syms() -> HashMap<u64, RedactedSymMeta> {
        HashMap::from([make_import_sym(0x401000, "memcpy")])
    }

    #[test]
    fn r3_s21_t1_x86_cmp_before_lea_inc() {
        let run = |cmp_first: bool| -> BoundsVerdict {
            let (mut c, ja) = r2_prologue_guarded_memcpy(0x40);
            c.extend_from_slice(&[0x31, 0xc9]);
            let h = c.len();
            c.extend_from_slice(&[0xc6, 0x44, 0x0d, 0xc0, 0x41]);
            if cmp_first {
                c.extend_from_slice(&[0x48, 0x83, 0xf9, 0x40, 0x48, 0x8d, 0x49, 0x01]);
            } else {
                c.extend_from_slice(&[0x48, 0x8d, 0x49, 0x01, 0x48, 0x83, 0xf9, 0x40]);
            }
            c.extend_from_slice(&[0x72, 0x00]);
            let j = c.len() - 1;
            r3_rel8(&mut c, j, h);
            r3_x86(c, ja)
        };
        assert_eq!(run(false), BoundsVerdict::WithinStackSlot);
        assert_ne!(run(true), BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r3_s21_t2_x86_store_before_header_test() {
        let run = |store_in_header: bool| -> BoundsVerdict {
            let (mut c, ja) = r2_prologue_guarded_memcpy(0x40);
            c.extend_from_slice(&[0x31, 0xc9]);
            let h = c.len();
            if store_in_header {
                c.extend_from_slice(&[0xc6, 0x44, 0x0d, 0xc0, 0x41]);
            }
            c.extend_from_slice(&[0x48, 0x83, 0xf9, 0x40, 0x73, 0x00]);
            let jae = c.len() - 1;
            if !store_in_header {
                c.extend_from_slice(&[0xc6, 0x44, 0x0d, 0xc0, 0x41]);
            }
            c.extend_from_slice(&[0x48, 0xff, 0xc1, 0xeb, 0x00]);
            let jmp = c.len() - 1;
            r3_rel8(&mut c, jmp, h);
            let exit = c.len();
            r3_rel8(&mut c, jae, exit);
            r3_x86(c, ja)
        };
        assert_eq!(run(false), BoundsVerdict::WithinStackSlot);
        assert_ne!(run(true), BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r3_s18_s22_s24_t3_t4_x86_ptr_walk_disp_and_width() {
        let run_t3 = |disp: u8, cmp_32bit: bool| -> BoundsVerdict {
            let (mut c, ja) = r2_prologue_guarded_memcpy(0x40);
            c.extend_from_slice(&[
                0x48, 0x8d, 0x45, 0xc0, 0x48, 0x89, 0xc2, 0x48, 0x83, 0xc2, 0x40,
            ]);
            let h = c.len();
            c.extend_from_slice(&[0xc6, 0x40, disp, 0x41]);
            c.extend_from_slice(&[0x48, 0xff, 0xc0]);
            if cmp_32bit {
                c.extend_from_slice(&[0x39, 0xd0, 0x72, 0x00]);
            } else {
                c.extend_from_slice(&[0x48, 0x39, 0xd0, 0x72, 0x00]);
            }
            let j = c.len() - 1;
            r3_rel8(&mut c, j, h);
            r3_x86(c, ja)
        };
        assert_eq!(run_t3(0, false), BoundsVerdict::WithinStackSlot);
        assert_ne!(run_t3(8, false), BoundsVerdict::WithinStackSlot);
        assert_ne!(run_t3(0, true), BoundsVerdict::WithinStackSlot);

        let run_t4 = |disp: u8| -> BoundsVerdict {
            let (mut c, ja) = r2_prologue_guarded_memcpy(0x40);
            c.extend_from_slice(&[
                0x48, 0x8d, 0x45, 0xc0, 0x48, 0x89, 0xc2, 0x48, 0x83, 0xc2, 0x0f,
            ]);
            let h = c.len();
            c.extend_from_slice(&[0x66, 0xc7, 0x40, disp, 0x00, 0x00]);
            c.extend_from_slice(&[0x48, 0x83, 0xc0, 0x02, 0x48, 0x39, 0xd0, 0x75, 0x00]);
            let j = c.len() - 1;
            r3_rel8(&mut c, j, h);
            r3_x86(c, ja)
        };
        assert_ne!(run_t4(0), BoundsVerdict::WithinStackSlot);
        assert_ne!(run_t4(1), BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r3_s16a_t5_x86_stack_ptr_via_xmm() {
        let run = |via_xmm: bool| -> BoundsVerdict {
            let (mut c, ja) = r2_prologue_guarded_memcpy(0x40);
            c.extend_from_slice(&[0x48, 0x8d, 0x45, 0xc0]);
            if via_xmm {
                c.extend_from_slice(&[0x66, 0x48, 0x0f, 0x6e, 0xc0, 0x66, 0x48, 0x0f, 0x7e, 0xc7]);
            } else {
                c.extend_from_slice(&[0x48, 0x89, 0xc7]);
            }
            c.extend_from_slice(&[0xba, 0x00, 0x01, 0x00, 0x00]);
            push_rel32_call(&mut c, R2_BASE, 0x402000);
            r3_x86(c, ja)
        };
        assert_ne!(run(false), BoundsVerdict::WithinStackSlot);
        assert_ne!(run(true), BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r3_s16b_t6_x86_rsp_delta_push_pop_and_join() {
        let run_t6 = |with_push: bool, copy_len: u32| -> BoundsVerdict {
            let mut c = vec![0x48, 0x83, 0xec, 0x48];
            c.extend_from_slice(&[0x48, 0x83, 0xfe, 0x40, 0x77, 0x00]);
            let ja = c.len() - 1;
            c.extend_from_slice(&[0x48, 0x8d, 0x04, 0x24]);
            c.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x40]);
            c.extend_from_slice(&[0x48, 0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x89, 0xc7]);
            push_rel32_call(&mut c, R2_BASE, 0x402000);
            if with_push {
                c.extend_from_slice(&[0x53, 0x48, 0x8b, 0x7c, 0x24, 0x48, 0x5b]);
            } else {
                c.extend_from_slice(&[0x48, 0x8b, 0x7c, 0x24, 0x40]);
            }
            c.push(0xba);
            c.extend_from_slice(&copy_len.to_le_bytes());
            push_rel32_call(&mut c, R2_BASE, 0x402000);
            c.extend_from_slice(&[0x48, 0x83, 0xc4, 0x48, 0xc3]);
            let early = c.len();
            c[ja] = (early - (ja + 1)) as u8;
            c.extend_from_slice(&[0xb8, 0xff, 0xff, 0xff, 0xff, 0x48, 0x83, 0xc4, 0x48, 0xc3]);
            run_bounds_x86(&c, &r2_syms()).expect("bounds").verdict
        };
        assert_ne!(run_t6(false, 0x100), BoundsVerdict::WithinStackSlot);
        assert_ne!(run_t6(true, 0x100), BoundsVerdict::WithinStackSlot);
        assert_eq!(run_t6(true, 0x20), BoundsVerdict::WithinStackSlot);

        let mut c = vec![0x48, 0x83, 0xec, 0x48];
        c.extend_from_slice(&[0x48, 0x83, 0xfe, 0x40, 0x77, 0x00]);
        let ja = c.len() - 1;
        c.extend_from_slice(&[0x48, 0x8d, 0x04, 0x24]);
        c.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x40]);
        c.extend_from_slice(&[0x48, 0x89, 0xf2, 0x48, 0x89, 0xfe, 0x48, 0x89, 0xc7]);
        push_rel32_call(&mut c, R2_BASE, 0x402000);
        c.extend_from_slice(&[0x45, 0x84, 0xc0, 0x74, 0x00]);
        let je = c.len() - 1;
        c.push(0x53);
        let join = c.len();
        c[je] = (join - (je + 1)) as u8;
        c.extend_from_slice(&[0x48, 0x8b, 0x7c, 0x24, 0x40]);
        c.extend_from_slice(&[0xba, 0x00, 0x01, 0x00, 0x00]);
        push_rel32_call(&mut c, R2_BASE, 0x402000);
        c.extend_from_slice(&[0x48, 0x83, 0xc4, 0x48, 0xc3]);
        let early = c.len();
        c[ja] = (early - (ja + 1)) as u8;
        c.extend_from_slice(&[0xb8, 0xff, 0xff, 0xff, 0xff, 0x48, 0x83, 0xc4, 0x48, 0xc3]);
        let div_verdict = run_bounds_x86(&c, &r2_syms()).expect("bounds").verdict;
        assert_ne!(div_verdict, BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r3_s20_t7_arm64_lse_atomic_clobbers_guarded_reg() {
        let run = |insn_word: u32| -> BoundsVerdict {
            let words: [u32; 12] = [
                0xd101_03ff,
                0xf101_003f,
                0x5400_0108,
                insn_word,
                0xaa01_03e2,
                0xaa00_03e1,
                0x9100_03e0,
                0x9400_03f9,
                0x9101_03ff,
                0xd65f_03c0,
                0x9101_03ff,
                0xd65f_03c0,
            ];
            run_bounds_arm64(&words, &r3_arm_syms())
                .expect("arm64")
                .verdict
        };
        assert_eq!(run(0xd503_201f), BoundsVerdict::WithinStackSlot);
        assert_ne!(run(0xf829_8141), BoundsVerdict::WithinStackSlot);
        assert_ne!(run(0xf829_0141), BoundsVerdict::WithinStackSlot);
        assert_ne!(run(0x4820_7d42), BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r3_s16a_t8_arm64_stack_ptr_via_fmov() {
        let run = |via_fmov: bool| -> BoundsVerdict {
            let words: [u32; 16] = [
                0xd101_03ff,
                0xf101_003f,
                0x5400_0188,
                0xaa01_03e2,
                0xaa00_03e1,
                0x9100_03e0,
                0x9400_03fa,
                0x9100_03e8,
                if via_fmov { 0x9e67_0100 } else { 0xaa08_03e0 },
                if via_fmov { 0x9e66_0000 } else { 0xd503_201f },
                0xd280_2002,
                0x9400_03f5,
                0x9101_03ff,
                0xd65f_03c0,
                0x9101_03ff,
                0xd65f_03c0,
            ];
            run_bounds_arm64(&words, &r3_arm_syms())
                .expect("arm64")
                .verdict
        };
        assert_ne!(run(false), BoundsVerdict::WithinStackSlot);
        assert_ne!(run(true), BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r3_s21_t9_arm64_cmp_before_add() {
        let run = |cmp_first: bool| -> BoundsVerdict {
            let (a, b) = if cmp_first {
                (0xf101_013f, 0x9100_0529)
            } else {
                (0x9100_0529, 0xf101_013f)
            };
            let words: [u32; 16] = [
                0xd101_03ff,
                0xf101_003f,
                0x5400_0188,
                0xaa01_03e2,
                0xaa00_03e1,
                0x9100_03e0,
                0x9400_03fa,
                0xd280_0009,
                0x3829_6bea,
                a,
                b,
                0x54ff_ffa3,
                0x9101_03ff,
                0xd65f_03c0,
                0x9101_03ff,
                0xd65f_03c0,
            ];
            run_bounds_arm64(&words, &r3_arm_syms())
                .expect("arm64")
                .verdict
        };
        assert_eq!(run(false), BoundsVerdict::WithinStackSlot);
        assert_ne!(run(true), BoundsVerdict::WithinStackSlot);
    }

    fn r4_arm(w8: u32, w9: u32) -> BoundsVerdict {
        let words: [u32; 16] = [
            0xd101_03ff,
            0xf101_003f,
            0x5400_0188,
            0xaa01_03e2,
            0xaa00_03e1,
            0x9100_03e0,
            0x9400_03fa,
            0x9100_03e8,
            w8,
            w9,
            0xd280_2002,
            0x9400_03f5,
            0x9101_03ff,
            0xd65f_03c0,
            0x9101_03ff,
            0xd65f_03c0,
        ];
        run_bounds_arm64(&words, &r3_arm_syms())
            .expect("arm64")
            .verdict
    }

    #[test]
    fn r4_probe_arm64() {
        assert_eq!(
            r4_arm(0xaa08_03e0, 0xd503_201f),
            BoundsVerdict::ExceedsStackSlot
        );
        assert_ne!(
            r4_arm(0x927C_ED00, 0xd503_201f),
            BoundsVerdict::WithinStackSlot
        );
        assert_ne!(
            r4_arm(0xB100_0100, 0xd503_201f),
            BoundsVerdict::WithinStackSlot
        );
        assert_ne!(
            r4_arm(0xF100_0100, 0xd503_201f),
            BoundsVerdict::WithinStackSlot
        );
        assert_ne!(
            r4_arm(0x4E18_1D00, 0x4E18_3C00),
            BoundsVerdict::WithinStackSlot
        );
        assert_ne!(
            r4_arm(0x4E08_0D00, 0x9E66_0000),
            BoundsVerdict::WithinStackSlot
        );
        assert_eq!(
            r4_arm(0xaa09_03e0, 0xd503_201f),
            BoundsVerdict::WithinStackSlot
        );
    }

    #[test]
    fn r4_probe_x86_mem_copy_escape() {
        let run = |variant: u8| -> BoundsVerdict {
            let (mut c, ja) = r2_prologue_guarded_memcpy(0x50);
            c.extend_from_slice(&[0x48, 0x8d, 0x45, 0xc0]);
            c.extend_from_slice(&[0x48, 0x89, 0x45, 0xb8]);
            match variant {
                0 => {}
                1 => {
                    c.extend_from_slice(&[
                        0x48, 0x8d, 0x75, 0xb8, 0x4c, 0x89, 0xe7, 0xba, 8, 0, 0, 0,
                    ]);
                    push_rel32_call(&mut c, R2_BASE, 0x402000);
                }
                2 => {
                    c.extend_from_slice(&[0x48, 0x8d, 0x75, 0xb8, 0x4c, 0x89, 0xe7, 0x48, 0xa5]);
                }
                3 => {
                    c.extend_from_slice(&[0x48, 0x8b, 0x45, 0xb8, 0x49, 0x89, 0x04, 0x24]);
                }
                _ => {
                    c.extend_from_slice(&[
                        0x48, 0x8d, 0x7d, 0xb0, 0x48, 0x8d, 0x75, 0xb8, 0xba, 8, 0, 0, 0,
                    ]);
                    push_rel32_call(&mut c, R2_BASE, 0x402000);
                    c.extend_from_slice(&[0x48, 0x8b, 0x7d, 0xb0, 0xba, 0x00, 0x01, 0x00, 0x00]);
                    push_rel32_call(&mut c, R2_BASE, 0x402000);
                }
            }
            r3_x86(c, ja)
        };
        assert_eq!(run(0), BoundsVerdict::WithinStackSlot);
        assert_ne!(run(1), BoundsVerdict::WithinStackSlot);
        assert_ne!(run(2), BoundsVerdict::WithinStackSlot);
        assert_ne!(run(3), BoundsVerdict::WithinStackSlot);
        assert_ne!(run(4), BoundsVerdict::WithinStackSlot);

        let run_push16 = |sp_sub: u8| -> BoundsVerdict {
            let mut c = Vec::new();
            c.extend_from_slice(&[0x48, 0x83, 0xec, 0x50]);
            c.extend_from_slice(&[0x48, 0x83, 0xfe, 0x40]);
            let ja = c.len();
            c.extend_from_slice(&[0x0f, 0x87, 0, 0, 0, 0]);
            c.extend_from_slice(&[0x48, 0x89, 0xf2]);
            c.extend_from_slice(&[0x48, 0x89, 0xfe]);
            c.extend_from_slice(&[0x48, 0x8d, 0x7c, 0x24, 0x10]);
            push_rel32_call(&mut c, R2_BASE, 0x402000);
            c.extend_from_slice(&[0x48, 0x8d, 0x44, 0x24, 0x10]);
            c.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x08]);
            c.extend_from_slice(&[0x66, 0x50]);
            c.extend_from_slice(&[0x48, 0x83, 0xec, sp_sub]);
            c.extend_from_slice(&[0x48, 0x8b, 0x7c, 0x24, 0x10]);
            c.extend_from_slice(&[0xba, 0x00, 0x01, 0x00, 0x00]);
            push_rel32_call(&mut c, R2_BASE, 0x402000);
            c.extend_from_slice(&[0x48, 0x83, 0xc4, sp_sub]);
            c.extend_from_slice(&[0x66, 0x58]);
            let ep = c.len();
            let rel = (ep as i32) - ((ja + 6) as i32);
            c[ja + 2..ja + 6].copy_from_slice(&rel.to_le_bytes());
            c.extend_from_slice(&[0x48, 0x83, 0xc4, 0x50, 0xc3]);
            run_bounds_x86(&c, &r2_syms()).expect("bounds").verdict
        };
        assert_ne!(run_push16(6), BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r4_probe_arm64_vla() {
        let run = |vla: bool| -> BoundsVerdict {
            let words: [u32; 16] = [
                0xd101_03ff,
                0xf101_003f,
                0x5400_0188,
                if vla { 0x9100_03e9 } else { 0xd503_201f },
                if vla { 0xcb02_0128 } else { 0xd503_201f },
                if vla { 0x9100_011f } else { 0xd503_201f },
                0xaa00_03e3,
                0xaa01_03e2,
                0xaa03_03e1,
                0x9100_03e0,
                0x9400_03f6,
                0xd503_201f,
                0x9101_03ff,
                0xd65f_03c0,
                0x9101_03ff,
                0xd65f_03c0,
            ];
            run_bounds_arm64(&words, &r3_arm_syms())
                .expect("arm64")
                .verdict
        };
        assert_eq!(run(false), BoundsVerdict::WithinStackSlot);
        assert_ne!(run(true), BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r4_arm64_mem_copy_spill_escape() {
        let run = |escape: bool| -> BoundsVerdict {
            let words: [u32; 16] = [
                0xd101_43ff,
                0xf101_003f,
                0x5400_0188,
                0xaa01_03e2,
                0xaa00_03e1,
                0x9100_43e0,
                0x9400_03fa,
                0x9100_43e8,
                0xf900_07e8,
                if escape { 0x9100_23e1 } else { 0xd503_201f },
                if escape { 0xaa13_03e0 } else { 0xd503_201f },
                if escape { 0xd280_0102 } else { 0xd503_201f },
                if escape { 0x9400_03f4 } else { 0xd503_201f },
                0x9101_43ff,
                0xd65f_03c0,
                0xd65f_03c0,
            ];
            run_bounds_arm64(&words, &r3_arm_syms())
                .expect("arm64")
                .verdict
        };
        assert_eq!(run(false), BoundsVerdict::WithinStackSlot);
        assert_ne!(run(true), BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r5_s29_arm64_preindex_sp_saves_and_fail_closed_neg_off() {
        let run_single = |push_insn: u32, pop_insn: u32, with_overflow: bool| -> BoundsVerdict {
            let words: [u32; 18] = [
                push_insn,
                0xd101_03ff,
                0xf100_403f,
                0x5400_0188,
                0xaa01_03e2,
                0xaa00_03e1,
                0x9100_c3e0,
                0x9400_03f9,
                if with_overflow {
                    0x9100_03e0
                } else {
                    0xd503_201f
                },
                if with_overflow {
                    0xaa13_03e1
                } else {
                    0xd503_201f
                },
                if with_overflow {
                    0xd280_2002
                } else {
                    0xd503_201f
                },
                if with_overflow {
                    0x9400_03f5
                } else {
                    0xd503_201f
                },
                0x9101_03ff,
                pop_insn,
                0xd65f_03c0,
                0x9101_03ff,
                pop_insn,
                0xd65f_03c0,
            ];
            run_bounds_arm64(&words, &r3_arm_syms())
                .expect("arm64")
                .verdict
        };

        let cases = [
            (0x6dbf_23e9u32, 0x6cc1_23e9u32),
            (0xf81f_0ffeu32, 0xf841_07feu32),
            (0xadbf_23e9u32, 0xacc1_23e9u32),
            (0x2dbe_23e9u32, 0x2cc2_23e9u32),
            (0xfc1f_0fe8u32, 0xfc41_07e8u32),
            (0x3c9f_0fe8u32, 0x3cc1_07e8u32),
        ];
        for (push_insn, pop_insn) in cases {
            assert_eq!(
                run_single(push_insn, pop_insn, false),
                BoundsVerdict::WithinStackSlot,
                "clean guarded control failed for push={push_insn:#010x}"
            );
            assert_eq!(
                run_single(push_insn, pop_insn, true),
                BoundsVerdict::ExceedsStackSlot,
                "overflow probe failed for push={push_insn:#010x}"
            );
        }

        let run_combined = |with_overflow: bool| -> BoundsVerdict {
            let words: [u32; 21] = [
                0x6dbf_23e9,
                0xf81f_0ffe,
                0xd101_03ff,
                0xf100_403f,
                0x5400_01a8,
                0xaa01_03e2,
                0xaa00_03e1,
                0x9100_c3e0,
                0x9400_03f8,
                if with_overflow {
                    0x9100_03e0
                } else {
                    0xd503_201f
                },
                if with_overflow {
                    0xaa13_03e1
                } else {
                    0xd503_201f
                },
                if with_overflow {
                    0xd280_2002
                } else {
                    0xd503_201f
                },
                if with_overflow {
                    0x9400_03f4
                } else {
                    0xd503_201f
                },
                0x9101_03ff,
                0xf841_07fe,
                0x6cc1_23e9,
                0xd65f_03c0,
                0x9101_03ff,
                0xf841_07fe,
                0x6cc1_23e9,
                0xd65f_03c0,
            ];
            run_bounds_arm64(&words, &r3_arm_syms())
                .expect("arm64")
                .verdict
        };
        assert_eq!(run_combined(false), BoundsVerdict::WithinStackSlot);
        assert_eq!(run_combined(true), BoundsVerdict::ExceedsStackSlot);

        let frame = FrameInfo {
            frame_bytes: 0x40,
            entry_sp_canon: 0x40,
            local_top: 0x40,
            arm64_fp_rel_sp: Some(0x30),
            ..FrameInfo::default()
        };
        let mut st = ValMap {
            rsp_delta: Some(-0x50),
            ..ValMap::default()
        };
        assert_eq!(
            frame.arm64_sp_canon_off_state(31, 0, &st),
            Arm64StackOff::UnknownSp
        );
        assert_eq!(
            frame.arm64_sp_canon_off_state(31, 0x30, &st),
            Arm64StackOff::UnknownSp
        );
        st.rsp_delta = Some(-0x40);
        assert_eq!(
            frame.arm64_sp_canon_off_state(31, -0x10, &st),
            Arm64StackOff::UnknownSp
        );
        assert_eq!(
            frame.arm64_sp_canon_off_state(29, -0x40, &st),
            Arm64StackOff::UnknownSp
        );

        let mid_sub_words: [u32; 17] = [
            0xd101_03ff,
            0xf100_403f,
            0x5400_01a8,
            0xaa01_03e2,
            0xaa00_03e1,
            0x9100_c3e0,
            0x9400_03fa,
            0xd140_07ff,
            0x9100_03e0,
            0xaa13_03e1,
            0xd280_2002,
            0x9400_03f5,
            0x9140_07ff,
            0x9101_03ff,
            0xd65f_03c0,
            0x9101_03ff,
            0xd65f_03c0,
        ];
        assert_ne!(
            run_bounds_arm64(&mid_sub_words, &r3_arm_syms())
                .expect("arm64")
                .verdict,
            BoundsVerdict::WithinStackSlot
        );
    }

    #[test]
    fn r5_s30_arm64_addg_subg_and_sp_fallback() {
        let run = |w_clear: u32, w_probe: u32| -> BoundsVerdict {
            let words: [u32; 16] = [
                0xd101_03ff,
                0xf101_003f,
                0x5400_0188,
                0xaa01_03e2,
                0xaa00_03e1,
                0x9100_03e0,
                0x9400_03fa,
                w_clear,
                w_probe,
                0xaa13_03e1,
                0xd280_2002,
                0x9400_03f5,
                0x9101_03ff,
                0xd65f_03c0,
                0x9101_03ff,
                0xd65f_03c0,
            ];
            run_bounds_arm64(&words, &r3_arm_syms())
                .expect("arm64")
                .verdict
        };
        let clear_x0 = 0xaa1f_03e0u32;
        assert_ne!(run(clear_x0, 0x9180_07e0), BoundsVerdict::WithinStackSlot);
        assert_ne!(run(clear_x0, 0xd180_07e0), BoundsVerdict::WithinStackSlot);
        assert_ne!(
            run(0x9100_03e8, 0x9180_0500),
            BoundsVerdict::WithinStackSlot
        );
        assert_eq!(run(clear_x0, 0xaa13_03e0), BoundsVerdict::WithinStackSlot);
    }

    #[test]
    fn r5_s31_x86_lone_string_movsd() {
        let run = |variant: u8| -> BoundsVerdict {
            let (mut c, ja) = r2_prologue_guarded_memcpy(0x50);
            c.extend_from_slice(&[0x48, 0x8d, 0x45, 0xc0]);
            c.extend_from_slice(&[0x48, 0x89, 0x45, 0xb8]);
            match variant {
                0 => {
                    c.extend_from_slice(&[
                        0x48, 0x8d, 0x75, 0xb8, 0x4c, 0x89, 0xe7, 0xf2, 0x0f, 0x10, 0xc1,
                    ]);
                }
                1 => {
                    c.extend_from_slice(&[0x48, 0x8d, 0x75, 0xb8, 0x4c, 0x89, 0xe7, 0xa5]);
                }
                _ => {
                    c.extend_from_slice(&[0x48, 0x8d, 0x7d, 0xfe, 0x4c, 0x89, 0xe6, 0xa5]);
                }
            }
            r3_x86(c, ja)
        };
        assert_eq!(run(0), BoundsVerdict::WithinStackSlot);
        assert_ne!(run(1), BoundsVerdict::WithinStackSlot);
        assert_eq!(run(2), BoundsVerdict::ExceedsStackSlot);
    }
}
