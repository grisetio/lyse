#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use iced_x86::{
    Decoder as IcedDecoder, DecoderOptions, InstructionInfoFactory, Mnemonic as IcedMnemonic,
    OpAccess, OpKind, Register as IcedReg,
};
use lyse_disasm::{
    Analysis, AnalysisInput, AnalysisOptions, BasicBlock, CallKind as DisasmCallKind, DecodedInsn,
    FlowKind, Function, Isa, MemRefKind, PageOp, analyze,
};
use lyse_proto::id::{FnContentHash, FnHashAlg, Sha256};
use lyse_proto::token::{
    DiagCode, Layout, Operator, Punct, Radix, Token, lookup_mnemonic, lookup_register,
};
use lyse_proto::wire::{
    CallKind, CallRecord, FN_FLAG_BITMIX, FN_FLAG_CRYPTO_CONST, FN_FLAG_CRYPTO_ISA, FN_FLAG_LOOP,
    FN_FLAG_RODATA_REF, FN_FLAG_SWITCH, FN_FLAGS_KNOWN, FnAlgoRecord, FnBoundsRecord, FnImmRecord,
    FnProfileRecord, FnRecord, FnTokenStream, MAX_CALLS, MAX_FN_TOKEN_STREAMS, MAX_FNS,
    MAX_TOKENS_PER_STREAM, MAX_XREFS, SegKind, SegRecord, StrRecord, T0T1Facts, XrefKind,
    XrefRecord,
};
use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv7::{
    ConditionCode as A32Cond, InstDecoder as A32Decoder, Opcode as A32Opcode,
    Operand as A32Operand, Reg as A32Reg, RegShift as A32RegShift,
    RegShiftStyle as A32RegShiftStyle, ShiftStyle as A32ShiftStyle,
};
use yaxpeax_arm::armv8::a64::{
    InstDecoder as ArmDecoder, Opcode as ArmOpcode, Operand as ArmOperand, SIMDSizeCode,
    ShiftStyle, SizeCode,
};

use crate::bounds::{BoundsCtx, analyze_fn_bounds};
use crate::demangle::CompositeDemangler;
use crate::flirt::FlirtBank;
use crate::semantics::{SemanticsCtx, extract_fn_semantics, push_fn_semantics};
use crate::t0::{CodeRegionSpan, RedactedSymMeta, T0Output, read_virtual_bytes};

pub struct T1Output {
    pub analysis: Option<Analysis>,
    pub facts: T0T1Facts,
}

pub fn analyze_t1(t0: T0Output, slice_bytes: &[u8], flirt: &FlirtBank) -> T1Output {
    let Some(isa) = t0.isa else {
        let facts = T0T1Facts {
            format: t0.format,
            segs: t0.segs,
            fns: Vec::new(),
            calls: Vec::new(),
            xrefs: Vec::new(),
            strs: t0.strs,
            imps: t0.imps,
            syms: t0.syms,
            asm_streams: Vec::new(),
            fn_imms: Vec::new(),
            fn_algos: Vec::new(),
            fn_profiles: Vec::new(),
            fn_bounds: Vec::new(),
        };
        return T1Output {
            analysis: None,
            facts,
        };
    };
    let input = AnalysisInput {
        isa,
        regions: t0.borrow_code_regions(slice_bytes),
        data_regions: t0.borrow_data_regions(slice_bytes),
        seeds: t0.seeds.clone(),
        relocs: t0.relocs.clone(),
        noreturn: t0.noreturn.clone(),
        options: AnalysisOptions::default(),
    };

    let analysis = analyze(&input);
    let demangler = CompositeDemangler;

    let known_fns: HashSet<u64> = analysis.functions.iter().map(|f| f.entry_va).collect();
    let object_starts = data_object_starts(&analysis, &t0);
    let table_starts = data_table_starts(&analysis, &t0);
    let flag_ctx = FlagCtx::new(
        &t0.segs,
        slice_bytes,
        &t0.code_regions,
        &t0.strs,
        object_starts,
    );
    let mut sem_ctx = SemanticsCtx::new(
        &t0.segs,
        slice_bytes,
        &t0.code_regions,
        &t0.strs,
        table_starts,
    );

    let is_data = |va: u64| flag_ctx.seg_of(va).is_some() && !flag_ctx.in_code(va);
    let fixed_base = !t0.segs.iter().any(|s| s.va == 0 && s.perms != 0);

    let mut fns: Vec<FnRecord> = Vec::with_capacity(analysis.functions.len().min(MAX_FNS));
    let mut calls: Vec<CallRecord> = Vec::new();
    let mut xrefs: Vec<XrefRecord> = Vec::new();
    let mut asm_streams: Vec<FnTokenStream> =
        Vec::with_capacity(analysis.functions.len().min(MAX_FN_TOKEN_STREAMS));
    let mut fn_imms: Vec<FnImmRecord> = Vec::new();
    let mut fn_algos: Vec<FnAlgoRecord> = Vec::new();
    let mut fn_profiles: Vec<FnProfileRecord> = Vec::new();
    let mut fn_bounds: Vec<FnBoundsRecord> = Vec::new();
    let mut bounds_ctx = BoundsCtx::new(&analysis.functions, t0.format);

    for func in analysis.functions.iter().take(MAX_FNS) {
        let (span_lo, span_hi) = func.span();
        let fn_size = span_hi.saturating_sub(span_lo);

        let probe_len = (fn_size as usize).clamp(16, 4096);
        let flirt_match = if !flirt.is_empty() {
            read_virtual_bytes(&t0.segs, slice_bytes, func.entry_va, probe_len)
                .and_then(|bytes| flirt.match_bytes(&bytes, &demangler))
        } else {
            None
        };

        let (is_lib, lib_safe_token) = match flirt_match {
            Some(m) => (true, m.safe_token),
            None => (false, None),
        };

        let fn_content_hash = FnContentHash {
            alg: FnHashAlg::LyseFnHashV1,
            hash: Sha256::from_bytes(func.content_hash.hash),
        };

        let sym_meta = t0.sym_by_va.get(&func.entry_va);
        let fn_flags = compute_fn_flags(&flag_ctx, func);
        fns.push(FnRecord {
            entry_va: func.entry_va,
            size: fn_size,
            is_lib,
            lib_safe_token,
            fn_content_hash,
            block_count: u32::try_from(func.blocks.len()).unwrap_or(u32::MAX),
            sym: sym_meta.filter(|m| m.is_backed()).map(|m| m.handle),
            sym_safe_token: sym_meta.and_then(|m| m.safe_token),
            flags: fn_flags,
        });

        for edge in &func.calls {
            if calls.len() >= MAX_CALLS {
                break;
            }
            let to_va = edge.target.unwrap_or(0);
            let is_import_target = edge
                .target
                .and_then(|va| t0.sym_by_va.get(&va))
                .is_some_and(|m| m.is_import);
            let kind = if is_import_target {
                CallKind::Import
            } else {
                match edge.kind {
                    DisasmCallKind::Call => CallKind::Direct,
                    DisasmCallKind::IndirectCall => CallKind::Indirect,
                    DisasmCallKind::TailCall
                    | DisasmCallKind::IndirectTailCall
                    | DisasmCallKind::FallthroughTail => CallKind::Tail,
                }
            };
            calls.push(CallRecord {
                from_va: edge.from_va,
                to_va,
                kind,
            });
        }

        let carried = carried_reads(func, &is_data, fixed_base);
        let mut fn_xrefs: Vec<XrefRecord> = func
            .xrefs
            .iter()
            .map(|xr| {
                let kind = if xr.addr_taken && xr.kind != MemRefKind::JumpTable {
                    XrefKind::Addr
                } else {
                    XrefKind::Read
                };
                XrefRecord {
                    from_va: xr.from_va,
                    to_va: xr.to_va,
                    kind,
                }
            })
            .collect();
        fn_xrefs.extend(carried.iter().map(|(&from_va, r)| XrefRecord {
            from_va,
            to_va: r.target,
            kind: r.kind,
        }));
        fn_xrefs.sort_by_key(|x| (x.from_va, x.to_va));
        fn_xrefs.dedup();

        let sem_out = extract_fn_semantics(&mut sem_ctx, func, is_lib, fn_flags, &fn_xrefs);
        push_fn_semantics(sem_out, &mut fn_imms, &mut fn_algos, &mut fn_profiles);
        if let Some(bounds_rec) =
            analyze_fn_bounds(func, t0.format, is_lib, &t0.sym_by_va, &mut bounds_ctx)
        {
            fn_bounds.push(bounds_rec);
        }

        let room = MAX_XREFS.saturating_sub(xrefs.len());
        xrefs.extend(fn_xrefs.into_iter().take(room));

        if asm_streams.len() < MAX_FN_TOKEN_STREAMS {
            let operand_data = operand_data_refs(func, &carried, &is_data);
            let tokens = emit_function_tokens(
                func,
                &known_fns,
                &t0.sym_by_va,
                &t0.str_by_va,
                &operand_data,
            );
            asm_streams.push(FnTokenStream {
                entry_va: func.entry_va,
                tokens,
            });
        }
    }

    let facts = T0T1Facts {
        format: t0.format,
        segs: t0.segs,
        fns,
        calls,
        xrefs,
        strs: t0.strs,
        imps: t0.imps,
        syms: t0.syms,
        asm_streams,
        fn_imms,
        fn_algos,
        fn_profiles,
        fn_bounds,
    };

    T1Output {
        analysis: Some(analysis),
        facts,
    }
}

const BITMIX_MIN_COUNT: usize = 6;
const BITMIX_MIN_PERCENT: usize = 15;
const CRYPTO_WINDOW: usize = 64;

const CRYPTO_WORDS: &[u32] = &[
    0x6a09_e667,
    0xbb67_ae85,
    0x428a_2f98,
    0x7137_4491,
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
    0xd76a_a478,
    0xe8c7_b756,
    0x5a82_7999,
    0x6ed9_eba1,
    0x8f1b_bcdc,
    0xca62_c1d6,
    0xedb8_8320,
    0x04c1_1db7,
    0x7707_3096,
    0x82f6_3b78,
    0x811c_9dc5,
    0x0100_0193,
    0xcbf2_9ce4,
    0x8422_2325,
    0xc663_63a5,
    0x243f_6a88,
    0x85a3_08d3,
    0x7380_166f,
    0xa3b1_bac6,
];

const SIGMA_WORDS: &[u32] = &[
    0x6170_7865,
    0x3320_646e,
    0x7962_2d32,
    0x6b20_6574,
    0x3120_646e,
];

const CRYPTO_BYTES: &[&[u8]] = &[
    &[0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5],
    &[0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38],
    b"expand 32-byte k",
    b"expand 16-byte k",
    &[
        0x82, 0x80, 0, 0, 0, 0, 0, 0, 0x8a, 0x80, 0, 0, 0, 0, 0, 0x80,
    ],
];

fn data_object_starts(analysis: &Analysis, t0: &T0Output) -> Vec<u64> {
    let mut starts: Vec<u64> = analysis
        .functions
        .iter()
        .flat_map(|f| f.xrefs.iter().map(|x| x.to_va))
        .chain(t0.strs.iter().filter_map(|s| s.va))
        .chain(t0.sym_by_va.keys().copied())
        .collect();
    starts.sort_unstable();
    starts.dedup();
    starts
}

fn data_table_starts(analysis: &Analysis, t0: &T0Output) -> Vec<u64> {
    let mut starts: Vec<u64> = analysis
        .functions
        .iter()
        .flat_map(|f| f.xrefs.iter().map(|x| x.to_va))
        .chain(t0.sym_by_va.keys().copied())
        .collect();
    starts.sort_unstable();
    starts.dedup();
    starts
}

struct FlagCtx<'a> {
    segs: &'a [SegRecord],
    slice_bytes: &'a [u8],
    code_spans: Vec<(u64, u64)>,
    str_len_by_va: HashMap<u64, u32>,
    object_starts: Vec<u64>,
}

impl<'a> FlagCtx<'a> {
    fn new(
        segs: &'a [SegRecord],
        slice_bytes: &'a [u8],
        code_regions: &[CodeRegionSpan],
        strs: &[StrRecord],
        object_starts: Vec<u64>,
    ) -> Self {
        let code_spans = code_regions
            .iter()
            .map(|r| {
                let len = r.file_end.saturating_sub(r.file_start) as u64;
                (r.va, r.va.saturating_add(len))
            })
            .collect();
        let str_len_by_va = strs.iter().filter_map(|s| Some((s.va?, s.len))).collect();
        Self {
            segs,
            slice_bytes,
            code_spans,
            str_len_by_va,
            object_starts,
        }
    }

    fn is_string(&self, va: u64) -> bool {
        let Some(&len) = self.str_len_by_va.get(&va) else {
            return false;
        };
        let end = va.saturating_add(u64::from(len));
        read_virtual_bytes(self.segs, self.slice_bytes, end, 1).is_none_or(|b| b[0] == 0)
    }

    fn seg_of(&self, va: u64) -> Option<&SegRecord> {
        self.segs
            .iter()
            .find(|s| va >= s.va && va < s.va.saturating_add(s.size))
    }

    fn in_code(&self, va: u64) -> bool {
        self.code_spans.iter().any(|&(lo, hi)| va >= lo && va < hi)
    }

    fn is_rodata(&self, va: u64) -> bool {
        let Some(seg) = self.seg_of(va) else {
            return false;
        };
        seg.kind != SegKind::Bss
            && seg.perms & 0b011 == 0b001
            && (seg.perms & 0b100 == 0 || !self.in_code(va))
    }

    fn data_window(&self, va: u64) -> Option<Vec<u8>> {
        let seg = self.seg_of(va)?;
        let next = self.object_starts.partition_point(|&s| s <= va);
        let end = self
            .object_starts
            .get(next)
            .map_or(u64::MAX, |&s| s)
            .min(seg.va.saturating_add(seg.size));
        let avail = end.saturating_sub(va);
        let len = usize::try_from(avail)
            .unwrap_or(usize::MAX)
            .min(CRYPTO_WINDOW);
        read_virtual_bytes(self.segs, self.slice_bytes, va, len)
    }
}

fn compute_fn_flags(ctx: &FlagCtx<'_>, func: &Function) -> u32 {
    let mut flags = 0;
    if cfg_has_cycle(func) {
        flags |= FN_FLAG_LOOP;
    }
    if has_switch(func) {
        flags |= FN_FLAG_SWITCH;
    }

    let scan = match func.isa {
        Isa::X86_64 => scan_x86_insns(func, 64),
        Isa::X86 => scan_x86_insns(func, 32),
        Isa::Aarch64 => scan_arm64_insns(func),
        Isa::Arm32 | Isa::Thumb => scan_arm32_insns(func),
    };
    if scan.crypto_isa {
        flags |= FN_FLAG_CRYPTO_ISA;
    }
    if scan.crypto_imm {
        flags |= FN_FLAG_CRYPTO_CONST;
    }
    if scan.bitmix >= BITMIX_MIN_COUNT && scan.bitmix * 100 >= scan.total * BITMIX_MIN_PERCENT {
        flags |= FN_FLAG_BITMIX;
    }

    let mut seen: HashSet<u64> = HashSet::new();
    for xr in &func.xrefs {
        if !seen.insert(xr.to_va) {
            continue;
        }
        if flags & FN_FLAG_RODATA_REF == 0 && ctx.is_rodata(xr.to_va) && !ctx.is_string(xr.to_va) {
            flags |= FN_FLAG_RODATA_REF;
        }
        if flags & FN_FLAG_CRYPTO_CONST == 0
            && ctx
                .data_window(xr.to_va)
                .is_some_and(|w| window_has_crypto_const(&w))
        {
            flags |= FN_FLAG_CRYPTO_CONST;
        }
        if flags & (FN_FLAG_RODATA_REF | FN_FLAG_CRYPTO_CONST)
            == FN_FLAG_RODATA_REF | FN_FLAG_CRYPTO_CONST
        {
            break;
        }
    }

    flags & FN_FLAGS_KNOWN
}

fn cfg_has_cycle(func: &Function) -> bool {
    const NEW: u8 = 0;
    const ON_STACK: u8 = 1;
    const DONE: u8 = 2;

    let index: HashMap<u64, usize> = func
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start_va, i))
        .collect();
    let mut state = vec![NEW; func.blocks.len()];
    let mut stack: Vec<(usize, usize)> = Vec::new();
    let entry = index.get(&func.entry_va).copied();
    let roots = entry.into_iter().chain(0..func.blocks.len());
    for root in roots {
        if state[root] != NEW {
            continue;
        }
        state[root] = ON_STACK;
        stack.push((root, 0));
        while let Some(top) = stack.last_mut() {
            let (block, next) = *top;
            let succs = &func.blocks[block].succs;
            if next < succs.len() {
                top.1 += 1;
                let Some(&succ) = index.get(&succs[next]) else {
                    continue;
                };
                match state[succ] {
                    ON_STACK => return true,
                    NEW => {
                        state[succ] = ON_STACK;
                        stack.push((succ, 0));
                    }
                    _ => {}
                }
            } else {
                state[block] = DONE;
                stack.pop();
            }
        }
    }
    false
}

fn has_switch(func: &Function) -> bool {
    if !func.jump_tables.is_empty() {
        return true;
    }
    func.blocks.iter().any(|blk| {
        let Some((last, body)) = blk.insns.split_last() else {
            return false;
        };
        if last.flow != FlowKind::IndirectBranch || last.mem_refs.iter().any(|m| !m.addr_taken) {
            return false;
        }
        match func.isa {
            Isa::X86_64 | Isa::X86 => true,
            Isa::Aarch64 => !arm64_is_slot_branch(last, body),
            Isa::Arm32 | Isa::Thumb => false,
        }
    })
}

fn arm64_is_slot_branch(last: &DecodedInsn, body: &[DecodedInsn]) -> bool {
    let word = insn_word(last);
    if word & 0xFEFF_F800 == 0xD61F_0800 {
        return true;
    }
    let rn = (word >> 5) & 0x1F;
    if rn == 31 {
        return false;
    }
    body.iter()
        .rev()
        .find(|i| i.gpr_writes & (1 << rn) != 0)
        .is_some_and(|def| def.mem_refs.iter().any(|m| !m.addr_taken))
}

#[derive(Default)]
struct InsnScan {
    total: usize,
    bitmix: usize,
    crypto_isa: bool,
    crypto_imm: bool,
}

#[derive(Default)]
struct ImmTracker {
    strong: bool,
    sigma_seen: u8,
}

impl ImmTracker {
    fn observe(&mut self, value: u32) {
        if CRYPTO_WORDS.contains(&value) {
            self.strong = true;
        } else if let Some(i) = SIGMA_WORDS.iter().position(|&w| w == value) {
            self.sigma_seen |= 1 << i;
        }
    }

    fn hit(&self) -> bool {
        self.strong || self.sigma_seen.count_ones() >= 2
    }
}

fn insn_word(insn: &DecodedInsn) -> u32 {
    u32::from_le_bytes([insn.bytes[0], insn.bytes[1], insn.bytes[2], insn.bytes[3]])
}

fn scan_x86_insns(func: &Function, bitness: u32) -> InsnScan {
    let mut scan = InsnScan::default();
    let mut imms = ImmTracker::default();
    for insn in func.blocks.iter().flat_map(|b| &b.insns) {
        scan.total += 1;
        if !insn.is_valid() {
            continue;
        }
        let Ok(m) = IcedMnemonic::try_from(usize::from(insn.mnemonic_id)) else {
            continue;
        };
        if x86_is_crypto_isa(m) {
            scan.crypto_isa = true;
        }
        if x86_is_bitmix(m) && !(x86_is_xor_family(m) && x86_is_zero_idiom(insn, bitness)) {
            scan.bitmix += 1;
        }
        for w in insn.raw().windows(4) {
            imms.observe(u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
        }
    }
    scan.crypto_imm = imms.hit();
    scan
}

fn x86_is_crypto_isa(m: IcedMnemonic) -> bool {
    use IcedMnemonic as M;
    matches!(
        m,
        M::Aesdec
            | M::Aesdeclast
            | M::Aesenc
            | M::Aesenclast
            | M::Aesimc
            | M::Aeskeygenassist
            | M::Vaesdec
            | M::Vaesdeclast
            | M::Vaesenc
            | M::Vaesenclast
            | M::Vaesimc
            | M::Vaeskeygenassist
            | M::Aesenc128kl
            | M::Aesdec128kl
            | M::Aesenc256kl
            | M::Aesdec256kl
            | M::Aesencwide128kl
            | M::Aesdecwide128kl
            | M::Aesencwide256kl
            | M::Aesdecwide256kl
            | M::Sha1msg1
            | M::Sha1msg2
            | M::Sha1nexte
            | M::Sha1rnds4
            | M::Sha256msg1
            | M::Sha256msg2
            | M::Sha256rnds2
            | M::Vsha512msg1
            | M::Vsha512msg2
            | M::Vsha512rnds2
            | M::Vsm3msg1
            | M::Vsm3msg2
            | M::Vsm3rnds2
            | M::Vsm4key4
            | M::Vsm4rnds4
            | M::Pclmulqdq
            | M::Vpclmulqdq
            | M::Gf2p8affineinvqb
            | M::Gf2p8affineqb
            | M::Gf2p8mulb
            | M::Vgf2p8affineinvqb
            | M::Vgf2p8affineqb
            | M::Vgf2p8mulb
            | M::Crc32
    )
}

fn x86_is_xor_family(m: IcedMnemonic) -> bool {
    use IcedMnemonic as M;
    matches!(
        m,
        M::Xor
            | M::Pxor
            | M::Vpxor
            | M::Vpxord
            | M::Vpxorq
            | M::Xorps
            | M::Xorpd
            | M::Vxorps
            | M::Vxorpd
    )
}

fn x86_is_bitmix(m: IcedMnemonic) -> bool {
    use IcedMnemonic as M;
    x86_is_xor_family(m)
        || matches!(
            m,
            M::Rol
                | M::Ror
                | M::Rcl
                | M::Rcr
                | M::Shl
                | M::Sal
                | M::Shr
                | M::Sar
                | M::Shld
                | M::Shrd
                | M::Rorx
                | M::Shlx
                | M::Shrx
                | M::Sarx
                | M::Pslld
                | M::Psllq
                | M::Psllw
                | M::Psrld
                | M::Psrlq
                | M::Psrlw
                | M::Psrad
                | M::Psraw
                | M::Vpslld
                | M::Vpsllq
                | M::Vpsllw
                | M::Vpsrld
                | M::Vpsrlq
                | M::Vpsrlw
                | M::Vpsrad
                | M::Vpsraq
                | M::Vpsraw
                | M::Vpsllvd
                | M::Vpsllvq
                | M::Vpsrlvd
                | M::Vpsrlvq
                | M::Vprold
                | M::Vprolq
                | M::Vprord
                | M::Vprorq
                | M::Vprolvd
                | M::Vprolvq
                | M::Vprorvd
                | M::Vprorvq
                | M::Vpternlogd
                | M::Vpternlogq
        )
}

fn x86_is_zero_idiom(insn: &DecodedInsn, bitness: u32) -> bool {
    let mut decoder = IcedDecoder::with_ip(bitness, insn.raw(), insn.va, DecoderOptions::NONE);
    let ins = decoder.decode();
    if ins.is_invalid() || ins.op0_kind() != OpKind::Register {
        return false;
    }
    let srcs: Vec<IcedReg> = (1..ins.op_count())
        .filter(|&i| ins.op_kind(i) == OpKind::Register)
        .map(|i| ins.op_register(i))
        .collect();
    let all_regs = srcs.len() + 1 == ins.op_count() as usize;
    all_regs
        && !srcs.is_empty()
        && srcs.iter().all(|&r| r == srcs[0])
        && (srcs.len() >= 2 || srcs[0] == ins.op0_register())
}

fn scan_arm64_insns(func: &Function) -> InsnScan {
    let mut scan = InsnScan::default();
    let mut imms = ImmTracker::default();
    let decoder = ArmDecoder::default();
    for blk in &func.blocks {
        let mut regs: [Option<u64>; 31] = [None; 31];
        for insn in &blk.insns {
            scan.total += 1;
            if !insn.is_valid() || insn.len < 4 {
                continue;
            }
            let word = insn_word(insn);
            arm64_track_wide_imm(word, insn.gpr_writes, &mut regs, &mut imms);

            let mut reader = U8Reader::new(insn.raw());
            let Ok(decoded) = decoder.decode(&mut reader) else {
                continue;
            };
            if arm64_is_crypto_isa(decoded.opcode) {
                scan.crypto_isa = true;
            }
            if arm64_is_bitmix(decoded.opcode, word) {
                scan.bitmix += 1;
            }
        }
    }
    scan.crypto_imm = imms.hit();
    scan
}

fn a32_decoder(isa: Isa) -> A32Decoder {
    if isa == Isa::Thumb {
        A32Decoder::default_thumb()
    } else {
        A32Decoder::default()
    }
}

fn scan_arm32_insns(func: &Function) -> InsnScan {
    let mut scan = InsnScan::default();
    let mut imms = ImmTracker::default();
    let decoder = a32_decoder(func.isa);
    for blk in &func.blocks {
        let mut regs: [Option<u32>; 16] = [None; 16];
        for insn in &blk.insns {
            scan.total += 1;
            if !insn.is_valid() {
                continue;
            }
            if arm32_is_crypto_isa(func.isa, insn) {
                scan.crypto_isa = true;
            }
            let mut reader = U8Reader::new(insn.raw());
            let Ok(decoded) = decoder.decode(&mut reader) else {
                continue;
            };
            let shifted_operand = decoded
                .operands
                .iter()
                .any(|op| matches!(op, A32Operand::RegShift(_)));
            if matches!(
                decoded.opcode,
                A32Opcode::EOR
                    | A32Opcode::LSL
                    | A32Opcode::LSR
                    | A32Opcode::ASR
                    | A32Opcode::ROR
                    | A32Opcode::RRX
            ) || (shifted_operand
                && matches!(
                    decoded.opcode,
                    A32Opcode::ADD | A32Opcode::ORR | A32Opcode::AND | A32Opcode::BIC
                ))
            {
                scan.bitmix += 1;
            }
            match (decoded.opcode, decoded.operands[0], decoded.operands[1]) {
                (A32Opcode::MOV, A32Operand::Reg(rd), A32Operand::Imm32(v)) => {
                    regs[usize::from(rd.number() & 0xF)] = Some(v);
                    imms.observe(v);
                }
                (A32Opcode::MOVT, A32Operand::Reg(rd), A32Operand::Imm32(v)) => {
                    let r = usize::from(rd.number() & 0xF);
                    let value = (regs[r].unwrap_or(0) & 0xFFFF) | ((v & 0xFFFF) << 16);
                    regs[r] = Some(value);
                    imms.observe(value);
                }
                (_, _, A32Operand::Imm32(v)) => imms.observe(v),
                _ => {
                    for (r, slot) in regs.iter_mut().enumerate() {
                        if insn.gpr_writes & (1 << r) != 0 {
                            *slot = None;
                        }
                    }
                }
            }
        }
    }
    scan.crypto_imm = imms.hit();
    scan
}

fn arm32_is_crypto_isa(isa: Isa, insn: &DecodedInsn) -> bool {
    if insn.len != 4 {
        return false;
    }
    let raw = insn_word(insn);
    let word = if isa == Isa::Thumb {
        let hw = raw.rotate_right(16);
        match hw >> 24 {
            0xEF => (hw & 0x00FF_FFFF) | 0xF200_0000,
            0xFF => (hw & 0x00FF_FFFF) | 0xF300_0000,
            _ => return false,
        }
    } else {
        raw
    };
    let aes = word & 0xFFBF_0F10 == 0xF3B0_0300;
    let sha_unary = word & 0xFFBF_0FD0 == 0xF3B9_02C0 || word & 0xFFBF_0F90 == 0xF3BA_0380;
    let sha_three = word & 0xFE80_0F50 == 0xF200_0C40;
    let pmull64 = word & 0xFFB0_0F50 == 0xF2A0_0E00;
    aes || sha_unary || sha_three || pmull64
}

fn arm64_track_wide_imm(
    word: u32,
    gpr_writes: u32,
    regs: &mut [Option<u64>; 31],
    imms: &mut ImmTracker,
) {
    let is_movz = word & 0x7F80_0000 == 0x5280_0000;
    let is_movk = word & 0x7F80_0000 == 0x7280_0000;
    let rd = (word & 0x1F) as usize;
    if (is_movz || is_movk) && rd < 31 {
        let shift = ((word >> 21) & 0x3) * 16;
        let imm = u64::from((word >> 5) & 0xFFFF) << shift;
        let value = if is_movz {
            Some(imm)
        } else {
            regs[rd].map(|v| (v & !(0xFFFF_u64 << shift)) | imm)
        };
        regs[rd] = value;
        if let Some(v) = value {
            imms.observe(v as u32);
            if word >> 31 == 1 {
                imms.observe((v >> 32) as u32);
            }
        }
        return;
    }
    for (r, slot) in regs.iter_mut().enumerate() {
        if gpr_writes & (1 << r) != 0 {
            *slot = None;
        }
    }
}

fn arm64_is_crypto_isa(op: ArmOpcode) -> bool {
    use ArmOpcode as O;
    matches!(
        op,
        O::AESE
            | O::AESD
            | O::AESMC
            | O::AESIMC
            | O::SHA1C
            | O::SHA1P
            | O::SHA1M
            | O::SHA1H
            | O::SHA1SU0
            | O::SHA1SU1
            | O::SHA256H
            | O::SHA256H2
            | O::SHA256SU0
            | O::SHA256SU1
            | O::SHA512H
            | O::SHA512H2
            | O::SHA512SU0
            | O::SHA512SU1
            | O::RAX1
            | O::XAR
            | O::EOR3
            | O::BCAX
            | O::SM3SS1
            | O::SM3TT1A
            | O::SM3TT1B
            | O::SM3TT2A
            | O::SM3TT2B
            | O::SM3PARTW1
            | O::SM3PARTW2
            | O::SM4E
            | O::SM4EKEY
            | O::CRC32B
            | O::CRC32H
            | O::CRC32W
            | O::CRC32X
            | O::CRC32CB
            | O::CRC32CH
            | O::CRC32CW
            | O::CRC32CX
            | O::PMULL
            | O::PMULL2
    )
}

fn arm64_is_bitmix(op: ArmOpcode, word: u32) -> bool {
    use ArmOpcode as O;
    match op {
        O::EOR
        | O::EON
        | O::EOR3
        | O::BCAX
        | O::RAX1
        | O::XAR
        | O::RORV
        | O::LSLV
        | O::LSRV
        | O::ASRV
        | O::EXTR
        | O::SHL
        | O::USHR
        | O::SSHR
        | O::USRA
        | O::SSRA
        | O::SLI
        | O::SRI => true,
        O::UBFM | O::SBFM => {
            let top = if word >> 31 == 1 { 63 } else { 31 };
            let immr = (word >> 16) & 0x3F;
            let imms = (word >> 10) & 0x3F;
            imms == top || (op == O::UBFM && imms != top && imms + 1 == immr)
        }
        _ => false,
    }
}

fn window_has_crypto_const(window: &[u8]) -> bool {
    if CRYPTO_BYTES
        .iter()
        .any(|pat| window.windows(pat.len()).any(|w| w == *pat))
    {
        return true;
    }
    window.windows(4).any(|w| {
        let le = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        let be = u32::from_be_bytes([w[0], w[1], w[2], w[3]]);
        CRYPTO_WORDS.contains(&le) || CRYPTO_WORDS.contains(&be)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CarriedRead {
    target: u64,
    kind: XrefKind,
    nameable: bool,
}

type RegAddrs = BTreeMap<u16, u64>;

fn meet_reg_addrs(a: &RegAddrs, b: &RegAddrs) -> RegAddrs {
    a.iter()
        .filter(|&(r, v)| b.get(r) == Some(v))
        .map(|(&r, &v)| (r, v))
        .collect()
}

const CARRY_VISITS_PER_BLOCK: usize = 64;

fn carried_reads(
    func: &Function,
    is_data: &dyn Fn(u64) -> bool,
    fixed_base: bool,
) -> HashMap<u64, CarriedRead> {
    let n = func.blocks.len();
    let mut reads = HashMap::new();
    if n == 0 {
        return reads;
    }
    let index: HashMap<u64, usize> = func
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start_va, i))
        .collect();
    let mut tracker = CarryTracker::new(func.isa);
    let mut entry: Vec<Option<RegAddrs>> = vec![None; n];
    let start = index.get(&func.entry_va).copied().unwrap_or(0);
    entry[start] = Some(RegAddrs::new());
    let mut queue = VecDeque::from([start]);
    let mut queued = vec![false; n];
    queued[start] = true;
    let mut budget = n.saturating_mul(CARRY_VISITS_PER_BLOCK);
    while let Some(b) = queue.pop_front() {
        queued[b] = false;
        if budget == 0 {
            return reads;
        }
        budget -= 1;
        let Some(state) = entry[b].clone() else {
            continue;
        };
        let out = tracker.run_block(&func.blocks[b], state, None);
        for succ in &func.blocks[b].succs {
            let Some(&j) = index.get(succ) else { continue };
            let merged = match &entry[j] {
                None => out.clone(),
                Some(cur) => meet_reg_addrs(cur, &out),
            };
            if entry[j].as_ref() != Some(&merged) {
                entry[j] = Some(merged);
                if !queued[j] {
                    queued[j] = true;
                    queue.push_back(j);
                }
            }
        }
    }
    let mut sink = ReadSink {
        reads: &mut reads,
        is_data,
        fixed_base,
    };
    for (block, state) in func.blocks.iter().zip(entry) {
        tracker.run_block(block, state.unwrap_or_default(), Some(&mut sink));
    }
    reads
}

struct ReadSink<'a> {
    reads: &'a mut HashMap<u64, CarriedRead>,
    is_data: &'a dyn Fn(u64) -> bool,
    fixed_base: bool,
}

impl ReadSink<'_> {
    fn record(&mut self, insn: &DecodedInsn, target: u64, nameable: bool) {
        self.insert(insn, target, XrefKind::Read, nameable);
    }

    fn record_addr(&mut self, insn: &DecodedInsn, target: u64) {
        self.insert(insn, target, XrefKind::Addr, true);
    }

    fn insert(&mut self, insn: &DecodedInsn, target: u64, kind: XrefKind, nameable: bool) {
        if (self.is_data)(target) {
            self.reads.entry(insn.va).or_insert(CarriedRead {
                target,
                kind,
                nameable,
            });
        }
    }
}

const MIN_TABLE_DISP: u64 = 0x1000;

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

struct CarryTracker {
    isa: Isa,
    x86_info: InstructionInfoFactory,
}

impl CarryTracker {
    fn new(isa: Isa) -> Self {
        Self {
            isa,
            x86_info: InstructionInfoFactory::new(),
        }
    }

    fn run_block(
        &mut self,
        block: &BasicBlock,
        mut state: RegAddrs,
        mut sink: Option<&mut ReadSink<'_>>,
    ) -> RegAddrs {
        for insn in &block.insns {
            match self.isa {
                Isa::X86_64 | Isa::X86 => self.step_x86(insn, &mut state, sink.as_deref_mut()),
                Isa::Aarch64 => step_arm64(insn, &mut state, sink.as_deref_mut()),
                Isa::Arm32 | Isa::Thumb => {
                    step_arm32(self.isa, insn, &mut state, sink.as_deref_mut())
                }
            }
        }
        state
    }

    fn step_x86(
        &mut self,
        insn: &DecodedInsn,
        state: &mut RegAddrs,
        sink: Option<&mut ReadSink<'_>>,
    ) {
        let mut decoder = IcedDecoder::with_ip(
            self.isa.address_bits(),
            insn.raw(),
            insn.va,
            DecoderOptions::NONE,
        );
        let ins = decoder.decode();
        if ins.is_invalid() {
            state.clear();
            return;
        }
        let mask = self.isa.address_mask();
        let key = |r: IcedReg| r.full_register() as u16;
        let held = |state: &RegAddrs, r: IcedReg| {
            if r == IcedReg::None {
                return None;
            }
            let v = state.get(&key(r)).copied()?;
            Some(if r.size() == 4 { v & 0xFFFF_FFFF } else { v })
        };
        let info = self.x86_info.info(&ins);

        if let Some(sink) = sink
            && let Some(op) = (0..ins.op_count()).find(|&i| ins.op_kind(i) == OpKind::Memory)
            && !ins.is_ip_rel_memory_operand()
            && !matches!(ins.memory_segment(), IcedReg::FS | IcedReg::GS)
        {
            let lea = ins.mnemonic() == IcedMnemonic::Lea;
            let reads = !lea && x86_access_reads(info.op_access(op));
            let (base, index) = (ins.memory_base(), ins.memory_index());
            let frame = |r: IcedReg| matches!(r.full_register(), IcedReg::RSP | IcedReg::RBP);
            if let Some(addr) = held(state, base) {
                if reads {
                    let target = addr.wrapping_add(ins.memory_displacement64()) & mask;
                    sink.record(insn, target, index == IcedReg::None);
                }
            } else if sink.fixed_base
                && (base != IcedReg::None || index != IcedReg::None)
                && !frame(base)
                && !frame(index)
                && ins.memory_displ_size() >= 4
            {
                let disp = ins.memory_displacement64();
                let table = disp & mask;
                let address = if self.isa.address_bits() == 64 {
                    disp as i64 >= MIN_TABLE_DISP as i64
                } else {
                    table >= MIN_TABLE_DISP
                };
                if address && lea {
                    sink.record_addr(insn, table);
                } else if address && reads {
                    sink.record(insn, table, true);
                }
            }
        }

        let def = (|| {
            if ins.op_count() != 2 || ins.op0_kind() != OpKind::Register {
                return None;
            }
            let dest = ins.op0_register();
            if !dest.is_gpr() || dest.size() < 4 {
                return None;
            }
            let value = match (ins.mnemonic(), ins.op1_kind()) {
                (IcedMnemonic::Lea, OpKind::Memory) => {
                    if ins.is_ip_rel_memory_operand() {
                        ins.ip_rel_memory_address()
                    } else if ins.memory_index() != IcedReg::None {
                        return None;
                    } else if ins.memory_base() == IcedReg::None {
                        ins.memory_displacement64()
                    } else {
                        held(state, ins.memory_base())?.wrapping_add(ins.memory_displacement64())
                    }
                }
                (
                    IcedMnemonic::Mov,
                    OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64,
                ) => {
                    let v = ins.immediate(1);
                    insn.mem_refs
                        .iter()
                        .any(|m| m.kind == MemRefKind::Immediate && m.target == v)
                        .then_some(v)?
                }
                (IcedMnemonic::Mov, OpKind::Register) if ins.op1_register().is_gpr() => {
                    held(state, ins.op1_register())?
                }
                _ => return None,
            };
            let value = if dest.size() == 4 {
                value & 0xFFFF_FFFF
            } else {
                value
            };
            Some((key(dest), value & mask))
        })();

        if matches!(insn.flow, FlowKind::Call(_) | FlowKind::IndirectCall) {
            state.clear();
        } else {
            for r in info.used_registers() {
                if x86_access_writes(r.access()) {
                    state.remove(&key(r.register()));
                }
            }
        }
        if let Some((r, v)) = def {
            state.insert(r, v);
        }
    }
}

fn clear_gpr_writes(insn: &DecodedInsn, state: &mut RegAddrs) {
    if matches!(insn.flow, FlowKind::Call(_) | FlowKind::IndirectCall) {
        state.clear();
    } else {
        state.retain(|&r, _| insn.gpr_writes & (1u32 << (r & 31)) == 0);
    }
}

fn step_arm64(insn: &DecodedInsn, state: &mut RegAddrs, sink: Option<&mut ReadSink<'_>>) {
    let raw = insn.raw();
    if raw.len() < 4 {
        state.clear();
        return;
    }
    let w = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let reg = |field: u32| (field & 0x1F) as u16;

    let paired = insn
        .mem_refs
        .iter()
        .any(|m| m.kind == MemRefKind::PagePair && !m.addr_taken);
    if let Some(sink) = sink
        && !paired
        && let Ok(decoded) = ArmDecoder::default().decode(&mut U8Reader::new(raw))
        && format!("{}", decoded.opcode)
            .to_ascii_lowercase()
            .starts_with("ld")
    {
        let access = decoded.operands.iter().find_map(|op| match *op {
            ArmOperand::RegPreIndex(base, offset, wb) => Some((base, i64::from(offset), !wb)),
            ArmOperand::RegPostIndex(base, _) | ArmOperand::RegPostIndexReg(base, _) => {
                Some((base, 0, false))
            }
            _ => None,
        });
        if let Some((base, offset, nameable)) = access
            && base != 31
            && let Some(&addr) = state.get(&base)
        {
            sink.record(insn, addr.wrapping_add(offset as u64), nameable);
        }
    }

    let page_pair_addr = insn
        .mem_refs
        .iter()
        .find(|m| m.kind == MemRefKind::PagePair && m.addr_taken)
        .map(|m| m.target);
    let adr = insn
        .mem_refs
        .iter()
        .find(|m| m.kind == MemRefKind::PcRelative && m.addr_taken)
        .map(|m| m.target);
    let def = if let PageOp::Def { reg, page } = insn.page_op {
        Some((u16::from(reg), page))
    } else if let Some(target) = adr {
        Some((reg(w), target))
    } else if w & 0xFF80_0000 == 0x9100_0000 {
        let imm = u64::from((w >> 10) & 0xFFF) << (12 * ((w >> 22) & 1));
        page_pair_addr
            .or_else(|| {
                (reg(w >> 5) != 31)
                    .then(|| state.get(&reg(w >> 5)).map(|a| a.wrapping_add(imm)))
                    .flatten()
            })
            .map(|a| (reg(w), a))
    } else if w & 0xFF80_0000 == 0xD100_0000 {
        let imm = u64::from((w >> 10) & 0xFFF) << (12 * ((w >> 22) & 1));
        (reg(w >> 5) != 31)
            .then(|| {
                state
                    .get(&reg(w >> 5))
                    .map(|a| (reg(w), a.wrapping_sub(imm)))
            })
            .flatten()
    } else if w & 0xFFE0_FFE0 == 0xAA00_03E0 {
        state.get(&reg(w >> 16)).map(|&a| (reg(w), a))
    } else {
        None
    };

    clear_gpr_writes(insn, state);
    if let Some((r, a)) = def
        && r != 31
    {
        state.insert(r, a);
    }
}

fn arm32_simd_load(isa: Isa, raw: &[u8]) -> Option<(u8, i64, bool)> {
    let &[a, b, c, d, ..] = raw else {
        return None;
    };
    let (word, vldr_space, vldn_prefix) = if isa == Isa::Thumb {
        let hw1 = u32::from(u16::from_le_bytes([a, b]));
        let hw2 = u32::from(u16::from_le_bytes([c, d]));
        let word = (hw1 << 16) | hw2;
        (word, word >> 24 == 0xED, 0xF9)
    } else {
        let word = u32::from_le_bytes([a, b, c, d]);
        (word, word >> 28 != 0xF, 0xF4)
    };
    let rn = ((word >> 16) & 0xF) as u8;
    if vldr_space && word & 0x0F30_0E00 == 0x0D10_0A00 {
        let imm = i64::from(word & 0xFF) << 2;
        let offset = if word & (1 << 23) != 0 { imm } else { -imm };
        return Some((rn, offset, false));
    }
    if word >> 24 == vldn_prefix && word & 0x0030_0000 == 0x0020_0000 {
        return Some((rn, 0, word & 0xF != 0xF));
    }
    None
}

fn step_arm32(isa: Isa, insn: &DecodedInsn, state: &mut RegAddrs, sink: Option<&mut ReadSink<'_>>) {
    if let Some((rn, offset, writeback)) = arm32_simd_load(isa, insn.raw()) {
        if let Some(sink) = sink
            && let Some(&addr) = state.get(&u16::from(rn))
        {
            let target = addr.wrapping_add(offset as u64) & isa.address_mask();
            sink.record(insn, target, !writeback);
        }
        if writeback {
            state.remove(&u16::from(rn));
        }
        return;
    }
    let adr = insn
        .mem_refs
        .iter()
        .find(|m| m.kind == MemRefKind::PcRelative && m.addr_taken)
        .map(|m| m.target);
    let decoded = if sink.is_some() || adr.is_some() {
        a32_decoder(isa).decode(&mut U8Reader::new(insn.raw())).ok()
    } else {
        None
    };

    if let Some(sink) = sink
        && let Some(decoded) = &decoded
    {
        let name = format!("{}", decoded.opcode).to_ascii_lowercase();
        if name.starts_with("ldr") || name.starts_with("vld") {
            let access = decoded.operands.iter().find_map(|op| match *op {
                A32Operand::RegDeref(r) => Some((r, 0i64, true)),
                A32Operand::RegDerefPreindexOffset(r, imm, add, wb) => {
                    let imm = i64::from(imm);
                    Some((r, if add { imm } else { -imm }, !wb))
                }
                A32Operand::RegDerefPostindexOffset(r, ..) => Some((r, 0, false)),
                _ => None,
            });
            if let Some((r, offset, nameable)) = access
                && r.number() != 15
                && let Some(&addr) = state.get(&u16::from(r.number()))
            {
                let target = addr.wrapping_add(offset as u64) & isa.address_mask();
                sink.record(insn, target, nameable);
            }
        }
    }

    let def = adr.and_then(|target| match decoded.as_ref()?.operands[0] {
        A32Operand::Reg(rd) if rd.number() != 15 => Some((u16::from(rd.number()), target)),
        _ => None,
    });
    clear_gpr_writes(insn, state);
    if let Some((r, a)) = def {
        state.insert(r, a);
    }
}

fn operand_data_refs(
    func: &Function,
    carried: &HashMap<u64, CarriedRead>,
    is_data: &dyn Fn(u64) -> bool,
) -> HashMap<u64, u64> {
    let mut refs: HashMap<u64, u64> = carried
        .iter()
        .filter(|(_, r)| r.nameable)
        .map(|(&va, r)| (va, r.target))
        .collect();
    if matches!(func.isa, Isa::X86_64 | Isa::X86) {
        for insn in func.blocks.iter().flat_map(|b| &b.insns) {
            if let Some(m) = insn
                .mem_refs
                .iter()
                .find(|m| m.kind == MemRefKind::Absolute && is_data(m.target))
            {
                refs.entry(insn.va).or_insert(m.target);
            }
        }
    }
    refs
}

struct Names<'a> {
    block_labels: HashMap<u64, u32>,
    known_fns: &'a HashSet<u64>,
    sym_by_va: &'a HashMap<u64, RedactedSymMeta>,
    str_by_va: &'a HashMap<u64, lyse_proto::handle::Handle>,
}

impl Names<'_> {
    fn resolve(&self, va: u64) -> Token {
        if let Some(&label) = self.block_labels.get(&va) {
            return Token::Label(label);
        }
        if let Some(&handle) = self.str_by_va.get(&va) {
            return Token::StrRef(handle);
        }
        if let Some(meta) = self.sym_by_va.get(&va) {
            if let Some(idx) = meta.safe_token {
                return Token::SafeToken(idx);
            }
            return Token::SymRef(meta.handle);
        }
        if self.known_fns.contains(&va) {
            return Token::FnRef(va);
        }
        Token::DataRef(va)
    }

    fn knows(&self, va: u64) -> bool {
        self.str_by_va.contains_key(&va)
            || self.sym_by_va.contains_key(&va)
            || self.known_fns.contains(&va)
    }
}

fn emit_function_tokens(
    func: &Function,
    known_fns: &HashSet<u64>,
    sym_by_va: &HashMap<u64, RedactedSymMeta>,
    str_by_va: &HashMap<u64, lyse_proto::handle::Handle>,
    operand_data: &HashMap<u64, u64>,
) -> Vec<Token> {
    let mut block_labels: HashMap<u64, u32> = HashMap::with_capacity(func.blocks.len());
    for (idx, blk) in func.blocks.iter().enumerate() {
        block_labels.insert(blk.start_va, idx as u32);
    }
    let names = Names {
        block_labels,
        known_fns,
        sym_by_va,
        str_by_va,
    };

    let cap_limit = MAX_TOKENS_PER_STREAM.saturating_sub(48);
    let mut out = Vec::with_capacity((func.insn_count() * 8).min(4096));

    'blocks: for (blk_idx, blk) in func.blocks.iter().enumerate() {
        if blk_idx > 0 {
            if out.len() >= cap_limit {
                out.push(Token::Diag(DiagCode::TruncatedFunction));
                out.push(Token::Layout(Layout::Newline));
                break;
            }
            out.push(Token::Label(blk_idx as u32));
            out.push(Token::Punct(Punct::Colon));
            out.push(Token::Layout(Layout::Newline));
        }

        for insn in &blk.insns {
            if out.len() >= cap_limit {
                out.push(Token::Diag(DiagCode::TruncatedFunction));
                out.push(Token::Layout(Layout::Newline));
                break 'blocks;
            }

            out.push(Token::Layout(Layout::Space));
            out.push(Token::Layout(Layout::Space));
            out.push(Token::Number {
                value: insn.va,
                width: 64,
                radix: Radix::Hex,
            });
            out.push(Token::Punct(Punct::Colon));
            out.push(Token::Layout(Layout::Space));

            let data = operand_data.get(&insn.va).copied();
            match func.isa {
                Isa::X86_64 | Isa::X86 => {
                    emit_x86_insn_tokens(func.isa.address_bits(), insn, data, &names, &mut out)
                }
                Isa::Aarch64 => emit_arm64_insn_tokens(insn, data, &names, &mut out),
                Isa::Arm32 | Isa::Thumb => {
                    emit_arm32_insn_tokens(func.isa, insn, data, &names, &mut out)
                }
            }

            out.push(Token::Layout(Layout::Newline));
        }
    }

    for tok in &mut out {
        if tok.validate().is_err() {
            *tok = Token::Diag(DiagCode::UnknownIntrinsic);
        }
    }
    out.truncate(MAX_TOKENS_PER_STREAM);
    out
}

fn iced_lower_name<T: std::fmt::Debug>(value: T, buf: &mut [u8; 32]) -> Option<&str> {
    struct Lower<'b> {
        buf: &'b mut [u8; 32],
        len: usize,
    }
    impl std::fmt::Write for Lower<'_> {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            let end = self
                .len
                .checked_add(s.len())
                .filter(|&end| end <= self.buf.len())
                .ok_or(std::fmt::Error)?;
            for (dst, src) in self.buf[self.len..end].iter_mut().zip(s.bytes()) {
                *dst = src.to_ascii_lowercase();
            }
            self.len = end;
            Ok(())
        }
    }
    let mut w = Lower {
        buf: &mut *buf,
        len: 0,
    };
    std::fmt::write(&mut w, format_args!("{value:?}")).ok()?;
    let len = w.len;
    std::str::from_utf8(&buf[..len]).ok()
}

fn iced_mnemonic_to_table(m: IcedMnemonic) -> Option<u16> {
    let mut buf = [0u8; 32];
    lookup_mnemonic(iced_lower_name(m, &mut buf)?)
}

pub(crate) fn iced_reg_to_table(r: IcedReg) -> Option<u16> {
    let alias = match r {
        IcedReg::R8L => Some("r8b"),
        IcedReg::R9L => Some("r9b"),
        IcedReg::R10L => Some("r10b"),
        IcedReg::R11L => Some("r11b"),
        IcedReg::R12L => Some("r12b"),
        IcedReg::R13L => Some("r13b"),
        IcedReg::R14L => Some("r14b"),
        IcedReg::R15L => Some("r15b"),
        _ => None,
    };
    if let Some(name) = alias {
        return lookup_register(name);
    }
    let mut buf = [0u8; 32];
    lookup_register(iced_lower_name(r, &mut buf)?)
}

fn emit_x86_insn_tokens(
    bitness: u32,
    insn: &DecodedInsn,
    data: Option<u64>,
    names: &Names<'_>,
    out: &mut Vec<Token>,
) {
    let mut decoder = IcedDecoder::with_ip(bitness, insn.raw(), insn.va, DecoderOptions::NONE);
    let ins = decoder.decode();
    if ins.is_invalid() {
        out.push(Token::Diag(DiagCode::UnknownIntrinsic));
        return;
    }

    if ins.has_lock_prefix()
        && let Some(idx) = lookup_mnemonic("lock")
    {
        out.push(Token::Mnemonic(idx));
        out.push(Token::Layout(Layout::Space));
    } else if (ins.has_rep_prefix() || ins.has_repne_prefix())
        && let Some(idx) = lookup_mnemonic("rep")
    {
        out.push(Token::Mnemonic(idx));
        out.push(Token::Layout(Layout::Space));
    }

    match iced_mnemonic_to_table(ins.mnemonic()) {
        Some(idx) => out.push(Token::Mnemonic(idx)),
        None => out.push(Token::Diag(DiagCode::UnknownIntrinsic)),
    }

    let op_count = ins.op_count();
    if op_count == 0 {
        return;
    }
    out.push(Token::Layout(Layout::Space));

    for i in 0..op_count {
        if i > 0 {
            out.push(Token::Punct(Punct::Comma));
            out.push(Token::Layout(Layout::Space));
        }
        match ins.op_kind(i) {
            OpKind::Register => {
                if let Some(idx) = iced_reg_to_table(ins.op_register(i)) {
                    out.push(Token::Register(idx));
                } else {
                    out.push(Token::Diag(DiagCode::UnknownIntrinsic));
                }
            }
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                let target = ins.near_branch_target();
                out.push(names.resolve(target));
            }
            OpKind::Immediate8 => {
                out.push(Token::Number {
                    value: u64::from(ins.immediate8()),
                    width: 8,
                    radix: Radix::Hex,
                });
            }
            OpKind::Immediate8_2nd => {
                out.push(Token::Number {
                    value: u64::from(ins.immediate8_2nd()),
                    width: 8,
                    radix: Radix::Hex,
                });
            }
            OpKind::Immediate16 => {
                out.push(Token::Number {
                    value: u64::from(ins.immediate16()),
                    width: 16,
                    radix: Radix::Hex,
                });
            }
            OpKind::Immediate32 => {
                let v = u64::from(ins.immediate32());
                if names.knows(v) {
                    out.push(names.resolve(v));
                } else {
                    out.push(Token::Number {
                        value: v,
                        width: 32,
                        radix: Radix::Hex,
                    });
                }
            }
            OpKind::Immediate64 => {
                let v = ins.immediate64();
                if names.knows(v) {
                    out.push(names.resolve(v));
                } else {
                    out.push(Token::Number {
                        value: v,
                        width: 64,
                        radix: Radix::Hex,
                    });
                }
            }
            OpKind::Immediate8to16 => {
                out.push(Token::Number {
                    value: (ins.immediate8to16() as u16) as u64,
                    width: 16,
                    radix: Radix::Hex,
                });
            }
            OpKind::Immediate8to32 => {
                out.push(Token::Number {
                    value: (ins.immediate8to32() as u32) as u64,
                    width: 32,
                    radix: Radix::Hex,
                });
            }
            OpKind::Immediate8to64 => {
                out.push(Token::Number {
                    value: ins.immediate8to64() as u64,
                    width: 64,
                    radix: Radix::Hex,
                });
            }
            OpKind::Immediate32to64 => {
                out.push(Token::Number {
                    value: ins.immediate32to64() as u64,
                    width: 64,
                    radix: Radix::Hex,
                });
            }
            OpKind::Memory => {
                out.push(Token::Punct(Punct::LBracket));
                let base = ins.memory_base();
                let index = ins.memory_index();
                let mask = if bitness == 64 { u64::MAX } else { 0xFFFF_FFFF };
                let table = data.filter(|&t| {
                    (base != IcedReg::None || index != IcedReg::None)
                        && t == ins.memory_displacement64() & mask
                });
                if ins.is_ip_rel_memory_operand() {
                    let target = ins.ip_rel_memory_address();
                    out.push(names.resolve(target));
                } else if let (Some(target), None) = (data, table) {
                    out.push(names.resolve(target));
                } else {
                    let mut has_term = false;
                    if base != IcedReg::None {
                        if let Some(idx) = iced_reg_to_table(base) {
                            out.push(Token::Register(idx));
                        } else {
                            out.push(Token::Diag(DiagCode::UnknownIntrinsic));
                        }
                        has_term = true;
                    }
                    if index != IcedReg::None {
                        if has_term {
                            out.push(Token::Operator(Operator::Add));
                        }
                        if let Some(idx) = iced_reg_to_table(index) {
                            out.push(Token::Register(idx));
                        } else {
                            out.push(Token::Diag(DiagCode::UnknownIntrinsic));
                        }
                        let scale = ins.memory_index_scale();
                        if scale > 1 {
                            out.push(Token::Operator(Operator::Mul));
                            out.push(Token::Number {
                                value: u64::from(scale),
                                width: 8,
                                radix: Radix::Dec,
                            });
                        }
                        has_term = true;
                    }
                    let disp = ins.memory_displacement64() as i64;
                    if disp != 0 || !has_term {
                        if let Some(target) = table {
                            out.push(Token::Operator(Operator::Add));
                            out.push(names.resolve(target));
                        } else if has_term {
                            if disp < 0 {
                                out.push(Token::Operator(Operator::Sub));
                                out.push(Token::Number {
                                    value: disp.unsigned_abs(),
                                    width: 64,
                                    radix: Radix::Hex,
                                });
                            } else {
                                out.push(Token::Operator(Operator::Add));
                                out.push(Token::Number {
                                    value: disp as u64,
                                    width: 64,
                                    radix: Radix::Hex,
                                });
                            }
                        } else {
                            let abs = ins.memory_displacement64();
                            if names.knows(abs) {
                                out.push(names.resolve(abs));
                            } else {
                                out.push(Token::Number {
                                    value: abs,
                                    width: 64,
                                    radix: Radix::Hex,
                                });
                            }
                        }
                    }
                }
                out.push(Token::Punct(Punct::RBracket));
            }
            _ => {
                out.push(Token::Diag(DiagCode::UnknownIntrinsic));
            }
        }
    }
}

const A32_REG_NAMES: [&str; 16] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "fp", "r12", "sp", "lr",
    "pc",
];

fn arm32_reg_token(reg: A32Reg) -> Token {
    let name = A32_REG_NAMES[usize::from(reg.number() & 0xf)];
    lookup_register(name).map_or(Token::Diag(DiagCode::UnknownIntrinsic), Token::Register)
}

fn named_reg_token(name: &str) -> Token {
    lookup_register(name).map_or(Token::Diag(DiagCode::UnknownIntrinsic), Token::Register)
}

fn arm32_shift_token(stype: A32ShiftStyle) -> Token {
    let name = match stype {
        A32ShiftStyle::LSL => "lsl",
        A32ShiftStyle::LSR => "lsr",
        A32ShiftStyle::ASR => "asr",
        A32ShiftStyle::ROR => "ror",
        A32ShiftStyle::RRX => "rrx",
    };
    lookup_mnemonic(name).map_or(Token::Diag(DiagCode::UnknownIntrinsic), Token::Mnemonic)
}

fn push_arm32_reg_shift(shift: A32RegShift, out: &mut Vec<Token>) {
    match shift.into_shift() {
        A32RegShiftStyle::RegImm(s) => {
            out.push(arm32_reg_token(s.shiftee()));
            let stype = s.stype();
            if stype == A32ShiftStyle::LSL && s.imm() == 0 {
                return;
            }
            out.push(Token::Punct(Punct::Comma));
            out.push(Token::Layout(Layout::Space));
            out.push(arm32_shift_token(stype));
            if stype != A32ShiftStyle::RRX {
                out.push(Token::Layout(Layout::Space));
                out.push(Token::Punct(Punct::Hash));
                out.push(Token::Number {
                    value: u64::from(s.imm()),
                    width: 8,
                    radix: Radix::Dec,
                });
            }
        }
        A32RegShiftStyle::RegReg(s) => {
            out.push(arm32_reg_token(s.shiftee()));
            out.push(Token::Punct(Punct::Comma));
            out.push(Token::Layout(Layout::Space));
            out.push(arm32_shift_token(s.stype()));
            out.push(Token::Layout(Layout::Space));
            out.push(arm32_reg_token(s.shifter()));
        }
    }
}

fn arm32_mnemonic_token(opcode: A32Opcode, cond: A32Cond) -> Token {
    let base = opcode.to_string().to_ascii_lowercase();
    let name = if opcode == A32Opcode::B && cond != A32Cond::AL {
        let c = match cond {
            A32Cond::EQ => "eq",
            A32Cond::NE => "ne",
            A32Cond::HS => "cs",
            A32Cond::LO => "cc",
            A32Cond::MI => "mi",
            A32Cond::PL => "pl",
            A32Cond::VS => "vs",
            A32Cond::VC => "vc",
            A32Cond::HI => "hi",
            A32Cond::LS => "ls",
            A32Cond::GE => "ge",
            A32Cond::LT => "lt",
            A32Cond::GT => "gt",
            A32Cond::LE => "le",
            A32Cond::AL => "al",
        };
        format!("b.{c}")
    } else {
        base
    };
    lookup_mnemonic(&name).map_or(Token::Diag(DiagCode::UnknownIntrinsic), Token::Mnemonic)
}

fn push_arm32_imm(value: u64, names: &Names<'_>, out: &mut Vec<Token>) {
    out.push(Token::Punct(Punct::Hash));
    if value >= 0x1_0000 && (names.knows(value)) {
        out.push(names.resolve(value));
    } else {
        out.push(Token::Number {
            value,
            width: 32,
            radix: Radix::Hex,
        });
    }
}

fn emit_arm32_insn_tokens(
    isa: Isa,
    insn: &DecodedInsn,
    data: Option<u64>,
    names: &Names<'_>,
    out: &mut Vec<Token>,
) {
    let mut reader = U8Reader::new(insn.raw());
    let Ok(decoded) = a32_decoder(isa).decode(&mut reader) else {
        out.push(Token::Diag(DiagCode::UnknownIntrinsic));
        return;
    };
    out.push(arm32_mnemonic_token(decoded.opcode, decoded.condition));

    let flow_target = match insn.flow {
        FlowKind::UncondBranch(t) | FlowKind::CondBranch(t) | FlowKind::Call(t) => t,
        _ => None,
    };
    let pc_ref = insn
        .mem_refs
        .iter()
        .find(|m| m.kind == MemRefKind::PcRelative)
        .map(|m| m.target);
    let resolve = |va: u64| names.resolve(va);

    let mut first = true;
    for op in decoded.operands {
        if matches!(op, A32Operand::Nothing) {
            break;
        }
        out.push(if first {
            Token::Layout(Layout::Space)
        } else {
            Token::Punct(Punct::Comma)
        });
        if !first {
            out.push(Token::Layout(Layout::Space));
        }
        first = false;
        match op {
            A32Operand::Reg(r) => out.push(arm32_reg_token(r)),
            A32Operand::RegWBack(r, wback) => {
                out.push(arm32_reg_token(r));
                if wback {
                    out.push(Token::Punct(Punct::Bang));
                }
            }
            A32Operand::RegList(mask) => {
                out.push(Token::Punct(Punct::LBrace));
                let mut first_reg = true;
                for n in 0..16u8 {
                    if mask & (1 << n) == 0 {
                        continue;
                    }
                    if !first_reg {
                        out.push(Token::Punct(Punct::Comma));
                        out.push(Token::Layout(Layout::Space));
                    }
                    first_reg = false;
                    out.push(arm32_reg_token(A32Reg::from_u8(n)));
                }
                out.push(Token::Punct(Punct::RBrace));
            }
            A32Operand::RegDeref(r) => {
                out.push(Token::Punct(Punct::LBracket));
                match data {
                    Some(target) => out.push(resolve(target)),
                    None => out.push(arm32_reg_token(r)),
                }
                out.push(Token::Punct(Punct::RBracket));
            }
            A32Operand::RegDerefPreindexOffset(r, imm, add, wback) => {
                out.push(Token::Punct(Punct::LBracket));
                match (pc_ref, data) {
                    (Some(target), _) if r.number() == 15 => out.push(resolve(target)),
                    (_, Some(target)) if !wback => out.push(resolve(target)),
                    _ => {
                        out.push(arm32_reg_token(r));
                        if imm != 0 {
                            out.push(Token::Operator(if add {
                                Operator::Add
                            } else {
                                Operator::Sub
                            }));
                            out.push(Token::Number {
                                value: u64::from(imm),
                                width: 16,
                                radix: Radix::Hex,
                            });
                        }
                    }
                }
                out.push(Token::Punct(Punct::RBracket));
                if wback {
                    out.push(Token::Punct(Punct::Bang));
                }
            }
            A32Operand::RegDerefPostindexOffset(r, imm, add, _) => {
                out.push(Token::Punct(Punct::LBracket));
                out.push(arm32_reg_token(r));
                out.push(Token::Punct(Punct::RBracket));
                out.push(Token::Punct(Punct::Comma));
                out.push(Token::Layout(Layout::Space));
                if !add {
                    out.push(Token::Operator(Operator::Sub));
                }
                out.push(Token::Number {
                    value: u64::from(imm),
                    width: 16,
                    radix: Radix::Hex,
                });
            }
            A32Operand::RegDerefPreindexReg(r, m, add, wback) => {
                out.push(Token::Punct(Punct::LBracket));
                out.push(arm32_reg_token(r));
                out.push(Token::Operator(if add {
                    Operator::Add
                } else {
                    Operator::Sub
                }));
                out.push(arm32_reg_token(m));
                out.push(Token::Punct(Punct::RBracket));
                if wback {
                    out.push(Token::Punct(Punct::Bang));
                }
            }
            A32Operand::RegDerefPostindexReg(r, m, add, _) => {
                out.push(Token::Punct(Punct::LBracket));
                out.push(arm32_reg_token(r));
                out.push(Token::Punct(Punct::RBracket));
                out.push(Token::Punct(Punct::Comma));
                out.push(Token::Layout(Layout::Space));
                if !add {
                    out.push(Token::Operator(Operator::Sub));
                }
                out.push(arm32_reg_token(m));
            }
            A32Operand::Imm12(v) => push_arm32_imm(u64::from(v), names, out),
            A32Operand::Imm32(v) => match pc_ref {
                Some(target) if insn.mem_refs.iter().any(|m| m.addr_taken) => {
                    out.push(resolve(target));
                }
                _ => push_arm32_imm(u64::from(v), names, out),
            },
            A32Operand::BranchOffset(_) | A32Operand::BranchThumbOffset(_) => match flow_target {
                Some(t) => out.push(resolve(t & !1)),
                None => out.push(Token::Diag(DiagCode::UnknownIntrinsic)),
            },
            A32Operand::RegShift(shift) => push_arm32_reg_shift(shift, out),
            A32Operand::RegDerefPreindexRegShift(r, shift, add, wback) => {
                out.push(Token::Punct(Punct::LBracket));
                out.push(arm32_reg_token(r));
                out.push(Token::Operator(if add {
                    Operator::Add
                } else {
                    Operator::Sub
                }));
                push_arm32_reg_shift(shift, out);
                out.push(Token::Punct(Punct::RBracket));
                if wback {
                    out.push(Token::Punct(Punct::Bang));
                }
            }
            A32Operand::RegDerefPostindexRegShift(r, shift, add, _) => {
                out.push(Token::Punct(Punct::LBracket));
                out.push(arm32_reg_token(r));
                out.push(Token::Punct(Punct::RBracket));
                out.push(Token::Punct(Punct::Comma));
                out.push(Token::Layout(Layout::Space));
                if !add {
                    out.push(Token::Operator(Operator::Sub));
                }
                push_arm32_reg_shift(shift, out);
            }
            A32Operand::Ror(amount) => {
                out.push(arm32_shift_token(A32ShiftStyle::ROR));
                out.push(Token::Layout(Layout::Space));
                out.push(Token::Punct(Punct::Hash));
                out.push(Token::Number {
                    value: u64::from(amount),
                    width: 8,
                    radix: Radix::Dec,
                });
            }
            A32Operand::APSR => out.push(named_reg_token("apsr")),
            A32Operand::SPSR => out.push(named_reg_token("spsr")),
            A32Operand::CPSR => out.push(named_reg_token("cpsr")),
            _ => out.push(Token::Diag(DiagCode::UnknownIntrinsic)),
        }
    }
}

fn arm64_gpr_token(size: SizeCode, num: u16, sp_for_31: bool) -> Token {
    let name = if num == 31 {
        match (size, sp_for_31) {
            (SizeCode::X, true) => "sp",
            (SizeCode::W, true) => "wsp",
            (SizeCode::X, false) => "xzr",
            (SizeCode::W, false) => "wzr",
        }
    } else if num <= 30 {
        let prefix = match size {
            SizeCode::X => 'x',
            SizeCode::W => 'w',
        };
        let s = format!("{prefix}{num}");
        if let Some(idx) = lookup_register(&s) {
            return Token::Register(idx);
        }
        return Token::Diag(DiagCode::UnknownIntrinsic);
    } else {
        return Token::Diag(DiagCode::UnknownIntrinsic);
    };
    lookup_register(name)
        .map(Token::Register)
        .unwrap_or(Token::Diag(DiagCode::UnknownIntrinsic))
}

fn arm64_simd_token(size: SIMDSizeCode, num: u16) -> Token {
    let prefix = match size {
        SIMDSizeCode::B => 'b',
        SIMDSizeCode::H => 'h',
        SIMDSizeCode::S => 's',
        SIMDSizeCode::D => 'd',
        SIMDSizeCode::Q => 'q',
    };
    let s = format!("{prefix}{num}");
    if let Some(idx) = lookup_register(&s) {
        return Token::Register(idx);
    }
    let fallback = format!("v{num}");
    lookup_register(&fallback)
        .map(Token::Register)
        .unwrap_or(Token::Diag(DiagCode::UnknownIntrinsic))
}

fn arm64_raw_hint_mnemonic(w: u32) -> Option<&'static str> {
    match w {
        0xD503_201F => Some("nop"),
        0xD503_233F => Some("paciasp"),
        0xD503_237F => Some("pacibsp"),
        0xD503_23BF => Some("autiasp"),
        0xD503_23FF => Some("autibsp"),
        0xD65F_0BFF => Some("retaa"),
        0xD65F_0FFF => Some("retab"),
        _ if (w & 0xFFFF_FF3F) == 0xD503_241F => Some("bti"),
        _ if (w & 0xFFFF_FC1F) == 0xD63F_081F => Some("blraa"),
        _ if (w & 0xFFFF_FC1F) == 0xD63F_0C1F => Some("blrab"),
        _ if (w & 0xFFFF_FC1F) == 0xD61F_081F => Some("braa"),
        _ if (w & 0xFFFF_FC1F) == 0xD61F_0C1F => Some("brab"),
        _ => None,
    }
}

fn arm64_cond_branch_mnemonic(w: u32) -> Option<&'static str> {
    if (w & 0xFF00_0000) != 0x5400_0000 {
        return None;
    }
    Some(match w & 0xf {
        0x0 => "b.eq",
        0x1 => "b.ne",
        0x2 => "b.cs",
        0x3 => "b.cc",
        0x4 => "b.mi",
        0x5 => "b.pl",
        0x6 => "b.vs",
        0x7 => "b.vc",
        0x8 => "b.hi",
        0x9 => "b.ls",
        0xa => "b.ge",
        0xb => "b.lt",
        0xc => "b.gt",
        0xd => "b.le",
        _ => "b",
    })
}

fn arm64_resolve_alias(
    opcode: ArmOpcode,
    operands: [ArmOperand; 4],
) -> (Option<&'static str>, [ArmOperand; 4]) {
    let zero_reg = |op: ArmOperand| matches!(op, ArmOperand::Register(_, 31));
    let mut ops = operands;
    let alias = match opcode {
        ArmOpcode::UMADDL if zero_reg(ops[3]) => {
            ops[3] = ArmOperand::Nothing;
            Some("umull")
        }
        ArmOpcode::SMADDL if zero_reg(ops[3]) => {
            ops[3] = ArmOperand::Nothing;
            Some("smull")
        }
        ArmOpcode::MADD if zero_reg(ops[3]) => {
            ops[3] = ArmOperand::Nothing;
            Some("mul")
        }
        ArmOpcode::LSLV => Some("lsl"),
        ArmOpcode::LSRV => Some("lsr"),
        ArmOpcode::ASRV => Some("asr"),
        ArmOpcode::RORV => Some("ror"),
        ArmOpcode::UBFM => match (ops[0], ops[1], ops[2], ops[3]) {
            (
                ArmOperand::Register(SizeCode::W, _),
                ArmOperand::Register(SizeCode::W, _),
                ArmOperand::Immediate(0),
                ArmOperand::Immediate(7),
            ) => {
                ops[2] = ArmOperand::Nothing;
                ops[3] = ArmOperand::Nothing;
                Some("uxtb")
            }
            (
                ArmOperand::Register(SizeCode::W, _),
                ArmOperand::Register(SizeCode::W, _),
                ArmOperand::Immediate(0),
                ArmOperand::Immediate(15),
            ) => {
                ops[2] = ArmOperand::Nothing;
                ops[3] = ArmOperand::Nothing;
                Some("uxth")
            }
            (ArmOperand::Register(SizeCode::X, _), _, _, ArmOperand::Immediate(63))
            | (ArmOperand::Register(SizeCode::W, _), _, _, ArmOperand::Immediate(31)) => {
                ops[3] = ArmOperand::Nothing;
                Some("lsr")
            }
            (_, _, ArmOperand::Immediate(lsb), ArmOperand::Immediate(imms)) if lsb <= imms => {
                ops[3] = ArmOperand::Immediate(imms - lsb + 1);
                Some("ubfx")
            }
            _ => None,
        },
        ArmOpcode::SBFM => match (ops[0], ops[1], ops[2], ops[3]) {
            (
                _,
                ArmOperand::Register(_, src),
                ArmOperand::Immediate(0),
                ArmOperand::Immediate(7),
            ) => {
                ops[1] = ArmOperand::Register(SizeCode::W, src);
                ops[2] = ArmOperand::Nothing;
                ops[3] = ArmOperand::Nothing;
                Some("sxtb")
            }
            (
                _,
                ArmOperand::Register(_, src),
                ArmOperand::Immediate(0),
                ArmOperand::Immediate(15),
            ) => {
                ops[1] = ArmOperand::Register(SizeCode::W, src);
                ops[2] = ArmOperand::Nothing;
                ops[3] = ArmOperand::Nothing;
                Some("sxth")
            }
            (
                ArmOperand::Register(SizeCode::X, _),
                ArmOperand::Register(_, src),
                ArmOperand::Immediate(0),
                ArmOperand::Immediate(31),
            ) => {
                ops[1] = ArmOperand::Register(SizeCode::W, src);
                ops[2] = ArmOperand::Nothing;
                ops[3] = ArmOperand::Nothing;
                Some("sxtw")
            }
            (ArmOperand::Register(SizeCode::X, _), _, _, ArmOperand::Immediate(63))
            | (ArmOperand::Register(SizeCode::W, _), _, _, ArmOperand::Immediate(31)) => {
                ops[3] = ArmOperand::Nothing;
                Some("asr")
            }
            (_, _, ArmOperand::Immediate(lsb), ArmOperand::Immediate(imms)) if lsb <= imms => {
                ops[3] = ArmOperand::Immediate(imms - lsb + 1);
                Some("sbfx")
            }
            _ => None,
        },
        ArmOpcode::EXTR => match (ops[1], ops[2]) {
            (ArmOperand::Register(_, rn), ArmOperand::Register(_, rm)) if rn == rm => {
                ops = [ops[0], ops[2], ops[3], ArmOperand::Nothing];
                Some("ror")
            }
            _ => None,
        },
        ArmOpcode::LDURB => Some("ldrb"),
        ArmOpcode::LDURH => Some("ldrh"),
        ArmOpcode::LDURSB => Some("ldrsb"),
        ArmOpcode::LDURSH => Some("ldrsh"),
        ArmOpcode::LDURSW => Some("ldrsw"),
        ArmOpcode::STURB => Some("strb"),
        ArmOpcode::STURH => Some("strh"),
        ArmOpcode::DMB(_) => Some("dmb"),
        ArmOpcode::DSB(_) => Some("dsb"),
        ArmOpcode::LDADD(_) => Some("ldadd"),
        ArmOpcode::CAS(0b01) => Some("cas"),
        ArmOpcode::SUBS if zero_reg(ops[0]) => {
            ops = [ops[1], ops[2], ops[3], ArmOperand::Nothing];
            Some("cmp")
        }
        ArmOpcode::ADDS if zero_reg(ops[0]) => {
            ops = [ops[1], ops[2], ops[3], ArmOperand::Nothing];
            Some("cmn")
        }
        ArmOpcode::ANDS if zero_reg(ops[0]) => {
            ops = [ops[1], ops[2], ops[3], ArmOperand::Nothing];
            Some("tst")
        }
        _ => None,
    };
    (alias, ops)
}

fn emit_arm64_insn_tokens(
    insn: &DecodedInsn,
    data: Option<u64>,
    names: &Names<'_>,
    out: &mut Vec<Token>,
) {
    let raw = insn.raw();
    if raw.len() < 4 {
        out.push(Token::Diag(DiagCode::UnknownIntrinsic));
        return;
    }
    let word = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);

    if let Some(hint) = arm64_raw_hint_mnemonic(word)
        && let Some(idx) = lookup_mnemonic(hint)
    {
        out.push(Token::Mnemonic(idx));
        return;
    }

    let mut reader = U8Reader::new(raw);
    let Ok(decoded) = ArmDecoder::default().decode(&mut reader) else {
        out.push(Token::Diag(DiagCode::UnknownIntrinsic));
        return;
    };

    let (alias_mnem, operands) = arm64_resolve_alias(decoded.opcode, decoded.operands);

    let mnem_idx = if let Some(bcond) = arm64_cond_branch_mnemonic(word) {
        lookup_mnemonic(bcond)
    } else if let Some(alias) = alias_mnem {
        lookup_mnemonic(alias)
    } else {
        let raw_mnem = format!("{}", decoded.opcode).to_ascii_lowercase();
        let canonical = match raw_mnem.as_str() {
            "b.hs" => "b.cs",
            "b.lo" => "b.cc",
            other => other,
        };
        lookup_mnemonic(canonical)
    };

    match mnem_idx {
        Some(idx) => out.push(Token::Mnemonic(idx)),
        None => out.push(Token::Diag(DiagCode::UnknownIntrinsic)),
    }

    let page_pair_ref = insn
        .mem_refs
        .iter()
        .find(|m| m.kind == MemRefKind::PagePair)
        .map(|m| m.target);

    let mut first = true;
    for op in operands {
        if matches!(op, ArmOperand::Nothing) {
            break;
        }
        if first {
            out.push(Token::Layout(Layout::Space));
            first = false;
        } else {
            out.push(Token::Punct(Punct::Comma));
            out.push(Token::Layout(Layout::Space));
        }

        match op {
            ArmOperand::Nothing => {}
            ArmOperand::Register(sz, num) => out.push(arm64_gpr_token(sz, num, false)),
            ArmOperand::RegisterOrSP(sz, num) => out.push(arm64_gpr_token(sz, num, true)),
            ArmOperand::RegisterPair(sz, num) => {
                out.push(arm64_gpr_token(sz, num, false));
                out.push(Token::Punct(Punct::Comma));
                out.push(Token::Layout(Layout::Space));
                out.push(arm64_gpr_token(sz, num.saturating_add(1), false));
            }
            ArmOperand::SIMDRegister(sz, num) => out.push(arm64_simd_token(sz, num)),
            ArmOperand::SIMDRegisterElements(_, num, _)
            | ArmOperand::SIMDRegisterElementsLane(_, num, _, _)
            | ArmOperand::SIMDRegisterElementsMultipleLane(_, num, _, _, _)
            | ArmOperand::SIMDRegisterGroup(_, num, _, _)
            | ArmOperand::SIMDRegisterGroupLane(num, _, _, _) => {
                out.push(arm64_simd_token(SIMDSizeCode::Q, num));
            }
            ArmOperand::PCOffset(rel) => {
                let target = if matches!(decoded.opcode, ArmOpcode::ADRP) {
                    (insn.va & !0xfff).wrapping_add(rel as u64)
                } else {
                    insn.va.wrapping_add(rel as u64)
                };
                out.push(names.resolve(target));
            }
            ArmOperand::Immediate(v) => {
                if let Some(target) = page_pair_ref {
                    out.push(names.resolve(target));
                } else {
                    out.push(Token::Punct(Punct::Hash));
                    out.push(Token::Number {
                        value: u64::from(v),
                        width: 32,
                        radix: Radix::Hex,
                    });
                }
            }
            ArmOperand::Imm64(v) => {
                out.push(Token::Punct(Punct::Hash));
                out.push(Token::Number {
                    value: v,
                    width: 64,
                    radix: Radix::Hex,
                });
            }
            ArmOperand::Imm16(v) => {
                out.push(Token::Punct(Punct::Hash));
                out.push(Token::Number {
                    value: u64::from(v),
                    width: 16,
                    radix: Radix::Hex,
                });
            }
            ArmOperand::ImmShift(v, shift) | ArmOperand::ImmShiftMSL(v, shift) => {
                if let Some(target) = page_pair_ref {
                    out.push(names.resolve(target));
                } else {
                    let shifted = u64::from(v).wrapping_shl(u32::from(shift));
                    out.push(Token::Punct(Punct::Hash));
                    out.push(Token::Number {
                        value: shifted,
                        width: 64,
                        radix: Radix::Hex,
                    });
                }
            }
            ArmOperand::RegShift(style, shift, sz, num) => {
                out.push(arm64_gpr_token(sz, num, false));
                let style_name = match style {
                    ShiftStyle::LSL => Some("lsl"),
                    ShiftStyle::LSR => Some("lsr"),
                    ShiftStyle::ASR => Some("asr"),
                    ShiftStyle::ROR => Some("ror"),
                    ShiftStyle::UXTB => Some("uxtb"),
                    ShiftStyle::UXTH => Some("uxth"),
                    ShiftStyle::SXTB => Some("sxtb"),
                    ShiftStyle::SXTH => Some("sxth"),
                    ShiftStyle::SXTW => Some("sxtw"),
                    ShiftStyle::UXTW | ShiftStyle::UXTX | ShiftStyle::SXTX => None,
                };
                let is_extend = matches!(
                    style,
                    ShiftStyle::UXTB
                        | ShiftStyle::UXTH
                        | ShiftStyle::SXTB
                        | ShiftStyle::SXTH
                        | ShiftStyle::SXTW
                );
                if shift != 0 || is_extend {
                    out.push(Token::Punct(Punct::Comma));
                    out.push(Token::Layout(Layout::Space));
                    if let Some(name) = style_name
                        && let Some(idx) = lookup_mnemonic(name)
                    {
                        out.push(Token::Mnemonic(idx));
                        if shift != 0 {
                            out.push(Token::Layout(Layout::Space));
                        }
                    }
                    if shift != 0 {
                        out.push(Token::Punct(Punct::Hash));
                        out.push(Token::Number {
                            value: u64::from(shift),
                            width: 8,
                            radix: Radix::Dec,
                        });
                    }
                }
            }
            ArmOperand::RegPreIndex(base, offset, writeback) => {
                out.push(Token::Punct(Punct::LBracket));
                if let Some(target) = page_pair_ref.or(data.filter(|_| !writeback)) {
                    out.push(names.resolve(target));
                } else {
                    out.push(arm64_gpr_token(SizeCode::X, base, true));
                    if offset != 0 {
                        out.push(Token::Punct(Punct::Comma));
                        out.push(Token::Layout(Layout::Space));
                        out.push(Token::Punct(Punct::Hash));
                        if offset < 0 {
                            out.push(Token::Operator(Operator::Sub));
                            out.push(Token::Number {
                                value: offset.unsigned_abs() as u64,
                                width: 32,
                                radix: Radix::Hex,
                            });
                        } else {
                            out.push(Token::Number {
                                value: offset as u64,
                                width: 32,
                                radix: Radix::Hex,
                            });
                        }
                    }
                }
                out.push(Token::Punct(Punct::RBracket));
                if writeback {
                    out.push(Token::Punct(Punct::Bang));
                }
            }
            ArmOperand::RegPostIndex(base, offset) => {
                out.push(Token::Punct(Punct::LBracket));
                out.push(arm64_gpr_token(SizeCode::X, base, true));
                out.push(Token::Punct(Punct::RBracket));
                out.push(Token::Punct(Punct::Comma));
                out.push(Token::Layout(Layout::Space));
                out.push(Token::Punct(Punct::Hash));
                if offset < 0 {
                    out.push(Token::Operator(Operator::Sub));
                    out.push(Token::Number {
                        value: offset.unsigned_abs() as u64,
                        width: 32,
                        radix: Radix::Hex,
                    });
                } else {
                    out.push(Token::Number {
                        value: offset as u64,
                        width: 32,
                        radix: Radix::Hex,
                    });
                }
            }
            ArmOperand::RegPostIndexReg(base, idx) => {
                out.push(Token::Punct(Punct::LBracket));
                out.push(arm64_gpr_token(SizeCode::X, base, true));
                out.push(Token::Punct(Punct::RBracket));
                out.push(Token::Punct(Punct::Comma));
                out.push(Token::Layout(Layout::Space));
                out.push(arm64_gpr_token(SizeCode::X, idx, false));
            }
            ArmOperand::RegRegOffset(base, idx, idx_sz, _, shift) => {
                out.push(Token::Punct(Punct::LBracket));
                out.push(arm64_gpr_token(SizeCode::X, base, true));
                out.push(Token::Punct(Punct::Comma));
                out.push(Token::Layout(Layout::Space));
                out.push(arm64_gpr_token(idx_sz, idx, false));
                if shift != 0 {
                    out.push(Token::Punct(Punct::Comma));
                    out.push(Token::Layout(Layout::Space));
                    out.push(Token::Punct(Punct::Hash));
                    out.push(Token::Number {
                        value: u64::from(shift),
                        width: 8,
                        radix: Radix::Dec,
                    });
                }
                out.push(Token::Punct(Punct::RBracket));
            }
            ArmOperand::ConditionCode(cc) => {
                out.push(Token::Number {
                    value: u64::from(cc),
                    width: 8,
                    radix: Radix::Dec,
                });
            }
            ArmOperand::ImmediateDouble(d) => {
                out.push(Token::Number {
                    value: d.to_bits(),
                    width: 64,
                    radix: Radix::Hex,
                });
            }
            ArmOperand::PrefetchOp(v) | ArmOperand::SystemReg(v) | ArmOperand::ControlReg(v) => {
                out.push(Token::Number {
                    value: u64::from(v),
                    width: 16,
                    radix: Radix::Hex,
                });
            }
            ArmOperand::PstateField(v) => {
                out.push(Token::Number {
                    value: u64::from(v),
                    width: 8,
                    radix: Radix::Hex,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_disasm::{CodeRegion, Seed, SeedKind};
    use lyse_proto::token::{mnemonic_name, register_name};

    fn emit_single_arm64(word: u32) -> Vec<Token> {
        let mut bytes = [0u8; 8];
        bytes[..4].copy_from_slice(&word.to_le_bytes());
        bytes[4..8].copy_from_slice(&0xD65F_03C0u32.to_le_bytes());
        let analysis = analyze(&AnalysisInput {
            isa: Isa::Aarch64,
            regions: vec![CodeRegion {
                va: 0x1000,
                bytes: &bytes,
            }],
            data_regions: Vec::new(),
            seeds: vec![Seed {
                va: 0x1000,
                kind: SeedKind::Symbol,
            }],
            relocs: Vec::new(),
            noreturn: Vec::new(),
            options: AnalysisOptions::default(),
        });
        assert_eq!(analysis.functions.len(), 1);
        let insn = &analysis.functions[0].blocks[0].insns[0];
        let (fns, syms, strs) = (HashSet::new(), HashMap::new(), HashMap::new());
        let names = Names {
            block_labels: HashMap::new(),
            known_fns: &fns,
            sym_by_va: &syms,
            str_by_va: &strs,
        };
        let mut out = Vec::new();
        emit_arm64_insn_tokens(insn, None, &names, &mut out);
        out
    }

    fn mnemonic_and_regs(tokens: &[Token]) -> (Option<&'static str>, Vec<&'static str>) {
        let mnem = tokens.iter().find_map(|t| match *t {
            Token::Mnemonic(idx) => mnemonic_name(idx),
            _ => None,
        });
        let regs = tokens
            .iter()
            .filter_map(|t| match *t {
                Token::Register(idx) => register_name(idx),
                _ => None,
            })
            .collect();
        (mnem, regs)
    }

    #[test]
    fn arm64_umull_smull_mul_and_common_aliases_render_cleanly() {
        let umull = emit_single_arm64(0x9BA2_7C20);
        assert!(
            !umull
                .iter()
                .any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic))),
            "umull emitted UnknownIntrinsic: {umull:?}"
        );
        assert_eq!(
            mnemonic_and_regs(&umull),
            (Some("umull"), vec!["x0", "w1", "w2"])
        );

        let smull = emit_single_arm64(0x9B22_7C20);
        assert!(
            !smull
                .iter()
                .any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic))),
            "smull emitted UnknownIntrinsic: {smull:?}"
        );
        assert_eq!(
            mnemonic_and_regs(&smull),
            (Some("smull"), vec!["x0", "w1", "w2"])
        );

        let mul = emit_single_arm64(0x9B02_7C20);
        assert!(
            !mul.iter()
                .any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic)))
        );
        assert_eq!(
            mnemonic_and_regs(&mul),
            (Some("mul"), vec!["x0", "x1", "x2"])
        );

        let madd = emit_single_arm64(0x9B02_0C20);
        assert!(
            !madd
                .iter()
                .any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic)))
        );
        assert_eq!(
            mnemonic_and_regs(&madd),
            (Some("madd"), vec!["x0", "x1", "x2", "x3"])
        );

        let lsl = emit_single_arm64(0x9AC2_2020);
        assert!(
            !lsl.iter()
                .any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic)))
        );
        assert_eq!(
            mnemonic_and_regs(&lsl),
            (Some("lsl"), vec!["x0", "x1", "x2"])
        );

        let sxtw = emit_single_arm64(0x9340_7C20);
        assert!(
            !sxtw
                .iter()
                .any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic)))
        );
        assert_eq!(mnemonic_and_regs(&sxtw), (Some("sxtw"), vec!["x0", "w1"]));

        let uxtb = emit_single_arm64(0x5300_1C20);
        assert!(
            !uxtb
                .iter()
                .any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic)))
        );
        assert_eq!(mnemonic_and_regs(&uxtb), (Some("uxtb"), vec!["w0", "w1"]));

        let dmb = emit_single_arm64(0xD503_3BBF);
        assert!(
            !dmb.iter()
                .any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic)))
        );
        assert_eq!(mnemonic_and_regs(&dmb), (Some("dmb"), vec![]));

        let eor_lsr = emit_single_arm64(0xCA40_E108);
        assert!(
            !eor_lsr
                .iter()
                .any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic)))
        );
        let mnems: Vec<&'static str> = eor_lsr
            .iter()
            .filter_map(|t| match *t {
                Token::Mnemonic(idx) => mnemonic_name(idx),
                _ => None,
            })
            .collect();
        assert_eq!(mnems, vec!["eor", "lsr"]);

        let ror = emit_single_arm64(0x93C0_CC00);
        assert!(
            !ror.iter()
                .any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic)))
        );
        assert_eq!(mnemonic_and_regs(&ror), (Some("ror"), vec!["x0", "x0"]));

        let ubfx = emit_single_arm64(0xD348_3C0A);
        assert!(
            !ubfx
                .iter()
                .any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic)))
        );
        assert_eq!(mnemonic_and_regs(&ubfx), (Some("ubfx"), vec!["x10", "x0"]));
    }

    fn emit_fn_insns(isa: Isa, code: &[u8]) -> Vec<Vec<Token>> {
        let analysis = analyze(&AnalysisInput {
            isa,
            regions: vec![CodeRegion {
                va: 0x1000,
                bytes: code,
            }],
            data_regions: Vec::new(),
            seeds: vec![Seed {
                va: 0x1000,
                kind: SeedKind::Symbol,
            }],
            relocs: Vec::new(),
            noreturn: Vec::new(),
            options: AnalysisOptions::default(),
        });
        let func = &analysis.functions[0];
        let (fns, syms, strs) = (HashSet::new(), HashMap::new(), HashMap::new());
        let names = Names {
            block_labels: HashMap::new(),
            known_fns: &fns,
            sym_by_va: &syms,
            str_by_va: &strs,
        };
        let mut insns: Vec<&DecodedInsn> = func.blocks.iter().flat_map(|b| &b.insns).collect();
        insns.sort_by_key(|i| i.va);
        insns
            .into_iter()
            .map(|insn| {
                let mut out = Vec::new();
                match isa {
                    Isa::X86_64 | Isa::X86 => {
                        emit_x86_insn_tokens(isa.address_bits(), insn, None, &names, &mut out)
                    }
                    _ => emit_arm32_insn_tokens(isa, insn, None, &names, &mut out),
                }
                out
            })
            .collect()
    }

    fn has_unknown_intrinsic(tokens: &[Token]) -> bool {
        tokens
            .iter()
            .any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic)))
    }

    #[test]
    fn x86_sse2_vector_loop_insns_render_without_unknown_intrinsic() {
        let code: &[u8] = &[
            0x66, 0x0F, 0x6E, 0xC6, 0x66, 0x0F, 0x70, 0xC0, 0x00, 0x66, 0x0F, 0xF4, 0xE1, 0x66,
            0x0F, 0xFE, 0xE0, 0x66, 0x0F, 0xEF, 0xE5, 0x66, 0x0F, 0x72, 0xF4, 0x0B, 0x66, 0x0F,
            0x72, 0xD4, 0x15, 0x66, 0x0F, 0xF2, 0xE1, 0x66, 0x0F, 0xD2, 0xE1, 0x66, 0x0F, 0x7E,
            0xC0, 0x66, 0x0F, 0x62, 0xC1, 0x66, 0x45, 0x0F, 0xFE, 0xC1, 0xC5, 0xF5, 0xFE, 0xC2,
            0x62, 0xF1, 0x75, 0x48, 0xFE, 0xC2, 0x45, 0x88, 0xC1, 0xC3,
        ];
        let insns = emit_fn_insns(Isa::X86_64, code);
        let rendered: Vec<(Option<&str>, Vec<&str>)> =
            insns.iter().map(|t| mnemonic_and_regs(t)).collect();
        for (tokens, r) in insns.iter().zip(&rendered) {
            assert!(
                !has_unknown_intrinsic(tokens),
                "UnknownIntrinsic in {r:?}: {tokens:?}"
            );
        }
        let expect: &[(&str, &[&str])] = &[
            ("movd", &["xmm0", "esi"]),
            ("pshufd", &["xmm0", "xmm0"]),
            ("pmuludq", &["xmm4", "xmm1"]),
            ("paddd", &["xmm4", "xmm0"]),
            ("pxor", &["xmm4", "xmm5"]),
            ("pslld", &["xmm4"]),
            ("psrld", &["xmm4"]),
            ("pslld", &["xmm4", "xmm1"]),
            ("psrld", &["xmm4", "xmm1"]),
            ("movd", &["eax", "xmm0"]),
            ("punpckldq", &["xmm0", "xmm1"]),
            ("paddd", &["xmm8", "xmm9"]),
            ("vpaddd", &["ymm0", "ymm1", "ymm2"]),
            ("vpaddd", &["zmm0", "zmm1", "zmm2"]),
            ("mov", &["r9b", "r8b"]),
            ("ret", &[]),
        ];
        let expect: Vec<(Option<&str>, Vec<&str>)> =
            expect.iter().map(|(m, r)| (Some(*m), r.to_vec())).collect();
        assert_eq!(rendered, expect);
    }

    #[test]
    fn iced_lookups_resolve_every_host_table_spelling() {
        let mut mnemonics = 0;
        for m in IcedMnemonic::values() {
            let name = format!("{m:?}").to_ascii_lowercase();
            assert_eq!(iced_mnemonic_to_table(m), lookup_mnemonic(&name), "{m:?}");
            mnemonics += usize::from(lookup_mnemonic(&name).is_some());
        }
        let mut registers = 0;
        for r in IcedReg::values() {
            let name = match format!("{r:?}").to_ascii_lowercase() {
                n if n.len() >= 3 && n.starts_with('r') && n.ends_with('l') => {
                    format!("{}b", &n[..n.len() - 1])
                }
                n => n,
            };
            assert_eq!(iced_reg_to_table(r), lookup_register(&name), "{r:?}");
            registers += usize::from(lookup_register(&name).is_some());
        }
        assert!(mnemonics > 700, "only {mnemonics} iced mnemonics resolve");
        assert_eq!(registers, 16 * 3 + 20 + 2 + 6 + 96 + 8 + 8 + 8 + 6 + 8);
    }

    #[test]
    fn arm64_neon_and_crypto_insns_render_without_unknown_intrinsic() {
        let cases: [(u32, &str, &[&str]); 10] = [
            (0x4EBD_87DF, "add", &["q31", "q30", "q29"]),
            (0x4E28_4820, "aese", &["q0", "q1"]),
            (0x4E28_6800, "aesmc", &["q0", "q0"]),
            (0x5E02_4020, "sha256h", &["q0", "q1", "q2"]),
            (0x0EE2_E020, "pmull", &["q0", "q1", "q2"]),
            (0xCE02_0020, "eor3", &["q0", "q1", "q2", "q0"]),
            (0x6F39_0420, "ushr", &["q0", "q1"]),
            (0x4E04_0C20, "dup", &["q0", "w1"]),
            (0x3DC0_0000, "ldr", &["q0", "x0"]),
            (0x1E21_1820, "fdiv", &["s0", "s1", "s1"]),
        ];
        for (word, mnem, regs) in cases {
            let tokens = emit_single_arm64(word);
            assert!(!has_unknown_intrinsic(&tokens), "{word:#010x}: {tokens:?}");
            assert_eq!(
                mnemonic_and_regs(&tokens),
                (Some(mnem), regs.to_vec()),
                "{word:#010x}"
            );
        }
    }

    #[test]
    fn arm32_core_registers_and_shifted_operands_render_without_unknown_intrinsic() {
        let words: [u32; 10] = [
            0xE92D_5FFF,
            0xE1A0_0001,
            0xE08B_C00A,
            0xE083_2104,
            0xE1A0_5356,
            0xE793_2104,
            0xE597_8008,
            0xE009_0B9A,
            0xE10F_0000,
            0xE8BD_9FFF,
        ];
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let insns = emit_fn_insns(Isa::Arm32, &code);
        assert_eq!(insns.len(), words.len());
        let mut seen = HashSet::new();
        for tokens in &insns {
            assert!(
                !has_unknown_intrinsic(tokens),
                "UnknownIntrinsic: {tokens:?}"
            );
            seen.extend(mnemonic_and_regs(tokens).1);
        }
        for n in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12] {
            assert!(
                seen.contains(format!("r{n}").as_str()),
                "r{n} missing: {seen:?}"
            );
        }
        for name in ["fp", "sp", "lr", "pc", "cpsr"] {
            assert!(seen.contains(name), "{name} missing: {seen:?}");
        }
        let shifts: Vec<&str> = insns
            .iter()
            .flatten()
            .filter_map(|t| match *t {
                Token::Mnemonic(idx) => mnemonic_name(idx),
                _ => None,
            })
            .filter(|m| matches!(*m, "lsl" | "asr"))
            .collect();
        assert_eq!(shifts, ["lsl", "asr", "lsl"]);
    }

    use lyse_proto::handle::{Handle, HandleKind, HandleLoc};

    const CODE_VA: u64 = 0x1000;
    const RODATA_VA: u64 = 0x2000;
    const DATA_VA: u64 = 0x3000;

    struct FlagFixture {
        isa: Isa,
        slice: Vec<u8>,
        code_len: usize,
        segs: Vec<SegRecord>,
        strs: Vec<StrRecord>,
        extra_starts: Vec<u64>,
    }

    impl FlagFixture {
        fn new(isa: Isa, code: &[u8]) -> Self {
            let mut slice = vec![0u8; 0x3000];
            slice[..code.len()].copy_from_slice(code);
            let seg = |va: u64, file_off: u64, perms: u8, kind: SegKind| SegRecord {
                va,
                size: 0x1000,
                file_off,
                file_size: 0x1000,
                perms,
                kind,
                slice_offset: 0,
            };
            Self {
                isa,
                slice,
                code_len: code.len(),
                segs: vec![
                    seg(CODE_VA, 0x0000, 0b101, SegKind::Code),
                    seg(RODATA_VA, 0x1000, 0b001, SegKind::RoData),
                    seg(DATA_VA, 0x2000, 0b011, SegKind::Data),
                ],
                strs: Vec::new(),
                extra_starts: Vec::new(),
            }
        }

        fn with_bytes(mut self, va: u64, bytes: &[u8]) -> Self {
            let off = (va - CODE_VA) as usize;
            self.slice[off..off + bytes.len()].copy_from_slice(bytes);
            self
        }

        fn with_object_at(mut self, va: u64) -> Self {
            self.extra_starts.push(va);
            self
        }

        fn with_string(mut self, va: u64, len: u32) -> Self {
            let handle = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(va), b"s");
            self.strs.push(StrRecord {
                handle,
                va: Some(va),
                file_off: va - CODE_VA,
                len,
            });
            self
        }

        fn function(&self) -> Function {
            let analysis = analyze(&AnalysisInput {
                isa: self.isa,
                regions: vec![CodeRegion {
                    va: CODE_VA,
                    bytes: &self.slice[..self.code_len],
                }],
                data_regions: Vec::new(),
                seeds: vec![Seed {
                    va: CODE_VA,
                    kind: SeedKind::Symbol,
                }],
                relocs: Vec::new(),
                noreturn: Vec::new(),
                options: AnalysisOptions::default(),
            });
            analysis
                .functions
                .into_iter()
                .find(|f| f.entry_va == CODE_VA)
                .expect("function at CODE_VA")
        }

        fn flags(&self) -> u32 {
            let spans = [CodeRegionSpan {
                va: CODE_VA,
                file_start: 0,
                file_end: self.code_len,
                is_stub_section: false,
            }];
            let func = self.function();
            let mut starts: Vec<u64> = func.xrefs.iter().map(|x| x.to_va).collect();
            starts.extend(self.strs.iter().filter_map(|s| s.va));
            starts.extend(&self.extra_starts);
            starts.sort_unstable();
            starts.dedup();
            let ctx = FlagCtx::new(&self.segs, &self.slice, &spans, &self.strs, starts);
            let flags = compute_fn_flags(&ctx, &func);
            assert_eq!(
                flags & !FN_FLAGS_KNOWN,
                0,
                "flags {flags:#x} outside FN_FLAGS_KNOWN"
            );
            flags
        }
    }

    fn x86_flags(code: &[u8]) -> u32 {
        FlagFixture::new(Isa::X86_64, code).flags()
    }

    fn arm64_code(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn arm64_flags(words: &[u32]) -> u32 {
        FlagFixture::new(Isa::Aarch64, &arm64_code(words)).flags()
    }

    fn x86_lea_ret(target: u64) -> Vec<u8> {
        let disp = (target as i64 - (CODE_VA as i64 + 7)) as i32;
        let mut code = vec![0x48, 0x8d, 0x05];
        code.extend_from_slice(&disp.to_le_bytes());
        code.push(0xc3);
        code
    }

    const ARM_RET: u32 = 0xD65F_03C0;

    #[test]
    fn flag_loop_set_for_back_edge_only() {
        let looped = [0x31, 0xc0, 0xff, 0xc0, 0x83, 0xf8, 0x0a, 0x75, 0xf9, 0xc3];
        assert_eq!(x86_flags(&looped), FN_FLAG_LOOP);

        let forward = [0x83, 0xff, 0x00, 0x74, 0x02, 0xff, 0xc0, 0xc3];
        assert_eq!(x86_flags(&forward), 0);

        let backward_no_cycle = [0xeb, 0x03, 0xc3, 0x90, 0x90, 0xeb, 0xfb];
        let fx = FlagFixture::new(Isa::X86_64, &backward_no_cycle);
        let func = fx.function();
        assert!(
            func.blocks
                .iter()
                .any(|b| b.succs.iter().any(|&s| s < b.start_va)),
            "fixture must contain an edge to a lower address: {:?}",
            func.blocks
        );
        assert_eq!(fx.flags() & FN_FLAG_LOOP, 0);

        assert_eq!(
            arm64_flags(&[0x7100_0400, 0x54FF_FFE1, ARM_RET]),
            FN_FLAG_LOOP
        );
    }

    #[test]
    fn flag_switch_set_for_indirect_jump_but_not_slot_thunks() {
        assert_eq!(x86_flags(&[0x48, 0x89, 0xf8, 0xff, 0xe0]), FN_FLAG_SWITCH);
        assert_eq!(
            x86_flags(&[0xff, 0x25, 0xf0, 0x0f, 0x00, 0x00]) & FN_FLAG_SWITCH,
            0
        );

        assert_eq!(arm64_flags(&[0x8B0B_094A, 0xD61F_0140]), FN_FLAG_SWITCH);
        for words in [
            &[0xD000_0010, 0xF940_0610, 0xD61F_0200][..],
            &[0xD71F_0A11][..],
        ] {
            let fx = FlagFixture::new(Isa::Aarch64, &arm64_code(words));
            let last = fx
                .function()
                .blocks
                .last()
                .and_then(|b| b.insns.last().cloned());
            assert_eq!(last.map(|i| i.flow), Some(FlowKind::IndirectBranch));
            assert_eq!(fx.flags() & FN_FLAG_SWITCH, 0, "{words:08x?}");
        }
        let stub = FlagFixture::new(
            Isa::Aarch64,
            &arm64_code(&[0xD000_0010, 0xF940_0610, 0xD61F_0200]),
        );
        assert!(
            stub.function()
                .xrefs
                .iter()
                .any(|x| x.to_va == DATA_VA + 8 && !x.addr_taken)
        );
    }

    #[test]
    fn flag_crypto_isa_for_x86_and_arm64_crypto_extensions() {
        let x86_cases: [&[u8]; 4] = [
            &[0x66, 0x0f, 0x38, 0xdc, 0xc1, 0xc3],
            &[0xf2, 0x0f, 0x38, 0xf1, 0xc1, 0xc3],
            &[0x66, 0x0f, 0x3a, 0x44, 0xc1, 0x00, 0xc3],
            &[0x0f, 0x38, 0xcb, 0xca, 0xc3],
        ];
        for code in x86_cases {
            assert_eq!(x86_flags(code), FN_FLAG_CRYPTO_ISA, "x86 {code:02x?}");
        }
        assert_eq!(x86_flags(&[0x01, 0xc8, 0xc3]), 0);

        let arm_cases = [
            0x4E28_4820,
            0x4E28_6800,
            0x5E02_4020,
            0x1AC1_4800,
            0x0EE2_E020,
        ];
        for word in arm_cases {
            assert_eq!(
                arm64_flags(&[word, ARM_RET]),
                FN_FLAG_CRYPTO_ISA,
                "arm64 {word:#010x}"
            );
        }
        assert_eq!(arm64_flags(&[0x0B01_0000, ARM_RET]), 0);
    }

    #[test]
    fn flag_crypto_const_from_immediates() {
        assert_eq!(
            x86_flags(&[0xb8, 0x67, 0xe6, 0x09, 0x6a, 0xc3]),
            FN_FLAG_CRYPTO_CONST
        );
        let fnv = [
            0x48, 0xb8, 0x25, 0x23, 0x22, 0x84, 0xe4, 0x9c, 0xf2, 0xcb, 0xc3,
        ];
        assert_eq!(x86_flags(&fnv), FN_FLAG_CRYPTO_CONST);
        assert_eq!(x86_flags(&[0xb8, 0x65, 0x78, 0x70, 0x61, 0xc3]), 0);
        let sigma = [
            0xb8, 0x65, 0x78, 0x70, 0x61, 0xb9, 0x6e, 0x64, 0x20, 0x33, 0xc3,
        ];
        assert_eq!(x86_flags(&sigma), FN_FLAG_CRYPTO_CONST);
        assert_eq!(x86_flags(&[0xb8, 0x78, 0x56, 0x34, 0x12, 0xc3]), 0);

        assert_eq!(
            arm64_flags(&[0x529C_CCE8, 0x72AD_4128, ARM_RET]),
            FN_FLAG_CRYPTO_CONST
        );
        assert_eq!(
            arm64_flags(&[0x529C_CCE8, 0x1100_0508, 0x72AD_4128, ARM_RET]),
            0
        );
    }

    #[test]
    fn flag_crypto_const_and_rodata_from_data_xrefs() {
        let sbox = [0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5];
        let code = x86_lea_ret(RODATA_VA);
        let f = FlagFixture::new(Isa::X86_64, &code)
            .with_bytes(RODATA_VA, &sbox)
            .flags();
        assert_eq!(f, FN_FLAG_CRYPTO_CONST | FN_FLAG_RODATA_REF);

        let code = x86_lea_ret(DATA_VA);
        let f = FlagFixture::new(Isa::X86_64, &code)
            .with_bytes(DATA_VA, &[0x42, 0x8a, 0x2f, 0x98, 0x71, 0x37, 0x44, 0x91])
            .flags();
        assert_eq!(f, FN_FLAG_CRYPTO_CONST);

        let f = FlagFixture::new(Isa::X86_64, &x86_lea_ret(RODATA_VA))
            .with_bytes(RODATA_VA, b"expand 32-byte k\0")
            .with_string(RODATA_VA, 16)
            .flags();
        assert_eq!(f, FN_FLAG_CRYPTO_CONST);

        let f = FlagFixture::new(Isa::X86_64, &x86_lea_ret(RODATA_VA))
            .with_bytes(RODATA_VA, &[0x20; 20])
            .with_bytes(RODATA_VA + 24, &0x243f_6a88u32.to_le_bytes())
            .with_object_at(RODATA_VA + 24)
            .flags();
        assert_eq!(f, FN_FLAG_RODATA_REF);
        let f = FlagFixture::new(Isa::X86_64, &x86_lea_ret(RODATA_VA))
            .with_bytes(RODATA_VA, &[0x20; 20])
            .with_bytes(RODATA_VA + 24, &0x243f_6a88u32.to_le_bytes())
            .flags();
        assert_eq!(f, FN_FLAG_CRYPTO_CONST | FN_FLAG_RODATA_REF);

        let f = FlagFixture::new(Isa::X86_64, &x86_lea_ret(RODATA_VA))
            .with_bytes(RODATA_VA + 12, &0xedb8_8320u32.to_le_bytes())
            .flags();
        assert_eq!(f, FN_FLAG_CRYPTO_CONST | FN_FLAG_RODATA_REF);

        let f = FlagFixture::new(
            Isa::Aarch64,
            &arm64_code(&[0xB000_0000, 0x9100_0000, ARM_RET]),
        )
        .with_bytes(RODATA_VA, &sbox)
        .flags();
        assert_eq!(f, FN_FLAG_CRYPTO_CONST | FN_FLAG_RODATA_REF);
    }

    #[test]
    fn flag_rodata_ref_only_for_read_only_non_string_data() {
        let f = FlagFixture::new(Isa::X86_64, &x86_lea_ret(RODATA_VA + 0x40))
            .with_bytes(RODATA_VA + 0x40, &[1, 2, 3, 4])
            .flags();
        assert_eq!(f, FN_FLAG_RODATA_REF);

        let f = FlagFixture::new(Isa::X86_64, &x86_lea_ret(RODATA_VA + 0x40))
            .with_bytes(RODATA_VA + 0x40, b"hello\0")
            .with_string(RODATA_VA + 0x40, 5)
            .flags();
        assert_eq!(f, 0);

        let f = FlagFixture::new(Isa::X86_64, &x86_lea_ret(RODATA_VA + 0x40))
            .with_bytes(RODATA_VA + 0x40, b"c|w{\xf2")
            .with_string(RODATA_VA + 0x40, 4)
            .flags();
        assert_eq!(f, FN_FLAG_RODATA_REF);

        assert_eq!(x86_flags(&x86_lea_ret(DATA_VA + 0x10)), 0);

        assert_eq!(x86_flags(&x86_lea_ret(CODE_VA + 0x800)), FN_FLAG_RODATA_REF);
    }

    #[test]
    fn flag_bitmix_needs_count_and_density_and_ignores_zeroing() {
        let mix = [
            0x31, 0xc8, 0xc1, 0xc0, 0x05, 0xc1, 0xe9, 0x03, 0x31, 0xc2, 0xc1, 0xe2, 0x07, 0xc1,
            0xca, 0x0b, 0xc3,
        ];
        assert_eq!(x86_flags(&mix), FN_FLAG_BITMIX);

        let zeroing = [
            0x31, 0xc0, 0x31, 0xc9, 0x31, 0xd2, 0x31, 0xdb, 0x31, 0xf6, 0x31, 0xff, 0xc3,
        ];
        assert_eq!(x86_flags(&zeroing), 0);

        let mut diluted = vec![0x90; 40];
        diluted.extend_from_slice(&mix);
        assert_eq!(x86_flags(&diluted), 0);

        let arm_mix = [
            0x4A01_0000,
            0x1380_1C00,
            0x5303_7C01,
            0x531C_6C02,
            0x4A02_0023,
            0x4A03_0000,
            ARM_RET,
        ];
        assert_eq!(arm64_flags(&arm_mix), FN_FLAG_BITMIX);
        assert!(!arm64_is_bitmix(ArmOpcode::UBFM, 0x5308_3C20));
        assert!(arm64_is_bitmix(ArmOpcode::UBFM, 0x5303_7C01));
    }

    #[test]
    fn flags_from_analyze_t1_records_stay_within_known_bits() {
        for code in [
            vec![0x31, 0xc0, 0xff, 0xc0, 0x83, 0xf8, 0x0a, 0x75, 0xf9, 0xc3],
            vec![0x48, 0x89, 0xf8, 0xff, 0xe0],
            vec![0x66, 0x0f, 0x38, 0xdc, 0xc1, 0xc3],
        ] {
            let fx = FlagFixture::new(Isa::X86_64, &code);
            let f = fx.flags();
            assert_ne!(f, 0);
            assert_eq!(f & !FN_FLAGS_KNOWN, 0);
        }
        assert!(window_has_crypto_const(&0x6a09_e667u32.to_be_bytes()));
        assert!(window_has_crypto_const(&0x6a09_e667u32.to_le_bytes()));
        assert!(!window_has_crypto_const(b"expand the path"));
    }

    fn t1_of(fx: &FlagFixture) -> T1Output {
        let t1 = analyze_t1(t1_input(fx), &fx.slice, &FlirtBank::empty());
        for stream in &t1.facts.asm_streams {
            for t in &stream.tokens {
                t.validate().expect("closed token");
            }
        }
        t1
    }

    fn t1_input(fx: &FlagFixture) -> T0Output {
        use lyse_proto::caps::TargetFormatIsa;
        let format = match fx.isa {
            Isa::X86_64 => TargetFormatIsa::ElfX86_64,
            Isa::X86 => TargetFormatIsa::ElfX86,
            Isa::Aarch64 => TargetFormatIsa::ElfAarch64,
            Isa::Arm32 | Isa::Thumb => TargetFormatIsa::ElfArm32,
        };
        T0Output {
            format,
            isa: Some(fx.isa),
            segs: fx.segs.clone(),
            strs: fx.strs.clone(),
            imps: Vec::new(),
            syms: Vec::new(),
            code_regions: vec![CodeRegionSpan {
                va: CODE_VA,
                file_start: 0,
                file_end: fx.code_len,
                is_stub_section: false,
            }],
            data_regions: vec![CodeRegionSpan {
                va: RODATA_VA,
                file_start: 0x1000,
                file_end: 0x2000,
                is_stub_section: false,
            }],
            seeds: vec![Seed {
                va: CODE_VA,
                kind: SeedKind::Symbol,
            }],
            relocs: Vec::new(),
            noreturn: Vec::new(),
            sym_by_va: HashMap::new(),
            str_by_va: HashMap::new(),
            macho_cleanroom: None,
            metadata: Default::default(),
        }
    }

    fn xrefs_from(t1: &T1Output, from: u64) -> Vec<(u64, XrefKind)> {
        t1.facts
            .xrefs
            .iter()
            .filter(|x| x.from_va == from)
            .map(|x| (x.to_va, x.kind))
            .collect()
    }

    fn insn_tokens(t1: &T1Output, va: u64) -> Vec<Token> {
        let toks = &t1
            .facts
            .asm_streams
            .iter()
            .find(|s| s.entry_va == CODE_VA)
            .expect("entry stream")
            .tokens;
        let addr = Token::Number {
            value: va,
            width: 64,
            radix: Radix::Hex,
        };
        let start = toks
            .windows(2)
            .position(|w| w == [addr, Token::Punct(Punct::Colon)])
            .unwrap_or_else(|| panic!("no instruction at {va:#x}"));
        toks[start + 2..]
            .iter()
            .take_while(|t| **t != Token::Layout(Layout::Newline))
            .copied()
            .collect()
    }

    fn names_data(tokens: &[Token], target: u64) -> bool {
        tokens.windows(3).any(|w| {
            w == [
                Token::Punct(Punct::LBracket),
                Token::DataRef(target),
                Token::Punct(Punct::RBracket),
            ]
        })
    }

    fn x86_rip(code: &mut Vec<u8>, prefix: &[u8], target: u64) -> u64 {
        let va = CODE_VA + code.len() as u64;
        let end = va + prefix.len() as u64 + 4;
        code.extend_from_slice(prefix);
        code.extend_from_slice(&((target as i64 - end as i64) as i32).to_le_bytes());
        va
    }

    #[test]
    fn x86_64_sse_and_avx_rip_relative_loads_read_rodata() {
        let mut code = Vec::new();
        let loads: [(&str, &[u8]); 9] = [
            ("movdqa xmm1", &[0x66, 0x0f, 0x6f, 0x0d]),
            ("paddd xmm2", &[0x66, 0x0f, 0xfe, 0x15]),
            ("movdqu xmm0", &[0xf3, 0x0f, 0x6f, 0x05]),
            ("pxor xmm0", &[0x66, 0x0f, 0xef, 0x05]),
            ("pmuludq xmm0", &[0x66, 0x0f, 0xf4, 0x05]),
            ("por xmm0", &[0x66, 0x0f, 0xeb, 0x05]),
            ("pand xmm0", &[0x66, 0x0f, 0xdb, 0x05]),
            ("vmovdqa ymm0", &[0xc5, 0xfd, 0x6f, 0x05]),
            ("mov eax", &[0x8b, 0x05]),
        ];
        let mut sites = Vec::new();
        for (n, (what, prefix)) in loads.iter().enumerate() {
            let target = RODATA_VA + 0x10 * (n as u64 + 1);
            sites.push((*what, x86_rip(&mut code, prefix, target), target));
        }
        let lea_target = RODATA_VA + 0x400;
        let lea_va = x86_rip(&mut code, &[0x48, 0x8d, 0x05], lea_target);
        code.push(0xc3);
        let t1 = t1_of(&FlagFixture::new(Isa::X86_64, &code));

        for (what, va, target) in sites {
            assert_eq!(
                xrefs_from(&t1, va),
                [(target, XrefKind::Read)],
                "{what} at {va:#x}"
            );
            assert!(names_data(&insn_tokens(&t1, va), target), "{what}");
        }
        assert_eq!(xrefs_from(&t1, lea_va), [(lea_target, XrefKind::Addr)]);
        assert!(names_data(&insn_tokens(&t1, lea_va), lea_target));
    }

    #[test]
    fn x86_64_loads_through_a_lea_register_read_rodata() {
        let mut code = Vec::new();
        x86_rip(&mut code, &[0x48, 0x8d, 0x05], RODATA_VA + 0x100);
        let load_va = CODE_VA + code.len() as u64;
        code.extend_from_slice(&[0x66, 0x0f, 0x6f, 0x40, 0x10]);
        let copy_va = CODE_VA + code.len() as u64;
        code.extend_from_slice(&[0x48, 0x89, 0xc1]);
        let via_copy_va = CODE_VA + code.len() as u64;
        code.extend_from_slice(&[0x66, 0x0f, 0xfe, 0x49, 0x20]);
        let store_va = CODE_VA + code.len() as u64;
        code.extend_from_slice(&[0x66, 0x0f, 0x7f, 0x00]);
        let indexed_va = CODE_VA + code.len() as u64;
        code.extend_from_slice(&[0x66, 0x0f, 0x6f, 0x04, 0x10]);
        code.extend_from_slice(&[0x31, 0xc0]);
        let clobbered_va = CODE_VA + code.len() as u64;
        code.extend_from_slice(&[0x66, 0x0f, 0x6f, 0x00]);
        code.push(0xc3);
        let t1 = t1_of(&FlagFixture::new(Isa::X86_64, &code));

        assert_eq!(
            xrefs_from(&t1, load_va),
            [(RODATA_VA + 0x110, XrefKind::Read)]
        );
        assert!(names_data(&insn_tokens(&t1, load_va), RODATA_VA + 0x110));
        assert!(xrefs_from(&t1, copy_va).is_empty());
        assert_eq!(
            xrefs_from(&t1, via_copy_va),
            [(RODATA_VA + 0x120, XrefKind::Read)]
        );
        assert_eq!(
            xrefs_from(&t1, indexed_va),
            [(RODATA_VA + 0x100, XrefKind::Read)]
        );
        assert!(
            !insn_tokens(&t1, indexed_va)
                .iter()
                .any(|t| matches!(t, Token::DataRef(_)))
        );
        for va in [store_va, clobbered_va] {
            assert!(xrefs_from(&t1, va).is_empty(), "{va:#x}");
            assert!(
                !insn_tokens(&t1, va)
                    .iter()
                    .any(|t| matches!(t, Token::DataRef(_))),
                "{va:#x}"
            );
        }
    }

    #[test]
    fn x86_absolute_operands_in_mapped_data_render_as_data() {
        let mut code = vec![0x66, 0x0f, 0x6f, 0x05];
        code.extend_from_slice(&((RODATA_VA + 0x10) as u32).to_le_bytes());
        code.extend_from_slice(&[0xa1, 0x00, 0x00, 0xfe, 0x7f]);
        code.push(0xc3);
        let t1 = t1_of(&FlagFixture::new(Isa::X86, &code));
        assert_eq!(
            xrefs_from(&t1, CODE_VA),
            [(RODATA_VA + 0x10, XrefKind::Read)]
        );
        assert!(names_data(&insn_tokens(&t1, CODE_VA), RODATA_VA + 0x10));
        let unmapped = insn_tokens(&t1, CODE_VA + 8);
        assert!(!unmapped.iter().any(|t| matches!(t, Token::DataRef(_))));
        assert!(unmapped.contains(&Token::Number {
            value: 0x7ffe_0000,
            width: 64,
            radix: Radix::Hex,
        }));
    }

    fn x86_push(code: &mut Vec<u8>, bytes: &[u8]) -> u64 {
        let va = CODE_VA + code.len() as u64;
        code.extend_from_slice(bytes);
        va
    }

    fn x86_disp32(code: &mut Vec<u8>, bytes: &[u8], disp: u64) -> u64 {
        let va = x86_push(code, bytes);
        code.extend_from_slice(&(disp as u32).to_le_bytes());
        va
    }

    fn names_table(tokens: &[Token], target: u64) -> bool {
        let open = tokens
            .iter()
            .position(|t| *t == Token::Punct(Punct::LBracket));
        open.is_some_and(|i| {
            matches!(tokens.get(i + 1), Some(Token::Register(_)))
                && tokens[i..].windows(3).any(|w| {
                    w == [
                        Token::Operator(Operator::Add),
                        Token::DataRef(target),
                        Token::Punct(Punct::RBracket),
                    ]
                })
        })
    }

    fn x86_table_lookups() -> (Vec<u8>, Vec<(u64, u64, XrefKind)>) {
        let mut code = Vec::new();
        let sites = vec![
            (
                x86_disp32(&mut code, &[0x0f, 0xb6, 0xb6], RODATA_VA),
                RODATA_VA,
                XrefKind::Read,
            ),
            (
                x86_disp32(&mut code, &[0x8b, 0x04, 0x85], RODATA_VA + 0x100),
                RODATA_VA + 0x100,
                XrefKind::Read,
            ),
            (
                x86_disp32(&mut code, &[0x8b, 0x84, 0x81], DATA_VA),
                DATA_VA,
                XrefKind::Read,
            ),
            (
                x86_disp32(&mut code, &[0x48, 0x8d, 0x88], RODATA_VA + 0x20),
                RODATA_VA + 0x20,
                XrefKind::Addr,
            ),
        ];
        code.push(0xc3);
        (code, sites)
    }

    #[test]
    fn x86_64_indexed_table_displacements_read_rodata() {
        let (code, sites) = x86_table_lookups();
        let t1 = t1_of(&FlagFixture::new(Isa::X86_64, &code));
        for (va, target, kind) in sites {
            assert_eq!(xrefs_from(&t1, va), [(target, kind)], "{va:#x}");
            assert!(names_table(&insn_tokens(&t1, va), target), "{va:#x}");
        }
    }

    #[test]
    fn i386_indexed_table_displacements_read_rodata() {
        let mut code = Vec::new();
        let movzx_va = x86_disp32(&mut code, &[0x0f, 0xb6, 0xb6], RODATA_VA);
        let scaled_va = x86_disp32(&mut code, &[0x8b, 0x04, 0x85], RODATA_VA + 0x100);
        let negative_va = x86_disp32(&mut code, &[0x8b, 0x86], 0xffff_f000);
        code.push(0xc3);
        let t1 = t1_of(&FlagFixture::new(Isa::X86, &code));
        for (va, target) in [(movzx_va, RODATA_VA), (scaled_va, RODATA_VA + 0x100)] {
            assert_eq!(xrefs_from(&t1, va), [(target, XrefKind::Read)], "{va:#x}");
            assert!(names_table(&insn_tokens(&t1, va), target), "{va:#x}");
        }
        assert!(xrefs_from(&t1, negative_va).is_empty());
    }

    #[test]
    fn x86_64_pie_table_indexed_through_a_lea_register_reads_rodata() {
        let mut code = Vec::new();
        x86_rip(&mut code, &[0x48, 0x8d, 0x1d], RODATA_VA);
        let byte_va = x86_push(&mut code, &[0x0f, 0xb6, 0x04, 0x0b]);
        let dword_va = x86_push(&mut code, &[0x8b, 0x44, 0x8b, 0x10]);
        let store_va = x86_push(&mut code, &[0x89, 0x04, 0x8b]);
        code.push(0xc3);
        let mut fx = FlagFixture::new(Isa::X86_64, &code);
        fx.segs.push(pie_header_seg());
        let t1 = t1_of(&fx);
        for (va, target) in [(byte_va, RODATA_VA), (dword_va, RODATA_VA + 0x10)] {
            assert_eq!(xrefs_from(&t1, va), [(target, XrefKind::Read)], "{va:#x}");
            assert!(
                !insn_tokens(&t1, va)
                    .iter()
                    .any(|t| matches!(t, Token::DataRef(_))),
                "{va:#x}"
            );
        }
        assert!(xrefs_from(&t1, store_va).is_empty());
    }

    fn pie_header_seg() -> SegRecord {
        SegRecord {
            va: 0,
            size: 0x1000,
            file_off: 0,
            file_size: 0x1000,
            perms: 0b001,
            kind: SegKind::RoData,
            slice_offset: 0,
        }
    }

    #[test]
    fn x86_64_table_displacements_skip_a_position_independent_image() {
        let (code, sites) = x86_table_lookups();
        let mut fx = FlagFixture::new(Isa::X86_64, &code);
        fx.segs.push(pie_header_seg());
        let t1 = t1_of(&fx);
        for (va, _, _) in sites {
            assert!(xrefs_from(&t1, va).is_empty(), "{va:#x}");
            assert!(
                !insn_tokens(&t1, va)
                    .iter()
                    .any(|t| matches!(t, Token::DataRef(_))),
                "{va:#x}"
            );
        }
    }

    #[test]
    fn x86_64_frame_struct_and_unmapped_displacements_are_not_tables() {
        let mut code = Vec::new();
        let none = [
            x86_push(&mut code, &[0x8b, 0x45, 0xc0]),
            x86_push(&mut code, &[0x8b, 0x44, 0x24, 0x20]),
            x86_push(&mut code, &[0x8b, 0x47, 0x10]),
            x86_disp32(&mut code, &[0x8b, 0x87], 0x10),
            x86_disp32(&mut code, &[0x8b, 0x85], RODATA_VA),
            x86_disp32(&mut code, &[0x8b, 0x84, 0x24], RODATA_VA),
            x86_disp32(&mut code, &[0x64, 0x8b, 0x80], RODATA_VA),
            x86_disp32(&mut code, &[0x8b, 0x86], 0x1234_5678),
            x86_disp32(&mut code, &[0x8b, 0x86], 0xffff_f000),
            x86_disp32(&mut code, &[0x8b, 0x86], CODE_VA),
            x86_disp32(&mut code, &[0x89, 0x86], RODATA_VA),
        ];
        code.push(0xc3);
        let t1 = t1_of(&FlagFixture::new(Isa::X86_64, &code));
        for va in none {
            assert!(xrefs_from(&t1, va).is_empty(), "{va:#x}");
            assert!(
                !insn_tokens(&t1, va)
                    .iter()
                    .any(|t| matches!(t, Token::DataRef(_))),
                "{va:#x}"
            );
        }
    }

    fn arm64_bcond(from: u64, to: u64, cond: u32) -> u32 {
        let imm19 = (((to as i64 - from as i64) >> 2) as u32) & 0x7_FFFF;
        0x5400_0000 | (imm19 << 5) | cond
    }

    #[test]
    fn arm64_adrp_ldr_q_and_literal_q_loads_read_rodata() {
        let words = [0xB000_0000, 0x3DC0_0400, 0x9C00_7FC1, 0xFD40_0801, ARM_RET];
        let t1 = t1_of(&FlagFixture::new(Isa::Aarch64, &arm64_code(&words)));
        assert_eq!(
            xrefs_from(&t1, CODE_VA + 4),
            [(RODATA_VA + 0x10, XrefKind::Read)]
        );
        assert!(names_data(&insn_tokens(&t1, CODE_VA + 4), RODATA_VA + 0x10));
        assert_eq!(xrefs_from(&t1, CODE_VA + 8), [(RODATA_VA, XrefKind::Read)]);
        assert!(
            insn_tokens(&t1, CODE_VA + 8).contains(&Token::DataRef(RODATA_VA)),
            "literal load names its target"
        );
        assert_eq!(
            xrefs_from(&t1, CODE_VA + 12),
            [(RODATA_VA + 0x10, XrefKind::Read)]
        );
    }

    #[test]
    fn arm64_vector_loads_through_adrp_add_read_rodata() {
        let words = [
            0xB000_0001,
            0x9100_8021,
            0x4C40_7020,
            0x3DC0_0422,
            0xAD41_1023,
            0x4CDF_7020,
            0x3DC0_0025,
            0xD280_0001,
            0x3DC0_0026,
            ARM_RET,
        ];
        let t1 = t1_of(&FlagFixture::new(Isa::Aarch64, &arm64_code(&words)));
        assert_eq!(
            xrefs_from(&t1, CODE_VA + 4),
            [(RODATA_VA + 0x20, XrefKind::Addr)]
        );
        for (va, target) in [
            (CODE_VA + 0x8, RODATA_VA + 0x20),
            (CODE_VA + 0xc, RODATA_VA + 0x30),
            (CODE_VA + 0x10, RODATA_VA + 0x40),
        ] {
            assert_eq!(xrefs_from(&t1, va), [(target, XrefKind::Read)], "{va:#x}");
            assert!(names_data(&insn_tokens(&t1, va), target), "{va:#x}");
        }
        assert_eq!(
            xrefs_from(&t1, CODE_VA + 0x14),
            [(RODATA_VA + 0x20, XrefKind::Read)]
        );
        assert!(!names_data(
            &insn_tokens(&t1, CODE_VA + 0x14),
            RODATA_VA + 0x20
        ));
        for va in [CODE_VA + 0x18, CODE_VA + 0x20] {
            assert!(xrefs_from(&t1, va).is_empty(), "{va:#x}");
        }
    }

    #[test]
    fn arm64_shifted_add_and_register_move_carry_the_address() {
        let words = [
            0xB000_0001,
            0x9140_0421,
            0xAA01_03E2,
            0xD100_4042,
            0x3DC0_0440,
            ARM_RET,
        ];
        let t1 = t1_of(&FlagFixture::new(Isa::Aarch64, &arm64_code(&words)));
        assert_eq!(xrefs_from(&t1, CODE_VA + 0x10), [(DATA_VA, XrefKind::Read)]);
        assert!(names_data(&insn_tokens(&t1, CODE_VA + 0x10), DATA_VA));
    }

    #[test]
    fn arm64_carried_address_survives_a_loop_only_while_unchanged() {
        let words = [
            0xB000_0001,
            0x9100_8021,
            0xB000_0003,
            0x9101_0063,
            0x3DC0_0020,
            0x3DC0_0061,
            0x9100_4063,
            0x7100_0442,
            arm64_bcond(CODE_VA + 0x20, CODE_VA + 0x10, 1),
            ARM_RET,
        ];
        let t1 = t1_of(&FlagFixture::new(Isa::Aarch64, &arm64_code(&words)));
        assert_eq!(
            xrefs_from(&t1, CODE_VA + 0x10),
            [(RODATA_VA + 0x20, XrefKind::Read)]
        );
        assert!(xrefs_from(&t1, CODE_VA + 0x14).is_empty());
    }

    #[test]
    fn arm32_loads_through_an_adr_register_read_rodata() {
        let words: [u32; 9] = [
            0xE28F_0A01,
            0xED90_0B02,
            0xE590_1004,
            0xF460_0A0F,
            0xED10_1B02,
            0xF460_0A0D,
            0xE590_2000,
            0xE3A0_0000,
            0xE12F_FF1E,
        ];
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let t1 = t1_of(&FlagFixture::new(Isa::Arm32, &code));
        assert_eq!(xrefs_from(&t1, CODE_VA), [(RODATA_VA + 8, XrefKind::Addr)]);
        for (va, target) in [
            (CODE_VA + 0x4, RODATA_VA + 0x10),
            (CODE_VA + 0x8, RODATA_VA + 0xc),
            (CODE_VA + 0xc, RODATA_VA + 0x8),
            (CODE_VA + 0x10, RODATA_VA),
            (CODE_VA + 0x14, RODATA_VA + 0x8),
        ] {
            assert_eq!(xrefs_from(&t1, va), [(target, XrefKind::Read)], "{va:#x}");
        }
        assert!(names_data(&insn_tokens(&t1, CODE_VA + 8), RODATA_VA + 0xc));
        assert!(xrefs_from(&t1, CODE_VA + 0x18).is_empty());
    }

    #[test]
    fn thumb_vector_loads_through_an_adr_register_read_rodata() {
        let mut code = Vec::new();
        for hw in [
            0xF60F_u16, 0x70FC, 0xED90, 0x0B02, 0xF960, 0x0A0F, 0xF8D0, 0x1004, 0x4770,
        ] {
            code.extend_from_slice(&hw.to_le_bytes());
        }
        let fx = FlagFixture::new(Isa::Arm32, &code);
        let mut t0 = t1_input(&fx);
        t0.seeds = vec![Seed {
            va: CODE_VA | 1,
            kind: SeedKind::Symbol,
        }];
        let t1 = analyze_t1(t0, &fx.slice, &FlirtBank::empty());
        assert_eq!(xrefs_from(&t1, CODE_VA), [(RODATA_VA, XrefKind::Addr)]);
        for (va, target) in [
            (CODE_VA + 0x4, RODATA_VA + 0x8),
            (CODE_VA + 0x8, RODATA_VA),
            (CODE_VA + 0xc, RODATA_VA + 0x4),
        ] {
            assert_eq!(xrefs_from(&t1, va), [(target, XrefKind::Read)], "{va:#x}");
        }
    }
}
