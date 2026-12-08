#![forbid(unsafe_code)]

//! T1 Disassembly, Library Filtering, and Closed Token IR (`docs/ARCHITECTURE.md` §6.2, §8.2).
//!
//! Drives `lyse_disasm::analyze` with all T0 seeds, `.plt`/`__stubs` code regions,
//! relocation/chained-fixup ranges, and no-return hints; runs FLIRT library matching;
//! computes `FnContentHash` v1; and emits validated closed `Token` streams for every
//! function (`INV-RED-2`, `INV-RED-3`).

use std::collections::{HashMap, HashSet};

use iced_x86::{Decoder as IcedDecoder, DecoderOptions, Mnemonic as IcedMnemonic, OpKind, Register as IcedReg};
use lyse_disasm::{
    Analysis, AnalysisInput, AnalysisOptions, CallKind as DisasmCallKind, DecodedInsn, Function,
    Isa, MemRefKind, analyze,
};
use lyse_proto::id::{FnContentHash, FnHashAlg, Sha256};
use lyse_proto::token::{
    DiagCode, Layout, Operator, Punct, Radix, Token, lookup_mnemonic, lookup_register,
};
use lyse_proto::wire::{
    CallKind, CallRecord, FnRecord, FnTokenStream, MAX_CALLS, MAX_FN_TOKEN_STREAMS, MAX_FNS,
    MAX_TOKENS_PER_STREAM, MAX_XREFS, T0T1Facts, XrefKind, XrefRecord,
};
use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv8::a64::{
    InstDecoder as ArmDecoder, Opcode as ArmOpcode, Operand as ArmOperand, SIMDSizeCode,
    ShiftStyle, SizeCode,
};

use crate::demangle::CompositeDemangler;
use crate::flirt::FlirtBank;
use crate::t0::{RedactedSymMeta, T0Output, read_virtual_bytes};

/// Complete T1 output pairing wire-ready [`T0T1Facts`] with the [`Analysis`] (kept
/// in-process for mechanical checks and testing).
pub struct T1Output {
    pub analysis: Analysis,
    pub facts: T0T1Facts,
}

/// Run T1 disassembly, FLIRT library tagging, and closed Token IR generation on T0 output.
pub fn analyze_t1(t0: T0Output, slice_bytes: &[u8], flirt: &FlirtBank) -> T1Output {
    let regions = t0.borrow_code_regions(slice_bytes);
    let input = AnalysisInput {
        isa: t0.isa,
        regions,
        seeds: t0.seeds.clone(),
        relocs: t0.relocs.clone(),
        noreturn: t0.noreturn.clone(),
        options: AnalysisOptions::default(),
    };

    let analysis = analyze(&input);
    let demangler = CompositeDemangler;

    let known_fns: HashSet<u64> = analysis.functions.iter().map(|f| f.entry_va).collect();

    let mut fns: Vec<FnRecord> = Vec::with_capacity(analysis.functions.len().min(MAX_FNS));
    let mut calls: Vec<CallRecord> = Vec::new();
    let mut xrefs: Vec<XrefRecord> = Vec::new();
    let mut asm_streams: Vec<FnTokenStream> =
        Vec::with_capacity(analysis.functions.len().min(MAX_FN_TOKEN_STREAMS));

    for func in analysis.functions.iter().take(MAX_FNS) {
        let (span_lo, span_hi) = func.span();
        let fn_size = span_hi.saturating_sub(span_lo);

        // FLIRT library matching (never hides functions — INV-OUT-2).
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

        // Name the function by its symbol (or, for a PLT/`__stubs` entry, its import).
        // Only re-verifiable handles are emitted so `lyse view sym@...` always resolves.
        let sym_meta = t0.sym_by_va.get(&func.entry_va);
        fns.push(FnRecord {
            entry_va: func.entry_va,
            size: fn_size,
            is_lib,
            lib_safe_token,
            fn_content_hash,
            block_count: u32::try_from(func.blocks.len()).unwrap_or(u32::MAX),
            sym: sym_meta.filter(|m| m.is_backed()).map(|m| m.handle),
            sym_safe_token: sym_meta.and_then(|m| m.safe_token),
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

        for xr in &func.xrefs {
            if xrefs.len() >= MAX_XREFS {
                break;
            }
            let kind = if xr.addr_taken {
                XrefKind::Addr
            } else {
                XrefKind::Read
            };
            xrefs.push(XrefRecord {
                from_va: xr.from_va,
                to_va: xr.to_va,
                kind,
            });
        }

        if asm_streams.len() < MAX_FN_TOKEN_STREAMS {
            let tokens = emit_function_tokens(
                t0.isa,
                func,
                &known_fns,
                &t0.sym_by_va,
                &t0.str_by_va,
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
    };

    T1Output { analysis, facts }
}

// ===========================================================================
// Closed Token IR Emission (INV-RED-2, INV-RED-3)
// ===========================================================================

fn resolve_target_token(
    va: u64,
    block_labels: &HashMap<u64, u32>,
    known_fns: &HashSet<u64>,
    sym_by_va: &HashMap<u64, RedactedSymMeta>,
    str_by_va: &HashMap<u64, lyse_proto::handle::Handle>,
) -> Token {
    if let Some(&label) = block_labels.get(&va) {
        return Token::Label(label);
    }
    if let Some(&handle) = str_by_va.get(&va) {
        return Token::StrRef(handle);
    }
    if let Some(meta) = sym_by_va.get(&va) {
        if let Some(idx) = meta.safe_token {
            return Token::SafeToken(idx);
        }
        return Token::SymRef(meta.handle);
    }
    if known_fns.contains(&va) {
        return Token::FnRef(va);
    }
    Token::DataRef(va)
}

fn emit_function_tokens(
    isa: Isa,
    func: &Function,
    known_fns: &HashSet<u64>,
    sym_by_va: &HashMap<u64, RedactedSymMeta>,
    str_by_va: &HashMap<u64, lyse_proto::handle::Handle>,
) -> Vec<Token> {
    let mut block_labels: HashMap<u64, u32> = HashMap::with_capacity(func.blocks.len());
    for (idx, blk) in func.blocks.iter().enumerate() {
        block_labels.insert(blk.start_va, idx as u32);
    }

    // Reserve headroom so we never exceed `MAX_TOKENS_PER_STREAM`.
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

            match isa {
                Isa::X86_64 => emit_x86_insn_tokens(
                    insn,
                    &block_labels,
                    known_fns,
                    sym_by_va,
                    str_by_va,
                    &mut out,
                ),
                Isa::Aarch64 => emit_arm64_insn_tokens(
                    insn,
                    &block_labels,
                    known_fns,
                    sym_by_va,
                    str_by_va,
                    &mut out,
                ),
            }

            out.push(Token::Layout(Layout::Newline));
        }
    }

    // Defensive INV-RED-3 check: replace any invalid token with a closed diagnostic.
    for tok in &mut out {
        if tok.validate().is_err() {
            *tok = Token::Diag(DiagCode::UnknownIntrinsic);
        }
    }
    out.truncate(MAX_TOKENS_PER_STREAM);
    out
}

// ---------------------------------------------------------------------------
// x86-64 Token Emitter
// ---------------------------------------------------------------------------

fn iced_mnemonic_to_table(m: IcedMnemonic) -> Option<u16> {
    let canonical = match m {
        IcedMnemonic::Mov => "mov",
        IcedMnemonic::Movzx => "movzx",
        IcedMnemonic::Movsx => "movsx",
        IcedMnemonic::Movsxd => "movsxd",
        IcedMnemonic::Lea => "lea",
        IcedMnemonic::Push => "push",
        IcedMnemonic::Pop => "pop",
        IcedMnemonic::Add => "add",
        IcedMnemonic::Sub => "sub",
        IcedMnemonic::Adc => "adc",
        IcedMnemonic::Sbb => "sbb",
        IcedMnemonic::Inc => "inc",
        IcedMnemonic::Dec => "dec",
        IcedMnemonic::Neg => "neg",
        IcedMnemonic::Mul => "mul",
        IcedMnemonic::Imul => "imul",
        IcedMnemonic::Div => "div",
        IcedMnemonic::Idiv => "idiv",
        IcedMnemonic::And => "and",
        IcedMnemonic::Or => "or",
        IcedMnemonic::Xor => "xor",
        IcedMnemonic::Not => "not",
        IcedMnemonic::Test => "test",
        IcedMnemonic::Cmp => "cmp",
        IcedMnemonic::Shl => "shl",
        IcedMnemonic::Shr => "shr",
        IcedMnemonic::Sal => "sal",
        IcedMnemonic::Sar => "sar",
        IcedMnemonic::Rol => "rol",
        IcedMnemonic::Ror => "ror",
        IcedMnemonic::Bt => "bt",
        IcedMnemonic::Bts => "bts",
        IcedMnemonic::Btr => "btr",
        IcedMnemonic::Btc => "btc",
        IcedMnemonic::Bsf => "bsf",
        IcedMnemonic::Bsr => "bsr",
        IcedMnemonic::Bswap => "bswap",
        IcedMnemonic::Cmove => "cmove",
        IcedMnemonic::Cmovne => "cmovne",
        IcedMnemonic::Cmovl => "cmovl",
        IcedMnemonic::Cmovle => "cmovle",
        IcedMnemonic::Cmovg => "cmovg",
        IcedMnemonic::Cmovge => "cmovge",
        IcedMnemonic::Cmova => "cmova",
        IcedMnemonic::Cmovae => "cmovae",
        IcedMnemonic::Cmovb => "cmovb",
        IcedMnemonic::Cmovbe => "cmovbe",
        IcedMnemonic::Cmovs => "cmovs",
        IcedMnemonic::Cmovns => "cmovns",
        IcedMnemonic::Sete => "sete",
        IcedMnemonic::Setne => "setne",
        IcedMnemonic::Setl => "setl",
        IcedMnemonic::Setle => "setle",
        IcedMnemonic::Setg => "setg",
        IcedMnemonic::Setge => "setge",
        IcedMnemonic::Seta => "seta",
        IcedMnemonic::Setae => "setae",
        IcedMnemonic::Setb => "setb",
        IcedMnemonic::Setbe => "setbe",
        IcedMnemonic::Jmp => "jmp",
        IcedMnemonic::Je => "je",
        IcedMnemonic::Jne => "jne",
        IcedMnemonic::Jl => "jl",
        IcedMnemonic::Jle => "jle",
        IcedMnemonic::Jg => "jg",
        IcedMnemonic::Jge => "jge",
        IcedMnemonic::Ja => "ja",
        IcedMnemonic::Jae => "jae",
        IcedMnemonic::Jb => "jb",
        IcedMnemonic::Jbe => "jbe",
        IcedMnemonic::Js => "js",
        IcedMnemonic::Jns => "jns",
        IcedMnemonic::Jo => "jo",
        IcedMnemonic::Jno => "jno",
        IcedMnemonic::Jp => "jp",
        IcedMnemonic::Jnp => "jnp",
        IcedMnemonic::Call => "call",
        IcedMnemonic::Ret => "ret",
        IcedMnemonic::Leave => "leave",
        IcedMnemonic::Enter => "enter",
        IcedMnemonic::Nop => "nop",
        IcedMnemonic::Int3 => "int3",
        IcedMnemonic::Ud2 => "ud2",
        IcedMnemonic::Syscall => "syscall",
        IcedMnemonic::Cpuid => "cpuid",
        IcedMnemonic::Rdtsc => "rdtsc",
        IcedMnemonic::Cdq => "cdq",
        IcedMnemonic::Cqo => "cqo",
        IcedMnemonic::Cdqe => "cdqe",
        IcedMnemonic::Cwde => "cwde",
        IcedMnemonic::Cbw => "cbw",
        IcedMnemonic::Movsb => "movsb",
        IcedMnemonic::Movsq => "movsq",
        IcedMnemonic::Stosb => "stosb",
        IcedMnemonic::Stosq => "stosq",
        IcedMnemonic::Scasb => "scasb",
        IcedMnemonic::Cmpsb => "cmpsb",
        IcedMnemonic::Xchg => "xchg",
        IcedMnemonic::Cmpxchg => "cmpxchg",
        IcedMnemonic::Xadd => "xadd",
        IcedMnemonic::Endbr64 => "endbr64",
        IcedMnemonic::Movaps => "movaps",
        IcedMnemonic::Movups => "movups",
        IcedMnemonic::Movdqa => "movdqa",
        IcedMnemonic::Movdqu => "movdqu",
        IcedMnemonic::Movss => "movss",
        IcedMnemonic::Movsd => "movsd",
        IcedMnemonic::Pxor => "pxor",
        IcedMnemonic::Xorps => "xorps",
        IcedMnemonic::Xorpd => "xorpd",
        IcedMnemonic::Addss => "addss",
        IcedMnemonic::Addsd => "addsd",
        IcedMnemonic::Subss => "subss",
        IcedMnemonic::Subsd => "subsd",
        IcedMnemonic::Mulss => "mulss",
        IcedMnemonic::Mulsd => "mulsd",
        IcedMnemonic::Divss => "divss",
        IcedMnemonic::Divsd => "divsd",
        IcedMnemonic::Ucomiss => "ucomiss",
        IcedMnemonic::Ucomisd => "ucomisd",
        IcedMnemonic::Cvtsi2sd => "cvtsi2sd",
        IcedMnemonic::Cvtsi2ss => "cvtsi2ss",
        IcedMnemonic::Cvttsd2si => "cvttsd2si",
        IcedMnemonic::Cvttss2si => "cvttss2si",
        _ => return None,
    };
    lookup_mnemonic(canonical)
}

pub(crate) fn iced_reg_to_table(r: IcedReg) -> Option<u16> {
    let name = match r {
        IcedReg::RAX => "rax",
        IcedReg::RBX => "rbx",
        IcedReg::RCX => "rcx",
        IcedReg::RDX => "rdx",
        IcedReg::RSI => "rsi",
        IcedReg::RDI => "rdi",
        IcedReg::RBP => "rbp",
        IcedReg::RSP => "rsp",
        IcedReg::R8 => "r8",
        IcedReg::R9 => "r9",
        IcedReg::R10 => "r10",
        IcedReg::R11 => "r11",
        IcedReg::R12 => "r12",
        IcedReg::R13 => "r13",
        IcedReg::R14 => "r14",
        IcedReg::R15 => "r15",
        IcedReg::EAX => "eax",
        IcedReg::EBX => "ebx",
        IcedReg::ECX => "ecx",
        IcedReg::EDX => "edx",
        IcedReg::ESI => "esi",
        IcedReg::EDI => "edi",
        IcedReg::EBP => "ebp",
        IcedReg::ESP => "esp",
        IcedReg::R8D => "r8d",
        IcedReg::R9D => "r9d",
        IcedReg::R10D => "r10d",
        IcedReg::R11D => "r11d",
        IcedReg::R12D => "r12d",
        IcedReg::R13D => "r13d",
        IcedReg::R14D => "r14d",
        IcedReg::R15D => "r15d",
        IcedReg::AX => "ax",
        IcedReg::BX => "bx",
        IcedReg::CX => "cx",
        IcedReg::DX => "dx",
        IcedReg::SI => "si",
        IcedReg::DI => "di",
        IcedReg::BP => "bp",
        IcedReg::SP => "sp",
        IcedReg::R8W => "r8w",
        IcedReg::R9W => "r9w",
        IcedReg::R10W => "r10w",
        IcedReg::R11W => "r11w",
        IcedReg::R12W => "r12w",
        IcedReg::R13W => "r13w",
        IcedReg::R14W => "r14w",
        IcedReg::R15W => "r15w",
        IcedReg::AL => "al",
        IcedReg::BL => "bl",
        IcedReg::CL => "cl",
        IcedReg::DL => "dl",
        IcedReg::SIL => "sil",
        IcedReg::DIL => "dil",
        IcedReg::BPL => "bpl",
        IcedReg::SPL => "spl",
        IcedReg::R8L => "r8b",
        IcedReg::R9L => "r9b",
        IcedReg::R10L => "r10b",
        IcedReg::R11L => "r11b",
        IcedReg::R12L => "r12b",
        IcedReg::R13L => "r13b",
        IcedReg::R14L => "r14b",
        IcedReg::R15L => "r15b",
        IcedReg::AH => "ah",
        IcedReg::BH => "bh",
        IcedReg::CH => "ch",
        IcedReg::DH => "dh",
        IcedReg::RIP => "rip",
        IcedReg::EIP => "eip",
        IcedReg::CS => "cs",
        IcedReg::DS => "ds",
        IcedReg::ES => "es",
        IcedReg::FS => "fs",
        IcedReg::GS => "gs",
        IcedReg::SS => "ss",
        IcedReg::XMM0 => "xmm0",
        IcedReg::XMM1 => "xmm1",
        IcedReg::XMM2 => "xmm2",
        IcedReg::XMM3 => "xmm3",
        IcedReg::XMM4 => "xmm4",
        IcedReg::XMM5 => "xmm5",
        IcedReg::XMM6 => "xmm6",
        IcedReg::XMM7 => "xmm7",
        IcedReg::XMM8 => "xmm8",
        IcedReg::XMM9 => "xmm9",
        IcedReg::XMM10 => "xmm10",
        IcedReg::XMM11 => "xmm11",
        IcedReg::XMM12 => "xmm12",
        IcedReg::XMM13 => "xmm13",
        IcedReg::XMM14 => "xmm14",
        IcedReg::XMM15 => "xmm15",
        IcedReg::YMM0 => "ymm0",
        IcedReg::YMM1 => "ymm1",
        IcedReg::YMM2 => "ymm2",
        IcedReg::YMM3 => "ymm3",
        IcedReg::YMM4 => "ymm4",
        IcedReg::YMM5 => "ymm5",
        IcedReg::YMM6 => "ymm6",
        IcedReg::YMM7 => "ymm7",
        IcedReg::YMM8 => "ymm8",
        IcedReg::YMM9 => "ymm9",
        IcedReg::YMM10 => "ymm10",
        IcedReg::YMM11 => "ymm11",
        IcedReg::YMM12 => "ymm12",
        IcedReg::YMM13 => "ymm13",
        IcedReg::YMM14 => "ymm14",
        IcedReg::YMM15 => "ymm15",
        _ => return None,
    };
    lookup_register(name)
}

fn emit_x86_insn_tokens(
    insn: &DecodedInsn,
    block_labels: &HashMap<u64, u32>,
    known_fns: &HashSet<u64>,
    sym_by_va: &HashMap<u64, RedactedSymMeta>,
    str_by_va: &HashMap<u64, lyse_proto::handle::Handle>,
    out: &mut Vec<Token>,
) {
    let mut decoder = IcedDecoder::with_ip(64, insn.raw(), insn.va, DecoderOptions::NONE);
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
                out.push(resolve_target_token(
                    target,
                    block_labels,
                    known_fns,
                    sym_by_va,
                    str_by_va,
                ));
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
                if str_by_va.contains_key(&v) || sym_by_va.contains_key(&v) || known_fns.contains(&v)
                {
                    out.push(resolve_target_token(v, block_labels, known_fns, sym_by_va, str_by_va));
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
                if str_by_va.contains_key(&v) || sym_by_va.contains_key(&v) || known_fns.contains(&v)
                {
                    out.push(resolve_target_token(v, block_labels, known_fns, sym_by_va, str_by_va));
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
                if ins.is_ip_rel_memory_operand() {
                    let target = ins.ip_rel_memory_address();
                    out.push(resolve_target_token(
                        target,
                        block_labels,
                        known_fns,
                        sym_by_va,
                        str_by_va,
                    ));
                } else {
                    let mut has_term = false;
                    let base = ins.memory_base();
                    if base != IcedReg::None {
                        if let Some(idx) = iced_reg_to_table(base) {
                            out.push(Token::Register(idx));
                        } else {
                            out.push(Token::Diag(DiagCode::UnknownIntrinsic));
                        }
                        has_term = true;
                    }
                    let index = ins.memory_index();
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
                        if has_term {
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
                            out.push(Token::Number {
                                value: ins.memory_displacement64(),
                                width: 64,
                                radix: Radix::Hex,
                            });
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

// ---------------------------------------------------------------------------
// AArch64 Token Emitter
// ---------------------------------------------------------------------------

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
        // Architectural multiply aliases when Ra is XZR/WZR (`reg == 31`).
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
        // Register-variable shift mnemonics (`lslv`..`rorv` are not in the host table;
        // the ARM manual specifies `lsl`/`lsr`/`asr`/`ror` as the preferred disassembly).
        ArmOpcode::LSLV => Some("lsl"),
        ArmOpcode::LSRV => Some("lsr"),
        ArmOpcode::ASRV => Some("asr"),
        ArmOpcode::RORV => Some("ror"),
        // Bitfield extend / immediate-shift aliases.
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
        // `extr Rd, Rn, Rn, #imm` is the architectural `ror Rd, Rn, #imm` alias.
        ArmOpcode::EXTR => match (ops[1], ops[2]) {
            (ArmOperand::Register(_, rn), ArmOperand::Register(_, rm)) if rn == rm => {
                ops = [ops[0], ops[2], ops[3], ArmOperand::Nothing];
                Some("ror")
            }
            _ => None,
        },
        // Unscaled sub-word loads/stores share exact width & signedness with `ldrb`..`strh`.
        ArmOpcode::LDURB => Some("ldrb"),
        ArmOpcode::LDURH => Some("ldrh"),
        ArmOpcode::LDURSB => Some("ldrsb"),
        ArmOpcode::LDURSH => Some("ldrsh"),
        ArmOpcode::LDURSW => Some("ldrsw"),
        ArmOpcode::STURB => Some("strb"),
        ArmOpcode::STURH => Some("strh"),
        // Barriers (`yaxpeax-arm` formats them with a domain suffix like `"dmb ish"`).
        ArmOpcode::DMB(_) => Some("dmb"),
        ArmOpcode::DSB(_) => Some("dsb"),
        // Atomics with acquire/release suffixes not individually enumerated in `MNEMONICS`.
        ArmOpcode::LDADD(_) => Some("ldadd"),
        ArmOpcode::CAS(0b01) => Some("cas"),
        // Flag-setting compare/test aliases when Rd is XZR/WZR.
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
    block_labels: &HashMap<u64, u32>,
    known_fns: &HashSet<u64>,
    sym_by_va: &HashMap<u64, RedactedSymMeta>,
    str_by_va: &HashMap<u64, lyse_proto::handle::Handle>,
    out: &mut Vec<Token>,
) {
    let raw = insn.raw();
    if raw.len() < 4 {
        out.push(Token::Diag(DiagCode::UnknownIntrinsic));
        return;
    }
    let word = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);

    // Fast path for PAC/BTI hints that `yaxpeax-arm` 0.5 may not decode cleanly.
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

    // Map mnemonic name via `yaxpeax-arm`'s opcode, architectural aliases, or B.cond decoding.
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

    // Check if `lyse-disasm` resolved a paired ADRP+ADD/LDR reference on this instruction.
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
                out.push(resolve_target_token(
                    target,
                    block_labels,
                    known_fns,
                    sym_by_va,
                    str_by_va,
                ));
            }
            ArmOperand::Immediate(v) => {
                if let Some(target) = page_pair_ref {
                    out.push(resolve_target_token(
                        target,
                        block_labels,
                        known_fns,
                        sym_by_va,
                        str_by_va,
                    ));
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
                    out.push(resolve_target_token(
                        target,
                        block_labels,
                        known_fns,
                        sym_by_va,
                        str_by_va,
                    ));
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
                if let Some(target) = page_pair_ref {
                    out.push(resolve_target_token(
                        target,
                        block_labels,
                        known_fns,
                        sym_by_va,
                        str_by_va,
                    ));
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
        // Follow with `ret` so `lyse_disasm` terminates cleanly.
        bytes[4..8].copy_from_slice(&0xD65F_03C0u32.to_le_bytes());
        let analysis = analyze(&AnalysisInput {
            isa: Isa::Aarch64,
            regions: vec![CodeRegion {
                va: 0x1000,
                bytes: &bytes,
            }],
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
        let mut out = Vec::new();
        emit_arm64_insn_tokens(
            insn,
            &HashMap::new(),
            &HashSet::new(),
            &HashMap::new(),
            &HashMap::new(),
            &mut out,
        );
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
        // `umull x0, w1, w2` == `umaddl x0, w1, w2, xzr` (0x9BA2_7C20)
        let umull = emit_single_arm64(0x9BA2_7C20);
        assert!(
            !umull.iter().any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic))),
            "umull emitted UnknownIntrinsic: {umull:?}"
        );
        assert_eq!(mnemonic_and_regs(&umull), (Some("umull"), vec!["x0", "w1", "w2"]));

        // `smull x0, w1, w2` == `smaddl x0, w1, w2, xzr` (0x9B22_7C20)
        let smull = emit_single_arm64(0x9B22_7C20);
        assert!(
            !smull.iter().any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic))),
            "smull emitted UnknownIntrinsic: {smull:?}"
        );
        assert_eq!(mnemonic_and_regs(&smull), (Some("smull"), vec!["x0", "w1", "w2"]));

        // `mul x0, x1, x2` == `madd x0, x1, x2, xzr` (0x9B02_7C20)
        let mul = emit_single_arm64(0x9B02_7C20);
        assert!(!mul.iter().any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic))));
        assert_eq!(mnemonic_and_regs(&mul), (Some("mul"), vec!["x0", "x1", "x2"]));

        // `madd x0, x1, x2, x3` (0x9B02_0C20) keeps all 4 operands
        let madd = emit_single_arm64(0x9B02_0C20);
        assert!(!madd.iter().any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic))));
        assert_eq!(
            mnemonic_and_regs(&madd),
            (Some("madd"), vec!["x0", "x1", "x2", "x3"])
        );

        // `lsl x0, x1, x2` == `lslv x0, x1, x2` (0x9AC2_2020)
        let lsl = emit_single_arm64(0x9AC2_2020);
        assert!(!lsl.iter().any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic))));
        assert_eq!(mnemonic_and_regs(&lsl), (Some("lsl"), vec!["x0", "x1", "x2"]));

        // `sxtw x0, w1` == `sbfm x0, x1, #0, #31` (0x9340_7C20)
        let sxtw = emit_single_arm64(0x9340_7C20);
        assert!(!sxtw.iter().any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic))));
        assert_eq!(mnemonic_and_regs(&sxtw), (Some("sxtw"), vec!["x0", "w1"]));

        // `uxtb w0, w1` == `ubfm w0, w1, #0, #7` (0x5300_1C20)
        let uxtb = emit_single_arm64(0x5300_1C20);
        assert!(!uxtb.iter().any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic))));
        assert_eq!(mnemonic_and_regs(&uxtb), (Some("uxtb"), vec!["w0", "w1"]));

        // `dmb ish` (0xD503_3BBF)
        let dmb = emit_single_arm64(0xD503_3BBF);
        assert!(!dmb.iter().any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic))));
        assert_eq!(mnemonic_and_regs(&dmb), (Some("dmb"), vec![]));

        // `eor x8, x8, x0, lsr #56` (0xCA40_E108) preserves the `lsr` shift direction
        let eor_lsr = emit_single_arm64(0xCA40_E108);
        assert!(!eor_lsr.iter().any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic))));
        let mnems: Vec<&'static str> = eor_lsr
            .iter()
            .filter_map(|t| match *t {
                Token::Mnemonic(idx) => mnemonic_name(idx),
                _ => None,
            })
            .collect();
        assert_eq!(mnems, vec!["eor", "lsr"]);

        // `ror x0, x0, #51` == `extr x0, x0, x0, #51` (0x93C0_CC00)
        let ror = emit_single_arm64(0x93C0_CC00);
        assert!(!ror.iter().any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic))));
        assert_eq!(mnemonic_and_regs(&ror), (Some("ror"), vec!["x0", "x0"]));

        // `ubfx x10, x0, #8, #8` == `ubfm x10, x0, #8, #15` (0xD348_3C0A)
        let ubfx = emit_single_arm64(0xD348_3C0A);
        assert!(!ubfx.iter().any(|t| matches!(t, Token::Diag(DiagCode::UnknownIntrinsic))));
        assert_eq!(mnemonic_and_regs(&ubfx), (Some("ubfx"), vec!["x10", "x0"]));
    }
}
