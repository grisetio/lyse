//! x86-64 and 32-bit x86 backends on `iced-x86` (decoder + instr_info features only).

use iced_x86::{
    CpuidFeature, Decoder as IcedDecoder, DecoderOptions, EncodingKind, FlowControl, Instruction,
    Mnemonic, OpKind, Register,
};

use crate::{DecodedInsn, Decoder, FlowKind, Isa, MemRef, MemRefKind, Prologue};

/// Longest x86 instruction.
const MAX_X86_LEN: usize = 15;

/// Immediates below this value are never reported as possible pointers.
const MIN_POINTER_IMM: u64 = 0x1_0000;

/// x86-64 decoder backed by `iced-x86`.
#[derive(Clone, Copy, Debug, Default)]
pub struct X86_64Decoder;

/// 32-bit x86 decoder backed by `iced-x86`.
#[derive(Clone, Copy, Debug, Default)]
pub struct X86Decoder;

impl Decoder for X86_64Decoder {
    fn isa(&self) -> Isa {
        Isa::X86_64
    }

    fn decode(&self, va: u64, bytes: &[u8]) -> DecodedInsn {
        decode(64, va, bytes)
    }

    fn padding_len(&self, bytes: &[u8]) -> usize {
        padding_len(64, bytes)
    }

    fn prologue(&self, bytes: &[u8]) -> Prologue {
        match bytes {
            // endbr64
            [0xF3, 0x0F, 0x1E, 0xFA, ..] => Prologue::LandingPad,
            // push rbp; mov rbp, rsp (both encodings)
            [0x55, 0x48, 0x89, 0xE5, ..] | [0x55, 0x48, 0x8B, 0xEC, ..] => Prologue::Strong,
            // push r12..r15
            [0x41, 0x54..=0x57, ..] => Prologue::Weak,
            // push rbx / push rbp followed by another push or a stack adjustment
            [0x53 | 0x55, 0x41, 0x54..=0x57, ..]
            | [0x53 | 0x55, 0x53 | 0x55, ..]
            | [0x53 | 0x55, 0x48, 0x83 | 0x81, 0xEC, ..] => Prologue::Weak,
            // sub rsp, imm8 / imm32
            [0x48, 0x83, 0xEC, ..] | [0x48, 0x81, 0xEC, ..] => Prologue::Weak,
            _ => Prologue::None,
        }
    }

    fn mask_relocation(&self, insn: &mut DecodedInsn, lo: usize, hi: usize) {
        // x86 relocations patch exactly the operand bytes they cover.
        insn.mask_bytes(lo, hi);
    }
}

impl Decoder for X86Decoder {
    fn isa(&self) -> Isa {
        Isa::X86
    }

    fn decode(&self, va: u64, bytes: &[u8]) -> DecodedInsn {
        decode(32, va, bytes)
    }

    fn padding_len(&self, bytes: &[u8]) -> usize {
        match bytes {
            // gcc's 32-bit padding: `mov esi, esi`, `lea esi, [esi]`, `lea edi, [edi]`, and
            // `lea esi, [esi + eiz]` in their disp8 and disp32 forms.
            [0x89, 0xF6, ..] => 2,
            [0x8D, 0x76 | 0x7F, 0x00, ..] => 3,
            [0x8D, 0x74 | 0x7C, 0x26 | 0x27, 0x00, ..] => 4,
            [0x8D, 0xB6 | 0xBF, 0, 0, 0, 0, ..] => 6,
            [0x8D, 0xB4 | 0xBC, 0x26 | 0x27, 0, 0, 0, 0, ..] => 7,
            _ => padding_len(32, bytes),
        }
    }

    fn prologue(&self, bytes: &[u8]) -> Prologue {
        match bytes {
            // endbr32
            [0xF3, 0x0F, 0x1E, 0xFB, ..] => Prologue::LandingPad,
            // push ebp; mov ebp, esp (both encodings)
            [0x55, 0x89, 0xE5, ..] | [0x55, 0x8B, 0xEC, ..] => Prologue::Strong,
            // push of a callee-saved register (ebx, ebp, esi, edi) followed by another push or a
            // stack adjustment
            [0x53 | 0x55..=0x57, 0x53 | 0x55..=0x57, ..]
            | [0x53 | 0x55..=0x57, 0x83 | 0x81, 0xEC, ..] => Prologue::Weak,
            // sub esp, imm8 / imm32
            [0x83, 0xEC, ..] | [0x81, 0xEC, ..] => Prologue::Weak,
            _ => Prologue::None,
        }
    }

    fn mask_relocation(&self, insn: &mut DecodedInsn, lo: usize, hi: usize) {
        insn.mask_bytes(lo, hi);
    }
}

/// Decode one instruction in 64-bit or 32-bit mode.
fn decode(bitness: u32, va: u64, bytes: &[u8]) -> DecodedInsn {
    let window = &bytes[..bytes.len().min(MAX_X86_LEN)];
    let mut decoder = IcedDecoder::with_ip(bitness, window, va, DecoderOptions::NONE);
    let ins = decoder.decode();
    if ins.is_invalid() || ins.len() == 0 {
        return DecodedInsn::invalid(va, window, 1);
    }
    let len = ins.len();
    let mut out = DecodedInsn::new(va, &window[..len]);
    out.mnemonic_id = ins.mnemonic() as u16;
    out.flow = flow_of(&ins);
    out.is_fp_simd = is_fp_simd(&ins);
    out.rare = is_rare(&ins);

    let offsets = decoder.get_constant_offsets(&ins);

    // Branch and call targets: iced reports the relative displacement of near branches as an
    // immediate operand.
    if has_near_branch(&ins) && offsets.has_immediate() {
        let lo = offsets.immediate_offset();
        out.mask_bytes(lo, lo + offsets.immediate_size());
    }

    let has_mem = ins.op_kinds().any(|k| k == OpKind::Memory);
    if has_mem && ins.is_ip_rel_memory_operand() {
        if offsets.has_displacement() {
            let lo = offsets.displacement_offset();
            out.mask_bytes(lo, lo + offsets.displacement_size());
        }
        out.mem_refs.push(MemRef {
            target: ins.ip_rel_memory_address(),
            kind: MemRefKind::RipRelative,
            addr_taken: ins.mnemonic() == Mnemonic::Lea,
        });
    } else if has_mem
        && ins.memory_base() == Register::None
        && ins.memory_index() == Register::None
        && !matches!(ins.memory_segment(), Register::FS | Register::GS)
        && ins.memory_displ_size() >= 4
    {
        let target = match bitness {
            64 => ins.memory_displacement64(),
            _ => u64::from(ins.memory_displacement32()),
        };
        out.mem_refs.push(MemRef {
            target,
            kind: MemRefKind::Absolute,
            addr_taken: ins.mnemonic() == Mnemonic::Lea,
        });
    }

    if let Some(value) = pointer_immediate(&ins) {
        out.mem_refs.push(MemRef {
            target: value,
            kind: MemRefKind::Immediate,
            addr_taken: true,
        });
    }
    out
}

/// Length of the padding instruction or run at `bytes[0]` in 64-bit or 32-bit mode.
fn padding_len(bitness: u32, bytes: &[u8]) -> usize {
    match bytes {
        [] => 0,
        [0xCC, ..] | [0x90, ..] => 1,
        // Zero fill; shorter runs are usually the tail of an immediate.
        [0x00, 0x00, 0x00, 0x00, ..] => bytes.iter().take_while(|&&b| b == 0).count(),
        // Multi-byte nops start with 0F 1F or with prefixes (66, segment overrides).
        [0x0F | 0x66 | 0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65, ..] => {
            let window = &bytes[..bytes.len().min(MAX_X86_LEN)];
            let mut decoder = IcedDecoder::with_ip(bitness, window, 0, DecoderOptions::NONE);
            let ins = decoder.decode();
            if !ins.is_invalid() && ins.mnemonic() == Mnemonic::Nop {
                ins.len()
            } else {
                0
            }
        }
        _ => 0,
    }
}

fn has_near_branch(ins: &Instruction) -> bool {
    ins.op_kinds().any(|k| {
        matches!(
            k,
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        )
    })
}

fn near_target(ins: &Instruction) -> Option<u64> {
    has_near_branch(ins).then(|| ins.near_branch_target())
}

fn flow_of(ins: &Instruction) -> FlowKind {
    match ins.flow_control() {
        FlowControl::Next => match ins.mnemonic() {
            Mnemonic::Hlt => FlowKind::Trap,
            _ => FlowKind::Fallthrough,
        },
        FlowControl::UnconditionalBranch => FlowKind::UncondBranch(near_target(ins)),
        FlowControl::ConditionalBranch => FlowKind::CondBranch(near_target(ins)),
        // `syscall`, `sysenter`, and `vmcall` are classed as calls by iced but continue at the
        // next instruction from the analysis point of view.
        FlowControl::Call => match near_target(ins) {
            Some(t) => FlowKind::Call(Some(t)),
            None if ins
                .op_kinds()
                .any(|k| matches!(k, OpKind::FarBranch16 | OpKind::FarBranch32)) =>
            {
                FlowKind::Call(None)
            }
            None => FlowKind::Fallthrough,
        },
        FlowControl::IndirectBranch => FlowKind::IndirectBranch,
        FlowControl::IndirectCall => FlowKind::IndirectCall,
        FlowControl::Return => FlowKind::Return,
        FlowControl::Exception => FlowKind::Trap,
        FlowControl::Interrupt => match ins.mnemonic() {
            Mnemonic::Int3 | Mnemonic::Int1 => FlowKind::Trap,
            // int 3 and int 0x29 (__fastfail) never return; other vectors are system calls.
            Mnemonic::Int if matches!(ins.immediate8(), 0x03 | 0x29) => FlowKind::Trap,
            _ => FlowKind::Fallthrough,
        },
        FlowControl::XbeginXabortXend => match ins.mnemonic() {
            Mnemonic::Xbegin => FlowKind::CondBranch(near_target(ins)),
            _ => FlowKind::Fallthrough,
        },
    }
}

fn is_simd_register(r: Register) -> bool {
    r.is_xmm() || r.is_ymm() || r.is_zmm() || r.is_st() || r.is_mm() || r.is_k() || r.is_tmm()
}

fn is_fp_simd(ins: &Instruction) -> bool {
    if matches!(
        ins.encoding(),
        EncodingKind::EVEX | EncodingKind::XOP | EncodingKind::D3NOW | EncodingKind::MVEX
    ) {
        return true;
    }
    for i in 0..ins.op_count() {
        if ins.op_kind(i) == OpKind::Register && is_simd_register(ins.op_register(i)) {
            return true;
        }
    }
    // x87, MMX, and 3DNow! instructions with only implicit register operands (fld1, fninit, emms).
    if ins.cpuid_features().iter().any(|f| {
        matches!(
            f,
            CpuidFeature::FPU
                | CpuidFeature::FPU287
                | CpuidFeature::FPU287XL_ONLY
                | CpuidFeature::FPU387
                | CpuidFeature::FPU387SL_ONLY
                | CpuidFeature::CYRIX_FPU
                | CpuidFeature::MMX
                | CpuidFeature::D3NOW
                | CpuidFeature::D3NOWEXT
        )
    }) {
        return true;
    }
    // FP/SIMD state instructions without SIMD register operands.
    matches!(
        ins.mnemonic(),
        Mnemonic::Ldmxcsr
            | Mnemonic::Stmxcsr
            | Mnemonic::Vldmxcsr
            | Mnemonic::Vstmxcsr
            | Mnemonic::Fxsave
            | Mnemonic::Fxsave64
            | Mnemonic::Fxrstor
            | Mnemonic::Fxrstor64
            | Mnemonic::Emms
            | Mnemonic::Femms
            | Mnemonic::Vzeroupper
            | Mnemonic::Vzeroall
    )
}

fn is_rare(ins: &Instruction) -> bool {
    if ins.is_privileged() {
        return true;
    }
    if ins.mnemonic() == Mnemonic::Int && !matches!(ins.immediate8(), 0x03 | 0x29 | 0x80 | 0x2E) {
        return true;
    }
    // Far branches and moves to segment registers.
    if ins
        .op_kinds()
        .any(|k| matches!(k, OpKind::FarBranch16 | OpKind::FarBranch32))
    {
        return true;
    }
    if ins.op_count() > 0
        && ins.op_kind(0) == OpKind::Register
        && ins.op_register(0).is_segment_register()
    {
        return true;
    }
    matches!(
        ins.mnemonic(),
        Mnemonic::In
            | Mnemonic::Out
            | Mnemonic::Insb
            | Mnemonic::Insw
            | Mnemonic::Insd
            | Mnemonic::Outsb
            | Mnemonic::Outsw
            | Mnemonic::Outsd
            | Mnemonic::Iret
            | Mnemonic::Iretd
            | Mnemonic::Iretq
            | Mnemonic::Retf
            | Mnemonic::Sysret
            | Mnemonic::Sysretq
            | Mnemonic::Sysexit
            | Mnemonic::Sysexitq
            | Mnemonic::Into
            | Mnemonic::Jmpe
            | Mnemonic::Bound
            | Mnemonic::Arpl
            | Mnemonic::Lds
            | Mnemonic::Les
    )
}

/// The value of a `mov reg, imm` or `push imm` immediate that could be a pointer.
fn pointer_immediate(ins: &Instruction) -> Option<u64> {
    let idx = match ins.mnemonic() {
        Mnemonic::Mov if ins.op_count() == 2 && ins.op_kind(0) == OpKind::Register => 1,
        Mnemonic::Push if ins.op_count() == 1 => 0,
        _ => return None,
    };
    let value = match ins.op_kind(idx) {
        OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => ins.immediate(idx),
        _ => return None,
    };
    (value >= MIN_POINTER_IMM).then_some(value)
}
