//! x86-64 and 32-bit x86 semantics for jump-table recovery.

use iced_x86::{
    ConditionCode, Decoder as IcedDecoder, DecoderOptions, Instruction, InstructionInfoFactory,
    Mnemonic, OpAccess, OpKind, Register,
};

use super::{CodeFn, Cond, Machine, Plan, Val, step_maybe_conditional};
use crate::{DecodedInsn, FlowKind, Isa};

/// Registers clobbered by a call: rax, rcx, rdx, rsi, rdi, r8..r11 (System V; a superset of the
/// Windows x64 and 32-bit conventions).
const CALL_CLOBBERS: u32 = 0b0000_1111_1100_0111;

pub(super) struct Lifter<'c> {
    bits64: bool,
    info: InstructionInfoFactory,
    code: CodeFn<'c>,
}

impl<'c> Lifter<'c> {
    pub(super) fn new(isa: Isa, code: CodeFn<'c>) -> Self {
        Lifter {
            bits64: isa == Isa::X86_64,
            info: InstructionInfoFactory::new(),
            code,
        }
    }
}

impl super::Lifter for Lifter<'_> {
    fn nregs(&self) -> usize {
        16
    }

    fn step(&mut self, m: &mut Machine<'_>, insn: &DecodedInsn, edge: Option<bool>) {
        if let Some(ins) = self.decode(insn) {
            step_maybe_conditional(m, insn, |m| self.step_insn(m, insn, &ins, edge));
        }
    }

    fn jump(&mut self, m: &mut Machine<'_>, insn: &DecodedInsn) -> Option<Plan> {
        let ins = self.decode(insn)?;
        if ins.mnemonic() != Mnemonic::Jmp || ins.op_count() != 1 {
            return None;
        }
        let target = match ins.op_kind(0) {
            OpKind::Register => self.read_reg(m, ins.op_register(0)),
            OpKind::Memory => {
                let addr = self.mem_addr(m, &ins);
                let width = ins.memory_size().size() as u8;
                m.load(addr, width, false)
            }
            _ => return None,
        };
        m.plan(target, false)
    }
}

impl Lifter<'_> {
    fn decode(&self, insn: &DecodedInsn) -> Option<Instruction> {
        let bitness = if self.bits64 { 64 } else { 32 };
        let mut d = IcedDecoder::with_ip(bitness, insn.raw(), insn.va, DecoderOptions::NONE);
        let ins = d.decode();
        (!ins.is_invalid()).then_some(ins)
    }

    /// Full-register index (0 = rax .. 15 = r15) and access size of a general register.
    fn gpr(r: Register) -> Option<(usize, usize)> {
        if !r.is_gpr() {
            return None;
        }
        let full = r.full_register();
        // AH, CH, DH, BH are bits 15:8 of their full register.
        let high8 = matches!(r, Register::AH | Register::CH | Register::DH | Register::BH);
        Some((full.number(), if high8 { 0 } else { r.size() }))
    }

    fn read_reg(&self, m: &mut Machine<'_>, r: Register) -> Val {
        let Some((i, size)) = Self::gpr(r) else {
            return m.fresh();
        };
        let v = m.reg(i);
        match size {
            8 => v,
            4 if self.bits64 => m.trunc32(v),
            4 => v,
            2 => m.extend(v, 16, false),
            1 => m.extend(v, 8, false),
            _ => m.fresh_width(0xFF),
        }
    }

    fn write_reg(&self, m: &mut Machine<'_>, r: Register, v: Val) {
        let Some((i, size)) = Self::gpr(r) else {
            return;
        };
        match size {
            8 => m.set(i, v),
            4 if self.bits64 => {
                let v = m.trunc32(v);
                m.set(i, v);
            }
            4 => m.set(i, v),
            // Partial writes merge with the old value.
            _ => m.clobber(i),
        }
    }

    fn operand(&self, m: &mut Machine<'_>, ins: &Instruction, op: u32) -> Val {
        match ins.op_kind(op) {
            OpKind::Register => self.read_reg(m, ins.op_register(op)),
            OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => Val::konst(ins.immediate(op)),
            OpKind::Memory => {
                let addr = self.mem_addr(m, ins);
                let width = ins.memory_size().size() as u8;
                m.load(addr, width, false)
            }
            _ => m.fresh(),
        }
    }

    fn mem_addr(&self, m: &mut Machine<'_>, ins: &Instruction) -> Val {
        if matches!(ins.memory_segment(), Register::FS | Register::GS) {
            return m.fresh();
        }
        if ins.is_ip_rel_memory_operand() {
            return Val::konst(ins.ip_rel_memory_address());
        }
        let disp = if self.bits64 {
            ins.memory_displacement64()
        } else {
            u64::from(ins.memory_displacement32())
        };
        let mut addr = Val::konst(disp);
        if ins.memory_base() != Register::None {
            let base = self.read_reg(m, ins.memory_base());
            let base = m.index(base);
            addr = m.add(addr, base);
        }
        if ins.memory_index() != Register::None {
            let idx = self.read_reg(m, ins.memory_index());
            let idx = m.index(idx);
            let idx = m.shl(idx, ins.memory_index_scale().trailing_zeros());
            addr = m.add(addr, idx);
        }
        addr
    }

    fn step_insn(
        &mut self,
        m: &mut Machine<'_>,
        insn: &DecodedInsn,
        ins: &Instruction,
        edge: Option<bool>,
    ) {
        let dst_reg =
            (ins.op_count() > 0 && ins.op_kind(0) == OpKind::Register).then(|| ins.op_register(0));
        match (ins.mnemonic(), dst_reg) {
            (Mnemonic::Mov, Some(dst)) => {
                let v = self.operand(m, ins, 1);
                self.write_reg(m, dst, v);
            }
            (Mnemonic::Movzx, Some(dst)) => {
                // Byte and word sources read as zero-extended values.
                let v = self.operand(m, ins, 1);
                self.write_reg(m, dst, v);
            }
            (Mnemonic::Movsxd | Mnemonic::Movsx, Some(dst)) => {
                let v = match ins.op_kind(1) {
                    OpKind::Memory => {
                        let addr = self.mem_addr(m, ins);
                        let width = ins.memory_size().size() as u8;
                        m.load(addr, width, true)
                    }
                    _ => {
                        let src = ins.op_register(1);
                        let v = self.read_reg(m, src);
                        let bits = (src.size() * 8) as u32;
                        m.extend(v, bits, true)
                    }
                };
                self.write_reg(m, dst, v);
            }
            (Mnemonic::Lea, Some(dst)) => {
                let v = self.mem_addr(m, ins);
                self.write_reg(m, dst, v);
            }
            (Mnemonic::Add, Some(dst)) => {
                let a = self.read_reg(m, dst);
                let b = self.operand(m, ins, 1);
                let v = m.add(a, b);
                self.write_reg(m, dst, v);
                m.clear_flags();
            }
            (Mnemonic::Sub, Some(dst)) => {
                let a = self.read_reg(m, dst);
                let b = self.operand(m, ins, 1);
                let v = match b.as_const() {
                    Some(c) => m.sub_const(a, c),
                    None => m.fresh(),
                };
                self.write_reg(m, dst, v);
                // `sub` sets the carry flag exactly like `cmp`.
                m.cmp(a, b);
            }
            (Mnemonic::Cmp, _) => {
                let a = self.operand(m, ins, 0);
                let b = self.operand(m, ins, 1);
                m.cmp(a, b);
            }
            (Mnemonic::And, Some(dst)) => {
                let b = self.operand(m, ins, 1);
                let v = match b.as_const() {
                    Some(mask) => {
                        let a = self.read_reg(m, dst);
                        m.and_const(a, mask)
                    }
                    None => m.fresh(),
                };
                self.write_reg(m, dst, v);
                m.clear_flags();
            }
            (Mnemonic::Xor, Some(dst))
                if ins.op_kind(1) == OpKind::Register && ins.op_register(1) == dst =>
            {
                self.write_reg(m, dst, Val::konst(0));
                m.clear_flags();
            }
            (Mnemonic::Shl | Mnemonic::Sal, Some(dst))
                if matches!(ins.op_kind(1), OpKind::Immediate8) =>
            {
                let a = self.read_reg(m, dst);
                let v = m.shl(a, u32::from(ins.immediate8() & 0x3F));
                self.write_reg(m, dst, v);
                m.clear_flags();
            }
            (Mnemonic::Cdqe, _) => {
                let v = self.read_reg(m, Register::EAX);
                let v = m.extend(v, 32, true);
                m.set(0, v);
            }
            (Mnemonic::Pop, Some(dst)) => {
                let v = match m.st.pushed.take() {
                    Some(pc) => Val::konst(pc),
                    None => m.fresh(),
                };
                self.write_reg(m, dst, v);
            }
            _ => match insn.flow {
                FlowKind::Call(Some(t)) if t == insn.end_va() => m.st.pushed = Some(t),
                FlowKind::Call(target) => {
                    m.clobber_set(CALL_CLOBBERS);
                    m.clear_flags();
                    if let Some((r, pc)) = target.and_then(|t| self.pc_thunk(t, insn)) {
                        m.set(r, Val::konst(pc));
                    }
                }
                FlowKind::IndirectCall => {
                    m.clobber_set(CALL_CLOBBERS);
                    m.clear_flags();
                }
                _ => self.clobber_writes(m, ins),
            },
        }
        if let FlowKind::CondBranch(Some(_)) = insn.flow
            && let (Some(taken), Some(cond)) = (edge, cond_of(ins.condition_code()))
        {
            m.branch(cond, taken);
        }
    }

    /// Clobber every general register the instruction writes; drop the flags it modifies.
    fn clobber_writes(&mut self, m: &mut Machine<'_>, ins: &Instruction) {
        let info = self.info.info(ins);
        for used in info.used_registers() {
            if matches!(
                used.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            ) && let Some((i, _)) = Self::gpr(used.register())
            {
                m.clobber(i);
            }
        }
        if ins.rflags_modified() != 0 {
            m.clear_flags();
        }
    }

    /// A call to a `__x86.get_pc_thunk.<reg>` helper (`mov <reg>, [esp]; ret`) loads the return
    /// address into `<reg>`.
    fn pc_thunk(&self, target: u64, insn: &DecodedInsn) -> Option<(usize, u64)> {
        let bytes = (self.code)(target)?;
        let bitness = if self.bits64 { 64 } else { 32 };
        let mut d = IcedDecoder::with_ip(bitness, bytes, target, DecoderOptions::NONE);
        let mov = d.decode();
        let ret = d.decode();
        let is_thunk = mov.mnemonic() == Mnemonic::Mov
            && mov.op_count() == 2
            && mov.op_kind(0) == OpKind::Register
            && mov.op_kind(1) == OpKind::Memory
            && matches!(mov.memory_base(), Register::ESP | Register::RSP)
            && mov.memory_index() == Register::None
            && mov.memory_displacement64() == 0
            && ret.mnemonic() == Mnemonic::Ret;
        let (r, _) = Self::gpr(mov.op_register(0)).filter(|_| is_thunk)?;
        Some((r, insn.end_va()))
    }
}

fn cond_of(cc: ConditionCode) -> Option<Cond> {
    match cc {
        ConditionCode::a => Some(Cond::Hi),
        ConditionCode::ae => Some(Cond::Hs),
        ConditionCode::b => Some(Cond::Lo),
        ConditionCode::be => Some(Cond::Ls),
        _ => None,
    }
}
