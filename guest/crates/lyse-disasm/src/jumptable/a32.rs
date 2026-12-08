//! A32 and T32 semantics for jump-table recovery, from the `yaxpeax-arm` operands plus the raw
//! encoding where `yaxpeax-arm` 0.5 falls short (signed `ADR` offsets, A32 `UXTB`/`UXTH`).

use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv7::{InstDecoder, Instruction, Opcode, Operand, RegShiftStyle, ShiftStyle};

use super::{Cond, Machine, Plan, Val, step_maybe_conditional};
use crate::arm32::{A32_PC_BIAS, CALL_CLOBBERS, T32_PC_BIAS};
use crate::{DecodedInsn, FlowKind, Isa, MemRefKind};

const PC: u8 = 15;

pub(super) struct Lifter {
    thumb: bool,
}

impl Lifter {
    pub(super) fn new(isa: Isa) -> Self {
        Lifter {
            thumb: isa == Isa::Thumb,
        }
    }
}

impl super::Lifter for Lifter {
    fn nregs(&self) -> usize {
        16
    }

    fn step(&mut self, m: &mut Machine<'_>, insn: &DecodedInsn, edge: Option<bool>) {
        let decoded = self.decode(insn);
        step_maybe_conditional(m, insn, |m| self.step_insn(m, insn, decoded.as_ref(), edge));
    }

    fn jump(&mut self, m: &mut Machine<'_>, insn: &DecodedInsn) -> Option<Plan> {
        let inst = self.decode(insn)?;
        // An A32 conditional jump (`ldrls pc, [pc, r0, lsl #2]`) is taken only when its
        // condition holds.
        if !self.thumb
            && insn.conditional
            && let Some(cond) = Cond::from_arm(insn.word() >> 28)
        {
            m.branch(cond, true);
        }
        let (target, interwork) = self.jump_target(m, insn, &inst)?;
        m.plan(target, interwork)
    }
}

impl Lifter {
    fn decode(&self, insn: &DecodedInsn) -> Option<Instruction> {
        let decoder = if self.thumb {
            InstDecoder::default_thumb()
        } else {
            InstDecoder::default()
        };
        let mut reader = U8Reader::new(insn.raw());
        decoder.decode(&mut reader).ok()
    }

    fn pc(&self, insn: &DecodedInsn) -> u64 {
        insn.va
            .wrapping_add(if self.thumb { T32_PC_BIAS } else { A32_PC_BIAS })
    }

    fn reg(&self, m: &Machine<'_>, insn: &DecodedInsn, r: u8) -> Val {
        if r == PC {
            Val::konst(self.pc(insn))
        } else {
            m.reg(usize::from(r))
        }
    }

    /// The value of a flexible second operand.
    fn operand(&self, m: &mut Machine<'_>, insn: &DecodedInsn, op: &Operand) -> Val {
        match *op {
            Operand::Reg(r) => self.reg(m, insn, r.number()),
            Operand::Imm12(c) => Val::konst(u64::from(c)),
            Operand::Imm32(c) => Val::konst(u64::from(c)),
            Operand::RegShift(shift) => match shift.into_shift() {
                // Only `LSL #n` (in A32, `LSR #0` and `ASR #0` mean a shift by 32).
                RegShiftStyle::RegImm(s) if s.stype() == ShiftStyle::LSL => {
                    let v = self.reg(m, insn, s.shiftee().number());
                    m.shl(v, u32::from(s.imm()))
                }
                RegShiftStyle::RegImm(_) => m.fresh(),
                RegShiftStyle::RegReg(_) => m.fresh(),
            },
            _ => m.fresh(),
        }
    }

    /// Address of a load or store operand; `None` for write-back and post-indexed forms.
    fn address(&self, m: &mut Machine<'_>, insn: &DecodedInsn, op: &Operand) -> Option<Val> {
        let mut literal = false;
        let (base, offset, add) = match *op {
            Operand::RegDerefPreindexOffset(base, imm, add, false) => {
                literal = true;
                (base, Val::konst(u64::from(imm)), add)
            }
            Operand::RegDerefPreindexReg(base, idx, add, false) => {
                let v = self.reg(m, insn, idx.number());
                (base, m.index(v), add)
            }
            Operand::RegDerefPreindexRegShift(base, shift, add, false) => {
                let RegShiftStyle::RegImm(s) = shift.into_shift() else {
                    return None;
                };
                let v = self.reg(m, insn, s.shiftee().number());
                let v = m.index(v);
                if s.stype() != ShiftStyle::LSL {
                    return None;
                }
                let v = m.shl(v, u32::from(s.imm()));
                (base, v, add)
            }
            Operand::RegDeref(base) => (base, Val::konst(0), true),
            _ => return None,
        };
        let base = if base.number() == PC {
            // Literal addressing uses the word-aligned PC; register offsets (`tbb [pc, rN]`) use
            // the PC as is.
            let pc = self.pc(insn);
            Val::konst(if literal { pc & !3 } else { pc })
        } else {
            m.reg(usize::from(base.number()))
        };
        Some(if add {
            m.add(base, offset)
        } else {
            match offset.as_const() {
                Some(c) => m.sub_const(base, c),
                None => m.fresh(),
            }
        })
    }

    fn load_width(op: Opcode) -> Option<(u8, bool)> {
        match op {
            Opcode::LDR => Some((4, false)),
            Opcode::LDRH => Some((2, false)),
            Opcode::LDRB => Some((1, false)),
            Opcode::LDRSH => Some((2, true)),
            Opcode::LDRSB => Some((1, true)),
            _ => None,
        }
    }

    fn write(m: &mut Machine<'_>, op: &Operand, v: Val) {
        if let Operand::Reg(r) = *op
            && r.number() < PC
        {
            m.set(usize::from(r.number()), v);
        }
    }

    fn step_insn(
        &self,
        m: &mut Machine<'_>,
        insn: &DecodedInsn,
        inst: Option<&Instruction>,
        edge: Option<bool>,
    ) {
        match insn.flow {
            FlowKind::Call(_) | FlowKind::IndirectCall => {
                m.clobber_set(CALL_CLOBBERS);
                m.clear_flags();
                return;
            }
            FlowKind::CondBranch(Some(_)) => {
                let w = insn.word();
                let cond = match (self.thumb, insn.len) {
                    (false, _) => Some(w >> 28),
                    (true, 2) if w & 0xF000 == 0xD000 => Some((w >> 8) & 0xF),
                    (true, 4) if w & 0xF800 == 0xF000 => Some((w >> 6) & 0xF),
                    _ => None,
                };
                if let (Some(taken), Some(cond)) = (edge, cond.and_then(Cond::from_arm)) {
                    m.branch(cond, taken);
                }
                return;
            }
            _ => {}
        }
        // A PC-relative address computation (`ADR`, `ADR.W`, A32 `ADD/SUB <Rd>, pc, #imm`): the
        // raw classifier computed the exact target.
        if let Some(r) = insn
            .mem_refs
            .iter()
            .find(|r| r.addr_taken && r.kind == MemRefKind::PcRelative)
            && let Some(Operand::Reg(rd)) = inst.map(|i| i.operands[0])
        {
            Self::write(m, &Operand::Reg(rd), Val::konst(r.target));
            return;
        }
        let Some(inst) = inst else {
            // Encodings yaxpeax-arm 0.5 does not implement.
            if !self.thumb {
                let w = insn.word();
                // UXTB / UXTH (no rotation)
                if w & 0x0FFF_0FF0 == 0x06EF_0070 || w & 0x0FFF_0FF0 == 0x06FF_0070 {
                    let max = if w & 0x0010_0000 != 0 { 0xFFFF } else { 0xFF };
                    let rm = self.reg(m, insn, (w & 0xF) as u8);
                    let v = match rm.as_const() {
                        Some(c) => Val::konst(c & max),
                        None => m.fresh_width(max),
                    };
                    let rd = ((w >> 12) & 0xF) as usize;
                    if rd < 15 {
                        m.set(rd, v);
                    }
                    return;
                }
            }
            m.clobber_set(insn.gpr_writes);
            m.clear_flags();
            return;
        };
        let ops = &inst.operands;
        let three = !matches!(ops[2], Operand::Nothing);
        match inst.opcode {
            Opcode::MOV => {
                let v = self.operand(m, insn, &ops[1]);
                Self::write(m, &ops[0], v);
            }
            Opcode::MOVT => {
                let Operand::Reg(rd) = ops[0] else { return };
                let v = match (
                    m.reg(usize::from(rd.number())).as_const(),
                    self.operand(m, insn, &ops[1]).as_const(),
                ) {
                    (Some(lo), Some(hi)) => Val::konst((lo & 0xFFFF) | (hi << 16)),
                    _ => m.fresh(),
                };
                Self::write(m, &ops[0], v);
            }
            Opcode::ADD | Opcode::SUB => {
                let (a, b) = if three {
                    (
                        self.operand(m, insn, &ops[1]),
                        self.operand(m, insn, &ops[2]),
                    )
                } else {
                    (
                        self.operand(m, insn, &ops[0]),
                        self.operand(m, insn, &ops[1]),
                    )
                };
                let v = if inst.opcode == Opcode::ADD {
                    m.add(a, b)
                } else {
                    match b.as_const() {
                        Some(c) => m.sub_const(a, c),
                        None => m.fresh(),
                    }
                };
                Self::write(m, &ops[0], v);
                if inst.s() {
                    if inst.opcode == Opcode::SUB {
                        m.cmp(a, b);
                    } else {
                        m.clear_flags();
                    }
                }
            }
            Opcode::LSL if three => {
                let a = self.operand(m, insn, &ops[1]);
                let v = match ops[2] {
                    Operand::Imm12(n) => m.shl(a, u32::from(n)),
                    Operand::Imm32(n) => m.shl(a, n),
                    _ => m.fresh(),
                };
                Self::write(m, &ops[0], v);
                if inst.s() {
                    m.clear_flags();
                }
            }
            Opcode::AND => {
                let (a, b) = if three {
                    (
                        self.operand(m, insn, &ops[1]),
                        self.operand(m, insn, &ops[2]),
                    )
                } else {
                    (
                        self.operand(m, insn, &ops[0]),
                        self.operand(m, insn, &ops[1]),
                    )
                };
                let v = match b.as_const() {
                    Some(mask) => m.and_const(a, mask),
                    None => m.fresh(),
                };
                Self::write(m, &ops[0], v);
                if inst.s() {
                    m.clear_flags();
                }
            }
            Opcode::UXTB | Opcode::UXTH => {
                let max = if inst.opcode == Opcode::UXTB {
                    0xFF
                } else {
                    0xFFFF
                };
                let a = self.operand(m, insn, &ops[1]);
                let v = m.and_const(a, max);
                Self::write(m, &ops[0], v);
            }
            Opcode::CMP => {
                let a = self.operand(m, insn, &ops[0]);
                let b = self.operand(m, insn, &ops[1]);
                m.cmp(a, b);
            }
            op if Self::load_width(op).is_some() && matches!(ops[0], Operand::Reg(_)) => {
                let (width, signed) = Self::load_width(op).unwrap_or((4, false));
                let v = match self.address(m, insn, &ops[1]) {
                    Some(addr) => m.load(addr, width, signed),
                    None => m.fresh(),
                };
                m.clobber_set(insn.gpr_writes);
                Self::write(m, &ops[0], v);
            }
            _ => {
                m.clobber_set(insn.gpr_writes);
                if inst.s()
                    || matches!(
                        inst.opcode,
                        Opcode::CMN | Opcode::TST | Opcode::TEQ | Opcode::MSR
                    )
                {
                    m.clear_flags();
                }
            }
        }
    }

    /// The target value of the indirect jump and whether the jump interworks.
    fn jump_target(
        &self,
        m: &mut Machine<'_>,
        insn: &DecodedInsn,
        inst: &Instruction,
    ) -> Option<(Val, bool)> {
        let ops = &inst.operands;
        match inst.opcode {
            Opcode::TBB | Opcode::TBH => {
                let width = if inst.opcode == Opcode::TBB { 1 } else { 2 };
                let addr = self.address(m, insn, &ops[0])?;
                let e = m.load(addr, width, false);
                let e = m.shl(e, 1);
                Some((m.add(e, Val::konst(self.pc(insn))), false))
            }
            Opcode::LDR => {
                let addr = self.address(m, insn, &ops[1])?;
                Some((m.load(addr, 4, false), true))
            }
            Opcode::BX => {
                let Operand::Reg(r) = ops[0] else { return None };
                Some((self.reg(m, insn, r.number()), true))
            }
            Opcode::MOV => Some((self.operand(m, insn, &ops[1]), !self.thumb)),
            Opcode::ADD => {
                let (a, b) = if matches!(ops[2], Operand::Nothing) {
                    (self.reg(m, insn, PC), self.operand(m, insn, &ops[1]))
                } else {
                    (
                        self.operand(m, insn, &ops[1]),
                        self.operand(m, insn, &ops[2]),
                    )
                };
                // A32 `add pc, ..` interworks (ALUWritePC); T32 `add pc, ..` does not.
                Some((m.add(a, b), !self.thumb))
            }
            _ => None,
        }
    }
}
