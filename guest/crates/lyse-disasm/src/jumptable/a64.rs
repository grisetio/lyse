//! AArch64 semantics for jump-table recovery, read from the raw instruction word.

use super::{Cond, Machine, Plan, Val};
use crate::arm64::CALL_CLOBBERS;
use crate::{DecodedInsn, FlowKind, PageOp};

/// Register slot of `sp` (encoding 31 in base-register and `ADD`/`SUB` immediate positions).
const SP: usize = 31;

pub(super) struct Lifter;

impl super::Lifter for Lifter {
    fn nregs(&self) -> usize {
        32
    }

    fn step(&mut self, m: &mut Machine<'_>, insn: &DecodedInsn, edge: Option<bool>) {
        step(m, insn, edge);
    }

    fn jump(&mut self, m: &mut Machine<'_>, insn: &DecodedInsn) -> Option<Plan> {
        let w = insn.word();
        // BR <Xn> (not the authenticated forms, which jump through pointer slots)
        if w & 0xFFFF_FC1F != 0xD61F_0000 {
            return None;
        }
        let n = ((w >> 5) & 0x1F) as usize;
        if n == SP {
            return None;
        }
        let target = m.reg(n);
        m.plan(target, false)
    }
}

fn field(w: u32, lo: u32, bits: u32) -> u32 {
    (w >> lo) & ((1 << bits) - 1)
}

/// Read a register where encoding 31 is the zero register.
fn xr(m: &mut Machine<'_>, n: u32, sf: bool) -> Val {
    if n == 31 {
        return Val::konst(0);
    }
    let v = m.reg(n as usize);
    if sf { v } else { m.trunc32(v) }
}

/// Read a register where encoding 31 is `sp`.
fn xsp(m: &mut Machine<'_>, n: u32, sf: bool) -> Val {
    let v = m.reg(n as usize);
    if sf { v } else { m.trunc32(v) }
}

/// Write a register where encoding 31 is the zero register (`wsp == false`) or `sp`.
fn write(m: &mut Machine<'_>, d: u32, v: Val, sf: bool, wsp: bool) {
    if d == 31 && !wsp {
        return;
    }
    let v = if sf { v } else { m.trunc32(v) };
    m.set(d as usize, v);
}

/// `(bits, signed)` of an extend option (`UXTB` .. `SXTX`).
fn extend_kind(option: u32) -> (u32, bool) {
    (8 << (option & 3), option & 4 != 0)
}

fn step(m: &mut Machine<'_>, insn: &DecodedInsn, edge: Option<bool>) {
    let w = insn.word();
    let sf = w >> 31 == 1;
    let rd = field(w, 0, 5);
    let rn = field(w, 5, 5);
    let rm = field(w, 16, 5);

    if let PageOp::Def { reg, page } = insn.page_op {
        m.set(usize::from(reg), Val::konst(page));
        return;
    }
    // ADR
    if w & 0x9F00_0000 == 0x1000_0000 {
        let v = match insn.mem_refs.first() {
            Some(r) => Val::konst(r.target),
            None => m.fresh(),
        };
        write(m, rd, v, true, false);
        return;
    }
    // ADD/SUB (immediate)
    if w & 0x1F00_0000 == 0x1100_0000 {
        let sub = field(w, 30, 1) == 1;
        let s = field(w, 29, 1) == 1;
        let imm = u64::from(field(w, 10, 12)) << (12 * field(w, 22, 1));
        let a = xsp(m, rn, sf);
        let v = if sub {
            m.sub_const(a, imm)
        } else {
            m.add(a, Val::konst(imm))
        };
        if s {
            if sub {
                m.cmp(a, Val::konst(imm));
            } else {
                m.clear_flags();
            }
        }
        write(m, rd, v, sf, !s);
        return;
    }
    // ADD/SUB (shifted register)
    if w & 0x1F20_0000 == 0x0B00_0000 {
        let sub = field(w, 30, 1) == 1;
        let s = field(w, 29, 1) == 1;
        let b = xr(m, rm, sf);
        let b = match field(w, 22, 2) {
            0 => m.shl(b, field(w, 10, 6)),
            _ => m.fresh(),
        };
        let a = xr(m, rn, sf);
        let v = match (sub, b.as_const()) {
            (false, _) => m.add(a, b),
            (true, Some(c)) => m.sub_const(a, c),
            (true, None) => m.fresh(),
        };
        if s {
            if sub {
                m.cmp(a, b);
            } else {
                m.clear_flags();
            }
        }
        write(m, rd, v, sf, false);
        return;
    }
    // ADD/SUB (extended register)
    if w & 0x1FE0_0000 == 0x0B20_0000 {
        let sub = field(w, 30, 1) == 1;
        let s = field(w, 29, 1) == 1;
        let (bits, signed) = extend_kind(field(w, 13, 3));
        let b = xr(m, rm, true);
        let b = m.extend(b, bits, signed);
        let b = m.shl(b, field(w, 10, 3));
        let a = xsp(m, rn, sf);
        let v = match (sub, b.as_const()) {
            (false, _) => m.add(a, b),
            (true, Some(c)) => m.sub_const(a, c),
            (true, None) => m.fresh(),
        };
        if s {
            if sub {
                m.cmp(a, b);
            } else {
                m.clear_flags();
            }
        }
        write(m, rd, v, sf, !s);
        return;
    }
    // Logical (immediate)
    if w & 0x1F80_0000 == 0x1200_0000 {
        let opc = field(w, 29, 2);
        let mask = decode_bit_masks(field(w, 22, 1), field(w, 10, 6), field(w, 16, 6), sf);
        let v = match (opc, mask) {
            (0 | 3, Some(mask)) => {
                let a = xr(m, rn, sf);
                m.and_const(a, mask)
            }
            (1, Some(mask)) if rn == 31 => Val::konst(mask),
            _ => m.fresh(),
        };
        if opc == 3 {
            m.clear_flags();
        }
        write(m, rd, v, sf, opc != 3);
        return;
    }
    // Logical (shifted register): `MOV <Rd>, <Rm>` is `ORR <Rd>, ZR, <Rm>`.
    if w & 0x1F00_0000 == 0x0A00_0000 {
        let opc = field(w, 29, 2);
        let v = if opc == 1 && field(w, 21, 1) == 0 && rn == 31 && field(w, 10, 6) == 0 {
            xr(m, rm, sf)
        } else {
            m.fresh()
        };
        if opc == 3 {
            m.clear_flags();
        }
        write(m, rd, v, sf, false);
        return;
    }
    // CSEL
    if w & 0x7FE0_0C00 == 0x1A80_0000 {
        let a = xr(m, rn, sf);
        let b = xr(m, rm, sf);
        let v = match Cond::from_arm(field(w, 12, 4)) {
            Some(cond) => m.select(cond, a, b),
            None => m.fresh(),
        };
        write(m, rd, v, sf, false);
        return;
    }
    // Move wide (immediate): MOVN, MOVZ, MOVK
    if w & 0x1F80_0000 == 0x1280_0000 {
        let shift = 16 * field(w, 21, 2);
        let imm = u64::from(field(w, 5, 16)) << shift;
        let width_mask = if sf { u64::MAX } else { 0xFFFF_FFFF };
        let v = match field(w, 29, 2) {
            0 => Val::konst(!imm & width_mask),
            2 => Val::konst(imm),
            3 => match m.reg(rd as usize).as_const() {
                Some(c) if rd != 31 => Val::konst(((c & !(0xFFFF << shift)) | imm) & width_mask),
                _ => m.fresh(),
            },
            _ => m.fresh(),
        };
        write(m, rd, v, sf, false);
        return;
    }
    // Load register (register offset), general registers
    if w & 0x3B20_0C00 == 0x3820_0800 && field(w, 26, 1) == 0 {
        let size = field(w, 30, 2);
        let opc = field(w, 22, 2);
        if opc == 0 || (opc == 2 && size == 3) {
            // Store or prefetch.
            return;
        }
        let (signed, dst64) = match opc {
            1 => (false, size == 3),
            2 => (true, true),
            _ => (true, false),
        };
        let (bits, ext_signed) = extend_kind(field(w, 13, 3));
        let idx = xr(m, rm, true);
        let idx = m.extend(idx, bits, ext_signed);
        let idx = m.index(idx);
        let idx = m.shl(idx, if field(w, 12, 1) == 1 { size } else { 0 });
        let base = xsp(m, rn, true);
        let base = m.index(base);
        let addr = m.add(base, idx);
        let v = m.load(addr, 1 << size, signed);
        write(m, rd, v, dst64, false);
        return;
    }
    // Load register (unsigned immediate), general registers
    if w & 0x3B00_0000 == 0x3900_0000 && field(w, 26, 1) == 0 {
        let size = field(w, 30, 2);
        let opc = field(w, 22, 2);
        if opc == 0 || (opc == 2 && size == 3) {
            return;
        }
        let (signed, dst64) = match opc {
            1 => (false, size == 3),
            2 => (true, true),
            _ => (true, false),
        };
        let base = xsp(m, rn, true);
        let addr = m.add(base, Val::konst(u64::from(field(w, 10, 12)) << size));
        let v = m.load(addr, 1 << size, signed);
        write(m, rd, v, dst64, false);
        return;
    }
    match insn.flow {
        FlowKind::Call(_) | FlowKind::IndirectCall => {
            m.clobber_set(CALL_CLOBBERS);
            m.clear_flags();
            return;
        }
        FlowKind::CondBranch(Some(_)) => {
            // B.cond
            if w & 0xFF00_0010 == 0x5400_0000
                && let (Some(taken), Some(cond)) = (edge, Cond::from_arm(w & 0xF))
            {
                m.branch(cond, taken);
            }
            return;
        }
        _ => {}
    }
    m.clobber_set(insn.gpr_writes);
    if sets_flags(w) {
        m.clear_flags();
    }
}

/// True for instructions that may write NZCV (conservative outside the integer groups).
fn sets_flags(w: u32) -> bool {
    // ADDS/SUBS (immediate, shifted, extended), ADCS/SBCS
    if (w & 0x1F00_0000 == 0x1100_0000
        || w & 0x1F00_0000 == 0x0B00_0000
        || w & 0x1FE0_0000 == 0x1A00_0000)
        && w & (1 << 29) != 0
    {
        return true;
    }
    // ANDS/BICS (immediate and shifted register)
    if (w & 0x1F80_0000 == 0x1200_0000 || w & 0x1F00_0000 == 0x0A00_0000) && field(w, 29, 2) == 3 {
        return true;
    }
    // CCMP/CCMN, SETF8/SETF16, RMIF
    if w & 0x1FE0_0000 == 0x1A40_0000 || w & 0x3FE0_0000 == 0x3A00_0000 {
        return true;
    }
    // Floating-point compares (FCMP, FCMPE, FCCMP, FCCMPE)
    if w & 0x5F20_3C00 == 0x1E20_2000 || w & 0x5F20_0C00 == 0x1E20_0400 {
        return true;
    }
    // System instructions other than hints and barriers (MSR NZCV, CFINV, XAFLAG, AXFLAG)
    w & 0xFFC0_0000 == 0xD500_0000
        && w & 0xFFFF_F01F != 0xD503_201F
        && w & 0xFFFF_F01F != 0xD503_301F
}

/// `DecodeBitMasks` of the A64 logical-immediate encoding.
fn decode_bit_masks(n: u32, imms: u32, immr: u32, sf: bool) -> Option<u64> {
    let combined = (n << 6) | (!imms & 0x3F);
    if combined == 0 || (!sf && n == 1) {
        return None;
    }
    let len = 31 - combined.leading_zeros();
    if len < 1 {
        return None;
    }
    let esize = 1u32 << len;
    let levels = esize - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let emask = if esize == 64 {
        u64::MAX
    } else {
        (1u64 << esize) - 1
    };
    let welem = (1u64 << (s + 1)) - 1;
    let elem = if r == 0 {
        welem
    } else {
        ((welem >> r) | (welem << (esize - r))) & emask
    };
    let mut out = 0u64;
    let mut pos = 0;
    while pos < 64 {
        out |= elem << pos;
        pos += esize;
    }
    Some(if sf { out } else { out & 0xFFFF_FFFF })
}
