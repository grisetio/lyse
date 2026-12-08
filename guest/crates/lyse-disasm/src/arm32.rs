//! AArch32 backends: A32 ([`Arm32Decoder`]) and T32 ([`ThumbDecoder`]).
//!
//! As in the AArch64 backend, control flow, PC-relative operand fields, the FP/SIMD class, and the
//! validity of encodings that `yaxpeax-arm` 0.5 does not implement (VFP, Advanced SIMD, several
//! media and hint instructions) come from the raw encoding, following the A32 and T32 encoding
//! indexes of the Arm Architecture Reference Manual. `yaxpeax-arm` supplies the mnemonic, the
//! operands of instructions that write the PC (`pop {.., pc}`, `ldr pc, ..`, `mov pc, ..`,
//! `add pc, ..`), and the registers an instruction writes.
//!
//! Call targets follow the interworking convention: the low bit of a `BL`/`BLX` target is set when
//! the callee runs in Thumb state. Branch targets (`B`, `CBZ`, ...) never change state and are
//! plain addresses.

use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv7::{DecodeError, InstDecoder, Instruction, Opcode, Operand};

use crate::{DecodedInsn, Decoder, FlowKind, Isa, MemRef, MemRefKind, Prologue};

/// `pc` reads as the instruction address plus 8 in A32.
pub(crate) const A32_PC_BIAS: u64 = 8;
/// `pc` reads as the instruction address plus 4 in T32.
pub(crate) const T32_PC_BIAS: u64 = 4;

/// Registers clobbered by a call under the AAPCS: r0..=r3, r12, and lr.
pub(crate) const CALL_CLOBBERS: u32 = 0x0000_000F | (1 << 12) | (1 << 14);

/// A32 decoder backed by `yaxpeax-arm` and a raw-encoding classifier.
#[derive(Clone, Copy, Debug, Default)]
pub struct Arm32Decoder;

/// T32 (Thumb and Thumb-2) decoder backed by `yaxpeax-arm` and a raw-encoding classifier.
#[derive(Clone, Copy, Debug, Default)]
pub struct ThumbDecoder;

/// What the raw classifier knows about an encoding.
#[derive(Default)]
struct Raw {
    flow: Option<FlowKind>,
    /// Bits of the instruction word (T32: first halfword in bits 15:0) holding a PC-relative value.
    pc_mask: u32,
    mem_ref: Option<MemRef>,
    rare: bool,
}

fn sext(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    (i64::from(value) << shift) >> shift
}

fn rel(base: u64, offset: i64) -> u64 {
    base.wrapping_add(offset as u64) & 0xFFFF_FFFF
}

fn literal(base: u64, add: bool, imm: u32) -> u64 {
    let base = base & !3;
    let imm = u64::from(imm);
    let target = if add {
        base.wrapping_add(imm)
    } else {
        base.wrapping_sub(imm)
    };
    target & 0xFFFF_FFFF
}

fn load_literal(target: u64) -> Option<MemRef> {
    Some(MemRef {
        target,
        kind: MemRefKind::PcRelative,
        addr_taken: false,
    })
}

/// True for coprocessor numbers of the VFP and Advanced SIMD extension.
fn is_vfp_coproc(coproc: u32) -> bool {
    coproc & 0xE == 0xA
}

// ---------------------------------------------------------------------------------------------
// A32
// ---------------------------------------------------------------------------------------------

fn a32_classify(w: u32, va: u64) -> Raw {
    let mut raw = Raw::default();
    let pc = va.wrapping_add(A32_PC_BIAS);
    let cond = w >> 28;
    if cond == 0xF {
        // BLX <label>: always switches to Thumb state.
        if w & 0xFE00_0000 == 0xFA00_0000 {
            let off = (sext(w & 0x00FF_FFFF, 24) << 2) | (i64::from((w >> 24) & 1) << 1);
            raw.flow = Some(FlowKind::Call(Some(rel(pc, off) | 1)));
            raw.pc_mask = 0x01FF_FFFF;
        }
        // SRS, RFE, CPS, SETEND
        raw.rare = w & 0xFE00_0000 == 0xF800_0000
            || w & 0xFFF1_0020 == 0xF100_0000
            || w & 0xFFFF_FDFF == 0xF101_0000;
        return raw;
    }
    let always = cond == 0xE;
    if (w >> 25) & 7 == 0b101 {
        // B / BL
        let target = rel(pc, sext(w & 0x00FF_FFFF, 24) << 2);
        raw.flow = Some(if (w >> 24) & 1 == 1 {
            FlowKind::Call(Some(target))
        } else if always {
            FlowKind::UncondBranch(Some(target))
        } else {
            FlowKind::CondBranch(Some(target))
        });
        raw.pc_mask = 0x00FF_FFFF;
    } else if w & 0x0FFF_FFD0 == 0x012F_FF10 {
        // BX / BLX (register)
        let rm = w & 0xF;
        raw.flow = Some(if w & 0x20 != 0 {
            FlowKind::IndirectCall
        } else if rm == 14 {
            FlowKind::Return
        } else {
            FlowKind::IndirectBranch
        });
    } else if w & 0x0FFF_FFF0 == 0x012F_FF20 {
        // BXJ
        raw.flow = Some(FlowKind::IndirectBranch);
        raw.rare = true;
    } else if w & 0x0F00_0000 == 0x0F00_0000 {
        // SVC
        raw.flow = Some(FlowKind::Fallthrough);
    } else if w & 0x0FF0_00F0 == 0x07F0_00F0 || w & 0x0FF0_00F0 == 0x0120_0070 {
        // UDF, BKPT
        raw.flow = Some(FlowKind::Trap);
    } else if w & 0x0FF0_00F0 == 0x0140_0070 || w & 0x0FF0_00F0 == 0x0160_0070 {
        // HVC, SMC
        raw.flow = Some(FlowKind::Fallthrough);
        raw.rare = true;
    } else if w == 0x0160_006E | (cond << 28) {
        // ERET
        raw.flow = Some(FlowKind::Return);
        raw.rare = true;
    } else if w & 0x0F3F_0000 == 0x051F_0000 {
        // LDR / LDRB (literal); `ldr pc, [pc, #imm]` jumps through the literal slot.
        let add = (w >> 23) & 1 == 1;
        raw.mem_ref = load_literal(literal(pc, add, w & 0xFFF));
        raw.pc_mask = 0x0080_0FFF;
        if w & 0x0040_F000 == 0x0000_F000 {
            raw.flow = Some(FlowKind::IndirectBranch);
        }
    } else if w & 0x0F6F_0090 == 0x014F_0090 {
        // LDRH / LDRSB / LDRSH / LDRD (literal)
        let load = (w >> 20) & 1 == 1;
        let sh = (w >> 5) & 3;
        if (load && sh != 0) || (!load && sh == 2) {
            let add = (w >> 23) & 1 == 1;
            let imm = ((w >> 4) & 0xF0) | (w & 0xF);
            raw.mem_ref = load_literal(literal(pc, add, imm));
            raw.pc_mask = 0x0080_0F0F;
        }
    } else if w & 0x0F3F_0E00 == 0x0D1F_0A00 {
        // VLDR (literal)
        let add = (w >> 23) & 1 == 1;
        raw.mem_ref = load_literal(literal(pc, add, (w & 0xFF) << 2));
        raw.pc_mask = 0x0080_00FF;
    } else if w & 0x0FFF_0000 == 0x028F_0000 || w & 0x0FFF_0000 == 0x024F_0000 {
        // ADR: ADD/SUB <Rd>, pc, #<const>
        let add = w & 0x0FFF_0000 == 0x028F_0000;
        let imm = (w & 0xFF).rotate_right(2 * ((w >> 8) & 0xF));
        raw.mem_ref = Some(MemRef {
            target: literal(pc, add, imm),
            kind: MemRefKind::PcRelative,
            addr_taken: true,
        });
        raw.pc_mask = 0x00C0_0FFF;
    }
    raw.rare |= a32_is_rare(w);
    raw
}

/// Privileged or system instructions that ordinary compiled user code does not contain.
fn a32_is_rare(w: u32) -> bool {
    let coproc = (w >> 8) & 0xF;
    // MRC / MCR: VFP transfers and the TLS register (`mrc p15, 0, rN, c13, c0, 3`) are ordinary.
    if w & 0x0F00_0010 == 0x0E00_0010 {
        return !is_vfp_coproc(coproc) && !(coproc == 15 && (w >> 16) & 0xF == 13);
    }
    // CDP, LDC/STC, MCRR/MRRC
    if w & 0x0F00_0010 == 0x0E00_0000 || w & 0x0E00_0000 == 0x0C00_0000 {
        return !is_vfp_coproc(coproc);
    }
    // MRS from SPSR or a banked register; MSR to SPSR, a banked register, or the control field.
    if w & 0x0FB0_00F0 == 0x0100_0000 {
        return (w >> 22) & 1 == 1 || (w >> 9) & 1 == 1;
    }
    if w & 0x0FB0_00F0 == 0x0120_0000 || w & 0x0FB0_0000 == 0x0320_0000 {
        let mask = (w >> 16) & 0xF;
        let hint = w & 0x0FFF_0000 == 0x0320_0000;
        return !hint && ((w >> 22) & 1 == 1 || mask & 0x3 != 0 || (w >> 9) & 1 == 1);
    }
    false
}

fn a32_is_fp_simd(w: u32) -> bool {
    if w >> 28 == 0xF {
        // Advanced SIMD data processing and element/structure loads and stores.
        return w & 0xFE00_0000 == 0xF200_0000 || w & 0xFF10_0000 == 0xF400_0000;
    }
    let coproc = (w >> 8) & 0xF;
    // Coprocessor loads/stores and 64-bit transfers, data processing, and register transfers with
    // coprocessor 10 or 11 (VFP, VMRS/VMSR, VMOV).
    (w & 0x0E00_0000 == 0x0C00_0000 || w & 0x0F00_0000 == 0x0E00_0000) && is_vfp_coproc(coproc)
}

/// The operand bits that a relocation on this A32 instruction patches, when the class is known.
fn a32_relocated_field(w: u32) -> Option<u32> {
    if w & 0xFE00_0000 == 0xFA00_0000 {
        Some(0x01FF_FFFF)
    } else if (w >> 25) & 7 == 0b101 {
        Some(0x00FF_FFFF)
    } else if w & 0x0FB0_0000 == 0x0300_0000 {
        // MOVW / MOVT
        Some(0x000F_0FFF)
    } else if w & 0x0F3F_0000 == 0x051F_0000 || w & 0x0E00_0000 == 0x0200_0000 {
        // LDR (literal), data-processing immediate (R_ARM_ALU_PC_*)
        Some(0x0000_0FFF)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------------------------
// T32
// ---------------------------------------------------------------------------------------------

/// True when `hw1` is the first halfword of a 32-bit T32 instruction.
pub(crate) fn t32_is_wide(hw1: u16) -> bool {
    hw1 >> 11 >= 0b11101
}

fn t16_classify(h: u16, va: u64) -> Raw {
    let mut raw = Raw::default();
    let pc = va.wrapping_add(T32_PC_BIAS);
    let h32 = u32::from(h);
    if h & 0xF000 == 0xD000 {
        raw.flow = Some(match (h >> 8) & 0xF {
            // UDF
            0xE => FlowKind::Trap,
            // SVC
            0xF => FlowKind::Fallthrough,
            _ => {
                raw.pc_mask = 0x00FF;
                FlowKind::CondBranch(Some(rel(pc, sext(h32 & 0xFF, 8) << 1)))
            }
        });
    } else if h & 0xF800 == 0xE000 {
        raw.flow = Some(FlowKind::UncondBranch(Some(rel(
            pc,
            sext(h32 & 0x7FF, 11) << 1,
        ))));
        raw.pc_mask = 0x07FF;
    } else if h & 0xF500 == 0xB100 {
        // CBZ / CBNZ
        let imm = (((h32 >> 9) & 1) << 6) | (((h32 >> 3) & 0x1F) << 1);
        raw.flow = Some(FlowKind::CondBranch(Some(rel(pc, i64::from(imm)))));
        raw.pc_mask = 0x02F8;
    } else if h & 0xFF00 == 0x4700 {
        // BX / BLX (register)
        let rm = (h >> 3) & 0xF;
        raw.flow = Some(if h & 0x80 != 0 {
            FlowKind::IndirectCall
        } else if rm == 14 {
            FlowKind::Return
        } else {
            FlowKind::IndirectBranch
        });
    } else if h & 0xFF00 == 0xBE00 {
        // BKPT
        raw.flow = Some(FlowKind::Trap);
    } else if h & 0xF800 == 0x4800 {
        // LDR (literal)
        raw.mem_ref = load_literal(literal(pc, true, (h32 & 0xFF) << 2));
        raw.pc_mask = 0x00FF;
    } else if h & 0xF800 == 0xA000 {
        // ADR
        raw.mem_ref = Some(MemRef {
            target: literal(pc, true, (h32 & 0xFF) << 2),
            kind: MemRefKind::PcRelative,
            addr_taken: true,
        });
        raw.pc_mask = 0x00FF;
    } else if h & 0xFFE8 == 0xB660 || h & 0xFFF7 == 0xB650 {
        // CPS, SETEND
        raw.rare = true;
    }
    raw
}

fn t32_classify(hw1: u16, hw2: u16, va: u64) -> Raw {
    let mut raw = Raw::default();
    let pc = va.wrapping_add(T32_PC_BIAS);
    let (h1, h2) = (u32::from(hw1), u32::from(hw2));
    if hw1 & 0xF800 == 0xF000 && hw2 & 0x8000 != 0 {
        let s = (h1 >> 10) & 1;
        let j1 = (h2 >> 13) & 1;
        let j2 = (h2 >> 11) & 1;
        let i1 = !(j1 ^ s) & 1;
        let i2 = !(j2 ^ s) & 1;
        let imm25 = sext(
            (s << 24) | (i1 << 23) | (i2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1),
            25,
        );
        match h2 & 0x5000 {
            0x0000 => {
                let cond = (h1 >> 6) & 0xF;
                if cond & 0xE != 0xE {
                    // B<cond>.W
                    let imm = sext(
                        (s << 20)
                            | (j2 << 19)
                            | (j1 << 18)
                            | ((h1 & 0x3F) << 12)
                            | ((h2 & 0x7FF) << 1),
                        21,
                    );
                    raw.flow = Some(FlowKind::CondBranch(Some(rel(pc, imm))));
                    raw.pc_mask = 0x043F | (0x2FFF << 16);
                } else if hw1 == 0xF3DE && hw2 & 0xFF00 == 0x8F00 {
                    // SUBS pc, lr, #imm8 (exception return)
                    raw.flow = Some(FlowKind::Return);
                    raw.rare = true;
                } else if hw1 & 0xFFF0 == 0xF7F0 && hw2 & 0xF000 == 0xA000 {
                    // UDF.W
                    raw.flow = Some(FlowKind::Trap);
                } else if hw1 & 0xFFE0 == 0xF7E0 && hw2 & 0xF000 == 0x8000 {
                    // HVC, SMC
                    raw.flow = Some(FlowKind::Fallthrough);
                    raw.rare = true;
                } else if hw1 & 0xFFE0 == 0xF380 || hw1 & 0xFFE0 == 0xF3E0 {
                    // MSR / MRS: SPSR (R bit) and banked forms are privileged.
                    raw.rare = h1 & 0x10 != 0 || h2 & 0x20 != 0;
                } else if hw1 == 0xF3AF && hw2 & 0x0700 != 0 {
                    // CPS.W
                    raw.rare = true;
                } else if hw1 == 0xF3AF && hw2 & 0xFF00 == 0x8000 {
                    // NOP.W and other hints
                    raw.flow = Some(FlowKind::Fallthrough);
                }
            }
            0x1000 => {
                raw.flow = Some(FlowKind::UncondBranch(Some(rel(pc, imm25))));
                raw.pc_mask = 0x07FF | (0x2FFF << 16);
            }
            0x4000 => {
                // BLX <label>: switches to ARM state; the target is word aligned.
                raw.flow = Some(FlowKind::Call(Some(rel(pc & !3, imm25 & !3))));
                raw.pc_mask = 0x07FF | (0x2FFF << 16);
            }
            _ => {
                // BL
                raw.flow = Some(FlowKind::Call(Some(rel(pc, imm25) | 1)));
                raw.pc_mask = 0x07FF | (0x2FFF << 16);
            }
        }
    } else if hw1 & 0xFFF0 == 0xE8D0 && hw2 & 0xFFE0 == 0xF000 {
        // TBB / TBH
        raw.flow = Some(FlowKind::IndirectBranch);
    } else if hw1 & 0xFE1F == 0xF81F && (h1 >> 5) & 3 != 3 {
        // LDR / LDRB / LDRH / LDRSB / LDRSH / PLD / PLI (literal)
        let add = (h1 >> 7) & 1 == 1;
        raw.mem_ref = load_literal(literal(pc, add, h2 & 0xFFF));
        raw.pc_mask = 0x0080 | (0x0FFF << 16);
        if hw1 & 0xFF7F == 0xF85F && hw2 >> 12 == 15 {
            // `ldr.w pc, [pc, #imm]` jumps through the literal slot.
            raw.flow = Some(FlowKind::IndirectBranch);
        }
    } else if hw1 & 0xFF7F == 0xE95F {
        // LDRD (literal)
        let add = (h1 >> 7) & 1 == 1;
        raw.mem_ref = load_literal(literal(pc, add, (h2 & 0xFF) << 2));
        raw.pc_mask = 0x0080 | (0x00FF << 16);
    } else if hw1 & 0xFF3F == 0xED1F && hw2 & 0x0E00 == 0x0A00 {
        // VLDR (literal)
        let add = (h1 >> 7) & 1 == 1;
        raw.mem_ref = load_literal(literal(pc, add, (h2 & 0xFF) << 2));
        raw.pc_mask = 0x0080 | (0x00FF << 16);
    } else if (hw1 & 0xFBFF == 0xF20F || hw1 & 0xFBFF == 0xF2AF) && hw2 & 0x8000 == 0 {
        // ADR.W
        let add = hw1 & 0xFBFF == 0xF20F;
        let imm = (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF);
        raw.mem_ref = Some(MemRef {
            target: literal(pc, add, imm),
            kind: MemRefKind::PcRelative,
            addr_taken: true,
        });
        raw.pc_mask = 0x04A0 | (0x70FF << 16);
    } else if hw1 & 0xEF00 == 0xEE00 && hw2 & 0x0010 != 0 {
        // MRC / MCR
        let coproc = (h2 >> 8) & 0xF;
        raw.rare = !is_vfp_coproc(coproc) && !(coproc == 15 && h1 & 0xF == 13);
    } else if hw1 & 0xEE00 == 0xEC00 || (hw1 & 0xEF00 == 0xEE00 && hw2 & 0x0010 == 0) {
        // LDC/STC/MCRR/MRRC, CDP
        raw.rare = !is_vfp_coproc((h2 >> 8) & 0xF);
    }
    raw
}

fn t32_is_fp_simd(hw1: u16, hw2: Option<u16>) -> bool {
    let Some(hw2) = hw2 else { return false };
    (hw1 & 0xEC00 == 0xEC00 && hw2 & 0x0E00 == 0x0A00)
        || hw1 & 0xEF00 == 0xEF00
        || hw1 & 0xFF10 == 0xF900
}

/// The operand bits (first halfword in bits 15:0) that a relocation on this T32 instruction
/// patches, when the class is known.
fn t32_relocated_field(hw1: u16, hw2: Option<u16>) -> Option<u32> {
    match hw2 {
        None if hw1 & 0xF800 == 0xE000 => Some(0x07FF),
        None if hw1 & 0xF000 == 0xD000 || hw1 & 0xF800 == 0x4800 || hw1 & 0xF800 == 0xA000 => {
            Some(0x00FF)
        }
        None => None,
        Some(hw2) if hw1 & 0xF800 == 0xF000 && hw2 & 0x8000 != 0 => {
            if hw2 & 0x5000 == 0 {
                Some(0x043F | (0x2FFF << 16))
            } else {
                Some(0x07FF | (0x2FFF << 16))
            }
        }
        // MOVW / MOVT
        Some(hw2) if hw1 & 0xFB70 == 0xF240 && hw2 & 0x8000 == 0 => Some(0x040F | (0x70FF << 16)),
        // LDR (literal)
        Some(_) if hw1 & 0xFE1F == 0xF81F => Some(0x0080 | (0x0FFF << 16)),
        Some(_) => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Shared
// ---------------------------------------------------------------------------------------------

fn reg_num(op: &Operand) -> Option<u8> {
    match *op {
        Operand::Reg(r) | Operand::RegWBack(r, _) => Some(r.number()),
        _ => None,
    }
}

/// Control flow of an instruction that writes the PC through a load or a data-processing
/// operation (the raw classifiers handle branches).
fn pc_write_flow(inst: &Instruction) -> Option<FlowKind> {
    let ops = &inst.operands;
    let writes_pc = reg_num(&ops[0]) == Some(15) && matches!(ops[0], Operand::Reg(_));
    match inst.opcode {
        Opcode::LDM(..) => match (ops[0], ops[1]) {
            (Operand::RegWBack(base, _), Operand::RegList(list)) if list & 0x8000 != 0 => {
                Some(if base.number() == 13 {
                    FlowKind::Return
                } else {
                    FlowKind::IndirectBranch
                })
            }
            _ => None,
        },
        Opcode::POP => match ops[0] {
            Operand::RegList(list) if list & 0x8000 != 0 => Some(FlowKind::Return),
            Operand::Reg(r) if r.number() == 15 => Some(FlowKind::Return),
            _ => None,
        },
        Opcode::LDR if writes_pc => Some(match ops[1] {
            Operand::RegDerefPostindexOffset(base, ..) if base.number() == 13 => FlowKind::Return,
            _ => FlowKind::IndirectBranch,
        }),
        Opcode::MOV if writes_pc => Some(match ops[1] {
            Operand::Reg(r) if r.number() == 14 => FlowKind::Return,
            _ => FlowKind::IndirectBranch,
        }),
        Opcode::AND
        | Opcode::EOR
        | Opcode::SUB
        | Opcode::RSB
        | Opcode::ADD
        | Opcode::ADC
        | Opcode::SBC
        | Opcode::RSC
        | Opcode::ORR
        | Opcode::BIC
        | Opcode::MVN
        | Opcode::LSL
        | Opcode::LSR
        | Opcode::ASR
        | Opcode::ROR
        | Opcode::RRX
        | Opcode::ADR
            if writes_pc =>
        {
            // `subs pc, lr, #imm` is an exception return.
            Some(
                if inst.s() && matches!(ops[1], Operand::Reg(r) if r.number() == 14) {
                    FlowKind::Return
                } else {
                    FlowKind::IndirectBranch
                },
            )
        }
        _ => None,
    }
}

/// General registers `r0..=r14` written by a decoded instruction (conservative: a register in the
/// first operand slot counts as written even for stores and compares).
fn written_gprs(inst: &Instruction) -> u32 {
    let mut set = 0u32;
    let mut add = |n: u8| {
        if n < 15 {
            set |= 1 << n;
        }
    };
    match inst.operands[0] {
        Operand::Reg(r) => add(r.number()),
        Operand::RegWBack(r, true) => add(r.number()),
        _ => {}
    }
    match inst.opcode {
        Opcode::LDM(..) | Opcode::POP => {
            for op in &inst.operands {
                if let Operand::RegList(list) = *op {
                    for n in 0..15 {
                        if list & (1 << n) != 0 {
                            add(n);
                        }
                    }
                }
            }
        }
        Opcode::LDRD
        | Opcode::LDREXD
        | Opcode::LDAEXD
        | Opcode::UMULL
        | Opcode::UMLAL
        | Opcode::SMULL
        | Opcode::SMLAL
        | Opcode::UMAAL
        | Opcode::SMLAL_halfword(..)
        | Opcode::SMLALD(_)
        | Opcode::SMLSLD(_) => {
            if let Operand::Reg(r) = inst.operands[1] {
                add(r.number());
            }
        }
        _ => {}
    }
    for op in &inst.operands {
        match *op {
            Operand::RegDerefPostindexRegShift(n, ..)
            | Operand::RegDerefPostindexOffset(n, ..)
            | Operand::RegDerefPostindexReg(n, ..)
            | Operand::RegDerefPreindexRegShift(n, _, _, true)
            | Operand::RegDerefPreindexOffset(n, _, _, true)
            | Operand::RegDerefPreindexReg(n, _, _, true) => add(n.number()),
            _ => {}
        }
    }
    set
}

/// Merge the `yaxpeax-arm` decoding with the raw classification.
fn finish(
    mut out: DecodedInsn,
    raw: Raw,
    decoded: Result<Instruction, DecodeError>,
    rd_guess: u32,
) -> DecodedInsn {
    match decoded {
        Ok(inst) if inst.opcode != Opcode::Invalid => {
            out.mnemonic_id = opcode_id(&inst.opcode);
            out.gpr_writes = written_gprs(&inst);
            if raw.flow.is_none()
                && let Some(flow) = pc_write_flow(&inst)
            {
                out.flow = flow;
            }
        }
        // Allocated encodings that yaxpeax-arm 0.5 does not implement (VFP, Advanced SIMD, A32
        // UXTB/SXTB and other media instructions, T32 coprocessor transfers). Assume the usual
        // destination fields are written.
        Err(DecodeError::Incomplete) => out.gpr_writes = rd_guess,
        _ if raw.flow.is_some() => {}
        _ => return DecodedInsn::invalid(out.va, out.raw(), usize::from(out.len)),
    }
    if let Some(flow) = raw.flow {
        out.flow = flow;
    }
    out.mask_word_bits(raw.pc_mask);
    out.mem_refs.extend(raw.mem_ref);
    out.rare |= raw.rare;
    out
}

impl Decoder for Arm32Decoder {
    fn isa(&self) -> Isa {
        Isa::Arm32
    }

    fn decode(&self, va: u64, bytes: &[u8]) -> DecodedInsn {
        if bytes.len() < 4 {
            return DecodedInsn::invalid(va, bytes, bytes.len());
        }
        let raw_bytes = &bytes[..4];
        let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let raw = a32_classify(w, va);
        let mut out = DecodedInsn::new(va, raw_bytes);
        out.is_fp_simd = a32_is_fp_simd(w);
        // A32 hints (NOP, YIELD, WFE, WFI, SEV, CSDB, DBG) decode to `Opcode::Invalid` in
        // yaxpeax-arm 0.5.
        let hint = w & 0x0FFF_FF00 == 0x0320_F000;
        let mut reader = U8Reader::new(raw_bytes);
        let decoded = InstDecoder::default().decode(&mut reader);
        let rd = (w >> 12) & 0xF;
        let rd_guess = if rd < 15 { 1 << rd } else { 0 };
        let decoded = match decoded {
            Ok(inst) if inst.opcode == Opcode::Invalid && hint => Err(DecodeError::Incomplete),
            other => other,
        };
        let mut out = finish(out, raw, decoded, rd_guess);
        if out.is_valid() {
            out.conditional = w >> 28 != 0xE && w >> 28 != 0xF;
            if hint {
                out.gpr_writes = 0;
            }
        }
        out
    }

    fn padding_len(&self, bytes: &[u8]) -> usize {
        match bytes {
            // NOP, `mov r0, r0`, and zero fill
            [0x00, 0xF0, 0x20, 0xE3, ..]
            | [0x00, 0x00, 0xA0, 0xE1, ..]
            | [0x00, 0x00, 0x00, 0x00, ..] => 4,
            _ => 0,
        }
    }

    fn prologue(&self, bytes: &[u8]) -> Prologue {
        let Some(w) = bytes
            .get(..4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        else {
            return Prologue::None;
        };
        match w {
            // `push {.., lr}`, `str lr, [sp, #-4]!`, `mov ip, sp` (APCS frame)
            _ if w & 0xFFFF_4000 == 0xE92D_4000 => Prologue::Strong,
            0xE52D_E004 | 0xE1A0_C00D => Prologue::Strong,
            // `push {..}` of other registers, `sub sp, sp, #imm`
            _ if w & 0xFFFF_0000 == 0xE92D_0000 => Prologue::Weak,
            _ if w & 0xFFFF_F000 == 0xE24D_D000 => Prologue::Weak,
            _ => Prologue::None,
        }
    }

    fn mask_relocation(&self, insn: &mut DecodedInsn, lo: usize, hi: usize) {
        match a32_relocated_field(insn.word()) {
            Some(field) => insn.mask_word_bits(field),
            None => insn.mask_bytes(lo, hi),
        }
    }
}

impl Decoder for ThumbDecoder {
    fn isa(&self) -> Isa {
        Isa::Thumb
    }

    fn decode(&self, va: u64, bytes: &[u8]) -> DecodedInsn {
        if bytes.len() < 2 {
            return DecodedInsn::invalid(va, bytes, bytes.len());
        }
        let hw1 = u16::from_le_bytes([bytes[0], bytes[1]]);
        let wide = t32_is_wide(hw1);
        if wide && bytes.len() < 4 {
            return DecodedInsn::invalid(va, bytes, bytes.len());
        }
        let len = if wide { 4 } else { 2 };
        let raw_bytes = &bytes[..len];
        let (raw, hw2) = if wide {
            let hw2 = u16::from_le_bytes([bytes[2], bytes[3]]);
            (t32_classify(hw1, hw2, va), Some(hw2))
        } else {
            (t16_classify(hw1, va), None)
        };
        let mut out = DecodedInsn::new(va, raw_bytes);
        out.is_fp_simd = t32_is_fp_simd(hw1, hw2);
        let mut reader = U8Reader::new(raw_bytes);
        let decoded = InstDecoder::default_thumb().decode(&mut reader);
        // yaxpeax-arm may disagree on the length of an encoding it does not fully implement;
        // the raw length rule of the T32 encoding index is authoritative.
        let decoded = match decoded {
            Ok(inst) if (inst.wide() || inst.thumb_w) != wide && inst.opcode != Opcode::Invalid => {
                if wide {
                    Err(DecodeError::Incomplete)
                } else {
                    Err(DecodeError::InvalidOpcode)
                }
            }
            other => other,
        };
        let rd_guess = match hw2 {
            Some(h2) => {
                let mut set = 0u32;
                for r in [(h2 >> 8) & 0xF, h2 >> 12] {
                    if r < 15 {
                        set |= 1 << r;
                    }
                }
                set
            }
            None => 1 << (hw1 & 7),
        };
        finish(out, raw, decoded, rd_guess)
    }

    fn padding_len(&self, bytes: &[u8]) -> usize {
        match bytes {
            // NOP.W
            [0xAF, 0xF3, 0x00, 0x80, ..] => 4,
            // NOP, `mov r8, r8`, and zero fill
            [0x00, 0xBF, ..] | [0xC0, 0x46, ..] | [0x00, 0x00, ..] => 2,
            _ => 0,
        }
    }

    fn prologue(&self, bytes: &[u8]) -> Prologue {
        let Some(hw1) = bytes.get(..2).map(|b| u16::from_le_bytes([b[0], b[1]])) else {
            return Prologue::None;
        };
        let hw2 = bytes.get(2..4).map(|b| u16::from_le_bytes([b[0], b[1]]));
        match (hw1, hw2) {
            // `push {.., lr}` (T16 and T32)
            (h, _) if h & 0xFF00 == 0xB500 => Prologue::Strong,
            (0xE92D, Some(h2)) if h2 & 0x4000 != 0 => Prologue::Strong,
            // `push {..}` of other registers, `sub sp, #imm`
            (h, _) if h & 0xFF00 == 0xB400 => Prologue::Weak,
            (0xE92D, Some(_)) => Prologue::Weak,
            (h, _) if h & 0xFF80 == 0xB080 => Prologue::Weak,
            _ => Prologue::None,
        }
    }

    fn mask_relocation(&self, insn: &mut DecodedInsn, lo: usize, hi: usize) {
        let w = insn.word();
        let hw1 = w as u16;
        let hw2 = (insn.len == 4).then_some((w >> 16) as u16);
        match t32_relocated_field(hw1, hw2) {
            Some(field) => insn.mask_word_bits(field),
            None => insn.mask_bytes(lo, hi),
        }
    }
}

/// Size of the literal-pool datum read by an AArch32 PC-relative load (4 or 8 bytes).
pub(crate) fn literal_len(isa: Isa, insn: &DecodedInsn) -> u64 {
    let w = insn.word();
    let double = match isa {
        Isa::Arm32 => {
            w & 0x0F7F_00F0 == 0x014F_00D0 || (w & 0x0F3F_0E00 == 0x0D1F_0A00 && w & 0x100 != 0)
        }
        Isa::Thumb if insn.len == 4 => {
            let (hw1, hw2) = (w & 0xFFFF, w >> 16);
            hw1 & 0xFF7F == 0xE95F || (hw1 & 0xFF3F == 0xED1F && hw2 & 0x0F00 == 0x0B00)
        }
        _ => false,
    };
    if double { 8 } else { 4 }
}

/// `IT` instruction at `hw`: the number of following instructions it makes conditional.
pub(crate) fn it_block_len(hw: u16) -> Option<u8> {
    let mask = hw & 0xF;
    (hw & 0xFF00 == 0xBF00 && mask != 0).then(|| 4 - mask.trailing_zeros() as u8)
}

/// Declaration index of a `yaxpeax-arm` A32/T32 `Opcode` (the enum has no primitive
/// representation, so its discriminant is not readable without `unsafe`).
fn opcode_id(op: &Opcode) -> u16 {
    match op {
        Opcode::Invalid => 0,
        Opcode::POP => 1,
        Opcode::PUSH => 2,
        Opcode::B => 3,
        Opcode::BL => 4,
        Opcode::BLX => 5,
        Opcode::BX => 6,
        Opcode::BXJ => 7,
        Opcode::AND => 8,
        Opcode::EOR => 9,
        Opcode::SUB => 10,
        Opcode::RSB => 11,
        Opcode::ADD => 12,
        Opcode::ADC => 13,
        Opcode::SBC => 14,
        Opcode::RSC => 15,
        Opcode::TST => 16,
        Opcode::TEQ => 17,
        Opcode::CMP => 18,
        Opcode::CMN => 19,
        Opcode::ORR => 20,
        Opcode::MOV => 21,
        Opcode::BIC => 22,
        Opcode::MVN => 23,
        Opcode::LSL => 24,
        Opcode::LSR => 25,
        Opcode::ASR => 26,
        Opcode::RRX => 27,
        Opcode::ROR => 28,
        Opcode::ADR => 29,
        Opcode::MSR => 30,
        Opcode::MRS => 31,
        Opcode::CLZ => 32,
        Opcode::LDREXH => 33,
        Opcode::STREXH => 34,
        Opcode::LDREXB => 35,
        Opcode::STREXB => 36,
        Opcode::LDREXD => 37,
        Opcode::STREXD => 38,
        Opcode::LDREX => 39,
        Opcode::STREX => 40,
        Opcode::LDM(..) => 41,
        Opcode::STM(..) => 42,
        Opcode::LDR => 43,
        Opcode::STR => 44,
        Opcode::LDRH => 45,
        Opcode::STRH => 46,
        Opcode::LDRB => 47,
        Opcode::STRB => 48,
        Opcode::LDRSH => 49,
        Opcode::LDRSHT => 50,
        Opcode::LDRSB => 51,
        Opcode::LDRSBT => 52,
        Opcode::STRD => 53,
        Opcode::LDRD => 54,
        Opcode::LDC(..) => 55,
        Opcode::LDCL(..) => 56,
        Opcode::STC(..) => 57,
        Opcode::STCL(..) => 58,
        Opcode::MCRR(..) => 59,
        Opcode::MRRC(..) => 60,
        Opcode::MCR(..) => 61,
        Opcode::MRC(..) => 62,
        Opcode::CDP(..) => 63,
        Opcode::SRS(..) => 64,
        Opcode::RFE(..) => 65,
        Opcode::LDRT => 66,
        Opcode::STRT => 67,
        Opcode::LDRHT => 68,
        Opcode::STRHT => 69,
        Opcode::LDRBT => 70,
        Opcode::STRBT => 71,
        Opcode::SWP => 72,
        Opcode::SWPB => 73,
        Opcode::MUL => 74,
        Opcode::MLA => 75,
        Opcode::UMAAL => 76,
        Opcode::MLS => 77,
        Opcode::UMULL => 78,
        Opcode::UMLAL => 79,
        Opcode::SMULL => 80,
        Opcode::SMUL(..) => 81,
        Opcode::SMLA(..) => 82,
        Opcode::SMLAL => 83,
        Opcode::SMLAL_halfword(..) => 84,
        Opcode::SMAL(..) => 85,
        Opcode::SMLAW(..) => 86,
        Opcode::ERET => 87,
        Opcode::BKPT => 88,
        Opcode::HVC => 89,
        Opcode::SMC => 90,
        Opcode::MOVT => 91,
        Opcode::QDSUB => 92,
        Opcode::QDADD => 93,
        Opcode::QSUB => 94,
        Opcode::QADD => 95,
        Opcode::TBB => 96,
        Opcode::TBH => 97,
        Opcode::UDF => 98,
        Opcode::SVC => 99,
        Opcode::WFE => 100,
        Opcode::WFI => 101,
        Opcode::SEV => 102,
        Opcode::CSDB => 103,
        Opcode::YIELD => 104,
        Opcode::HINT => 105,
        Opcode::NOP => 106,
        Opcode::LEAVEX => 107,
        Opcode::ENTERX => 108,
        Opcode::CLREX => 109,
        Opcode::DSB => 110,
        Opcode::DMB => 111,
        Opcode::ISB => 112,
        Opcode::SXTH => 113,
        Opcode::UXTH => 114,
        Opcode::SXTB16 => 115,
        Opcode::UXTB16 => 116,
        Opcode::SXTB => 117,
        Opcode::UXTB => 118,
        Opcode::SXTAH => 119,
        Opcode::UXTAH => 120,
        Opcode::SXTAB16 => 121,
        Opcode::UXTAB16 => 122,
        Opcode::SXTAB => 123,
        Opcode::UXTAB => 124,
        Opcode::CBZ => 125,
        Opcode::CBNZ => 126,
        Opcode::SETEND => 127,
        Opcode::CPS(..) => 128,
        Opcode::CPS_modeonly => 129,
        Opcode::REV => 130,
        Opcode::REV16 => 131,
        Opcode::REVSH => 132,
        Opcode::IT => 133,
        Opcode::PKHTB => 134,
        Opcode::PKHBT => 135,
        Opcode::ORN => 136,
        Opcode::SSAT => 137,
        Opcode::SSAT16 => 138,
        Opcode::SBFX => 139,
        Opcode::USAT => 140,
        Opcode::USAT16 => 141,
        Opcode::UBFX => 142,
        Opcode::BFI => 143,
        Opcode::BFC => 144,
        Opcode::DBG => 145,
        Opcode::PLD => 146,
        Opcode::PLI => 147,
        Opcode::RBIT => 148,
        Opcode::SEL => 149,
        Opcode::SADD16 => 150,
        Opcode::QADD16 => 151,
        Opcode::SHADD16 => 152,
        Opcode::SASX => 153,
        Opcode::QASX => 154,
        Opcode::SHASX => 155,
        Opcode::SSAX => 156,
        Opcode::QSAX => 157,
        Opcode::SHSAX => 158,
        Opcode::SSUB16 => 159,
        Opcode::QSUB16 => 160,
        Opcode::SHSUB16 => 161,
        Opcode::SADD8 => 162,
        Opcode::QADD8 => 163,
        Opcode::SHADD8 => 164,
        Opcode::SSUB8 => 165,
        Opcode::QSUB8 => 166,
        Opcode::SHSUB8 => 167,
        Opcode::UADD16 => 168,
        Opcode::UQADD16 => 169,
        Opcode::UHADD16 => 170,
        Opcode::UASX => 171,
        Opcode::UQASX => 172,
        Opcode::UHASX => 173,
        Opcode::USAX => 174,
        Opcode::UQSAX => 175,
        Opcode::UHSAX => 176,
        Opcode::USUB16 => 177,
        Opcode::UQSUB16 => 178,
        Opcode::UHSUB16 => 179,
        Opcode::UADD8 => 180,
        Opcode::UQADD8 => 181,
        Opcode::UHADD8 => 182,
        Opcode::USUB8 => 183,
        Opcode::UQSUB8 => 184,
        Opcode::UHSUB8 => 185,
        Opcode::SMLSD => 186,
        Opcode::SMMLA => 187,
        Opcode::SMMLAR => 188,
        Opcode::SMMLS => 189,
        Opcode::SMMLSR => 190,
        Opcode::USADA8 => 191,
        Opcode::USAD8 => 192,
        Opcode::SMLAD => 193,
        Opcode::SMUSD => 194,
        Opcode::SMMUL => 195,
        Opcode::SMULW(..) => 196,
        Opcode::SMUAD => 197,
        Opcode::SDIV => 198,
        Opcode::UDIV => 199,
        Opcode::SMLALD(..) => 200,
        Opcode::SMLSLD(..) => 201,
        Opcode::STLB => 202,
        Opcode::STLH => 203,
        Opcode::STL => 204,
        Opcode::STLEXB => 205,
        Opcode::STLEXH => 206,
        Opcode::STLEX => 207,
        Opcode::STLEXD => 208,
        Opcode::LDAB => 209,
        Opcode::LDAH => 210,
        Opcode::LDA => 211,
        Opcode::LDAEXB => 212,
        Opcode::LDAEXH => 213,
        Opcode::LDAEX => 214,
        Opcode::LDAEXD => 215,
        Opcode::TT { .. } => 216,
        Opcode::PACBTI => 217,
        Opcode::BTI => 218,
        Opcode::ESB => 219,
        Opcode::PAC => 220,
        Opcode::AUT => 221,
    }
}
