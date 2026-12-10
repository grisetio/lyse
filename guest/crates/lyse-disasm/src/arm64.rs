//! AArch64 backend.
//!
//! Control flow, PC-relative operand fields, page-relative roles, and the FP/SIMD class are read
//! directly from the instruction word, following the A64 encoding index of the Arm Architecture
//! Reference Manual. That keeps them exact for encodings that `yaxpeax-arm` 0.5 does not decode
//! (SVE, SME, `BTI`, and newer hint-space PAC forms). `yaxpeax-arm` supplies validity, the
//! mnemonic, and the registers an instruction writes.

use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv8::a64::{DecodeError, InstDecoder, Instruction, Opcode, Operand};

use crate::{DecodedInsn, Decoder, FlowKind, Isa, MemRef, MemRefKind, PageOp, Prologue};

/// `B`/`BL` imm26.
const IMM26: u32 = 0x03FF_FFFF;
/// imm19 at bits 23:5 (`B.cond`, `BC.cond`, `CBZ`, `CBNZ`, `LDR` literal).
const IMM19: u32 = 0x00FF_FFE0;
/// imm14 at bits 18:5 (`TBZ`, `TBNZ`).
const IMM14: u32 = 0x0007_FFE0;
/// immlo (30:29) and immhi (23:5) of `ADR`/`ADRP`.
const ADR_IMM: u32 = 0x60FF_FFE0;
/// imm16 at bits 20:5 (`RETAASPPC`/`RETABSPPC` label, `MOVZ`/`MOVK`/`MOVN`).
const IMM16: u32 = 0x001F_FFE0;
/// imm12 at bits 21:10 (`ADD`/`SUB` immediate, load/store unsigned offset).
const IMM12: u32 = 0x003F_FC00;

/// Caller-saved general registers clobbered by a call: x0..=x18 and x30.
pub(crate) const CALL_CLOBBERS: u32 = 0x0007_FFFF | (1 << 30);

/// AArch64 decoder backed by `yaxpeax-arm` and a raw-encoding classifier.
#[derive(Clone, Copy, Debug, Default)]
pub struct Aarch64Decoder;

/// What the raw classifier knows about a word.
#[derive(Default)]
struct Raw {
    /// Control flow, when the word is a branch, exception, hint, or other known class.
    flow: Option<FlowKind>,
    /// Bits of the word that hold a PC-relative value.
    pc_mask: u32,
    mem_ref: Option<MemRef>,
    page_op: Option<PageOp>,
}

fn sext(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    (i64::from(value) << shift) >> shift
}

fn rel(va: u64, offset: i64) -> u64 {
    va.wrapping_add(offset as u64)
}

fn classify(w: u32, va: u64) -> Raw {
    let mut raw = Raw::default();
    // B / BL
    if w & 0x7C00_0000 == 0x1400_0000 {
        let target = rel(va, sext(w & IMM26, 26) << 2);
        raw.flow = Some(if w >> 31 == 1 {
            FlowKind::Call(Some(target))
        } else {
            FlowKind::UncondBranch(Some(target))
        });
        raw.pc_mask = IMM26;
    }
    // B.cond and BC.cond
    else if w & 0xFF00_0000 == 0x5400_0000 {
        let target = rel(va, sext((w >> 5) & 0x7_FFFF, 19) << 2);
        raw.flow = Some(if w & 0xE == 0xE {
            // AL and NV both mean "always".
            FlowKind::UncondBranch(Some(target))
        } else {
            FlowKind::CondBranch(Some(target))
        });
        raw.pc_mask = IMM19;
    }
    // CBZ / CBNZ
    else if w & 0x7E00_0000 == 0x3400_0000 {
        let target = rel(va, sext((w >> 5) & 0x7_FFFF, 19) << 2);
        raw.flow = Some(FlowKind::CondBranch(Some(target)));
        raw.pc_mask = IMM19;
    }
    // TBZ / TBNZ
    else if w & 0x7E00_0000 == 0x3600_0000 {
        let target = rel(va, sext((w >> 5) & 0x3FFF, 14) << 2);
        raw.flow = Some(FlowKind::CondBranch(Some(target)));
        raw.pc_mask = IMM14;
    }
    // Unconditional branch (register): BR, BLR, RET, ERET, DRPS and their PAC forms.
    else if w & 0xFE00_0000 == 0xD600_0000 {
        let opc = (w >> 21) & 0xF;
        let op2 = (w >> 16) & 0x1F;
        if op2 == 0x1F {
            raw.flow = match opc {
                0b0000 | 0b1000 => Some(FlowKind::IndirectBranch),
                0b0001 | 0b1001 => Some(FlowKind::IndirectCall),
                0b0010 | 0b0100 | 0b0101 => Some(FlowKind::Return),
                _ => None,
            };
        }
    }
    // RETAASPPC / RETABSPPC <label> (FEAT_PAuth_LR)
    else if w & 0xFFC0_001F == 0x5500_001F {
        raw.flow = Some(FlowKind::Return);
        raw.pc_mask = IMM16;
    }
    // AUTIASPPC / AUTIBSPPC <label> (FEAT_PAuth_LR): the label is PC-relative.
    else if w & 0xFFC0_001F == 0xF380_001F {
        raw.flow = Some(FlowKind::Fallthrough);
        raw.pc_mask = IMM16;
    }
    // Exception generation: SVC/HVC/SMC continue, BRK/HLT/UDF-style traps stop.
    else if w & 0xFF00_0000 == 0xD400_0000 {
        raw.flow = match (w >> 21) & 0x7 {
            0b000 => Some(FlowKind::Fallthrough),
            0b001 | 0b010 => Some(FlowKind::Trap),
            _ => None,
        };
    }
    // UDF #imm16
    else if w >> 16 == 0 {
        raw.flow = Some(FlowKind::Trap);
    }
    // Hint space: NOP, YIELD, BTI, PACIASP, AUTIASP, PACIBSP, AUTIBSP, ... (all continue).
    else if w & 0xFFFF_F01F == 0xD503_201F {
        raw.flow = Some(FlowKind::Fallthrough);
    }
    // ADR / ADRP
    else if w & 0x1F00_0000 == 0x1000_0000 {
        let imm = sext((((w >> 5) & 0x7_FFFF) << 2) | ((w >> 29) & 0x3), 21);
        let rd = (w & 0x1F) as u8;
        raw.flow = Some(FlowKind::Fallthrough);
        raw.pc_mask = ADR_IMM;
        if w >> 31 == 0 {
            raw.mem_ref = Some(MemRef {
                target: rel(va, imm),
                kind: MemRefKind::PcRelative,
                addr_taken: true,
            });
        } else if rd != 31 {
            raw.page_op = Some(PageOp::Def {
                reg: rd,
                page: rel(va & !0xFFF, imm << 12),
            });
        }
    }
    // LDR / LDRSW / PRFM (literal), integer and SIMD&FP
    else if w & 0x3B00_0000 == 0x1800_0000 {
        raw.flow = Some(FlowKind::Fallthrough);
        raw.pc_mask = IMM19;
        raw.mem_ref = Some(MemRef {
            target: rel(va, sext((w >> 5) & 0x7_FFFF, 19) << 2),
            kind: MemRefKind::PcRelative,
            addr_taken: false,
        });
    }
    // ADD Xd, Xn, #imm12 (64-bit, unshifted): page-offset consumer of an ADRP.
    else if w & 0xFFC0_0000 == 0x9100_0000 {
        let base = ((w >> 5) & 0x1F) as u8;
        if base != 31 {
            raw.page_op = Some(PageOp::Use {
                base,
                offset: u64::from((w >> 10) & 0xFFF),
                field_mask: IMM12,
                addr: true,
            });
        }
    }
    // Load/store register (unsigned immediate): page-offset consumer of an ADRP.
    else if w & 0x3B00_0000 == 0x3900_0000 {
        let base = ((w >> 5) & 0x1F) as u8;
        let size = w >> 30;
        let vector = (w >> 26) & 1 == 1;
        let opc = (w >> 22) & 0x3;
        let scale = if vector && opc & 0b10 != 0 { 4 } else { size };
        if base != 31 {
            raw.page_op = Some(PageOp::Use {
                base,
                offset: u64::from((w >> 10) & 0xFFF) << scale,
                field_mask: IMM12,
                addr: false,
            });
        }
    }
    raw
}

/// The operand bits that a relocation on this instruction patches, when the class is known.
fn relocated_field(w: u32) -> Option<u32> {
    if w & 0x7C00_0000 == 0x1400_0000 {
        Some(IMM26)
    } else if w & 0xFF00_0000 == 0x5400_0000
        || w & 0x7E00_0000 == 0x3400_0000
        || w & 0x3B00_0000 == 0x1800_0000
    {
        Some(IMM19)
    } else if w & 0x7E00_0000 == 0x3600_0000 {
        Some(IMM14)
    } else if w & 0x1F00_0000 == 0x1000_0000 {
        Some(ADR_IMM)
    } else if w & 0x1F80_0000 == 0x1100_0000 || w & 0x3B00_0000 == 0x3900_0000 {
        // ADD/SUB (immediate) and load/store (unsigned immediate)
        Some(IMM12)
    } else if w & 0x1F80_0000 == 0x1280_0000 {
        // MOVN / MOVZ / MOVK
        Some(IMM16)
    } else {
        None
    }
}

/// True when the word lies in a top-level encoding group that is allocated and contains no
/// control-flow instructions: data processing (immediate, register, SIMD&FP), loads and stores,
/// SVE, SME, and the system-instruction class.
fn in_allocated_non_branch_group(w: u32) -> bool {
    let op0 = (w >> 25) & 0xF;
    match op0 {
        // reserved (bit 31 = 0) or SME (bit 31 = 1)
        0b0000 => w >> 31 == 1,
        // unallocated
        0b0001 | 0b0011 => false,
        // branches, exception generation, and system instructions: only the system class
        0b1010 | 0b1011 => w & 0xFFC0_0000 == 0xD500_0000,
        // SVE, data processing, loads and stores, SIMD&FP
        _ => true,
    }
}

/// True for scalar FP, Advanced SIMD, SVE, SME, SIMD&FP loads/stores, and FPCR/FPSR access.
pub(crate) fn is_fp_simd_word(w: u32) -> bool {
    let op0 = (w >> 25) & 0xF;
    // Data processing -- scalar floating-point and Advanced SIMD (op0 = x111)
    if op0 & 0b0111 == 0b0111 {
        return true;
    }
    // SVE encodings
    if op0 == 0b0010 {
        return true;
    }
    // SME encodings
    if op0 == 0b0000 && w >> 31 == 1 {
        return true;
    }
    // Loads and stores (op0 = x1x0) with V = 1
    if op0 & 0b0101 == 0b0100 && (w >> 26) & 1 == 1 {
        return true;
    }
    // MRS/MSR FPCR and FPSR
    matches!(
        w & 0xFFFF_FFE0,
        0xD53B_4400 | 0xD53B_4420 | 0xD51B_4400 | 0xD51B_4420
    )
}

/// The `Opcode` discriminant of `yaxpeax-arm`.
#[allow(unsafe_code)]
fn opcode_id(op: &Opcode) -> u16 {
    // SAFETY: `Opcode` is `#[repr(u16)]`. For enums with a primitive representation the layout is
    // a `repr(C)` union of `repr(C)` structs that each start with the `u16` tag (RFC 2195), so the
    // first two bytes of any value are its discriminant.
    unsafe { *(op as *const Opcode).cast::<u16>() }
}

fn gpr(op: &Operand) -> Option<u16> {
    match *op {
        Operand::Register(_, n) | Operand::RegisterOrSP(_, n) if n < 31 => Some(n),
        _ => None,
    }
}

/// General registers written by a decoded instruction (conservative: a register in the first
/// operand slot counts as written even for stores and compares).
fn written_gprs(inst: &Instruction) -> u32 {
    let mut set = 0u32;
    match inst.opcode {
        // LSE atomic memory ops (`SWP*`, `LDADD*`, `LDCLR*`, `LDEOR*`, `LDSET*`,
        // `LD{S,U}{MAX,MIN}*`) write `Rt` (operand 1), NOT `Rs` (operand 0).
        Opcode::SWP(_)
        | Opcode::SWPB(_)
        | Opcode::SWPH(_)
        | Opcode::LDADD(_)
        | Opcode::LDADDB(_)
        | Opcode::LDADDH(_)
        | Opcode::LDCLR(_)
        | Opcode::LDCLRB(_)
        | Opcode::LDCLRH(_)
        | Opcode::LDEOR(_)
        | Opcode::LDEORB(_)
        | Opcode::LDEORH(_)
        | Opcode::LDSET(_)
        | Opcode::LDSETB(_)
        | Opcode::LDSETH(_)
        | Opcode::LDSMAX(_)
        | Opcode::LDSMAXB(_)
        | Opcode::LDSMAXH(_)
        | Opcode::LDSMIN(_)
        | Opcode::LDSMINB(_)
        | Opcode::LDSMINH(_)
        | Opcode::LDUMAX(_)
        | Opcode::LDUMAXB(_)
        | Opcode::LDUMAXH(_)
        | Opcode::LDUMIN(_)
        | Opcode::LDUMINB(_)
        | Opcode::LDUMINH(_) => {
            if let Some(n) = gpr(&inst.operands[1]) {
                set |= 1 << n;
            }
        }
        // `CAS*` writes `Rs` (operand 0).
        Opcode::CAS(_) | Opcode::CASB(_) | Opcode::CASH(_) => {
            if let Some(n) = gpr(&inst.operands[0]) {
                set |= 1 << n;
            }
        }
        // `CASP*` writes the register pair `Rs` and `Rs + 1` (operand 0).
        Opcode::CASP(_) => {
            if let Operand::RegisterPair(_, rs) = inst.operands[0] {
                if rs < 31 {
                    set |= 1 << rs;
                }
                if rs + 1 < 31 {
                    set |= 1 << (rs + 1);
                }
            }
        }
        _ => {
            if let Some(n) = gpr(&inst.operands[0]) {
                set |= 1 << n;
            }
            if matches!(
                inst.opcode,
                Opcode::LDP | Opcode::LDPSW | Opcode::LDNP | Opcode::LDXP | Opcode::LDAXP
            ) && let Some(n) = gpr(&inst.operands[1])
            {
                set |= 1 << n;
            }
        }
    }
    for op in &inst.operands {
        match *op {
            Operand::RegPreIndex(n, _, true)
            | Operand::RegPostIndex(n, _)
            | Operand::RegPostIndexReg(n, _)
                if n < 31 =>
            {
                set |= 1 << n;
            }
            _ => {}
        }
    }
    set
}

impl Decoder for Aarch64Decoder {
    fn isa(&self) -> Isa {
        Isa::Aarch64
    }

    fn decode(&self, va: u64, bytes: &[u8]) -> DecodedInsn {
        if bytes.len() < 4 {
            return DecodedInsn::invalid(va, bytes, bytes.len());
        }
        let raw_bytes = &bytes[..4];
        let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let raw = classify(w, va);
        let mut out = DecodedInsn::new(va, raw_bytes);

        let mut reader = U8Reader::new(raw_bytes);
        match InstDecoder::default().decode(&mut reader) {
            Ok(inst) => {
                out.mnemonic_id = opcode_id(&inst.opcode);
                out.gpr_writes = written_gprs(&inst);
            }
            // Allocated encodings that yaxpeax-arm 0.5 does not implement (SVE, SME, newer
            // extensions). Assume the usual destination field Rd = bits 4:0 is written.
            Err(DecodeError::IncompleteDecoder) => {
                if w & 0x1F != 31 {
                    out.gpr_writes = 1 << (w & 0x1F);
                }
            }
            Err(_) if raw.flow.is_some() => {}
            // yaxpeax-arm 0.5 rejects some valid encodings of newer extensions (FEAT_CPA
            // `ADDPT`/`SUBPT`/`MADDPT`, FEAT_CSSC `UMAX`/`SMIN`/`ABS`/`CNT`, ...). A word in an
            // allocated non-branch group cannot transfer control, so keep decoding past it.
            Err(_) if in_allocated_non_branch_group(w) => {
                if w & 0x1F != 31 {
                    out.gpr_writes = 1 << (w & 0x1F);
                }
            }
            Err(_) => return DecodedInsn::invalid(va, raw_bytes, 4),
        }

        out.flow = raw.flow.unwrap_or(FlowKind::Fallthrough);
        out.mask_word_bits(raw.pc_mask);
        out.mem_refs.extend(raw.mem_ref);
        out.page_op = raw.page_op.unwrap_or(PageOp::None);
        if let PageOp::Def { reg, .. } = out.page_op {
            out.gpr_writes |= 1 << reg;
        }
        out.is_fp_simd = is_fp_simd_word(w);
        out.rare = is_rare_word(w);
        out
    }

    fn padding_len(&self, bytes: &[u8]) -> usize {
        match bytes {
            // NOP and zero fill (UDF #0)
            [0x1F, 0x20, 0x03, 0xD5, ..] | [0x00, 0x00, 0x00, 0x00, ..] => 4,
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
            // BTI c, BTI jc
            0xD503_245F | 0xD503_24DF => Prologue::LandingPad,
            // PACIASP, PACIBSP, and the FEAT_PAuth_LR forms PACIASPPC, PACIBSPPC,
            // PACNBIASPPC, PACNBIBSPPC
            0xD503_233F | 0xD503_237F | 0xDAC1_A3FE | 0xDAC1_A7FE | 0xDAC1_83FE | 0xDAC1_87FE => {
                Prologue::Strong
            }
            // STP x29, x30, [sp, #-N]!
            _ if w & 0xFFC0_7FFF == 0xA980_7BFD => Prologue::Strong,
            // SUB sp, sp, #imm (unshifted; `#imm, lsl #12` follows a stack-probe call inside
            // large-frame prologues)
            _ if w & 0xFFC0_03FF == 0xD100_03FF => Prologue::Weak,
            // STP Xa, Xb, [sp, #-N]!
            _ if w & 0xFFC0_03E0 == 0xA980_03E0 => Prologue::Weak,
            // STR Xt, [sp, #-N]!
            _ if w & 0xFFE0_0FE0 == 0xF800_0FE0 => Prologue::Weak,
            _ => Prologue::None,
        }
    }

    fn mask_relocation(&self, insn: &mut DecodedInsn, lo: usize, hi: usize) {
        match relocated_field(insn.word()) {
            Some(field) => insn.mask_word_bits(field),
            None => insn.mask_bytes(lo, hi),
        }
    }
}

/// System instructions that ordinary compiled user code does not contain.
fn is_rare_word(w: u32) -> bool {
    // System instruction class: 1101 0101 00xx ...
    if w & 0xFFC0_0000 != 0xD500_0000 {
        // HVC, SMC, DCPS, ERET, DRPS
        return matches!(w & 0xFFE0_001F, 0xD400_0002 | 0xD400_0003)
            || w & 0xFFE0_001C == 0xD4A0_0000
            || matches!(w, 0xD69F_03E0 | 0xD6BF_03E0);
    }
    let op0 = (w >> 19) & 0x3;
    // Hints, barriers, CLREX, and PSTATE writes (op0 = 0) are ordinary.
    if op0 == 0 {
        return false;
    }
    // SYS/SYSL (op0 = 1): DC/IC maintenance appears in user code (cache flush in JITs) but is
    // rare; AT/TLBI are privileged.
    if op0 == 1 {
        return true;
    }
    // MRS/MSR (op0 = 2 or 3): accept the registers EL0 code uses.
    let sysreg = (w >> 5) & 0x7FFF;
    !matches!(
        sysreg,
        // o0:op1:CRn:CRm:op2 of NZCV, FPCR, FPSR, FPMR, TPIDR_EL0, TPIDRRO_EL0, CNTVCT_EL0,
        // CNTFRQ_EL0, CTR_EL0, DCZID_EL0, MIDR_EL1, TPIDR2_EL0, SVCR, RNDR, RNDRRS, DIT, SSBS, TCO
        0x5A10
            | 0x5A20
            | 0x5A21
            | 0x5A22
            | 0x5E82
            | 0x5E83
            | 0x5F02
            | 0x5F00
            | 0x5801
            | 0x5807
            | 0x4000
            | 0x5E85
            | 0x5A12
            | 0x5920
            | 0x5921
            | 0x5A15
            | 0x5A16
            | 0x5A17
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn written_gprs_lse_atomics() {
        let dec = Aarch64Decoder;
        // `swp x9, x1, [x10]` -> writes Rt = x1 (NOT Rs = x9)
        let swp = dec.decode(0x1000, &0xf829_8141u32.to_le_bytes());
        assert_eq!(swp.gpr_writes, 1 << 1);

        // `ldadd x9, x1, [x10]` -> writes Rt = x1 (NOT Rs = x9)
        let ldadd = dec.decode(0x1000, &0xf829_0141u32.to_le_bytes());
        assert_eq!(ldadd.gpr_writes, 1 << 1);

        // `stadd x9, [x10]` (`ldadd x9, xzr, [x10]`) -> writes no GPR (Rt = 31)
        let stadd = dec.decode(0x1000, &0xf829_015fu32.to_le_bytes());
        assert_eq!(stadd.gpr_writes, 0);

        // `ldsetb w9, w3, [x10]` -> writes Rt = w3
        let ldsetb = dec.decode(0x1000, &0x3829_3143u32.to_le_bytes());
        assert_eq!(ldsetb.gpr_writes, 1 << 3);

        // `cas x9, x1, [x10]` -> writes Rs = x9
        let cas = dec.decode(0x1000, &0xc8a9_7d41u32.to_le_bytes());
        assert_eq!(cas.gpr_writes, 1 << 9);

        // `casp x2, x3, x4, x5, [x10]` -> writes Rs = x2 AND Rs + 1 = x3
        let casp = dec.decode(0x1000, &0x4822_7d44u32.to_le_bytes());
        assert_eq!(casp.gpr_writes, (1 << 2) | (1 << 3));

        // `casp x30, xzr, x4, x5, [x10]` -> writes Rs = x30 only (Rs + 1 = 31 is xzr)
        let casp_x30 = dec.decode(0x1000, &0x483e_7d44u32.to_le_bytes());
        assert_eq!(casp_x30.gpr_writes, 1 << 30);
    }
}
