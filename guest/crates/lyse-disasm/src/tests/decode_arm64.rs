use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv8::a64::{InstDecoder, Operand};

use super::asm::*;
use crate::{Aarch64Decoder, Decoder, FlowKind, MNEMONIC_UNKNOWN, MemRefKind, PageOp, Prologue};

const D: Aarch64Decoder = Aarch64Decoder;

fn dec(va: u64, w: u32) -> crate::DecodedInsn {
    D.decode(va, &w.to_le_bytes())
}

fn masked_word(insn: &crate::DecodedInsn) -> u32 {
    let n = insn.normalized();
    u32::from_le_bytes([n[0], n[1], n[2], n[3]])
}

#[test]
fn direct_branches_targets_and_masks() {
    let va = 0x1_0000_4000;
    let mut a = Asm::new(va);
    a.label("top")
        .bl(T::A(va + 0x1234))
        .b(T::A(va - 0x40_0000))
        .b_cond(NE, T::L("top"))
        .cbz_x(3, T::A(va + 0x7FFFC))
        .cbnz_w(4, T::A(va + 0x10))
        .tbnz(5, 33, T::A(va - 0x20))
        .b_cond(0xE, T::A(va + 0x100)); // b.al
    let code = a.finish();
    let words: Vec<u32> = code
        .chunks(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let at = |i: usize| va + 4 * i as u64;

    let bl = dec(at(0), words[0]);
    assert_eq!(bl.flow, FlowKind::Call(Some(va + 0x1234)));
    assert_eq!(masked_word(&bl), 0x9400_0000);

    let b = dec(at(1), words[1]);
    assert_eq!(b.flow, FlowKind::UncondBranch(Some(va - 0x40_0000)));
    assert_eq!(masked_word(&b), 0x1400_0000);

    let bne = dec(at(2), words[2]);
    assert_eq!(bne.flow, FlowKind::CondBranch(Some(va)));
    assert_eq!(masked_word(&bne), 0x5400_0001);

    let cbz = dec(at(3), words[3]);
    assert_eq!(cbz.flow, FlowKind::CondBranch(Some(va + 0x7FFFC)));
    assert_eq!(masked_word(&cbz), 0xB400_0003);

    let cbnz = dec(at(4), words[4]);
    assert_eq!(cbnz.flow, FlowKind::CondBranch(Some(va + 0x10)));

    let tbnz = dec(at(5), words[5]);
    assert_eq!(tbnz.flow, FlowKind::CondBranch(Some(va - 0x20)));
    // bit number (b5:b40) and Rt survive, imm14 is zeroed
    assert_eq!(masked_word(&tbnz), 0xB708_0005);

    let bal = dec(at(6), words[6]);
    assert_eq!(bal.flow, FlowKind::UncondBranch(Some(va + 0x100)));
}

/// The raw classifier and `yaxpeax-arm` are independent decoders; their PC-relative targets
/// must agree on every PC-relative form.
#[test]
fn raw_targets_agree_with_yaxpeax() {
    let va = 0x40_0ffc;
    let mut a = Asm::new(va);
    a.bl(T::A(va + 0x800_0000 - 4))
        .b(T::A(0x40_0000))
        .b_cond(EQ, T::A(va - 0x1000))
        .cbz_x(0, T::A(va + 0x4000))
        .tbnz(1, 7, T::A(va + 0x1FFC))
        .adr(2, T::A(va + 0x12345))
        .adrp(3, T::A(0x8765_4321))
        .ldr_lit(4, T::A(va + 0x400));
    let code = a.finish();
    for (i, chunk) in code.chunks(4).enumerate() {
        let pc = va + 4 * i as u64;
        let w = u32::from_le_bytes(chunk.try_into().unwrap());
        let ours = dec(pc, w);
        let theirs = InstDecoder::default()
            .decode(&mut U8Reader::new(chunk))
            .expect("yaxpeax decodes");
        let off = theirs
            .operands
            .iter()
            .find_map(|o| match *o {
                Operand::PCOffset(off) => Some(off),
                _ => None,
            })
            .expect("PC-relative operand");
        let expected = match ours.page_op {
            PageOp::Def { page, .. } => {
                assert_eq!(page, (pc & !0xFFF).wrapping_add(off as u64));
                continue;
            }
            _ => pc.wrapping_add(off as u64),
        };
        let got = match ours.flow {
            FlowKind::Call(Some(t))
            | FlowKind::UncondBranch(Some(t))
            | FlowKind::CondBranch(Some(t)) => t,
            _ => ours.mem_refs[0].target,
        };
        assert_eq!(got, expected, "word {w:08x} at {pc:#x}");
        assert_ne!(ours.mnemonic_id, MNEMONIC_UNKNOWN);
    }
}

#[test]
fn indirect_returns_and_pac_forms() {
    let va = 0x1000;
    let cases: &[(u32, FlowKind)] = &[
        (RET, FlowKind::Return),
        (0xD65F_0220, FlowKind::Return), // ret x17
        (RETAA, FlowKind::Return),
        (RETAB, FlowKind::Return),
        (0xD69F_0BFF, FlowKind::Return), // eretaa
        (BLR_X8, FlowKind::IndirectCall),
        (0xD73F_0909, FlowKind::IndirectCall), // blraa x8, x9
        (0xD73F_0D09, FlowKind::IndirectCall), // blrab x8, x9
        (0xD63F_091F, FlowKind::IndirectCall), // blraaz x8
        (BR_X16, FlowKind::IndirectBranch),
        (0xD71F_0A11, FlowKind::IndirectBranch), // braa x16, x17
        (0xD71F_0E11, FlowKind::IndirectBranch), // brab x16, x17
        (0xD61F_0A1F, FlowKind::IndirectBranch), // braaz x16
        (PACIASP, FlowKind::Fallthrough),
        (AUTIASP, FlowKind::Fallthrough),
        (PACIBSP, FlowKind::Fallthrough),
        (AUTIBSP, FlowKind::Fallthrough),
        (BTI_C, FlowKind::Fallthrough),
        (BTI_J, FlowKind::Fallthrough),
        (0xD503_249F | 0x40, FlowKind::Fallthrough), // bti jc
        (0xD503_23DF, FlowKind::Fallthrough),        // autiaz
        (0xD503_20FF, FlowKind::Fallthrough),        // xpaclri
        (NOP, FlowKind::Fallthrough),
        (0xD400_0001, FlowKind::Fallthrough), // svc #0
        (BRK_1, FlowKind::Trap),
        (0xD440_0000, FlowKind::Trap), // hlt #0
        (0x0000_0000, FlowKind::Trap), // udf #0
        (0x0000_BEEF, FlowKind::Trap), // udf #0xbeef
    ];
    for &(w, flow) in cases {
        let insn = dec(va, w);
        assert_eq!(insn.flow, flow, "word {w:08x}");
        assert!(insn.is_valid());
        assert_eq!(insn.len, 4);
        // No PC-relative fields: the normalized word is the raw word.
        assert_eq!(masked_word(&insn), w, "word {w:08x}");
    }
}

#[test]
fn adr_adrp_and_literal_references() {
    let va = 0x40_1234 & !3;
    let mut a = Asm::new(va);
    a.adr(0, T::A(va + 0x55))
        .adrp(8, T::A(0x60_2ABC))
        .ldr_lit(1, T::A(va + 0x80))
        .add_lo12(8, 8, T::A(0x60_2ABC))
        .ldr_lo12(9, 8, T::A(0x60_2AB8));
    let code = a.finish();
    let w = |i: usize| u32::from_le_bytes(code[4 * i..4 * i + 4].try_into().unwrap());

    let adr = dec(va, w(0));
    assert_eq!(adr.mem_refs[0].target, va + 0x55);
    assert_eq!(adr.mem_refs[0].kind, MemRefKind::PcRelative);
    assert!(adr.mem_refs[0].addr_taken);
    assert_eq!(masked_word(&adr), 0x1000_0000);

    let adrp = dec(va + 4, w(1));
    assert_eq!(
        adrp.page_op,
        PageOp::Def {
            reg: 8,
            page: 0x60_2000
        }
    );
    assert_eq!(masked_word(&adrp), 0x9000_0008);
    assert_eq!(adrp.gpr_writes, 1 << 8);

    let lit = dec(va + 8, w(2));
    assert_eq!(lit.mem_refs[0].target, va + 8 + 0x78);
    assert!(!lit.mem_refs[0].addr_taken);
    assert_eq!(masked_word(&lit), 0x5800_0001);

    // ADD and LDR carry their page offset but are only masked once paired by the analysis.
    let add = dec(va + 12, w(3));
    assert_eq!(
        add.page_op,
        PageOp::Use {
            base: 8,
            offset: 0xABC,
            field_mask: 0x003F_FC00,
            addr: true
        }
    );
    assert_eq!(masked_word(&add), w(3));
    let ldr = dec(va + 16, w(4));
    assert_eq!(
        ldr.page_op,
        PageOp::Use {
            base: 8,
            offset: 0xAB8,
            field_mask: 0x003F_FC00,
            addr: false
        }
    );
    assert_eq!(ldr.gpr_writes, 1 << 9);
}

#[test]
fn sve_and_sme_are_valid_fp_simd() {
    // add z0.d, z1.d, z2.d (SVE): yaxpeax-arm 0.5 reports IncompleteDecoder
    let sve = dec(0x1000, 0x04E2_0020);
    assert!(sve.is_valid());
    assert_eq!(sve.flow, FlowKind::Fallthrough);
    assert_eq!(sve.mnemonic_id, MNEMONIC_UNKNOWN);
    assert!(sve.is_fp_simd);
    // smstart (SME)
    let sme = dec(0x1000, 0xD503_477F);
    assert!(sme.is_valid());
}

#[test]
fn truncated_word_is_invalid() {
    assert_eq!(D.decode(0x1000, &[0x1F, 0x20]).flow, FlowKind::Invalid);
}

#[test]
fn padding_and_prologues() {
    assert_eq!(D.padding_len(&NOP.to_le_bytes()), 4);
    assert_eq!(D.padding_len(&[0; 4]), 4);
    assert_eq!(D.padding_len(&RET.to_le_bytes()), 0);
    assert_eq!(D.prologue(&BTI_C.to_le_bytes()), Prologue::LandingPad);
    assert_eq!(D.prologue(&BTI_J.to_le_bytes()), Prologue::None);
    assert_eq!(D.prologue(&PACIASP.to_le_bytes()), Prologue::Strong);
    assert_eq!(D.prologue(&PACIBSP.to_le_bytes()), Prologue::Strong);
    assert_eq!(D.prologue(&STP_FP_LR.to_le_bytes()), Prologue::Strong);
    // stp x29, x30, [sp, #-96]!
    assert_eq!(D.prologue(&0xA9BA_7BFDu32.to_le_bytes()), Prologue::Strong);
    // sub sp, sp, #0x40
    assert_eq!(D.prologue(&0xD101_03FFu32.to_le_bytes()), Prologue::Weak);
    // sub sp, sp, #1, lsl #12 (after ___chkstk_darwin inside a prologue)
    assert_eq!(D.prologue(&0xD140_07FFu32.to_le_bytes()), Prologue::None);
    // stp x20, x19, [sp, #-32]!
    assert_eq!(D.prologue(&0xA9BE_4FF4u32.to_le_bytes()), Prologue::Weak);
    // str x30, [sp, #-16]!
    assert_eq!(D.prologue(&0xF81F_0FFEu32.to_le_bytes()), Prologue::Weak);
    assert_eq!(D.prologue(&MOV_X0_1.to_le_bytes()), Prologue::None);
}

#[test]
fn rare_system_instructions() {
    // msr daifset, #2 is PSTATE (op0 = 0): ordinary
    assert!(!dec(0x1000, 0xD503_42DF).rare);
    // mrs x0, tpidr_el0 / mrs x0, fpcr: ordinary
    assert!(!dec(0x1000, 0xD53B_D040).rare);
    assert!(!dec(0x1000, 0xD53B_4400).rare);
    // mrs x0, sctlr_el1: privileged
    assert!(dec(0x1000, 0xD538_1000).rare);
    // tlbi vmalle1
    assert!(dec(0x1000, 0xD508_871F).rare);
    // hvc #0, eret
    assert!(dec(0x1000, 0xD400_0002).rare);
    assert!(dec(0x1000, 0xD69F_03E0).rare);
    // svc #0 is ordinary
    assert!(!dec(0x1000, 0xD400_0001).rare);
}

#[test]
fn newer_extensions_rejected_by_yaxpeax_still_decode() {
    for (name, w) in [
        ("addpt x0, x1, x2 (FEAT_CPA)", 0x9A02_2020u32),
        ("subpt x0, x1, x2 (FEAT_CPA)", 0xDA02_2020),
        ("umax x0, x1, x2 (FEAT_CSSC)", 0x9AC2_6420),
    ] {
        let insn = dec(0x1000, w);
        assert!(insn.is_valid(), "{name}");
        assert_eq!(insn.flow, FlowKind::Fallthrough, "{name}");
        assert_eq!(insn.mnemonic_id, MNEMONIC_UNKNOWN, "{name}");
        assert_eq!(insn.gpr_writes, 1, "{name}: writes x0");
    }
    // Unallocated top-level groups stay invalid.
    assert!(!dec(0x1000, 0x0200_0000).is_valid());
    assert!(!dec(0x1000, 0x0600_0000).is_valid());
}

#[test]
fn pauth_lr_forms() {
    // PACIBSPPC / PACIASPPC are function prologues
    assert_eq!(D.prologue(&0xDAC1_A7FEu32.to_le_bytes()), Prologue::Strong);
    assert_eq!(D.prologue(&0xDAC1_A3FEu32.to_le_bytes()), Prologue::Strong);
    // AUTIASPPC <label> and RETABSPPC <label> carry a PC-relative imm16
    for (w, flow, name) in [
        (
            0xF380_001F | (0x1234 << 5),
            FlowKind::Fallthrough,
            "autiasppc",
        ),
        (
            0xF3A0_001F | (0x0042 << 5),
            FlowKind::Fallthrough,
            "autibsppc",
        ),
        (0x5500_001F | (0xFFFE << 5), FlowKind::Return, "retaasppc"),
        (0x5520_001F | (0x0007 << 5), FlowKind::Return, "retabsppc"),
    ] {
        let insn = dec(0x1000, w);
        assert!(insn.is_valid(), "{name}");
        assert_eq!(insn.flow, flow, "{name}");
        assert_eq!(masked_word(&insn), w & !0x001F_FFE0, "{name}");
        let theirs = InstDecoder::default()
            .decode(&mut U8Reader::new(&w.to_le_bytes()))
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(format!("{:?}", theirs.opcode).to_lowercase(), name);
    }
}
