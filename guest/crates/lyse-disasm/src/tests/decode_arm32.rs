//! AArch32 (A32 and T32) decoding and analysis. Encodings are from LLVM 21 (`llvm-mc` via clang,
//! linked at 0x10000).

use crate::{
    AnalysisInput, Arm32Decoder, Decoder, FlowKind, Isa, MemRefKind, Prologue, Seed, SeedKind,
    ThumbDecoder, analyze,
};

fn a32(va: u64, word: u32) -> crate::DecodedInsn {
    let insn = Arm32Decoder.decode(va, &word.to_le_bytes());
    assert!(insn.is_valid(), "invalid A32 word {word:08x}");
    assert_eq!(insn.len, 4);
    insn
}

/// Decode a T32 instruction given as its halfwords in order.
fn t32(va: u64, halfwords: &[u16]) -> crate::DecodedInsn {
    let bytes: Vec<u8> = halfwords.iter().flat_map(|h| h.to_le_bytes()).collect();
    let insn = ThumbDecoder.decode(va, &bytes);
    assert!(insn.is_valid(), "invalid T32 {halfwords:04x?}");
    assert_eq!(
        usize::from(insn.len),
        bytes.len(),
        "length of {halfwords:04x?}"
    );
    insn
}

#[test]
fn a32_flows_targets_and_conditions() {
    // bl a_tgt (0x10048)
    assert_eq!(
        a32(0x10000, 0xEB00_0010).flow,
        FlowKind::Call(Some(0x10048))
    );
    // blx t_tgt: a Thumb target carries the low bit
    assert_eq!(
        a32(0x10004, 0xFA00_0010).flow,
        FlowKind::Call(Some(0x1004D))
    );
    // bx lr, pop {r4, pc}, ldr pc, [sp], #4
    for w in [0xE12F_FF1E, 0xE8BD_8010, 0xE49D_F004] {
        let insn = a32(0x10008, w);
        assert_eq!(insn.flow, FlowKind::Return, "{w:08x}");
        assert!(!insn.conditional);
    }
    // bxeq lr: a conditional return
    let bxeq = a32(0x10014, 0x012F_FF1E);
    assert_eq!(bxeq.flow, FlowKind::Return);
    assert!(bxeq.conditional);
    // movne r0, #1
    let movne = a32(0x10018, 0x13A0_0001);
    assert_eq!(movne.flow, FlowKind::Fallthrough);
    assert!(movne.conditional);
    // beq / b a_tgt
    assert_eq!(
        a32(0x1001C, 0x0A00_0009).flow,
        FlowKind::CondBranch(Some(0x10048))
    );
    assert_eq!(
        a32(0x10020, 0xEA00_0008).flow,
        FlowKind::UncondBranch(Some(0x10048))
    );
    // blx r3, bx r3, ldr pc, [pc, r0, lsl #2] (an inline jump table)
    assert_eq!(a32(0x10024, 0xE12F_FF33).flow, FlowKind::IndirectCall);
    assert_eq!(a32(0x10028, 0xE12F_FF13).flow, FlowKind::IndirectBranch);
    let ldr_pc = a32(0x10044, 0xE79F_F100);
    assert_eq!(ldr_pc.flow, FlowKind::IndirectBranch);
    assert!(ldr_pc.mem_refs.is_empty());
    // udf #0
    assert_eq!(a32(0x10030, 0xE7F0_00F0).flow, FlowKind::Trap);
}

#[test]
fn a32_encodings_yaxpeax_does_not_handle_are_valid() {
    // nop (a hint yaxpeax-arm 0.5 decodes as invalid), uxtb r0, r1, movw r0, #0x1234
    for w in [0xE320_F000, 0xE6EF_0071, 0xE301_0234] {
        let insn = a32(0x10034, w);
        assert_eq!(insn.flow, FlowKind::Fallthrough, "{w:08x}");
        assert!(!insn.is_fp_simd, "{w:08x}");
    }
    // vadd.f32 s0, s1, s2
    assert!(a32(0x1003C, 0xEE30_0A81).is_fp_simd);
}

#[test]
fn literal_loads_use_the_aligned_pc() {
    // A32 ldr r0, [pc, #8] at 0x1002c reads 0x1002c + 8 + 8.
    let a = a32(0x1002C, 0xE59F_0008);
    assert_eq!(a.mem_refs.len(), 1);
    assert_eq!(a.mem_refs[0].target, 0x1003C);
    assert_eq!(a.mem_refs[0].kind, MemRefKind::PcRelative);
    // T32 ldr.w r0, [pc, #8] at 0x10064 reads Align(0x10064 + 4, 4) + 8.
    let t = t32(0x10064, &[0xF8DF, 0x0008]);
    assert_eq!(t.mem_refs.len(), 1);
    assert_eq!(t.mem_refs[0].target, 0x10070);
}

#[test]
fn t32_flows_and_interworking_calls() {
    // bl t_tgt stays in Thumb state; blx a_tgt switches to A32
    assert_eq!(
        t32(0x1004E, &[0xF7FF, 0xFFFD]).flow,
        FlowKind::Call(Some(0x1004D))
    );
    assert_eq!(
        t32(0x10052, &[0xF7FF, 0xEFFA]).flow,
        FlowKind::Call(Some(0x10048))
    );
    // bx lr, pop {r4, pc}
    assert_eq!(t32(0x1005A, &[0x4770]).flow, FlowKind::Return);
    assert_eq!(t32(0x1005C, &[0xBD10]).flow, FlowKind::Return);
    // tbb [pc, r0]
    assert_eq!(
        t32(0x1005E, &[0xE8DF, 0xF000]).flow,
        FlowKind::IndirectBranch
    );
    // udf #0
    assert_eq!(t32(0x10062, &[0xDE00]).flow, FlowKind::Trap);
    // beq.w / b t_tgt
    assert_eq!(
        t32(0x10068, &[0xF43F, 0xAFF0]).flow,
        FlowKind::CondBranch(Some(0x1004C))
    );
    assert_eq!(
        t32(0x1006C, &[0xE7EE]).flow,
        FlowKind::UncondBranch(Some(0x1004C))
    );
}

#[test]
fn aarch32_prologues() {
    // A32 push {r4, lr}; T16 push {r7, lr}
    assert_eq!(
        Arm32Decoder.prologue(&0xE92D_4010u32.to_le_bytes()),
        Prologue::Strong
    );
    assert_eq!(
        ThumbDecoder.prologue(&0xB580u16.to_le_bytes()),
        Prologue::Strong
    );
    assert_eq!(
        Arm32Decoder.prologue(&0xE3A0_0003u32.to_le_bytes()),
        Prologue::None
    );
}

/// An A32 function calls a Thumb function through `blx`. The Thumb function has an `ite ne`
/// block whose second instruction is a conditional `pop {r4, pc}`; the A32 function has a
/// conditional `bxeq lr`. Neither ends its function.
#[test]
fn interworking_and_conditional_returns_in_analysis() {
    const CODE: &str = "10402de9030000fa000050e31eff2f010300a0e31080bde8\
                        10b5012814bf401c10bd022010bd";
    let code: Vec<u8> = (0..CODE.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&CODE[i..i + 2], 16).unwrap())
        .collect();
    let mut input = AnalysisInput::new(Isa::Arm32, 0x10000, &code);
    input.seeds = vec![Seed {
        va: 0x10000,
        kind: SeedKind::EntryPoint,
    }];
    let a = analyze(&input);

    let arm = a.function(0x10000).expect("A32 function");
    assert_eq!(arm.isa, Isa::Arm32);
    let arm_insns: Vec<u64> = arm.insns().map(|i| i.va).collect();
    assert_eq!(
        arm_insns,
        [0x10000, 0x10004, 0x10008, 0x1000C, 0x10010, 0x10014]
    );
    assert!(
        arm.calls
            .iter()
            .any(|c| c.from_va == 0x10004 && c.target == Some(0x10018))
    );

    let thumb = a
        .function(0x10018)
        .expect("Thumb function found through blx");
    assert_eq!(thumb.isa, Isa::Thumb);
    let conditional: Vec<(u64, bool)> = thumb.insns().map(|i| (i.va, i.conditional)).collect();
    assert_eq!(
        conditional,
        [
            (0x10018, false),
            (0x1001A, false),
            (0x1001C, false),
            (0x1001E, true),
            (0x10020, true),
            (0x10022, false),
            (0x10024, false),
        ]
    );
    assert!(!thumb.has_invalid);
    assert_ne!(arm.content_hash, thumb.content_hash);
}
