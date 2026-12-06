//! INV-ID-2 and the exact `fn_content_hash` v1 layout.

use sha2::{Digest, Sha256};

use super::asm::*;
use crate::{
    Analysis, AnalysisInput, Decoder, FN_HASH_ALG_V1, Function, Isa, MemRefKind, Seed, SeedKind,
    X86_64Decoder, analyze, analyze_code_section, decoder_for, fn_content_hash_v1,
};

fn seed(va: u64) -> Seed {
    Seed {
        va,
        kind: SeedKind::Symbol,
    }
}

fn func(a: &Analysis, entry: u64) -> &Function {
    a.function(entry)
        .unwrap_or_else(|| panic!("no function at {entry:#x}; have {:x?}", a.entries()))
}

fn raw_bytes(f: &Function) -> Vec<u8> {
    f.insns().flat_map(|i| i.raw().to_vec()).collect()
}

/// Offsets of blocks from the entry and their instruction counts.
fn shape(f: &Function) -> Vec<(u64, usize)> {
    f.blocks
        .iter()
        .map(|b| (b.start_va.wrapping_sub(f.entry_va), b.insns.len()))
        .collect()
}

// ---- (a) byte-identical stubs at different addresses ----------------------------------------

#[test]
fn identical_stubs_have_equal_hashes_and_distinct_identities() {
    let mut a = Asm::new(0x1000);
    for name in ["stub1", "stub2"] {
        a.align(0x40, 0xCC)
            .label(name)
            .raw(ENDBR64)
            .raw(MOV_EAX_1)
            .call(T::L("helper"))
            .raw(RET_X86);
    }
    a.align(0x40, 0xCC)
        .label("helper")
        .raw(XOR_EAX)
        .raw(RET_X86);
    let code = a.finish();
    let (s1, s2, h) = (a.addr("stub1"), a.addr("stub2"), a.addr("helper"));
    let an = analyze_code_section(Isa::X86_64, a.base, &code, &[seed(s1), seed(s2)], &[]);

    let (f1, f2) = (func(&an, s1), func(&an, s2));
    assert_ne!(f1.entry_va, f2.entry_va, "identity is the entry address");
    assert_ne!(raw_bytes(f1), raw_bytes(f2), "call displacements differ");
    assert_eq!(f1.content_hash, f2.content_hash);
    assert_eq!(f1.content_hash.alg_version, FN_HASH_ALG_V1);
    assert_ne!(f1.content_hash, func(&an, h).content_hash);
    // the helper was discovered through the calls
    assert_eq!(
        f1.calls.iter().map(|c| c.target).collect::<Vec<_>>(),
        vec![Some(h)]
    );
}

// ---- (b) same x86-64 function linked at two base addresses ----------------------------------

struct X86Link {
    code: Vec<u8>,
    base: u64,
    f: u64,
    g: u64,
    data: u64,
}

fn link_x86(base: u64, gap: usize, data_off: u64) -> X86Link {
    let data = base + data_off;
    let mut a = Asm::new(base);
    a.label("f")
        .raw(ENDBR64)
        .raw(PUSH_RBP_MOV_RBP_RSP)
        .raw(SUB_RSP_18)
        .lea_rip(7, T::A(data)) // lea rdi, [rip+data]
        .mov_rip(0, T::A(data + 0x100)) // mov rax, [rip+got]
        .call(T::L("g"))
        .raw(TEST_EAX)
        .jcc8(CC_E, T::L("else"))
        .call_rip(T::A(data + 0x108)) // call [rip+iat]
        .jmp8(T::L("join"))
        .label("else")
        .raw(XOR_EAX)
        .label("loop")
        .raw(ADD_EAX_1)
        .raw(CMP_EAX_10)
        .jcc(CC_L, T::L("loop"))
        .label("join")
        .raw(ADD_RSP_18)
        .raw(LEAVE_RET)
        .pad(gap, 0xCC)
        .align(16, 0xCC)
        .label("g")
        .raw(PUSH_RBP_MOV_RBP_RSP)
        .raw(MOV_EAX_1)
        .raw(POP_RBP_RET);
    let code = a.finish();
    X86Link {
        base,
        f: a.addr("f"),
        g: a.addr("g"),
        code,
        data,
    }
}

#[test]
fn x86_function_hash_is_stable_across_link_addresses() {
    let l1 = link_x86(0x40_1000, 0, 0x2000);
    let l2 = link_x86(0x1_0000_4000, 0x300, 0x7FF0);
    let a1 = analyze_code_section(Isa::X86_64, l1.base, &l1.code, &[seed(l1.f)], &[]);
    let a2 = analyze_code_section(Isa::X86_64, l2.base, &l2.code, &[seed(l2.f)], &[]);

    let (f1, f2) = (func(&a1, l1.f), func(&a2, l2.f));
    assert_ne!(
        raw_bytes(f1),
        raw_bytes(f2),
        "the two links differ in bytes"
    );
    assert_eq!(shape(f1), shape(f2));
    assert_eq!(f1.content_hash, f2.content_hash);
    // g was found through the call and is equal too
    assert_eq!(func(&a1, l1.g).content_hash, func(&a2, l2.g).content_hash);

    // References resolve to each link's own addresses.
    for (f, l) in [(f1, &l1), (f2, &l2)] {
        let targets: Vec<(u64, MemRefKind)> = f.xrefs.iter().map(|x| (x.to_va, x.kind)).collect();
        assert_eq!(
            targets,
            vec![
                (l.data, MemRefKind::RipRelative),
                (l.data + 0x100, MemRefKind::RipRelative),
                (l.data + 0x108, MemRefKind::RipRelative),
            ]
        );
    }

    // Blocks: entry, iat-call, else, loop, join.
    assert_eq!(f1.blocks.len(), 5);
    // A semantic change in g changes its hash.
    let mut l3 = link_x86(0x40_1000, 0, 0x2000);
    let off = (l3.g - l3.base) as usize + PUSH_RBP_MOV_RBP_RSP.len() + 1;
    l3.code[off] = 2; // mov eax, 2
    let a3 = analyze_code_section(Isa::X86_64, l3.base, &l3.code, &[seed(l3.f)], &[]);
    assert_ne!(func(&a3, l3.g).content_hash, func(&a1, l1.g).content_hash);
    assert_eq!(func(&a3, l3.f).content_hash, f1.content_hash);
}

// ---- (c) same AArch64 function linked at two base addresses ---------------------------------

struct A64Link {
    code: Vec<u8>,
    base: u64,
    f: u64,
    g: u64,
    data: u64,
    got: u64,
}

fn link_a64(base: u64, gap_words: usize, data: u64, got: u64) -> A64Link {
    let mut a = Asm::new(base);
    a.label("f")
        .w(PACIASP)
        .w(STP_FP_LR)
        .w(MOV_FP_SP)
        .adrp(8, T::A(data))
        .cbz_x(0, T::L("skip"))
        // block 2: consumes x8 defined in block 1
        .add_lo12(0, 8, T::A(data))
        .ldr_lo12(1, 8, T::A(data + 8))
        .bl(T::L("g"))
        .w(CMP_X0_0)
        .b_cond(NE, T::L("skip"))
        // block 3
        .adrp(9, T::A(got))
        .ldr_lo12(9, 9, T::A(got))
        .w(0xD63F_0120) // blr x9
        .label("skip")
        .w(LDP_FP_LR)
        .w(AUTIASP)
        .w(RET);
    for _ in 0..gap_words {
        a.w(NOP);
    }
    a.label("g").w(BTI_C).w(MOV_X0_1).w(RETAA);
    let code = a.finish();
    A64Link {
        base,
        f: a.addr("f"),
        g: a.addr("g"),
        code,
        data,
        got,
    }
}

#[test]
fn arm64_function_hash_is_stable_across_link_addresses() {
    let l1 = link_a64(0x1_0000_0000, 0, 0x1_0000_8010, 0x1_0001_0000);
    let l2 = link_a64(0x40_0000, 5, 0x52_3458, 0x40_4FF8);
    let a1 = analyze_code_section(Isa::Aarch64, l1.base, &l1.code, &[seed(l1.f)], &[]);
    let a2 = analyze_code_section(Isa::Aarch64, l2.base, &l2.code, &[seed(l2.f)], &[]);

    let (f1, f2) = (func(&a1, l1.f), func(&a2, l2.f));
    assert_ne!(raw_bytes(f1), raw_bytes(f2));
    assert_eq!(shape(f1), shape(f2));
    assert_eq!(f1.content_hash, f2.content_hash);
    assert_eq!(func(&a1, l1.g).content_hash, func(&a2, l2.g).content_hash);

    for (f, l) in [(f1, &l1), (f2, &l2)] {
        let pairs: Vec<(u64, bool)> = f
            .xrefs
            .iter()
            .filter(|x| x.kind == MemRefKind::PagePair)
            .map(|x| (x.to_va, x.addr_taken))
            .collect();
        assert_eq!(
            pairs,
            vec![(l.data, true), (l.data + 8, false), (l.got, false)]
        );
        assert!(f.xrefs.iter().all(|x| x.kind != MemRefKind::PageBase));
        assert_eq!(f.calls.len(), 2, "bl g and blr x9");
    }
    // Blocks: entry .. cbz, add .. b.ne, adrp .. blr, skip.
    assert_eq!(f1.blocks.len(), 4);
}

#[test]
fn arm64_adrp_pairing_is_a_must_analysis() {
    // On one path x8 is overwritten before the join, so the ADD at the join is not paired and its
    // immediate stays in the hash.
    let build = |lo12_target: u64| {
        let mut a = Asm::new(0x1000);
        a.adrp(8, T::A(0x5000))
            .cbz_x(0, T::L("join"))
            .w(0xD280_0028) // mov x8, #1
            .label("join")
            .add_lo12(0, 8, T::A(lo12_target))
            .w(RET);
        a.finish()
    };
    let c1 = build(0x5010);
    let c2 = build(0x5020);
    let a1 = analyze_code_section(Isa::Aarch64, 0x1000, &c1, &[seed(0x1000)], &[]);
    let a2 = analyze_code_section(Isa::Aarch64, 0x1000, &c2, &[seed(0x1000)], &[]);
    let f1 = func(&a1, 0x1000);
    assert!(f1.xrefs.iter().all(|x| x.kind != MemRefKind::PagePair));
    assert!(
        f1.xrefs
            .iter()
            .any(|x| x.kind == MemRefKind::PageBase && x.to_va == 0x5000)
    );
    assert_ne!(f1.content_hash, func(&a2, 0x1000).content_hash);
}

#[test]
fn arm64_pairing_stops_at_calls() {
    // x8 is caller-saved: after `bl`, the ADD is not paired. x19 is callee-saved and survives.
    let mut a = Asm::new(0x2000);
    a.adrp(8, T::A(0x9000))
        .adrp(19, T::A(0xA000))
        .bl(T::L("callee"))
        .add_lo12(0, 8, T::A(0x9010))
        .add_lo12(1, 19, T::A(0xA020))
        .w(RET)
        .label("callee")
        .w(RET);
    let code = a.finish();
    let an = analyze_code_section(Isa::Aarch64, 0x2000, &code, &[seed(0x2000)], &[]);
    let f = func(&an, 0x2000);
    let pairs: Vec<u64> = f
        .xrefs
        .iter()
        .filter(|x| x.kind == MemRefKind::PagePair)
        .map(|x| x.to_va)
        .collect();
    assert_eq!(pairs, vec![0xA020]);
}

// ---- (d) relocated operands -----------------------------------------------------------------

fn x86_object(imm32: u32, imm64: u64, call_disp: u32) -> Vec<u8> {
    let mut code = Vec::new();
    code.extend_from_slice(PUSH_RBP_MOV_RBP_RSP);
    code.push(0xBF); // mov edi, imm32       @4, imm @5
    code.extend_from_slice(&imm32.to_le_bytes());
    code.push(0xE8); // call rel32           @9, disp @10
    code.extend_from_slice(&call_disp.to_le_bytes());
    code.extend_from_slice(&[0x48, 0xB8]); // movabs rax, imm64  @14, imm @16
    code.extend_from_slice(&imm64.to_le_bytes());
    code.extend_from_slice(POP_RBP_RET);
    code
}

#[test]
fn relocated_x86_operands_are_zeroed() {
    let base = 0x1000;
    let relocs = [(base + 5, 4u8), (base + 10, 4), (base + 16, 8)];
    let o1 = x86_object(0x60_1040, 0x1122_3344_5566_7788, 0x100);
    let o2 = x86_object(0x7000_1000, 0x0102_0304_0506_0708, 0x2000);

    let with = |code: &[u8]| {
        analyze_code_section(Isa::X86_64, base, code, &[seed(base)], &relocs)
            .function(base)
            .unwrap()
            .clone()
    };
    let without = |code: &[u8]| {
        analyze_code_section(Isa::X86_64, base, code, &[seed(base)], &[])
            .function(base)
            .unwrap()
            .clone()
    };
    let (f1, f2) = (with(&o1), with(&o2));
    assert_eq!(f1.content_hash, f2.content_hash);
    assert_ne!(without(&o1).content_hash, without(&o2).content_hash);

    let insns: Vec<_> = f1.insns().collect();
    assert_eq!(&insns[2].normalized()[..5], &[0xBF, 0, 0, 0, 0]);
    assert_eq!(
        &insns[4].normalized()[..10],
        &[0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    // Unrelocated bytes stay intact.
    assert_eq!(&insns[0].normalized()[..1], &[0x55]);
}

#[test]
fn relocated_arm64_operands_zero_only_the_field() {
    let dec = decoder_for(Isa::Aarch64);
    // movz x0, #0x1234 with a MOVW relocation: only imm16 is cleared
    let mut movz = dec.decode(0x1000, &0xD282_4680u32.to_le_bytes());
    dec.mask_relocation(&mut movz, 0, 4);
    assert_eq!(&movz.normalized()[..4], &0xD280_0000u32.to_le_bytes());
    // add x0, x1, #0x123 with a PAGEOFF relocation: only imm12 is cleared
    let mut add = dec.decode(0x1000, &0x9104_8C20u32.to_le_bytes());
    dec.mask_relocation(&mut add, 0, 4);
    assert_eq!(&add.normalized()[..4], &0x9100_0020u32.to_le_bytes());
    // An unknown class falls back to the covered bytes.
    let mut orr = dec.decode(0x1000, &0xAA02_0020u32.to_le_bytes());
    dec.mask_relocation(&mut orr, 2, 4);
    assert_eq!(&orr.normalized()[..4], &[0x20, 0x00, 0x00, 0x00]);

    // Through the analysis: two objects that differ only in a relocated movz hash the same.
    let obj = |imm: u32| {
        let mut a = Asm::new(0x4000);
        a.w(0xD280_0000 | (imm << 5)).w(RET);
        a.finish()
    };
    let relocs = [(0x4000u64, 4u8)];
    let h = |code: &[u8]| {
        analyze_code_section(Isa::Aarch64, 0x4000, code, &[seed(0x4000)], &relocs)
            .function(0x4000)
            .unwrap()
            .content_hash
    };
    assert_eq!(h(&obj(0x1111)), h(&obj(0x2222)));
}

#[test]
fn x86_mask_relocation_is_bytewise() {
    let d = X86_64Decoder;
    let mut insn = d.decode(0, &[0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8]);
    d.mask_relocation(&mut insn, 2, 6);
    assert_eq!(
        &insn.normalized()[..10],
        &[0x48, 0xB8, 0, 0, 0, 0, 5, 6, 7, 8]
    );
}

// ---- exact algorithm ------------------------------------------------------------------------

#[test]
fn hash_matches_the_specified_byte_layout() {
    let l = link_x86(0x40_1000, 0, 0x2000);
    let an = analyze_code_section(Isa::X86_64, l.base, &l.code, &[seed(l.f)], &[]);
    let f = func(&an, l.f);

    let mut h = Sha256::new();
    h.update(b"lyse-fnhash-v1");
    h.update(b"x86_64");
    h.update((f.blocks.len() as u32).to_le_bytes());
    for b in &f.blocks {
        h.update((b.start_va - f.entry_va).to_le_bytes());
        h.update((b.insns.len() as u32).to_le_bytes());
        for i in &b.insns {
            let n: Vec<u8> = i
                .raw()
                .iter()
                .zip(&i.norm_mask)
                .map(|(b, m)| b & m)
                .collect();
            h.update(&n);
        }
    }
    let expected: [u8; 32] = h.finalize().into();
    assert_eq!(f.content_hash.hash, expected);

    // Block order in the input does not matter: blocks are sorted by start address.
    let mut reversed = f.blocks.clone();
    reversed.reverse();
    assert_eq!(
        fn_content_hash_v1(Isa::X86_64, f.entry_va, &reversed),
        f.content_hash
    );
    // The ISA is part of the domain.
    assert_ne!(
        fn_content_hash_v1(Isa::Aarch64, f.entry_va, &f.blocks),
        f.content_hash
    );
    assert_eq!(f.content_hash.to_hex().len(), 64);
}

#[test]
fn analysis_is_deterministic() {
    let l = link_x86(0x40_1000, 0x20, 0x2000);
    let mut input = AnalysisInput::new(Isa::X86_64, l.base, &l.code);
    input.seeds = vec![seed(l.g), seed(l.f), seed(l.g)];
    let a1 = analyze(&input);
    input.seeds.reverse();
    let a2 = analyze(&input);
    assert_eq!(a1.functions, a2.functions);
}
