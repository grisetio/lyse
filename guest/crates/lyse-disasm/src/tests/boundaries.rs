//! (e) Boundary, block, and call recovery on stripped code buffers.

use super::asm::*;
use crate::{
    Analysis, AnalysisInput, AnalysisOptions, CallKind, EntrySource, Function, Isa, Seed, SeedKind,
    analyze, analyze_code_section,
};

fn entry_seed(va: u64) -> Seed {
    Seed {
        va,
        kind: SeedKind::EntryPoint,
    }
}

fn func(a: &Analysis, entry: u64) -> &Function {
    a.function(entry)
        .unwrap_or_else(|| panic!("no function at {entry:#x}; have {:x?}", a.entries()))
}

fn block_starts(f: &Function) -> Vec<u64> {
    f.blocks.iter().map(|b| b.start_va).collect()
}

fn calls(f: &Function) -> Vec<(Option<u64>, CallKind)> {
    f.calls.iter().map(|c| (c.target, c.kind)).collect()
}

#[test]
fn x86_stripped_recovery() {
    let mut a = Asm::new(0x40_1000);
    a.label("start")
        .raw(ENDBR64)
        .raw(&[0x31, 0xED]) // xor ebp, ebp
        .lea_rip(7, T::L("main_cb"))
        .call(T::L("f1"))
        .call(T::L("die"))
        .label("after_call")
        // nop padding falls through: `after_die` is cut off only once `die` is known not to
        // return
        .align(16, 0x90)
        .label("after_die")
        .raw(&[0xB8, 7, 0, 0, 0]) // mov eax, 7
        .raw(RET_X86)
        .align(16, 0xCC)
        .label("f1")
        .raw(PUSH_RBP_MOV_RBP_RSP)
        .raw(&[0x85, 0xFF]) // test edi, edi
        .jcc8(CC_E, T::L("f1_a"))
        .call(T::L("f2"))
        .jmp8(T::L("f1_b"))
        .label("f1_a")
        .raw(MOV_EAX_1)
        .label("f1_b")
        .raw(POP_RBP_RET);
    // multi-byte nop padding
    while !a.here().is_multiple_of(16) {
        if 16 - a.here() % 16 >= 5 {
            a.pad_raw(NOP5);
        } else {
            a.pad_raw(&[0x90]);
        }
    }
    a.label("f2")
        .raw(ENDBR64)
        .raw(XOR_EAX)
        .jmp(T::L("tail_t"))
        .align(16, 0xCC)
        .label("die")
        .raw(MOV_EDI_1)
        .raw(UD2)
        .align(16, 0xCC)
        .label("tail_t")
        .raw(ENDBR64)
        .raw(MOV_EAX_1)
        .raw(RET_X86)
        .align(16, 0xCC)
        .label("main_cb")
        .raw(PUSH_RBP_MOV_RBP_RSP)
        .call(T::L("f2"))
        .raw(POP_RBP_RET)
        .align(16, 0xCC)
        .label("orphan")
        .raw(PUSH_RBP_MOV_RBP_RSP)
        .raw(MOV_EAX_1)
        .raw(POP_RBP_RET)
        .align(16, 0xCC)
        .label("orphan2")
        .raw(SUB_RSP_18)
        .raw(ADD_RSP_18)
        .raw(RET_X86)
        .align(16, 0x90)
        .label("orphan3")
        .raw(XOR_EAX)
        .raw(RET_X86)
        .align(16, 0xCC);
    let code = a.finish();
    let l = |n: &str| a.addr(n);

    let an = analyze_code_section(Isa::X86_64, a.base, &code, &[entry_seed(l("start"))], &[]);

    let expected = [
        ("start", EntrySource::Seed(SeedKind::EntryPoint)),
        ("after_die", EntrySource::GapStart),
        ("f1", EntrySource::CallTarget),
        ("f2", EntrySource::CallTarget),
        ("die", EntrySource::CallTarget),
        ("tail_t", EntrySource::TailCallTarget),
        ("main_cb", EntrySource::CodePointer),
        ("orphan", EntrySource::Prologue),
        ("orphan2", EntrySource::Prologue),
        ("orphan3", EntrySource::GapStart),
    ];
    let mut want: Vec<u64> = expected.iter().map(|(n, _)| l(n)).collect();
    want.sort_unstable();
    assert_eq!(an.entries(), want, "exactly the true entries");
    for (name, source) in expected {
        assert_eq!(func(&an, l(name)).source, source, "{name}");
    }

    // start: one block, stops after the no-return call
    let start = func(&an, l("start"));
    assert_eq!(block_starts(start), vec![l("start")]);
    assert_eq!(start.blocks[0].end_va, l("after_call"));
    assert_eq!(
        calls(start),
        vec![
            (Some(l("f1")), CallKind::Call),
            (Some(l("die")), CallKind::Call)
        ]
    );
    assert!(start.noreturn);
    assert!(func(&an, l("die")).noreturn);
    assert!(!func(&an, l("f1")).noreturn);

    // f1: diamond
    let f1 = func(&an, l("f1"));
    let call_blk = l("f1") + 4 + 2 + 2;
    assert_eq!(
        block_starts(f1),
        vec![l("f1"), call_blk, l("f1_a"), l("f1_b")]
    );
    assert_eq!(f1.blocks[0].succs, vec![call_blk, l("f1_a")]);
    assert_eq!(f1.blocks[1].succs, vec![l("f1_b")]);
    assert_eq!(f1.blocks[2].succs, vec![l("f1_b")]);
    assert!(f1.blocks[3].succs.is_empty());
    assert_eq!(calls(f1), vec![(Some(l("f2")), CallKind::Call)]);

    // f2: tail call to a landing pad
    let f2 = func(&an, l("f2"));
    assert_eq!(calls(f2), vec![(Some(l("tail_t")), CallKind::TailCall)]);
    assert_eq!(f2.blocks.len(), 1);

    // every byte except padding is covered
    assert_eq!(an.stats.covered_bytes + a.padding as u64, code.len() as u64);
}

#[test]
fn x86_call_followed_by_padding_and_prologue_ends_the_function() {
    // `abort@plt` lies outside the region, so nothing says it does not return; the padding plus
    // frame setup after the call does.
    let mut a = Asm::new(0x1000);
    a.label("fa")
        .raw(PUSH_RBP_MOV_RBP_RSP)
        .call(T::A(0x9000))
        .raw(NOP5)
        .align(16, 0x90)
        .label("fc")
        .raw(PUSH_RBP_MOV_RBP_RSP)
        .raw(MOV_EAX_1)
        .raw(POP_RBP_RET);
    let code = a.finish();
    let an = analyze_code_section(Isa::X86_64, a.base, &code, &[entry_seed(0x1000)], &[]);
    assert_eq!(an.entries(), vec![a.addr("fa"), a.addr("fc")]);
    let fa = func(&an, a.addr("fa"));
    assert_eq!(fa.insn_count(), 3);
    assert_eq!(func(&an, a.addr("fc")).source, EntrySource::Prologue);

    // An endbr64 right after a call is a setjmp-style return point, not a new function.
    let mut b = Asm::new(0x1000);
    b.raw(PUSH_RBP_MOV_RBP_RSP)
        .call(T::A(0x9000))
        .raw(ENDBR64)
        .raw(POP_RBP_RET);
    let code = b.finish();
    let an = analyze_code_section(Isa::X86_64, b.base, &code, &[entry_seed(0x1000)], &[]);
    assert_eq!(an.entries(), vec![0x1000]);
    assert_eq!(func(&an, 0x1000).insn_count(), 6);
}

#[test]
fn x86_unresolved_switch_cases_are_not_functions() {
    let mut a = Asm::new(0x2000);
    a.label("sw")
        .raw(&[0x83, 0xFF, 0x01]) // cmp edi, 1
        .jcc8(0x7, T::L("default")) // ja
        .raw(&[0x89, 0xF8]) // mov eax, edi
        .lea_rip(1, T::A(0x8000)) // lea rcx, [rip+table] (in .rodata)
        .raw(&[0x48, 0x63, 0x04, 0x81]) // movsxd rax, dword [rcx+rax*4]
        .raw(&[0x48, 0x01, 0xC8]) // add rax, rcx
        .raw(&[0x3E, 0xFF, 0xE0]) // notrack jmp rax
        .label("case0")
        .raw(MOV_EAX_1)
        .raw(RET_X86)
        .label("case1")
        .raw(&[0xB8, 2, 0, 0, 0])
        .raw(RET_X86)
        .label("default")
        .raw(XOR_EAX)
        .raw(RET_X86);
    let code = a.finish();
    let an = analyze_code_section(Isa::X86_64, a.base, &code, &[entry_seed(0x2000)], &[]);
    assert_eq!(an.entries(), vec![a.addr("sw")]);
    let sw = func(&an, a.addr("sw"));
    assert!(sw.has_unresolved_indirect);
    assert!(!sw.noreturn);
}

#[test]
fn x86_tail_call_through_memory_and_plt_stub() {
    // A PLT-style stub `jmp [rip+slot]` is an indirect tail call and may return.
    let mut a = Asm::new(0x3000);
    a.label("caller")
        .call(T::L("stub"))
        .raw(RET_X86)
        .align(16, 0xCC)
        .label("stub")
        .jmp_rip(T::A(0x5000));
    let code = a.finish();
    let an = analyze_code_section(Isa::X86_64, a.base, &code, &[entry_seed(0x3000)], &[]);
    let stub = func(&an, a.addr("stub"));
    assert_eq!(calls(stub), vec![(None, CallKind::IndirectTailCall)]);
    assert!(!stub.noreturn);
    assert!(!stub.has_unresolved_indirect);
    assert_eq!(func(&an, 0x3000).insn_count(), 2);
}

#[test]
fn noreturn_hints_end_blocks() {
    let mut a = Asm::new(0x1000);
    a.call(T::A(0x9000)) // exit@plt, outside the region
        .raw(MOV_EAX_1)
        .raw(RET_X86);
    let code = a.finish();
    let mut input = AnalysisInput::new(Isa::X86_64, 0x1000, &code);
    input.seeds = vec![entry_seed(0x1000)];
    input.options = AnalysisOptions {
        gap_prologue_scan: false,
        gap_start_scan: false,
        ..AnalysisOptions::default()
    };
    assert_eq!(func(&analyze(&input), 0x1000).insn_count(), 3);
    input.noreturn = vec![0x9000];
    let an = analyze(&input);
    let f = func(&an, 0x1000);
    assert_eq!(f.insn_count(), 1);
    assert!(f.noreturn);
}

#[test]
fn seeds_split_functions_and_fallthrough_is_a_tail_edge() {
    // Two seeds where the first function falls through into the second.
    let mut a = Asm::new(0x1000);
    a.label("first")
        .raw(XOR_EAX)
        .label("second")
        .raw(ADD_EAX_1)
        .raw(RET_X86);
    let code = a.finish();
    let seeds = [entry_seed(0x1000), entry_seed(a.addr("second"))];
    let an = analyze_code_section(Isa::X86_64, 0x1000, &code, &seeds, &[]);
    let first = func(&an, 0x1000);
    assert_eq!(first.insn_count(), 1);
    assert_eq!(
        calls(first),
        vec![(Some(a.addr("second")), CallKind::FallthroughTail)]
    );
    assert!(!first.noreturn);
}

#[test]
fn seeds_outside_regions_are_ignored() {
    let code = [0xC3u8];
    let seeds = [entry_seed(0x1000), entry_seed(0x5000)];
    let an = analyze_code_section(Isa::X86_64, 0x1000, &code, &seeds, &[]);
    assert_eq!(an.entries(), vec![0x1000]);
    assert_eq!(an.stats.seeds_ignored, 1);
}

#[test]
fn arm64_stripped_recovery() {
    let mut a = Asm::new(0x1_0000);
    a.label("start")
        .w(BTI_C)
        .w(STP_FP_LR)
        .w(MOV_FP_SP)
        .adr(0, T::L("cb"))
        .bl(T::L("f1"))
        .bl(T::L("die"))
        // contiguous, strong prologue right after a call
        .label("after_die")
        .w(PACIASP)
        .w(STP_FP_LR)
        .w(LDP_FP_LR)
        .w(AUTIASP)
        .w(RET)
        .label("f1")
        .w(BTI_C)
        .cbz_x(0, T::L("f1_ret"))
        .bl(T::L("f2"))
        .label("f1_ret")
        .w(RET)
        .label("f2")
        .w(STP_FP_LR)
        .w(LDP_FP_LR)
        .b(T::L("tail"))
        .label("die")
        .w(MOV_X0_1)
        .w(BRK_1)
        .label("tail")
        .w(BTI_C)
        .w(MOV_X0_1)
        .w(RET)
        .label("cb")
        .w(PACIASP)
        .w(STP_FP_LR)
        .bl(T::L("f2"))
        .w(LDP_FP_LR)
        .w(RETAA)
        .w(NOP)
        .w(NOP)
        .label("orphan")
        .w(PACIBSP)
        .w(MOV_X0_1)
        .w(AUTIBSP)
        .w(RETAB)
        .label("orphan2")
        .w(0xD101_03FF) // sub sp, sp, #0x40
        .w(0x9101_03FF) // add sp, sp, #0x40
        .w(RET)
        .w(0)
        .label("orphan3")
        .w(MOV_X0_1)
        .w(RET);
    let code = a.finish();
    let l = |n: &str| a.addr(n);
    let an = analyze_code_section(Isa::Aarch64, a.base, &code, &[entry_seed(l("start"))], &[]);

    let expected = [
        ("start", EntrySource::Seed(SeedKind::EntryPoint)),
        ("after_die", EntrySource::Prologue),
        ("f1", EntrySource::CallTarget),
        ("f2", EntrySource::CallTarget),
        ("die", EntrySource::CallTarget),
        ("tail", EntrySource::TailCallTarget),
        ("cb", EntrySource::CodePointer),
        ("orphan", EntrySource::Prologue),
        ("orphan2", EntrySource::Prologue),
        ("orphan3", EntrySource::GapStart),
    ];
    let mut want: Vec<u64> = expected.iter().map(|(n, _)| l(n)).collect();
    want.sort_unstable();
    assert_eq!(an.entries(), want);
    for (name, source) in expected {
        assert_eq!(func(&an, l(name)).source, source, "{name}");
    }

    let start = func(&an, l("start"));
    assert_eq!(start.insn_count(), 6);
    assert!(start.noreturn);
    let f1 = func(&an, l("f1"));
    assert_eq!(block_starts(f1), vec![l("f1"), l("f1") + 8, l("f1_ret")]);
    assert_eq!(f1.blocks[0].succs, vec![l("f1") + 8, l("f1_ret")]);
    assert_eq!(calls(f1), vec![(Some(l("f2")), CallKind::Call)]);
    assert_eq!(
        calls(func(&an, l("f2"))),
        vec![(Some(l("tail")), CallKind::TailCall)]
    );
    assert!(func(&an, l("die")).noreturn);
    assert!(!func(&an, l("cb")).noreturn);
    assert_eq!(an.stats.covered_bytes, code.len() as u64 - 12);
}

#[test]
fn arm64_shrink_wrapped_prologue_stays_inside_the_function() {
    // An early-exit check before the frame setup: the PACIASP block is reached by a
    // conditional branch and by fallthrough, never split off as a function.
    let mut a = Asm::new(0x4000);
    a.cbz_x(0, T::L("out"))
        .label("body")
        .w(PACIASP)
        .w(STP_FP_LR)
        .bl(T::A(0x9000))
        .w(LDP_FP_LR)
        .w(AUTIASP)
        .label("out")
        .w(RET);
    let code = a.finish();
    let an = analyze_code_section(Isa::Aarch64, 0x4000, &code, &[entry_seed(0x4000)], &[]);
    assert_eq!(an.entries(), vec![0x4000]);
    assert_eq!(func(&an, 0x4000).insn_count(), 7);
}

/// Regressions found on real binaries (macOS system binaries and nixpkgs Linux ELF).
mod real_world {
    use super::*;

    #[test]
    fn jump_table_words_in_code_are_not_functions() {
        // Apple arm64 code keeps some jump tables in __text; their words decode as `udf`.
        let mut a = Asm::new(0x8000);
        a.label("first").w(MOV_X0_1).w(RET);
        for _ in 0..8 {
            a.w(0x0000_04B8);
        }
        a.label("last").w(BTI_C).w(MOV_X0_1).w(RET);
        let code = a.finish();
        let an = analyze_code_section(Isa::Aarch64, a.base, &code, &[entry_seed(0x8000)], &[]);
        assert_eq!(an.entries(), vec![a.addr("first"), a.addr("last")]);
    }

    #[test]
    fn shared_cold_block_does_not_hide_the_second_function() {
        // gcc moves error paths to a `.cold` block shared by jumps from several functions; the
        // first function to reach it absorbs it, and the second must still be accepted.
        let mut a = Asm::new(0x1000);
        for name in ["f1", "f2"] {
            a.align(16, 0xCC)
                .label(name)
                .raw(PUSH_RBP_MOV_RBP_RSP)
                .raw(&[0x85, 0xFF]) // test edi, edi
                .jcc(CC_NE, T::L("cold"))
                .raw(POP_RBP_RET);
        }
        a.align(16, 0xCC).label("cold").raw(MOV_EDI_1).raw(UD2);
        let code = a.finish();
        let an = analyze_code_section(Isa::X86_64, a.base, &code, &[entry_seed(a.addr("f1"))], &[]);
        assert_eq!(an.entries(), vec![a.addr("f1"), a.addr("f2")]);
        assert_eq!(func(&an, a.addr("f2")).source, EntrySource::Prologue);
        // both functions contain the cold block
        for f in ["f1", "f2"] {
            assert!(
                func(&an, a.addr(f))
                    .block_containing(a.addr("cold"))
                    .is_some()
            );
        }
    }

    #[test]
    fn arm64_stack_adjust_after_a_call_starts_a_function() {
        // `bl` to an unknown no-return import, then the next function's `sub sp, sp, #imm`.
        let mut a = Asm::new(0x2000);
        a.label("start")
            .w(STP_FP_LR)
            .bl(T::A(0x9_0000))
            .label("next")
            .w(0xD100_83FF) // sub sp, sp, #0x20
            .w(0x9100_83FF) // add sp, sp, #0x20
            .w(RET);
        let code = a.finish();
        let an = analyze_code_section(Isa::Aarch64, a.base, &code, &[entry_seed(0x2000)], &[]);
        assert_eq!(an.entries(), vec![a.addr("start"), a.addr("next")]);
        assert_eq!(func(&an, a.addr("start")).insn_count(), 2);
        assert_eq!(func(&an, a.addr("next")).source, EntrySource::Prologue);
    }

    #[test]
    fn arm64_large_frame_probe_is_not_a_boundary() {
        // Apple large-frame prologue: stack probe call, then `sub sp, sp, #N, lsl #12`.
        let mut a = Asm::new(0x3000);
        a.w(PACIBSP)
            .w(STP_FP_LR)
            .w(0xD281_000F) // mov x15, #0x800
            .bl(T::A(0x9_0000)) // ___chkstk_darwin
            .w(0xD140_07FF) // sub sp, sp, #1, lsl #12
            .w(0x9140_07FF) // add sp, sp, #1, lsl #12
            .w(LDP_FP_LR)
            .w(AUTIBSP)
            .w(RET);
        let code = a.finish();
        let an = analyze_code_section(Isa::Aarch64, a.base, &code, &[entry_seed(0x3000)], &[]);
        assert_eq!(an.entries(), vec![0x3000]);
        assert_eq!(func(&an, 0x3000).insn_count(), 9);
    }

    #[test]
    fn queued_entries_inside_a_gap_are_built_not_skipped() {
        // An orphan found by its prologue calls a helper that sits later in the same gap; the
        // helper (no prologue) must be built as a call target, and the gap after it scanned.
        let mut a = Asm::new(0x4000);
        a.label("seed")
            .raw(XOR_EAX)
            .raw(RET_X86)
            .align(16, 0xCC)
            .label("orphan")
            .raw(PUSH_RBP_MOV_RBP_RSP)
            .call(T::L("helper"))
            .raw(POP_RBP_RET)
            .align(16, 0xCC)
            .label("helper")
            .raw(MOV_EAX_1)
            .raw(RET_X86)
            .align(16, 0xCC)
            .label("orphan2")
            .raw(ENDBR64)
            .raw(RET_X86);
        let code = a.finish();
        let an = analyze_code_section(Isa::X86_64, a.base, &code, &[entry_seed(0x4000)], &[]);
        assert_eq!(
            an.entries(),
            vec![
                a.addr("seed"),
                a.addr("orphan"),
                a.addr("helper"),
                a.addr("orphan2")
            ]
        );
        assert_eq!(func(&an, a.addr("helper")).source, EntrySource::CallTarget);
        assert_eq!(an.stats.rounds, 2);
    }
}

#[test]
fn unreached_switch_case_rejoining_its_parent_is_not_a_function() {
    // The case block after an unresolved `jmp rax` jumps back into the parent and returns through
    // the parent's epilogue; even 16-byte aligned, it is not a new function.
    let mut a = Asm::new(0x6000);
    a.label("parent")
        .raw(PUSH_RBP_MOV_RBP_RSP)
        .raw(&[0x83, 0xFF, 0x01]) // cmp edi, 1
        .jcc8(0x7, T::L("out")) // ja
        .raw(&[0xFF, 0xE0]) // jmp rax
        .align(16, 0xCC)
        .label("case")
        .raw(MOV_EAX_1)
        .jmp8(T::L("out"))
        .label("out")
        .raw(POP_RBP_RET);
    let code = a.finish();
    let an = analyze_code_section(Isa::X86_64, a.base, &code, &[entry_seed(0x6000)], &[]);
    assert_eq!(an.entries(), vec![a.addr("parent")]);
}
