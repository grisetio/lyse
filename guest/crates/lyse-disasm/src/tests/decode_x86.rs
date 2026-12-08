use iced_x86::Mnemonic;

use super::asm::*;
use crate::{Decoder, FlowKind, MemRefKind, Prologue, X86_64Decoder};

const D: X86_64Decoder = X86_64Decoder;

fn one(va: u64, bytes: &[u8]) -> crate::DecodedInsn {
    let insn = D.decode(va, bytes);
    assert!(insn.is_valid(), "invalid: {bytes:02x?}");
    assert_eq!(usize::from(insn.len), bytes.len(), "length of {bytes:02x?}");
    insn
}

#[test]
fn control_flow_kinds_and_targets() {
    let va = 0x40_1000;
    // call rel32 to va + 0x105
    let call = one(va, &[0xE8, 0x00, 0x01, 0x00, 0x00]);
    assert_eq!(call.flow, FlowKind::Call(Some(va + 5 + 0x100)));
    assert_eq!(call.mnemonic_id, Mnemonic::Call as u16);
    // jmp rel8 backwards
    let jmp8 = one(va, &[0xEB, 0xFE]);
    assert_eq!(jmp8.flow, FlowKind::UncondBranch(Some(va)));
    // jne rel32
    let jne = one(va, &[0x0F, 0x85, 0x10, 0, 0, 0]);
    assert_eq!(jne.flow, FlowKind::CondBranch(Some(va + 6 + 0x10)));
    // jrcxz / loop are conditional too
    assert_eq!(
        one(va, &[0xE3, 0x00]).flow,
        FlowKind::CondBranch(Some(va + 2))
    );
    assert_eq!(one(va, &[0xE2, 0xFE]).flow, FlowKind::CondBranch(Some(va)));
    // ret, ret imm16
    assert_eq!(one(va, &[0xC3]).flow, FlowKind::Return);
    assert_eq!(one(va, &[0xC2, 0x08, 0x00]).flow, FlowKind::Return);
    // call rax, call [rax], jmp rax, jmp [rip+0]
    assert_eq!(one(va, &[0xFF, 0xD0]).flow, FlowKind::IndirectCall);
    assert_eq!(one(va, &[0xFF, 0x10]).flow, FlowKind::IndirectCall);
    assert_eq!(one(va, &[0xFF, 0xE0]).flow, FlowKind::IndirectBranch);
    assert_eq!(
        one(va, &[0xFF, 0x25, 0, 0, 0, 0]).flow,
        FlowKind::IndirectBranch
    );
    // notrack jmp rax (CET switch dispatch)
    assert_eq!(one(va, &[0x3E, 0xFF, 0xE0]).flow, FlowKind::IndirectBranch);
    // traps: ud2, int3, hlt, int 0x29 (__fastfail)
    assert_eq!(one(va, UD2).flow, FlowKind::Trap);
    assert_eq!(one(va, &[0xCC]).flow, FlowKind::Trap);
    assert_eq!(one(va, &[0xF4]).flow, FlowKind::Trap);
    assert_eq!(one(va, &[0xCD, 0x29]).flow, FlowKind::Trap);
    // syscall and int 0x80 continue
    assert_eq!(one(va, &[0x0F, 0x05]).flow, FlowKind::Fallthrough);
    assert_eq!(one(va, &[0xCD, 0x80]).flow, FlowKind::Fallthrough);
    // xbegin has a fallback target
    assert_eq!(
        one(va, &[0xC7, 0xF8, 0x20, 0, 0, 0]).flow,
        FlowKind::CondBranch(Some(va + 6 + 0x20))
    );
    // endbr64 is an ordinary instruction
    assert_eq!(one(va, ENDBR64).flow, FlowKind::Fallthrough);
}

#[test]
fn branch_and_call_displacements_are_masked() {
    let call = one(0x1000, &[0xE8, 0x11, 0x22, 0x33, 0x44]);
    assert_eq!(call.raw(), &[0xE8, 0x11, 0x22, 0x33, 0x44]);
    assert_eq!(&call.normalized()[..5], &[0xE8, 0, 0, 0, 0]);

    let jcc = one(0x1000, &[0x0F, 0x84, 0x11, 0x22, 0x33, 0x04]);
    assert_eq!(&jcc.normalized()[..6], &[0x0F, 0x84, 0, 0, 0, 0]);

    let jcc8 = one(0x1000, &[0x74, 0x7F]);
    assert_eq!(&jcc8.normalized()[..2], &[0x74, 0]);
}

#[test]
fn rip_relative_references_are_masked_and_reported() {
    let va = 0x40_1000;
    // lea rdi, [rip + 0x2000]
    let lea = one(va, &[0x48, 0x8D, 0x3D, 0x00, 0x20, 0x00, 0x00]);
    assert_eq!(lea.mem_refs.len(), 1);
    assert_eq!(lea.mem_refs[0].target, va + 7 + 0x2000);
    assert_eq!(lea.mem_refs[0].kind, MemRefKind::RipRelative);
    assert!(lea.mem_refs[0].addr_taken);
    assert_eq!(&lea.normalized()[..7], &[0x48, 0x8D, 0x3D, 0, 0, 0, 0]);

    // mov rax, [rip + 0x10]: a load, not an address computation
    let mov = one(va, &[0x48, 0x8B, 0x05, 0x10, 0, 0, 0]);
    assert!(!mov.mem_refs[0].addr_taken);

    // cmp dword [rip + 0x44332211], 0x7f: displacement masked, immediate kept
    let cmp = one(va, &[0x83, 0x3D, 0x11, 0x22, 0x33, 0x44, 0x7F]);
    assert_eq!(cmp.mem_refs[0].target, (va + 7).wrapping_add(0x4433_2211));
    assert_eq!(&cmp.normalized()[..7], &[0x83, 0x3D, 0, 0, 0, 0, 0x7F]);

    // mov dword [rip + 0x100], 0x12345678: 4-byte displacement then 4-byte immediate
    let store = one(va, &[0xC7, 0x05, 0x00, 0x01, 0, 0, 0x78, 0x56, 0x34, 0x12]);
    assert_eq!(store.mem_refs[0].target, va + 10 + 0x100);
    assert_eq!(
        &store.normalized()[..10],
        &[0xC7, 0x05, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12]
    );

    // call [rip + 0x20] (import thunk)
    let call_mem = one(va, &[0xFF, 0x15, 0x20, 0, 0, 0]);
    assert_eq!(call_mem.flow, FlowKind::IndirectCall);
    assert_eq!(call_mem.mem_refs[0].target, va + 6 + 0x20);
    assert_eq!(&call_mem.normalized()[..6], &[0xFF, 0x15, 0, 0, 0, 0]);
}

#[test]
fn absolute_and_immediate_references() {
    // mov eax, [0x601040] (absolute, no base/index)
    let abs = one(0x40_1000, &[0x8B, 0x04, 0x25, 0x40, 0x10, 0x60, 0x00]);
    assert_eq!(abs.mem_refs[0].kind, MemRefKind::Absolute);
    assert_eq!(abs.mem_refs[0].target, 0x60_1040);
    // Absolute addresses are not position-independent fields: kept unless relocated.
    assert_eq!(abs.normalized()[..7], abs.raw()[..]);

    // mov rax, fs:[0x28] is a TLS access, not a data reference
    let tls = one(0x40_1000, &[0x64, 0x48, 0x8B, 0x04, 0x25, 0x28, 0, 0, 0]);
    assert!(tls.mem_refs.is_empty());

    // mov edi, 0x401136 (non-PIE function pointer)
    let imm = one(0x40_1000, &[0xBF, 0x36, 0x11, 0x40, 0x00]);
    assert_eq!(imm.mem_refs[0].kind, MemRefKind::Immediate);
    assert_eq!(imm.mem_refs[0].target, 0x40_1136);
    // mov eax, 1 is not a pointer
    assert!(one(0x40_1000, MOV_EAX_1).mem_refs.is_empty());
}

#[test]
fn invalid_and_truncated_input() {
    // 0x06 (push es) is invalid in 64-bit mode
    let bad = D.decode(0x1000, &[0x06, 0x90]);
    assert_eq!(bad.flow, FlowKind::Invalid);
    assert_eq!(bad.len, 1);
    // truncated call
    assert_eq!(D.decode(0x1000, &[0xE8, 0x00]).flow, FlowKind::Invalid);
    assert_eq!(D.decode(0x1000, &[]).flow, FlowKind::Invalid);
}

#[test]
fn padding_and_prologues() {
    assert_eq!(D.padding_len(&[0xCC, 0xCC]), 1);
    assert_eq!(D.padding_len(&[0x90]), 1);
    assert_eq!(D.padding_len(NOP5), 5);
    // data16 cs nopw [rax+rax*1+0x0]
    assert_eq!(
        D.padding_len(&[0x66, 0x2E, 0x0F, 0x1F, 0x84, 0, 0, 0, 0, 0]),
        10
    );
    assert_eq!(D.padding_len(&[0, 0, 0, 0, 0x55]), 4);
    assert_eq!(D.padding_len(PUSH_RBP_MOV_RBP_RSP), 0);
    // xchg r8d, eax is not a nop
    assert_eq!(D.padding_len(&[0x41, 0x90]), 0);

    assert_eq!(D.prologue(ENDBR64), Prologue::LandingPad);
    assert_eq!(D.prologue(PUSH_RBP_MOV_RBP_RSP), Prologue::Strong);
    assert_eq!(D.prologue(&[0x41, 0x57, 0x41, 0x56]), Prologue::Weak);
    assert_eq!(D.prologue(SUB_RSP_18), Prologue::Weak);
    assert_eq!(D.prologue(XOR_EAX), Prologue::None);
}

#[test]
fn rare_instructions_are_flagged() {
    for bytes in [
        &[0xFA][..],             // cli
        &[0xE4, 0x60][..],       // in al, 0x60
        &[0x48, 0xCF][..],       // iretq
        &[0xCB][..],             // retf
        &[0x8E, 0xD8][..],       // mov ds, eax
        &[0x0F, 0x01, 0xF8][..], // swapgs
    ] {
        assert!(D.decode(0x1000, bytes).rare, "{bytes:02x?}");
    }
    for bytes in [&[0x0F, 0x05][..], ENDBR64, &[0xCD, 0x80][..], NOP5] {
        assert!(!D.decode(0x1000, bytes).rare, "{bytes:02x?}");
    }
}

#[test]
fn assembler_fixups_decode_to_the_intended_targets() {
    let mut a = Asm::new(0x1_0000_4000);
    a.label("top")
        .call(T::L("f"))
        .jcc(CC_NE, T::L("top"))
        .lea_rip(7, T::A(0x1_0000_9000))
        .jmp(T::L("f"))
        .label("f")
        .raw(RET_X86);
    let code = a.finish();
    let mut off = 0usize;
    let mut va = a.base;
    let mut flows = Vec::new();
    while off < code.len() {
        let insn = D.decode(va, &code[off..]);
        flows.push((insn.flow, insn.mem_refs.first().map(|m| m.target)));
        off += usize::from(insn.len);
        va += u64::from(insn.len);
    }
    let f = a.addr("f");
    assert_eq!(
        flows,
        vec![
            (FlowKind::Call(Some(f)), None),
            (FlowKind::CondBranch(Some(a.base)), None),
            (FlowKind::Fallthrough, Some(0x1_0000_9000)),
            (FlowKind::UncondBranch(Some(f)), None),
            (FlowKind::Return, None),
        ]
    );
}

/// 32-bit x86: absolute memory operands, a table jump without a slot reference, and the
/// `push ebp; mov ebp, esp` and `endbr32` prologues.
#[test]
fn x86_32_flows_references_and_prologues() {
    use crate::X86Decoder;
    let d = X86Decoder;
    let one32 = |va: u64, bytes: &[u8]| {
        let insn = d.decode(va, bytes);
        assert!(insn.is_valid(), "invalid: {bytes:02x?}");
        assert_eq!(usize::from(insn.len), bytes.len(), "length of {bytes:02x?}");
        insn
    };
    let va = 0x804_8000;
    // call rel32 to tgt (0x8048025)
    assert_eq!(
        one32(va + 3, &[0xE8, 0x1D, 0, 0, 0]).flow,
        FlowKind::Call(Some(0x804_8025))
    );
    // jmp [0x8049000]: an import-style slot
    let slot = one32(va + 8, &[0xFF, 0x25, 0x00, 0x90, 0x04, 0x08]);
    assert_eq!(slot.flow, FlowKind::IndirectBranch);
    assert_eq!(slot.mem_refs.len(), 1);
    assert_eq!(slot.mem_refs[0].target, 0x804_9000);
    assert_eq!(slot.mem_refs[0].kind, MemRefKind::Absolute);
    // jmp [0x8049000 + eax*4]: a jump table, not a slot
    let table = one32(va + 0xE, &[0xFF, 0x24, 0x85, 0x00, 0x90, 0x04, 0x08]);
    assert_eq!(table.flow, FlowKind::IndirectBranch);
    assert!(table.mem_refs.is_empty());
    // mov eax, [0x804a000]
    let load = one32(va + 0x15, &[0xA1, 0x00, 0xA0, 0x04, 0x08]);
    assert_eq!(load.mem_refs[0].target, 0x804_A000);
    assert_eq!(load.mem_refs[0].kind, MemRefKind::Absolute);
    // call eax, jmp/je rel8, ret
    assert_eq!(one32(va + 0x1A, &[0xFF, 0xD0]).flow, FlowKind::IndirectCall);
    assert_eq!(
        one32(va + 0x1C, &[0xEB, 0x07]).flow,
        FlowKind::UncondBranch(Some(0x804_8025))
    );
    assert_eq!(
        one32(va + 0x1E, &[0x74, 0x05]).flow,
        FlowKind::CondBranch(Some(0x804_8025))
    );
    assert_eq!(one32(va + 0x20, &[0xC3]).flow, FlowKind::Return);
    // In 32-bit mode 0x48 is `dec eax`, not a REX prefix.
    assert_eq!(one32(va, &[0x48]).flow, FlowKind::Fallthrough);
    assert_eq!(d.prologue(&[0x55, 0x89, 0xE5]), Prologue::Strong);
    assert_eq!(d.prologue(&[0xF3, 0x0F, 0x1E, 0xFB]), Prologue::LandingPad);
}
