//! (f) FP/SIMD classification for the `equiv` rule (ARCHITECTURE.md §7.3 rule 4).

use super::asm::*;
use crate::{Aarch64Decoder, Decoder, Isa, Seed, SeedKind, X86_64Decoder, analyze_code_section};

#[test]
fn x86_fp_simd_classes() {
    let d = X86_64Decoder;
    let fp: &[(&str, &[u8])] = &[
        ("addss xmm0, xmm1", &[0xF3, 0x0F, 0x58, 0xC1]),
        ("movsd xmm0, [rip+0]", &[0xF2, 0x0F, 0x10, 0x05, 0, 0, 0, 0]),
        ("cvtsi2sd xmm0, eax", &[0xF2, 0x0F, 0x2A, 0xC0]),
        ("movq rax, xmm0", &[0x66, 0x48, 0x0F, 0x7E, 0xC0]),
        ("pxor xmm0, xmm0", &[0x66, 0x0F, 0xEF, 0xC0]),
        ("vaddps ymm0, ymm1, ymm2", &[0xC5, 0xF4, 0x58, 0xC2]),
        (
            "vaddps zmm0, zmm1, zmm2",
            &[0x62, 0xF1, 0x74, 0x48, 0x58, 0xC2],
        ),
        ("kmovw k1, k2", &[0xC5, 0xF8, 0x90, 0xCA]),
        ("vzeroupper", &[0xC5, 0xF8, 0x77]),
        ("fld1", &[0xD9, 0xE8]),
        ("faddp st(1), st", &[0xDE, 0xC1]),
        ("fld qword [rax]", &[0xDD, 0x00]),
        ("fninit", &[0xDB, 0xE3]),
        ("paddd mm0, mm1", &[0x0F, 0xFE, 0xC1]),
        ("emms", &[0x0F, 0x77]),
        ("ldmxcsr [rsp]", &[0x0F, 0xAE, 0x14, 0x24]),
        ("fxsave [rax]", &[0x0F, 0xAE, 0x00]),
    ];
    for (name, bytes) in fp {
        let insn = d.decode(0x1000, bytes);
        assert!(insn.is_valid(), "{name} did not decode");
        assert_eq!(usize::from(insn.len), bytes.len(), "{name}");
        assert!(insn.is_fp_simd, "{name} should be FP/SIMD");
    }
    let int: &[(&str, &[u8])] = &[
        ("add eax, ebx", &[0x01, 0xD8]),
        ("lfence", &[0x0F, 0xAE, 0xE8]),
        ("andn eax, ebx, ecx", &[0xC4, 0xE2, 0x60, 0xF2, 0xC1]),
        ("popcnt eax, ebx", &[0xF3, 0x0F, 0xB8, 0xC3]),
        ("crc32 eax, ebx", &[0xF2, 0x0F, 0x38, 0xF1, 0xC3]),
        ("movnti [rax], ecx", &[0x0F, 0xC3, 0x08]),
        ("endbr64", ENDBR64),
        ("call rel32", &[0xE8, 0, 0, 0, 0]),
        ("prefetcht0 [rax]", &[0x0F, 0x18, 0x08]),
    ];
    for (name, bytes) in int {
        let insn = d.decode(0x1000, bytes);
        assert!(insn.is_valid(), "{name} did not decode");
        assert!(!insn.is_fp_simd, "{name} should not be FP/SIMD");
    }
}

#[test]
fn arm64_fp_simd_classes() {
    let d = Aarch64Decoder;
    let fp: &[(&str, u32)] = &[
        ("fadd d0, d0, d1", 0x1E61_2800),
        ("fmul s0, s1, s2", 0x1E22_0820),
        ("fcvtzs w0, d0", 0x1E78_0000),
        ("scvtf d0, x1", 0x9E62_0020),
        ("fmov d0, x1", 0x9E67_0020),
        ("fcmp d0, #0.0", 0x1E60_2008),
        ("add v0.4s, v1.4s, v2.4s", 0x4EA2_8420),
        ("dup v0.16b, w1", 0x4E01_0C20),
        ("ldr q0, [x0]", 0x3DC0_0000),
        ("str d1, [sp, #8]", 0xFD00_07E1),
        ("ldp q0, q1, [x0]", 0xAD40_0400),
        ("ld1 {v0.16b}, [x0]", 0x4C40_7000),
        ("ldr d0, <literal>", 0x5C00_0040),
        ("mrs x0, fpcr", 0xD53B_4400),
        ("msr fpsr, x0", 0xD51B_4420),
        ("add z0.d, z1.d, z2.d (SVE)", 0x04E2_0020),
        ("ld1d {z0.d}, p0/z, [x0] (SVE)", 0xA5E0_A000),
        ("zero {za} (SME)", 0xC008_00FF),
    ];
    for (name, w) in fp {
        let insn = d.decode(0x1000, &w.to_le_bytes());
        assert!(insn.is_valid(), "{name} did not decode");
        assert!(insn.is_fp_simd, "{name} should be FP/SIMD");
    }
    let int: &[(&str, u32)] = &[
        ("add x0, x1, x2", 0x8B02_0020),
        ("str x0, [sp, #8]", 0xF900_07E0),
        ("ldp x29, x30, [sp], #16", LDP_FP_LR),
        ("ldr x0, <literal>", 0x5800_0040),
        ("mrs x0, tpidr_el0", 0xD53B_D040),
        ("mrs x0, nzcv", 0xD53B_4200),
        ("bl", 0x9400_0001),
        ("paciasp", PACIASP),
        ("cas x0, x1, [x2]", 0xC8A0_7C41),
        ("madd x0, x1, x2, x3", 0x9B02_0C20),
    ];
    for (name, w) in int {
        let insn = d.decode(0x1000, &w.to_le_bytes());
        assert!(insn.is_valid(), "{name} did not decode");
        assert!(!insn.is_fp_simd, "{name} should not be FP/SIMD");
    }
}

#[test]
fn function_level_fp_simd_flag() {
    let seed = |va| Seed {
        va,
        kind: SeedKind::Symbol,
    };
    // int-only function
    let int = [0x31, 0xC0, 0xC3];
    let an = analyze_code_section(Isa::X86_64, 0x1000, &int, &[seed(0x1000)], &[]);
    assert!(!an.functions[0].uses_fp_simd);
    // addsd xmm0, xmm1; ret
    let fp = [0xF2, 0x0F, 0x58, 0xC1, 0xC3];
    let an = analyze_code_section(Isa::X86_64, 0x1000, &fp, &[seed(0x1000)], &[]);
    assert!(an.functions[0].uses_fp_simd);
    // fadd d0, d0, d1; ret
    let mut a = Asm::new(0x1000);
    a.w(0x1E61_2800).w(RET);
    let code = a.finish();
    let an = analyze_code_section(Isa::Aarch64, 0x1000, &code, &[seed(0x1000)], &[]);
    assert!(an.functions[0].uses_fp_simd);
}
