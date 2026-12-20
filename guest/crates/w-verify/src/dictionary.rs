#![forbid(unsafe_code)]

use lyse_disasm::{DecodedInsn, Function, Isa};

use crate::ipc::MAX_DICTIONARY;

const MAX_SWITCH_CASES: usize = 256;

pub fn root_dictionary(func: &Function) -> Vec<u64> {
    let mut out: Vec<u64> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut push = |v: u64, out: &mut Vec<u64>| {
        if out.len() < MAX_DICTIONARY && seen.insert(v) {
            out.push(v);
        }
    };

    let mut imms = Vec::new();
    match func.isa {
        Isa::X86_64 | Isa::X86 => {
            for insn in func.insns() {
                x86_immediates(insn, func.isa == Isa::X86_64, &mut imms);
            }
        }
        Isa::Aarch64 => {
            for blk in &func.blocks {
                let mut wide: [Option<u64>; 32] = [None; 32];
                for insn in &blk.insns {
                    aarch64_immediates(insn, &mut wide, &mut imms);
                }
            }
        }
        Isa::Arm32 | Isa::Thumb => {}
    }
    for &v in &imms {
        push(v, &mut out);
    }
    for &v in &imms {
        push(v.wrapping_add(1), &mut out);
        push(v.wrapping_sub(1), &mut out);
    }
    for table in &func.jump_tables {
        for idx in 0..table.targets.len().min(MAX_SWITCH_CASES) {
            push(idx as u64, &mut out);
        }
    }
    out
}

fn x86_immediates(insn: &DecodedInsn, mode64: bool, out: &mut Vec<u64>) {
    let raw = insn.raw();
    let mut i = 0;
    let mut opsize16 = false;
    while let Some(&b) = raw.get(i) {
        match b {
            0x66 => opsize16 = true,
            0x67 | 0xF0 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 => {}
            _ => break,
        }
        i += 1;
    }
    let mut rex_w = false;
    if mode64
        && let Some(&b) = raw.get(i)
        && (0x40..=0x4F).contains(&b)
    {
        rex_w = b & 0x08 != 0;
        i += 1;
    }
    let Some(&op) = raw.get(i) else {
        return;
    };
    let modrm_reg = raw.get(i + 1).map(|m| (m >> 3) & 7);
    let full = if opsize16 { 2 } else { 4 };
    let width = match op {
        0x04 | 0x0C | 0x14 | 0x1C | 0x24 | 0x2C | 0x34 | 0x3C | 0xA8 => 1,
        0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D | 0xA9 => full,
        0x80 | 0x82 | 0x83 | 0xC0 | 0xC1 | 0xC6 | 0x6B | 0x6A => 1,
        0x81 | 0xC7 | 0x69 | 0x68 => full,
        0xF6 if matches!(modrm_reg, Some(0 | 1)) => 1,
        0xF7 if matches!(modrm_reg, Some(0 | 1)) => full,
        0xB0..=0xB7 => 1,
        0xB8..=0xBF => {
            if rex_w {
                8
            } else {
                full
            }
        }
        _ => return,
    };
    let len = raw.len();
    if len < i + 1 + width {
        return;
    }
    let bytes = &raw[len - width..];
    let mut buf = [0u8; 8];
    buf[..width].copy_from_slice(bytes);
    let value = u64::from_le_bytes(buf);
    let signed = match width {
        1 => value as u8 as i8 as i64 as u64,
        2 => value as u16 as i16 as i64 as u64,
        4 => value as u32 as i32 as i64 as u64,
        _ => value,
    };
    out.push(value);
    if signed != value {
        out.push(signed);
        out.push(signed & 0xFFFF_FFFF);
    }
}

fn decode_bit_mask(n: u32, immr: u32, imms: u32, sf: bool) -> Option<u64> {
    let combined = (n << 6) | (!imms & 0x3F);
    if combined == 0 {
        return None;
    }
    let len = 31 - combined.leading_zeros();
    let esize = 1u32 << len;
    if !sf && esize > 32 {
        return None;
    }
    let levels = esize - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let welem: u64 = (1u64 << (s + 1)) - 1;
    let emask: u64 = if esize == 64 {
        u64::MAX
    } else {
        (1u64 << esize) - 1
    };
    let elem = if r == 0 {
        welem
    } else {
        ((welem >> r) | (welem << (esize - r))) & emask
    };
    let mut value = 0u64;
    let mut shift = 0;
    while shift < 64 {
        value |= elem << shift;
        shift += esize;
    }
    Some(if sf { value } else { value & 0xFFFF_FFFF })
}

fn aarch64_immediates(insn: &DecodedInsn, wide: &mut [Option<u64>; 32], out: &mut Vec<u64>) {
    if insn.len != 4 {
        return;
    }
    let w = u32::from_le_bytes([insn.bytes[0], insn.bytes[1], insn.bytes[2], insn.bytes[3]]);
    let sf = w >> 31 == 1;
    let rd = (w & 0x1F) as usize;
    let width_mask = if sf { u64::MAX } else { 0xFFFF_FFFF };

    if (w >> 23) & 0x3F == 0b10_0010 {
        let imm = u64::from((w >> 10) & 0xFFF);
        let imm = if (w >> 22) & 1 == 1 { imm << 12 } else { imm };
        out.push(imm);
        if (w >> 30) & 1 == 0 && (w >> 29) & 1 == 1 {
            out.push(imm.wrapping_neg() & width_mask);
        }
    }
    if (w >> 23) & 0x3F == 0b10_0101 {
        let opc = (w >> 29) & 3;
        let shift = ((w >> 21) & 3) * 16;
        let imm16 = u64::from((w >> 5) & 0xFFFF);
        let value = match opc {
            0 => Some(!(imm16 << shift) & width_mask),
            2 => Some(imm16 << shift),
            3 => wide[rd].map(|v| (v & !(0xFFFF_u64 << shift)) | (imm16 << shift)),
            _ => None,
        };
        if rd < 31 {
            wide[rd] = value;
        }
        if let Some(v) = value {
            out.push(v & width_mask);
        }
        return;
    }
    if (w >> 23) & 0x3F == 0b10_0100 {
        let n = (w >> 22) & 1;
        let immr = (w >> 16) & 0x3F;
        let imms = (w >> 10) & 0x3F;
        if let Some(v) = decode_bit_mask(n, immr, imms, sf) {
            out.push(v);
        }
    }
    if w & 0x3FE0_0C10 == 0x3A40_0800 {
        out.push(u64::from((w >> 16) & 0x1F));
    }
    if (w >> 25) & 0x3F == 0b01_1011 {
        let bit = ((w >> 31) << 5) | ((w >> 19) & 0x1F);
        out.push(1u64 << bit);
    }
    for (r, slot) in wide.iter_mut().enumerate().take(31) {
        if insn.gpr_writes & (1 << r) != 0 {
            *slot = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_disasm::{AnalysisInput, analyze};

    fn function(isa: Isa, code: &[u8]) -> Function {
        let mut input = AnalysisInput::new(isa, 0x1000, code);
        input.seeds.push(lyse_disasm::Seed {
            va: 0x1000,
            kind: lyse_disasm::SeedKind::Symbol,
        });
        analyze(&input).function(0x1000).unwrap().clone()
    }

    #[test]
    fn x86_64_immediates_cover_cmp_movabs_and_neighbors() {
        #[rustfmt::skip]
        let code = [
            0x48, 0xb8, 0xfe, 0xca, 0xef, 0xbe, 0xad, 0xde, 0x00, 0x00,
            0x48, 0x39, 0xc7,
            0x74, 0x0a,
            0x83, 0xfe, 0x2a,
            0x74, 0x05,
            0xf6, 0xc2, 0x80,
            0x31, 0xc0,
            0xc3,
        ];
        let dict = root_dictionary(&function(Isa::X86_64, &code));
        for v in [
            0xdead_beef_cafe,
            0xdead_beef_caff,
            0xdead_beef_cafd,
            0x2a,
            0x29,
            0x2b,
            0x80,
        ] {
            assert!(dict.contains(&v), "missing 0x{v:x} in {dict:x?}");
        }
    }

    #[test]
    fn aarch64_immediates_follow_movk_chains_and_bitmasks() {
        let words: [u32; 6] = [
            0x5297_DDE8,
            0x72BB_D5A8,
            0x6B08_001F,
            0x7100_3C3F,
            0x7219_005F,
            0xD65F_03C0,
        ];
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let dict = root_dictionary(&function(Isa::Aarch64, &code));
        for v in [0xdead_beef, 0xbeef, 15, 16, 14, 0x80] {
            assert!(dict.contains(&v), "missing 0x{v:x} in {dict:x?}");
        }
    }

    #[test]
    fn bit_mask_decoding_matches_known_encodings() {
        assert_eq!(decode_bit_mask(0, 0, 7, false), Some(0xff));
        assert_eq!(
            decode_bit_mask(0, 0, 0x3C, true),
            Some(0x5555_5555_5555_5555)
        );
        assert_eq!(decode_bit_mask(0, 25, 0, false), Some(0x80));
    }
}
