//! A tiny two-pass assembler for test fixtures: it emits real x86-64 and A64 machine code with
//! label fixups, so the same source can be "linked" at different base addresses.

use std::collections::HashMap;

/// Branch / reference target: a label in this buffer or an absolute address.
#[derive(Clone, Copy, Debug)]
pub enum T {
    L(&'static str),
    A(u64),
}

#[derive(Clone, Copy, Debug)]
enum Fix {
    /// x86 rel32 field at `at`, relative to the end of the instruction at `end`.
    Rel32 { end: u64 },
    /// x86 rel8 field.
    Rel8 { end: u64 },
    /// A64 word at `at`: patch with the given encoder.
    A64(A64Fix),
}

#[derive(Clone, Copy, Debug)]
enum A64Fix {
    Imm26,
    Imm19,
    Imm14,
    Adr,
    Adrp,
    Lo12 { scale: u32 },
}

pub struct Asm {
    pub base: u64,
    pub code: Vec<u8>,
    /// Number of padding bytes emitted by `align`, `pad`, and `pad_raw`.
    pub padding: usize,
    labels: HashMap<&'static str, u64>,
    fixups: Vec<(usize, Fix, T)>,
}

impl Asm {
    pub fn new(base: u64) -> Self {
        Asm {
            base,
            code: Vec::new(),
            padding: 0,
            labels: HashMap::new(),
            fixups: Vec::new(),
        }
    }

    pub fn here(&self) -> u64 {
        self.base + self.code.len() as u64
    }

    pub fn label(&mut self, name: &'static str) -> &mut Self {
        let here = self.here();
        assert!(self.labels.insert(name, here).is_none(), "duplicate {name}");
        self
    }

    pub fn addr(&self, name: &str) -> u64 {
        self.labels[name]
    }

    pub fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.code.extend_from_slice(bytes);
        self
    }

    /// Pad with `byte` up to `align`.
    pub fn align(&mut self, align: u64, byte: u8) -> &mut Self {
        while !self.here().is_multiple_of(align) {
            self.code.push(byte);
            self.padding += 1;
        }
        self
    }

    pub fn pad(&mut self, n: usize, byte: u8) -> &mut Self {
        self.code.extend(std::iter::repeat_n(byte, n));
        self.padding += n;
        self
    }

    /// Emit a padding instruction (for example a multi-byte nop).
    pub fn pad_raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.code.extend_from_slice(bytes);
        self.padding += bytes.len();
        self
    }

    fn resolve(&self, t: T) -> u64 {
        match t {
            T::L(l) => *self
                .labels
                .get(l)
                .unwrap_or_else(|| panic!("undefined label {l}")),
            T::A(a) => a,
        }
    }

    pub fn finish(&mut self) -> Vec<u8> {
        for &(at, fix, t) in &self.fixups.clone() {
            let target = self.resolve(t);
            match fix {
                Fix::Rel32 { end } => {
                    let rel = i32::try_from(target as i64 - end as i64).expect("rel32 range");
                    self.code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
                }
                Fix::Rel8 { end } => {
                    let rel = i8::try_from(target as i64 - end as i64).expect("rel8 range");
                    self.code[at] = rel as u8;
                }
                Fix::A64(kind) => {
                    let pc = self.base + at as u64;
                    let w = u32::from_le_bytes(self.code[at..at + 4].try_into().unwrap());
                    let w = w | a64_field(kind, pc, target);
                    self.code[at..at + 4].copy_from_slice(&w.to_le_bytes());
                }
            }
        }
        self.code.clone()
    }

    // ---- x86-64 -------------------------------------------------------------------------

    fn x86_rel32(&mut self, opcode: &[u8], t: T) -> &mut Self {
        self.code.extend_from_slice(opcode);
        let at = self.code.len();
        self.code.extend_from_slice(&[0; 4]);
        let end = self.here();
        self.fixups.push((at, Fix::Rel32 { end }, t));
        self
    }

    /// `call rel32`
    pub fn call(&mut self, t: T) -> &mut Self {
        self.x86_rel32(&[0xE8], t)
    }

    /// `jmp rel32`
    pub fn jmp(&mut self, t: T) -> &mut Self {
        self.x86_rel32(&[0xE9], t)
    }

    /// `jcc rel32` with condition code `cc` (0x4 = e/z, 0x5 = ne/nz, ...).
    pub fn jcc(&mut self, cc: u8, t: T) -> &mut Self {
        self.x86_rel32(&[0x0F, 0x80 | cc], t)
    }

    /// `jcc rel8`
    pub fn jcc8(&mut self, cc: u8, t: T) -> &mut Self {
        self.code.extend_from_slice(&[0x70 | cc, 0]);
        let at = self.code.len() - 1;
        let end = self.here();
        self.fixups.push((at, Fix::Rel8 { end }, t));
        self
    }

    /// `jmp rel8`
    pub fn jmp8(&mut self, t: T) -> &mut Self {
        self.code.extend_from_slice(&[0xEB, 0]);
        let at = self.code.len() - 1;
        let end = self.here();
        self.fixups.push((at, Fix::Rel8 { end }, t));
        self
    }

    /// `lea r64, [rip + disp32]` (r in 0..8)
    pub fn lea_rip(&mut self, r: u8, t: T) -> &mut Self {
        self.x86_rel32(&[0x48, 0x8D, 0x05 | (r << 3)], t)
    }

    /// `mov r64, [rip + disp32]` (r in 0..8)
    pub fn mov_rip(&mut self, r: u8, t: T) -> &mut Self {
        self.x86_rel32(&[0x48, 0x8B, 0x05 | (r << 3)], t)
    }

    /// `call [rip + disp32]`
    pub fn call_rip(&mut self, t: T) -> &mut Self {
        self.x86_rel32(&[0xFF, 0x15], t)
    }

    /// `jmp [rip + disp32]`
    pub fn jmp_rip(&mut self, t: T) -> &mut Self {
        self.x86_rel32(&[0xFF, 0x25], t)
    }

    // ---- A64 ----------------------------------------------------------------------------

    pub fn w(&mut self, word: u32) -> &mut Self {
        self.code.extend_from_slice(&word.to_le_bytes());
        self
    }

    fn a64(&mut self, word: u32, kind: A64Fix, t: T) -> &mut Self {
        let at = self.code.len();
        self.w(word);
        self.fixups.push((at, Fix::A64(kind), t));
        self
    }

    pub fn b(&mut self, t: T) -> &mut Self {
        self.a64(0x1400_0000, A64Fix::Imm26, t)
    }

    pub fn bl(&mut self, t: T) -> &mut Self {
        self.a64(0x9400_0000, A64Fix::Imm26, t)
    }

    pub fn b_cond(&mut self, cond: u32, t: T) -> &mut Self {
        self.a64(0x5400_0000 | cond, A64Fix::Imm19, t)
    }

    pub fn cbz_x(&mut self, rt: u32, t: T) -> &mut Self {
        self.a64(0xB400_0000 | rt, A64Fix::Imm19, t)
    }

    pub fn cbnz_w(&mut self, rt: u32, t: T) -> &mut Self {
        self.a64(0x3500_0000 | rt, A64Fix::Imm19, t)
    }

    pub fn tbnz(&mut self, rt: u32, bit: u32, t: T) -> &mut Self {
        let word = 0x3700_0000 | ((bit >> 5) << 31) | ((bit & 0x1F) << 19) | rt;
        self.a64(word, A64Fix::Imm14, t)
    }

    pub fn adr(&mut self, rd: u32, t: T) -> &mut Self {
        self.a64(0x1000_0000 | rd, A64Fix::Adr, t)
    }

    pub fn adrp(&mut self, rd: u32, t: T) -> &mut Self {
        self.a64(0x9000_0000 | rd, A64Fix::Adrp, t)
    }

    /// `add xd, xn, #:lo12:t`
    pub fn add_lo12(&mut self, rd: u32, rn: u32, t: T) -> &mut Self {
        self.a64(0x9100_0000 | (rn << 5) | rd, A64Fix::Lo12 { scale: 0 }, t)
    }

    /// `ldr xt, [xn, #:lo12:t]`
    pub fn ldr_lo12(&mut self, rt: u32, rn: u32, t: T) -> &mut Self {
        self.a64(0xF940_0000 | (rn << 5) | rt, A64Fix::Lo12 { scale: 3 }, t)
    }

    /// `ldr xt, <literal>`
    pub fn ldr_lit(&mut self, rt: u32, t: T) -> &mut Self {
        self.a64(0x5800_0000 | rt, A64Fix::Imm19, t)
    }
}

fn a64_field(kind: A64Fix, pc: u64, target: u64) -> u32 {
    let delta = target as i64 - pc as i64;
    match kind {
        A64Fix::Imm26 => {
            assert!(delta % 4 == 0 && (-(1 << 27)..(1 << 27)).contains(&delta));
            ((delta >> 2) as u32) & 0x03FF_FFFF
        }
        A64Fix::Imm19 => {
            assert!(delta % 4 == 0 && (-(1 << 20)..(1 << 20)).contains(&delta));
            (((delta >> 2) as u32) & 0x7_FFFF) << 5
        }
        A64Fix::Imm14 => {
            assert!(delta % 4 == 0 && (-(1 << 15)..(1 << 15)).contains(&delta));
            (((delta >> 2) as u32) & 0x3FFF) << 5
        }
        A64Fix::Adr => {
            assert!((-(1 << 20)..(1 << 20)).contains(&delta));
            let imm = delta as u32;
            ((imm & 3) << 29) | (((imm >> 2) & 0x7_FFFF) << 5)
        }
        A64Fix::Adrp => {
            let pages = ((target & !0xFFF) as i64 - (pc & !0xFFF) as i64) >> 12;
            assert!((-(1 << 20)..(1 << 20)).contains(&pages));
            let imm = pages as u32;
            ((imm & 3) << 29) | (((imm >> 2) & 0x7_FFFF) << 5)
        }
        A64Fix::Lo12 { scale } => {
            let lo = (target & 0xFFF) as u32;
            assert_eq!(lo % (1 << scale), 0, "unaligned lo12");
            (lo >> scale) << 10
        }
    }
}

// Frequently used A64 words.
pub const PACIASP: u32 = 0xD503_233F;
pub const AUTIASP: u32 = 0xD503_23BF;
pub const PACIBSP: u32 = 0xD503_237F;
pub const AUTIBSP: u32 = 0xD503_23FF;
pub const BTI_C: u32 = 0xD503_245F;
pub const BTI_J: u32 = 0xD503_249F;
pub const NOP: u32 = 0xD503_201F;
/// `stp x29, x30, [sp, #-16]!`
pub const STP_FP_LR: u32 = 0xA9BF_7BFD;
/// `mov x29, sp`
pub const MOV_FP_SP: u32 = 0x9100_03FD;
/// `ldp x29, x30, [sp], #16`
pub const LDP_FP_LR: u32 = 0xA8C1_7BFD;
pub const RET: u32 = 0xD65F_03C0;
pub const RETAA: u32 = 0xD65F_0BFF;
pub const RETAB: u32 = 0xD65F_0FFF;
/// `mov x0, #1`
pub const MOV_X0_1: u32 = 0xD280_0020;
/// `cmp x0, #0`
pub const CMP_X0_0: u32 = 0xF100_001F;
/// `brk #0x1`
pub const BRK_1: u32 = 0xD420_0020;
/// `blr x8`
pub const BLR_X8: u32 = 0xD63F_0100;
/// `br x16`
pub const BR_X16: u32 = 0xD61F_0200;

// Condition codes.
pub const EQ: u32 = 0x0;
pub const NE: u32 = 0x1;

// Frequently used x86-64 byte sequences.
pub const ENDBR64: &[u8] = &[0xF3, 0x0F, 0x1E, 0xFA];
pub const PUSH_RBP_MOV_RBP_RSP: &[u8] = &[0x55, 0x48, 0x89, 0xE5];
pub const LEAVE_RET: &[u8] = &[0xC9, 0xC3];
pub const POP_RBP_RET: &[u8] = &[0x5D, 0xC3];
pub const RET_X86: &[u8] = &[0xC3];
/// `test eax, eax`
pub const TEST_EAX: &[u8] = &[0x85, 0xC0];
/// `xor eax, eax`
pub const XOR_EAX: &[u8] = &[0x31, 0xC0];
/// `mov eax, 1`
pub const MOV_EAX_1: &[u8] = &[0xB8, 0x01, 0, 0, 0];
/// `sub rsp, 0x18`
pub const SUB_RSP_18: &[u8] = &[0x48, 0x83, 0xEC, 0x18];
/// `add rsp, 0x18`
pub const ADD_RSP_18: &[u8] = &[0x48, 0x83, 0xC4, 0x18];
/// `ud2`
pub const UD2: &[u8] = &[0x0F, 0x0B];
/// `mov edi, 1`
pub const MOV_EDI_1: &[u8] = &[0xBF, 0x01, 0, 0, 0];
/// `add eax, 1`
pub const ADD_EAX_1: &[u8] = &[0x83, 0xC0, 0x01];
/// `cmp eax, 10`
pub const CMP_EAX_10: &[u8] = &[0x83, 0xF8, 0x0A];
/// `nop dword [rax+rax*1+0x0]` (5-byte nop)
pub const NOP5: &[u8] = &[0x0F, 0x1F, 0x44, 0x00, 0x00];

// x86 condition codes for jcc.
pub const CC_E: u8 = 0x4;
pub const CC_NE: u8 = 0x5;
pub const CC_L: u8 = 0xC;
