//! `lyse-disasm`: the Wave 1 boundary authority (ARCHITECTURE.md §4.3, §8.2 T1).
//!
//! The crate has three layers:
//!
//! 1. [`Decoder`]: one-instruction decoding behind a single trait, with an x86-64 backend on
//!    `iced-x86` ([`X86_64Decoder`]) and an AArch64 backend on `yaxpeax-arm` plus a raw-encoding
//!    classifier ([`Aarch64Decoder`]). Each decoded instruction carries its control flow, its
//!    PC-relative data references, an FP/SIMD flag (for the `equiv` rule of §7.3), and a byte mask
//!    that zeroes position-dependent operand bits.
//! 2. [`analyze`] / [`analyze_code_section`]: function boundary and basic-block recovery by
//!    recursive descent from seeds, call-target discovery, tail-call detection, no-return
//!    inference, code-pointer discovery, and prologue scanning of uncovered gaps.
//! 3. [`fn_content_hash_v1`]: the `fn_content_hash` algorithm version 1 of §4.3.
//!
//! Everything is pure Rust and deterministic: the same input bytes, seeds, and relocations always
//! produce the same functions, blocks, and hashes.

#![deny(unsafe_code)]

mod analysis;
mod arm64;
mod hash;
mod x86;

#[cfg(test)]
mod tests;

pub use analysis::{
    Analysis, AnalysisInput, AnalysisOptions, AnalysisStats, BasicBlock, CallEdge, CallKind,
    CodeRegion, DataXref, EntrySource, Function, Seed, SeedKind, analyze, analyze_code_section,
};
pub use arm64::Aarch64Decoder;
pub use hash::{FN_HASH_ALG_V1, FN_HASH_DOMAIN, FnContentHashV1, fn_content_hash_v1};
pub use x86::X86_64Decoder;

/// Maximum number of bytes kept per instruction. x86-64 instructions are at most 15 bytes and
/// AArch64 instructions are exactly 4 bytes.
pub const MAX_INSN_LEN: usize = 16;

/// `mnemonic_id` value for an instruction that is valid but that the backend cannot name
/// (for example SVE and SME encodings, which `yaxpeax-arm` 0.5 does not decode).
pub const MNEMONIC_UNKNOWN: u16 = u16::MAX;

/// The instruction set of a code region.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Isa {
    /// x86-64 in 64-bit mode.
    X86_64,
    /// AArch64 (A64), including arm64e PAC instructions.
    Aarch64,
}

impl Isa {
    /// The ISA identifier bytes hashed by `fn_content_hash` v1.
    pub const fn id_bytes(self) -> &'static [u8] {
        match self {
            Isa::X86_64 => b"x86_64",
            Isa::Aarch64 => b"aarch64",
        }
    }

    /// Required alignment of an instruction address.
    pub const fn insn_align(self) -> u64 {
        match self {
            Isa::X86_64 => 1,
            Isa::Aarch64 => 4,
        }
    }
}

/// How control leaves an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlowKind {
    /// Execution continues at the next instruction.
    Fallthrough,
    /// Unconditional direct jump; the target is `None` only for forms without a static target.
    UncondBranch(Option<u64>),
    /// Conditional direct branch; the other successor is the next instruction.
    CondBranch(Option<u64>),
    /// Direct call; the target is `None` only for forms without a static target.
    Call(Option<u64>),
    /// Call through a register or memory operand.
    IndirectCall,
    /// Jump through a register or memory operand.
    IndirectBranch,
    /// Return from the function (including PAC returns and exception returns).
    Return,
    /// Instruction that does not continue: `ud2`, `int3`, `hlt`, `brk`, `udf`, and similar.
    Trap,
    /// The bytes do not decode to a valid instruction.
    Invalid,
}

impl FlowKind {
    /// True when the instruction ends a basic block.
    pub const fn ends_block(self) -> bool {
        !matches!(
            self,
            FlowKind::Fallthrough | FlowKind::Call(_) | FlowKind::IndirectCall
        )
    }
}

/// The kind of a data reference made by an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MemRefKind {
    /// x86-64 RIP-relative memory operand (`[rip + disp32]`), including `lea`.
    RipRelative,
    /// AArch64 PC-relative reference: `ADR` or a load from a literal (`LDR <Rt>, <label>`).
    PcRelative,
    /// AArch64 `ADRP` page whose page-offset consumer was not found.
    PageBase,
    /// AArch64 `ADRP` page plus the page offset of a paired `ADD` or load/store.
    PagePair,
    /// x86-64 absolute memory operand without base or index register.
    Absolute,
    /// x86-64 immediate operand whose value lies at or above 64 KiB (a possible pointer).
    Immediate,
}

/// A data or code address referenced by an instruction operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MemRef {
    /// The referenced virtual address.
    pub target: u64,
    /// How the address is encoded.
    pub kind: MemRefKind,
    /// True when the instruction computes the address instead of accessing memory there
    /// (`lea`, `adr`, `adrp`+`add`, `mov r, imm`). Such references are code-pointer candidates.
    pub addr_taken: bool,
}

/// AArch64 page-relative address tracking information attached to an instruction.
///
/// The decoder fills it from the encoding alone. The analysis pairs a [`PageOp::Def`] with later
/// [`PageOp::Use`] instructions of the same register by a forward data-flow pass over the function,
/// then zeroes the paired page-offset bits and records a [`MemRefKind::PagePair`] reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PageOp {
    /// No page-relative role.
    None,
    /// `ADRP <Xd>, <page>`.
    Def {
        /// Destination register number (0..=30).
        reg: u8,
        /// The 4 KiB page address.
        page: u64,
    },
    /// `ADD <Xd>, <Xn>, #imm12` or a load/store with an unsigned scaled 12-bit offset.
    Use {
        /// Base register number (0..=30).
        base: u8,
        /// Byte offset added to the page (already scaled for loads and stores).
        offset: u64,
        /// Bits of the 32-bit instruction word that hold the offset.
        field_mask: u32,
        /// True for `ADD` (address computation), false for a memory access.
        addr: bool,
    },
}

/// One decoded instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedInsn {
    /// Virtual address of the first byte.
    pub va: u64,
    /// Length in bytes (`0` never occurs; invalid encodings report the bytes they consumed).
    pub len: u8,
    /// Raw bytes; entries at index `len` and beyond are zero.
    pub bytes: [u8; MAX_INSN_LEN],
    /// Backend mnemonic number: `iced_x86::Mnemonic` for x86-64, the `yaxpeax_arm` `Opcode`
    /// discriminant for AArch64, or [`MNEMONIC_UNKNOWN`].
    pub mnemonic_id: u16,
    /// Control flow.
    pub flow: FlowKind,
    /// PC-relative, absolute, and page-relative data references.
    pub mem_refs: Vec<MemRef>,
    /// True when the instruction belongs to the floating-point or SIMD class
    /// (x87, MMX, SSE, AVX, AVX-512, AMX; AArch64 scalar FP, Advanced SIMD, SVE, SME).
    pub is_fp_simd: bool,
    /// Per-byte AND mask for `fn_content_hash` normalization: `normalized[i] = bytes[i] &
    /// norm_mask[i]`. Position-dependent operand bits are 0, all other bits are 1.
    pub norm_mask: [u8; MAX_INSN_LEN],
    /// AArch64 page-relative role.
    pub page_op: PageOp,
    /// AArch64 bit set of general registers `x0..=x30` that the instruction writes. Always 0 on
    /// x86-64.
    pub gpr_writes: u32,
    /// True for privileged or rarely compiler-emitted instructions. Speculative gap analysis
    /// rejects candidate functions that contain one.
    pub rare: bool,
}

impl DecodedInsn {
    /// A fresh valid instruction with an all-ones mask and fall-through flow.
    pub(crate) fn new(va: u64, raw: &[u8]) -> Self {
        let len = raw.len().min(MAX_INSN_LEN);
        let mut bytes = [0u8; MAX_INSN_LEN];
        bytes[..len].copy_from_slice(&raw[..len]);
        let mut norm_mask = [0u8; MAX_INSN_LEN];
        norm_mask[..len].fill(0xFF);
        DecodedInsn {
            va,
            len: len as u8,
            bytes,
            mnemonic_id: MNEMONIC_UNKNOWN,
            flow: FlowKind::Fallthrough,
            mem_refs: Vec::new(),
            is_fp_simd: false,
            norm_mask,
            page_op: PageOp::None,
            gpr_writes: 0,
            rare: false,
        }
    }

    /// An invalid instruction covering `len` bytes of `raw` (at least 1 when bytes exist).
    pub(crate) fn invalid(va: u64, raw: &[u8], len: usize) -> Self {
        let len = len.min(raw.len()).max(usize::from(!raw.is_empty()));
        let mut insn = DecodedInsn::new(va, &raw[..len]);
        insn.flow = FlowKind::Invalid;
        insn
    }

    /// The raw instruction bytes.
    pub fn raw(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Address one past the last byte.
    pub fn end_va(&self) -> u64 {
        self.va.wrapping_add(u64::from(self.len))
    }

    /// True unless the bytes failed to decode.
    pub fn is_valid(&self) -> bool {
        self.flow != FlowKind::Invalid
    }

    /// The instruction bytes with every position-dependent operand bit zeroed.
    pub fn normalized(&self) -> [u8; MAX_INSN_LEN] {
        let mut out = [0u8; MAX_INSN_LEN];
        for (o, (b, m)) in out.iter_mut().zip(self.bytes.iter().zip(&self.norm_mask)) {
            *o = b & m;
        }
        out
    }

    /// Zero the mask for byte offsets `lo..hi` of the instruction.
    pub(crate) fn mask_bytes(&mut self, lo: usize, hi: usize) {
        let hi = hi.min(usize::from(self.len));
        if lo < hi {
            self.norm_mask[lo..hi].fill(0);
        }
    }

    /// Zero the mask for the bits of a 32-bit little-endian instruction word set in `bits`.
    pub(crate) fn mask_word_bits(&mut self, bits: u32) {
        for (m, b) in self.norm_mask.iter_mut().zip(bits.to_le_bytes()) {
            *m &= !b;
        }
    }

    /// The first four bytes as a little-endian word (the AArch64 instruction word).
    pub(crate) fn word(&self) -> u32 {
        u32::from_le_bytes([self.bytes[0], self.bytes[1], self.bytes[2], self.bytes[3]])
    }
}

/// How strongly the bytes at an address look like the start of a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Prologue {
    /// No known prologue pattern.
    None,
    /// A frame or register-save pattern that also appears at some non-entry blocks
    /// (`push r15`, `sub rsp, imm`, `sub sp, sp, #imm`, pre-indexed `stp` of callee-saved
    /// registers).
    Weak,
    /// A frame setup that compilers only emit at function entry or at a shrink-wrapped save point
    /// (`push rbp; mov rbp, rsp`, `paciasp`, `pacibsp`, `stp x29, x30, [sp, #-N]!`).
    Strong,
    /// An indirect-call landing pad that only marks function entries (`endbr64`, `bti c`,
    /// `bti jc`).
    LandingPad,
}

/// Decodes single instructions of one ISA and provides the ISA-specific heuristics used by the
/// boundary analysis.
pub trait Decoder: Send + Sync {
    /// The instruction set this decoder handles.
    fn isa(&self) -> Isa;

    /// Decode the instruction that starts at `va`, whose bytes start at `bytes[0]`. `bytes` may
    /// extend past the instruction. Undecodable input yields `flow == FlowKind::Invalid`.
    fn decode(&self, va: u64, bytes: &[u8]) -> DecodedInsn;

    /// Length of the padding instruction or padding run at `bytes[0]` (`nop` forms, `int3`, zero
    /// fill), or 0 when the bytes are not padding.
    fn padding_len(&self, bytes: &[u8]) -> usize;

    /// Classify the bytes at `bytes[0]` as a function prologue.
    fn prologue(&self, bytes: &[u8]) -> Prologue;

    /// Zero the operand bits of `insn` that a relocation or chained fixup covering instruction
    /// byte offsets `lo..hi` patches.
    fn mask_relocation(&self, insn: &mut DecodedInsn, lo: usize, hi: usize);
}

/// The decoder for an ISA.
pub fn decoder_for(isa: Isa) -> &'static dyn Decoder {
    match isa {
        Isa::X86_64 => &X86_64Decoder,
        Isa::Aarch64 => &Aarch64Decoder,
    }
}
