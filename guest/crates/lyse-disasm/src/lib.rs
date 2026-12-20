#![deny(unsafe_code)]

mod analysis;
mod arm32;
mod arm64;
mod hash;
mod jumptable;
mod x86;

#[cfg(test)]
mod tests;

pub use analysis::{
    Analysis, AnalysisInput, AnalysisOptions, AnalysisStats, BasicBlock, CallEdge, CallKind,
    CodeRegion, DataXref, EntrySource, Function, JumpTable, Seed, SeedKind, analyze,
    analyze_code_section,
};
pub use arm32::{Arm32Decoder, ThumbDecoder};
pub use arm64::Aarch64Decoder;
pub use hash::{FN_HASH_ALG_V1, FN_HASH_DOMAIN, FnContentHashV1, fn_content_hash_v1};
pub use x86::{X86_64Decoder, X86Decoder};

pub const MAX_INSN_LEN: usize = 16;

pub const MNEMONIC_UNKNOWN: u16 = u16::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Isa {
    X86_64,
    Aarch64,
    X86,
    Arm32,
    Thumb,
}

impl Isa {
    pub const fn id_bytes(self) -> &'static [u8] {
        match self {
            Isa::X86_64 => b"x86_64",
            Isa::Aarch64 => b"aarch64",
            Isa::X86 => b"x86",
            Isa::Arm32 => b"arm",
            Isa::Thumb => b"thumb",
        }
    }

    pub const fn insn_align(self) -> u64 {
        match self {
            Isa::X86_64 | Isa::X86 => 1,
            Isa::Aarch64 | Isa::Arm32 => 4,
            Isa::Thumb => 2,
        }
    }

    pub const fn is_aarch32(self) -> bool {
        matches!(self, Isa::Arm32 | Isa::Thumb)
    }

    pub const fn address_bits(self) -> u32 {
        match self {
            Isa::X86_64 | Isa::Aarch64 => 64,
            Isa::X86 | Isa::Arm32 | Isa::Thumb => 32,
        }
    }

    pub const fn address_mask(self) -> u64 {
        match self.address_bits() {
            64 => u64::MAX,
            _ => 0xFFFF_FFFF,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlowKind {
    Fallthrough,
    UncondBranch(Option<u64>),
    CondBranch(Option<u64>),
    Call(Option<u64>),
    IndirectCall,
    IndirectBranch,
    Return,
    Trap,
    Invalid,
}

impl FlowKind {
    pub const fn ends_block(self) -> bool {
        !matches!(
            self,
            FlowKind::Fallthrough | FlowKind::Call(_) | FlowKind::IndirectCall
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MemRefKind {
    RipRelative,
    PcRelative,
    PageBase,
    PagePair,
    Absolute,
    Immediate,
    JumpTable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MemRef {
    pub target: u64,
    pub kind: MemRefKind,
    pub addr_taken: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PageOp {
    None,
    Def {
        reg: u8,
        page: u64,
    },
    Use {
        base: u8,
        offset: u64,
        field_mask: u32,
        addr: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedInsn {
    pub va: u64,
    pub len: u8,
    pub bytes: [u8; MAX_INSN_LEN],
    pub mnemonic_id: u16,
    pub flow: FlowKind,
    pub mem_refs: Vec<MemRef>,
    pub is_fp_simd: bool,
    pub norm_mask: [u8; MAX_INSN_LEN],
    pub page_op: PageOp,
    pub gpr_writes: u32,
    pub rare: bool,
    pub conditional: bool,
}

impl DecodedInsn {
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
            conditional: false,
        }
    }

    pub(crate) fn invalid(va: u64, raw: &[u8], len: usize) -> Self {
        let len = len.min(raw.len()).max(usize::from(!raw.is_empty()));
        let mut insn = DecodedInsn::new(va, &raw[..len]);
        insn.flow = FlowKind::Invalid;
        insn
    }

    pub fn raw(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    pub fn end_va(&self) -> u64 {
        self.va.wrapping_add(u64::from(self.len))
    }

    pub fn is_valid(&self) -> bool {
        self.flow != FlowKind::Invalid
    }

    pub fn normalized(&self) -> [u8; MAX_INSN_LEN] {
        let mut out = [0u8; MAX_INSN_LEN];
        for (o, (b, m)) in out.iter_mut().zip(self.bytes.iter().zip(&self.norm_mask)) {
            *o = b & m;
        }
        out
    }

    pub(crate) fn mask_bytes(&mut self, lo: usize, hi: usize) {
        let hi = hi.min(usize::from(self.len));
        if lo < hi {
            self.norm_mask[lo..hi].fill(0);
        }
    }

    pub(crate) fn mask_word_bits(&mut self, bits: u32) {
        for (m, b) in self.norm_mask.iter_mut().zip(bits.to_le_bytes()) {
            *m &= !b;
        }
    }

    pub(crate) fn word(&self) -> u32 {
        u32::from_le_bytes([self.bytes[0], self.bytes[1], self.bytes[2], self.bytes[3]])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Prologue {
    None,
    Weak,
    Strong,
    LandingPad,
}

pub trait Decoder: Send + Sync {
    fn isa(&self) -> Isa;

    fn decode(&self, va: u64, bytes: &[u8]) -> DecodedInsn;

    fn padding_len(&self, bytes: &[u8]) -> usize;

    fn prologue(&self, bytes: &[u8]) -> Prologue;

    fn mask_relocation(&self, insn: &mut DecodedInsn, lo: usize, hi: usize);
}

pub fn decoder_for(isa: Isa) -> &'static dyn Decoder {
    match isa {
        Isa::X86_64 => &X86_64Decoder,
        Isa::Aarch64 => &Aarch64Decoder,
        Isa::X86 => &X86Decoder,
        Isa::Arm32 => &Arm32Decoder,
        Isa::Thumb => &ThumbDecoder,
    }
}
