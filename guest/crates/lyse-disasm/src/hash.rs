//! `fn_content_hash` algorithm version 1 (ARCHITECTURE.md §4.3).

use sha2::{Digest, Sha256};

use crate::{BasicBlock, Isa};

/// Algorithm version stored next to every `fn_content_hash` (INV-ID-2).
pub const FN_HASH_ALG_V1: u32 = 1;

/// Domain-separation string hashed first.
pub const FN_HASH_DOMAIN: &[u8] = b"lyse-fnhash-v1";

/// A `fn_content_hash` value with its algorithm version. It is an attribute and a transfer key of
/// a function, never part of its identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FnContentHashV1 {
    /// Always [`FN_HASH_ALG_V1`].
    pub alg_version: u32,
    /// SHA-256 digest.
    pub hash: [u8; 32],
}

impl FnContentHashV1 {
    /// Lowercase hexadecimal digest.
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for b in self.hash {
            s.push(char::from(HEX[usize::from(b >> 4)]));
            s.push(char::from(HEX[usize::from(b & 0xF)]));
        }
        s
    }
}

/// Compute `fn_content_hash` v1 of a function.
///
/// SHA-256 over, in order:
/// 1. `lyse-fnhash-v1` followed by the ISA identifier (`x86_64` or `aarch64`);
/// 2. the number of basic blocks as `u32` little-endian;
/// 3. for each block sorted by start address: the block offset from `entry_va` as `u64`
///    little-endian (two's complement for blocks below the entry), the instruction count as `u32`
///    little-endian, and the normalized bytes of each instruction.
///
/// Normalized bytes are the raw bytes ANDed with [`crate::DecodedInsn::norm_mask`], which zeroes
/// PC-relative displacements, branch and call targets, paired ADRP page offsets, and every
/// operand field covered by a relocation or chained fixup.
pub fn fn_content_hash_v1(isa: Isa, entry_va: u64, blocks: &[BasicBlock]) -> FnContentHashV1 {
    let mut order: Vec<&BasicBlock> = blocks.iter().collect();
    order.sort_by_key(|b| b.start_va);

    let mut h = Sha256::new();
    h.update(FN_HASH_DOMAIN);
    h.update(isa.id_bytes());
    h.update(u32::try_from(order.len()).unwrap_or(u32::MAX).to_le_bytes());
    for block in order {
        h.update(block.start_va.wrapping_sub(entry_va).to_le_bytes());
        h.update(
            u32::try_from(block.insns.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for insn in &block.insns {
            let normalized = insn.normalized();
            h.update(&normalized[..usize::from(insn.len)]);
        }
    }
    FnContentHashV1 {
        alg_version: FN_HASH_ALG_V1,
        hash: h.finalize().into(),
    }
}
