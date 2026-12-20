use sha2::{Digest, Sha256};

use crate::{BasicBlock, Isa};

pub const FN_HASH_ALG_V1: u32 = 1;

pub const FN_HASH_DOMAIN: &[u8] = b"lyse-fnhash-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FnContentHashV1 {
    pub alg_version: u32,
    pub hash: [u8; 32],
}

impl FnContentHashV1 {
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
