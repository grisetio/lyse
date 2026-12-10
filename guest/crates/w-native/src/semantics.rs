#![forbid(unsafe_code)]

//! T1 semantic fact extraction: `fn_imms`, `fn_algos`, and `fn_profiles` (V10 Wave 2).
//!
//! Runs in a single pass per function inside `analyze_t1` over already-decoded instructions,
//! CFG structure, xrefs, and `.rodata` slices. Emits only closed enum tags and numeric values
//! (`INV-RED-1..7`, `INV-DB-5`).

use std::collections::{HashMap, HashSet};

use iced_x86::{
    Decoder as IcedDecoder, DecoderOptions, Instruction as IcedInsn, Mnemonic as IcedMnemonic,
    OpKind, Register as IcedReg,
};
use lyse_disasm::{DecodedInsn, FlowKind, Function, Isa, MemRefKind};
use lyse_proto::wire::{
    AlgoTag, FN_FLAG_BITMIX, FN_FLAG_SWITCH, FnAlgoRecord, FnImmRecord, FnProfileRecord,
    MAX_FN_ALGOS, SegKind, SegRecord, StrRecord, XrefKind, XrefRecord,
};
use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv7::{
    InstDecoder as A32Decoder, Opcode as A32Opcode, Operand as A32Operand,
    RegShiftStyle as A32RegShiftStyle, ShiftStyle as A32ShiftStyle,
};
use yaxpeax_arm::armv8::a64::{
    InstDecoder as ArmDecoder, Opcode as ArmOpcode, Operand as ArmOperand,
};

use crate::t0::{CodeRegionSpan, read_virtual_bytes};

/// Maximum distinct immediate constants emitted per function in `fn_imms`.
pub const MAX_IMMS_PER_FN: usize = 32;
/// Maximum total `FnImmRecord`s emitted across one slice (keeps wire frames well under 16 MiB).
pub const MAX_TOTAL_FN_IMMS: usize = 64_000;
/// Maximum `.rodata` bytes inspected per distinct xref target for algorithm signatures.
const RODATA_ALGO_WINDOW: usize = 4096;

// ===========================================================================
// Algorithm Constant Catalog
// ===========================================================================

const XXH64_PRIMES: [u64; 5] = [
    0x9e37_79b1_85eb_ca87,
    0xc2b2_ae3d_27d4_eb4f,
    0x1656_67b1_9e37_79f9,
    0x85eb_ca77_c2b2_ae63,
    0x27d4_eb2f_1656_67c5,
];

const XXH32_PRIMES: [u32; 5] = [
    0x9e37_79b1,
    0x85eb_ca77,
    0xc2b2_ae3d,
    0x27d4_eb2f,
    0x1656_67b1,
];

const MURMUR3_32: [u32; 4] = [0xcc9e_2d51, 0x1b87_3593, 0x85eb_ca6b, 0xc2b2_ae35];
const MURMUR3_64: [u64; 4] = [
    0xff51_afd7_ed55_8ccd,
    0xc4ce_b9fe_1a85_ec53,
    0x87c3_7b91_1142_53d5,
    0x4cf5_ad43_2745_937f,
];

const SIPHASH_IVS: [u64; 4] = [
    0x736f_6d65_7073_6575,
    0x646f_7261_6e64_6f6d,
    0x6c79_6765_6e65_7261,
    0x7465_6462_7974_6573,
];

const FNV1A_32: [u32; 2] = [0x811c_9dc5, 0x0100_0193];
const FNV1A_64: [u64; 2] = [0xcbf2_9ce4_8422_2325, 0x0000_0100_0000_01b3];

const SPLITMIX64_CONSTS: [u64; 3] = [
    0x9e37_79b9_7f4a_7c15,
    0xbf58_476d_1ce4_e5b9,
    0x94d0_49bb_1331_11eb,
];

const BLAKE2B_512_H0: u64 = 0x6a09_e667_f2bd_c948;
const BLAKE2B_256_H0: u64 = 0x6a09_e667_f2bd_c928;
const BLAKE2S_256_H0: u32 = 0x6b08_e647;

const SHA256_K0: u32 = 0x428a_2f98;
const SHA256_K1: u32 = 0x7137_4491;
const SHA256_H0: u32 = 0x6a09_e667;
const SHA256_H1: u32 = 0xbb67_ae85;

const SHA512_K0: u64 = 0x428a_2f98_d728_ae22;
const SHA512_K1: u64 = 0x7137_4491_23ef_65cd;
const SHA512_H0: u64 = 0x6a09_e667_f3bc_c908;

const SHA1_K: [u32; 4] = [0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6];
const SHA1_H4: u32 = 0xc3d2_e1f0;

const MD5_T1: u32 = 0xd76a_a478;
const MD5_T2: u32 = 0xe8c7_b756;
const MD5_T3: u32 = 0x2420_70db;
const MD5_T4: u32 = 0xc1bd_ceee;
const MD5_SHA1_IV: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

const CRC32_POLYS: [u32; 2] = [0xedb8_8320, 0x04c1_1db7];
const CRC32C_POLYS: [u32; 2] = [0x82f6_3b78, 0x1edc_6f41];

const BLOWFISH_P: [u32; 4] = [0x243f_6a88, 0x85a3_08d3, 0x1319_8a2e, 0x0370_7344];

const TEA_DELTA: u32 = 0x9e37_79b9;
const ADLER32_MOD: u32 = 0xfff1;

const CHACHA_SIGMA_WORDS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
const CHACHA_TAU_WORDS: [u32; 4] = [0x6170_7865, 0x3120_646e, 0x7962_2d36, 0x6b20_6574];

const AES_SBOX_PREFIX: &[u8] = &[0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5];
const AES_INV_SBOX_PREFIX: &[u8] = &[0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38];
const AES_TE0_0: u32 = 0xc663_63a5;

const BLAKE2_SIGMA_PREFIX: &[u8] = &[4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 14, 10, 4, 8];
const DES_S1_ROW0: &[u8] = &[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7];
const DES_IP_PREFIX: &[u8] = &[58, 50, 42, 34, 26, 18, 10, 2];
const BASE64_PREFIX: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef";
const ZLIB_LEN_TABLE_U16_LE: &[u8] = &[
    3, 0, 4, 0, 5, 0, 6, 0, 7, 0, 8, 0, 9, 0, 10, 0, 11, 0, 13, 0, 15, 0, 17, 0,
];
const ZLIB_ORDER_U8: &[u8] = &[
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Returns `true` when `val` (or its 32/64-bit additive inverse) matches a well-known
/// cryptographic or hash constant from our catalog.
pub(crate) fn is_known_algo_const(val: u64, width: u8) -> bool {
    let neg64 = 0u64.wrapping_sub(val);
    let hit64 = |c: u64| val == c || neg64 == c;

    if XXH64_PRIMES.iter().any(|&c| hit64(c))
        || MURMUR3_64.iter().any(|&c| hit64(c))
        || SIPHASH_IVS.iter().any(|&c| hit64(c))
        || FNV1A_64.iter().any(|&c| hit64(c))
        || SPLITMIX64_CONSTS.iter().any(|&c| hit64(c))
        || hit64(BLAKE2B_512_H0)
        || hit64(BLAKE2B_256_H0)
        || hit64(SHA512_K0)
        || hit64(SHA512_K1)
        || hit64(SHA512_H0)
    {
        return true;
    }

    if width <= 4 || val <= u64::from(u32::MAX) {
        let v32 = val as u32;
        let neg32 = 0u32.wrapping_sub(v32);
        let hit32 = |c: u32| v32 == c || neg32 == c;
        if XXH32_PRIMES.iter().any(|&c| hit32(c))
            || MURMUR3_32.iter().any(|&c| hit32(c))
            || FNV1A_32.iter().any(|&c| hit32(c))
            || CRC32_POLYS.iter().any(|&c| hit32(c))
            || CRC32C_POLYS.iter().any(|&c| hit32(c))
            || SHA1_K.iter().any(|&c| hit32(c))
            || MD5_SHA1_IV.iter().any(|&c| hit32(c))
            || BLOWFISH_P.iter().any(|&c| hit32(c))
            || CHACHA_SIGMA_WORDS.iter().any(|&c| hit32(c))
            || CHACHA_TAU_WORDS.iter().any(|&c| hit32(c))
            || hit32(SHA256_K0)
            || hit32(SHA256_K1)
            || hit32(SHA256_H0)
            || hit32(SHA256_H1)
            || hit32(SHA1_H4)
            || hit32(MD5_T1)
            || hit32(MD5_T2)
            || hit32(MD5_T3)
            || hit32(MD5_T4)
            || hit32(BLAKE2S_256_H0)
            || hit32(TEA_DELTA)
            || hit32(AES_TE0_0)
            || v32 == ADLER32_MOD
        {
            return true;
        }
    }

    false
}

// ===========================================================================
// Slice-Wide Context & `.rodata` Signature Cache
// ===========================================================================

/// Cached algorithm-signature matches discovered inside one `.rodata` object.
#[derive(Debug, Default, Clone, Copy)]
struct RodataAlgoHits {
    aes_sbox: bool,
    aes_inv_sbox: bool,
    aes_te0: bool,
    crc32_poly: bool,
    crc32_table_1: bool,
    crc32_table_2: bool,
    crc32c_poly: bool,
    crc32c_table: bool,
    sha256_k0: bool,
    sha256_k1: bool,
    sha256_h0: bool,
    sha256_h1: bool,
    sha512_k0: bool,
    sha512_k1: bool,
    sha512_h0: bool,
    md5_t1: bool,
    md5_t2: bool,
    md5_t34: bool,
    md5_iv: bool,
    siphash_mask: u8,
    chacha_full: bool,
    blake2_sigma: bool,
    blowfish_mask: u8,
    des_sbox: bool,
    des_ip: bool,
    base64: bool,
    zlib: bool,
}

impl RodataAlgoHits {
    fn merge(&mut self, other: &Self) {
        self.aes_sbox |= other.aes_sbox;
        self.aes_inv_sbox |= other.aes_inv_sbox;
        self.aes_te0 |= other.aes_te0;
        self.crc32_poly |= other.crc32_poly;
        self.crc32_table_1 |= other.crc32_table_1;
        self.crc32_table_2 |= other.crc32_table_2;
        self.crc32c_poly |= other.crc32c_poly;
        self.crc32c_table |= other.crc32c_table;
        self.sha256_k0 |= other.sha256_k0;
        self.sha256_k1 |= other.sha256_k1;
        self.sha256_h0 |= other.sha256_h0;
        self.sha256_h1 |= other.sha256_h1;
        self.sha512_k0 |= other.sha512_k0;
        self.sha512_k1 |= other.sha512_k1;
        self.sha512_h0 |= other.sha512_h0;
        self.md5_t1 |= other.md5_t1;
        self.md5_t2 |= other.md5_t2;
        self.md5_t34 |= other.md5_t34;
        self.md5_iv |= other.md5_iv;
        self.siphash_mask |= other.siphash_mask;
        self.chacha_full |= other.chacha_full;
        self.blake2_sigma |= other.blake2_sigma;
        self.blowfish_mask |= other.blowfish_mask;
        self.des_sbox |= other.des_sbox;
        self.des_ip |= other.des_ip;
        self.base64 |= other.base64;
        self.zlib |= other.zlib;
    }
}

/// Shared read-only view and `.rodata` scan cache used across all functions in `analyze_t1`.
pub(crate) struct SemanticsCtx<'a> {
    segs: &'a [SegRecord],
    slice_bytes: &'a [u8],
    code_spans: Vec<(u64, u64)>,
    str_len_by_va: HashMap<u64, u32>,
    /// Sorted data-table boundary VAs (xref targets + symbol VAs, excluding raw string runs
    /// so random printable bytes inside a binary S-box or CRC table never split it).
    table_starts: Vec<u64>,
    rodata_cache: HashMap<u64, RodataAlgoHits>,
}

impl<'a> SemanticsCtx<'a> {
    pub(crate) fn new(
        segs: &'a [SegRecord],
        slice_bytes: &'a [u8],
        code_regions: &[CodeRegionSpan],
        strs: &[StrRecord],
        table_starts: Vec<u64>,
    ) -> Self {
        let code_spans = code_regions
            .iter()
            .map(|r| {
                let len = r.file_end.saturating_sub(r.file_start) as u64;
                (r.va, r.va.saturating_add(len))
            })
            .collect();
        let str_len_by_va = strs.iter().filter_map(|s| Some((s.va?, s.len))).collect();
        Self {
            segs,
            slice_bytes,
            code_spans,
            str_len_by_va,
            table_starts,
            rodata_cache: HashMap::new(),
        }
    }

    fn seg_of(&self, va: u64) -> Option<&SegRecord> {
        self.segs
            .iter()
            .find(|s| va >= s.va && va < s.va.saturating_add(s.size))
    }

    fn in_code(&self, va: u64) -> bool {
        self.code_spans.iter().any(|&(lo, hi)| va >= lo && va < hi)
    }

    fn is_rodata(&self, va: u64) -> bool {
        let Some(seg) = self.seg_of(va) else {
            return false;
        };
        seg.kind != SegKind::Bss
            && seg.perms & 0b011 == 0b001
            && (seg.perms & 0b100 == 0 || !self.in_code(va))
    }

    fn is_non_code_mapped(&self, va: u64) -> bool {
        self.seg_of(va).is_some() && !self.in_code(va)
    }

    /// True when T0 recorded a NUL-terminated string at `va`.
    fn is_string(&self, va: u64) -> bool {
        let Some(&len) = self.str_len_by_va.get(&va) else {
            return false;
        };
        let end = va.saturating_add(u64::from(len));
        read_virtual_bytes(self.segs, self.slice_bytes, end, 1).is_none_or(|b| b[0] == 0)
    }

    fn rodata_hits(&mut self, va: u64) -> RodataAlgoHits {
        if let Some(&cached) = self.rodata_cache.get(&va) {
            return cached;
        }
        let hits = self
            .rodata_window(va)
            .map(|w| scan_rodata_window(&w))
            .unwrap_or_default();
        self.rodata_cache.insert(va, hits);
        hits
    }

    fn rodata_window(&self, va: u64) -> Option<Vec<u8>> {
        let seg = self.seg_of(va)?;
        let next = self.table_starts.partition_point(|&s| s <= va);
        let end = self
            .table_starts
            .get(next)
            .copied()
            .unwrap_or(u64::MAX)
            .min(seg.va.saturating_add(seg.size));
        let avail = end.saturating_sub(va);
        let len = usize::try_from(avail)
            .unwrap_or(usize::MAX)
            .min(RODATA_ALGO_WINDOW);
        if len < 4 {
            return None;
        }
        read_virtual_bytes(self.segs, self.slice_bytes, va, len)
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

fn scan_rodata_window(w: &[u8]) -> RodataAlgoHits {
    let mut h = RodataAlgoHits::default();

    if contains_bytes(w, AES_SBOX_PREFIX) {
        h.aes_sbox = true;
    }
    if contains_bytes(w, AES_INV_SBOX_PREFIX) {
        h.aes_inv_sbox = true;
    }
    if contains_bytes(w, b"expand 32-byte k") || contains_bytes(w, b"expand 16-byte k") {
        h.chacha_full = true;
    }
    if contains_bytes(w, BLAKE2_SIGMA_PREFIX) {
        h.blake2_sigma = true;
    }
    if contains_bytes(w, DES_S1_ROW0) {
        h.des_sbox = true;
    }
    if contains_bytes(w, DES_IP_PREFIX) {
        h.des_ip = true;
    }
    if contains_bytes(w, BASE64_PREFIX) {
        h.base64 = true;
    }
    if contains_bytes(w, ZLIB_LEN_TABLE_U16_LE) || contains_bytes(w, ZLIB_ORDER_U8) {
        h.zlib = true;
    }

    // Standard 8-byte paired prefixes for word tables (prevents single-word coincidence).
    if contains_bytes(w, &[0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77])
        || contains_bytes(w, &[0x00, 0x00, 0x00, 0x00, 0x77, 0x07, 0x30, 0x96])
    {
        h.crc32_table_1 = true;
    }
    if contains_bytes(w, &[0x2c, 0x61, 0x0e, 0xee, 0xba, 0x51, 0x09, 0x99])
        || contains_bytes(w, &[0xee, 0x0e, 0x61, 0x2c, 0x99, 0x09, 0x51, 0xba])
    {
        h.crc32_table_2 = true;
    }
    if contains_bytes(w, &[0x00, 0x00, 0x00, 0x00, 0x03, 0x83, 0x6b, 0xf2])
        || contains_bytes(w, &[0x00, 0x00, 0x00, 0x00, 0xf2, 0x6b, 0x83, 0x03])
    {
        h.crc32c_table = true;
    }

    // 32-bit word scan (4-byte aligned steps cover all standard tables cleanly and fast).
    let mut seen_md5_iv: u8 = 0;
    for chunk in w.as_chunks::<4>().0 {
        let le = u32::from_le_bytes(*chunk);
        let be = u32::from_be_bytes(*chunk);
        for word in [le, be] {
            match word {
                AES_TE0_0 | 0xa563_63c6 => h.aes_te0 = true,
                0xedb8_8320 | 0x04c1_1db7 => h.crc32_poly = true,
                0x82f6_3b78 | 0x1edc_6f41 => h.crc32c_poly = true,
                SHA256_K0 => h.sha256_k0 = true,
                SHA256_K1 => h.sha256_k1 = true,
                SHA256_H0 => h.sha256_h0 = true,
                SHA256_H1 => h.sha256_h1 = true,
                MD5_T1 => h.md5_t1 = true,
                MD5_T2 => h.md5_t2 = true,
                MD5_T3 | MD5_T4 => h.md5_t34 = true,
                0x6745_2301 => seen_md5_iv |= 1 << 0,
                0xefcd_ab89 => seen_md5_iv |= 1 << 1,
                0x98ba_dcfe => seen_md5_iv |= 1 << 2,
                0x1032_5476 => seen_md5_iv |= 1 << 3,
                0x243f_6a88 => h.blowfish_mask |= 1 << 0,
                0x85a3_08d3 => h.blowfish_mask |= 1 << 1,
                0x1319_8a2e => h.blowfish_mask |= 1 << 2,
                0x0370_7344 => h.blowfish_mask |= 1 << 3,
                _ => {}
            }
        }
    }
    if seen_md5_iv == 0b1111 {
        h.md5_iv = true;
    }

    // 64-bit word scan (4-byte aligned windows catch both 4- and 8-byte aligned constants).
    if w.len() >= 8 {
        let mut off = 0usize;
        while off + 8 <= w.len() {
            let b: [u8; 8] = [
                w[off],
                w[off + 1],
                w[off + 2],
                w[off + 3],
                w[off + 4],
                w[off + 5],
                w[off + 6],
                w[off + 7],
            ];
            let le = u64::from_le_bytes(b);
            let be = u64::from_be_bytes(b);
            for word in [le, be] {
                match word {
                    SHA512_K0 => h.sha512_k0 = true,
                    SHA512_K1 => h.sha512_k1 = true,
                    SHA512_H0 => h.sha512_h0 = true,
                    _ => {
                        for (i, &iv) in SIPHASH_IVS.iter().enumerate() {
                            if word == iv {
                                h.siphash_mask |= 1 << i;
                            }
                        }
                    }
                }
            }
            off += 4;
        }
    }

    h
}

// ===========================================================================
// Per-Function Single-Pass Extractor
// ===========================================================================

/// Per-function extraction result emitted into `T0T1Facts`.
pub(crate) struct FnSemanticsOut {
    pub imms: Vec<FnImmRecord>,
    pub algos: Vec<FnAlgoRecord>,
    pub profile: Option<FnProfileRecord>,
}

/// Internal accumulator collected during the single instruction pass over one function.
#[derive(Default)]
struct FnScanAcc {
    /// All kept nontrivial immediates (`val -> (earliest_insn_va, width)`).
    imms: HashMap<u64, (u64, u8)>,
    /// All observed 64-bit values (including unfiltered for algorithm matching).
    all_imms64: HashSet<u64>,
    /// All observed <=32-bit values (for 32-bit algorithm matching).
    all_imms32: HashSet<u32>,
    n_mul: u16,
    n_rot: u16,
    n_xor: u16,
    n_simd: u16,
    has_aes_isa: bool,
    has_sha256_isa: bool,
    has_sha1_isa: bool,
    has_sha512_isa: bool,
    has_crc32_ieee_isa: bool,
    has_crc32c_isa: bool,
    has_shift_4: bool,
    has_shift_5: bool,
    has_shift_11: bool,
    rot_counts: u32,
    byte_mem_ops: u16,
    saw_0x100: bool,
    saw_0xff: bool,
}

impl FnScanAcc {
    fn observe_imm(&mut self, insn_va: u64, val: u64, width: u8, ctx: &SemanticsCtx<'_>) {
        self.all_imms64.insert(val);
        if width <= 4 || val <= u64::from(u32::MAX) {
            let v32 = val as u32;
            self.all_imms32.insert(v32);
            if v32 == 0x100 {
                self.saw_0x100 = true;
            } else if v32 == 0xff {
                self.saw_0xff = true;
            }
        }
        if should_keep_imm(val, width, ctx) {
            self.imms
                .entry(val)
                .and_modify(|(va, w)| {
                    if insn_va < *va {
                        *va = insn_va;
                        *w = width;
                    }
                })
                .or_insert((insn_va, width));
        }
    }

    fn note_rot_count(&mut self, amt: u32) {
        if amt < 32 {
            self.rot_counts |= 1u32 << amt;
        }
    }
}

fn should_keep_imm(val: u64, width: u8, ctx: &SemanticsCtx<'_>) -> bool {
    if is_known_algo_const(val, width) {
        return true;
    }
    if val < 0x100 {
        return false;
    }
    // Skip tiny sign-extended negatives (-1 .. -256) that appear as stack/index adjustments.
    if width == 4 && (0xffff_ff00..=0xffff_ffff).contains(&val) {
        return false;
    }
    if width == 8 && val >= 0xffff_ffff_ffff_ff00 {
        return false;
    }
    if ctx.seg_of(val).is_some() {
        return false;
    }
    true
}

/// Extract `fn_imms`, `fn_algos`, and `fn_profiles` for one function in one pass.
pub(crate) fn extract_fn_semantics(
    ctx: &mut SemanticsCtx<'_>,
    func: &Function,
    is_lib: bool,
    fn_flags: u32,
    fn_xrefs: &[XrefRecord],
) -> FnSemanticsOut {
    let mut acc = FnScanAcc::default();

    match func.isa {
        Isa::X86_64 => scan_x86(func, 64, ctx, &mut acc),
        Isa::X86 => scan_x86(func, 32, ctx, &mut acc),
        Isa::Aarch64 => scan_arm64(func, ctx, &mut acc),
        Isa::Arm32 | Isa::Thumb => scan_arm32(func, ctx, &mut acc),
    }

    let n_loops = count_cfg_back_edges(func);

    // Distinct non-code, non-string table xrefs + `.rodata` algorithm signatures.
    let mut seen_tbl: HashSet<u64> = HashSet::new();
    let mut ro_hits = RodataAlgoHits::default();
    for xr in fn_xrefs {
        if !matches!(xr.kind, XrefKind::Read | XrefKind::Addr) {
            continue;
        }
        if !ctx.is_non_code_mapped(xr.to_va) || ctx.is_string(xr.to_va) {
            continue;
        }
        if seen_tbl.insert(xr.to_va) && ctx.is_rodata(xr.to_va) {
            let h = ctx.rodata_hits(xr.to_va);
            ro_hits.merge(&h);
        }
    }
    let n_tbl = u16::try_from(seen_tbl.len()).unwrap_or(u16::MAX);

    let profile = if !is_lib
        && (n_loops != 0
            || acc.n_mul != 0
            || acc.n_rot != 0
            || acc.n_xor != 0
            || n_tbl != 0
            || acc.n_simd != 0)
    {
        Some(FnProfileRecord {
            fn_va: func.entry_va,
            n_loops,
            n_mul: acc.n_mul,
            n_rot: acc.n_rot,
            n_xor: acc.n_xor,
            n_tbl,
            n_simd: acc.n_simd,
        })
    } else {
        None
    };

    let algos = classify_algos(func, fn_flags, n_loops, &acc, &ro_hits);

    // Select up to MAX_IMMS_PER_FN immediates, prioritizing known crypto/hash constants first
    // so the per-function cap can never drop an algorithm signature constant.
    let mut entries: Vec<(bool, u64, u64, u8)> = acc
        .imms
        .into_iter()
        .map(|(val, (insn_va, width))| (!is_known_algo_const(val, width), insn_va, val, width))
        .collect();
    entries.sort_unstable_by_key(|&(non_crypto, insn_va, val, _)| (non_crypto, insn_va, val));
    entries.truncate(MAX_IMMS_PER_FN);
    entries.sort_unstable_by_key(|&(_, insn_va, val, _)| (insn_va, val));
    let imms = entries
        .into_iter()
        .map(|(_, insn_va, val, width)| FnImmRecord {
            fn_va: func.entry_va,
            insn_va,
            val,
            width,
        })
        .collect();

    FnSemanticsOut {
        imms,
        algos,
        profile,
    }
}

/// Append one function's semantic records to the slice accumulators while honoring wire caps.
pub(crate) fn push_fn_semantics(
    out: FnSemanticsOut,
    fn_imms: &mut Vec<FnImmRecord>,
    fn_algos: &mut Vec<FnAlgoRecord>,
    fn_profiles: &mut Vec<FnProfileRecord>,
) {
    let imm_room = MAX_TOTAL_FN_IMMS.saturating_sub(fn_imms.len());
    if imm_room > 0 {
        fn_imms.extend(out.imms.into_iter().take(imm_room));
    }
    let algo_room = MAX_FN_ALGOS.saturating_sub(fn_algos.len());
    if algo_room > 0 {
        fn_algos.extend(out.algos.into_iter().take(algo_room));
    }
    if let Some(p) = out.profile {
        fn_profiles.push(p);
    }
}

// ===========================================================================
// CFG Back-Edge Counter
// ===========================================================================

/// Count intra-function CFG back-edges (DFS retreating edges, including self-loops).
fn count_cfg_back_edges(func: &Function) -> u16 {
    const NEW: u8 = 0;
    const ON_STACK: u8 = 1;
    const DONE: u8 = 2;

    if func.blocks.is_empty() {
        return 0;
    }
    let index: HashMap<u64, usize> = func
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start_va, i))
        .collect();
    let mut state = vec![NEW; func.blocks.len()];
    let mut stack: Vec<(usize, usize)> = Vec::new();
    let mut count: u16 = 0;
    let entry = index.get(&func.entry_va).copied();
    let roots = entry.into_iter().chain(0..func.blocks.len());
    for root in roots {
        if state[root] != NEW {
            continue;
        }
        state[root] = ON_STACK;
        stack.push((root, 0));
        while let Some(top) = stack.last_mut() {
            let (block, next) = *top;
            let succs = &func.blocks[block].succs;
            if next < succs.len() {
                top.1 += 1;
                let Some(&succ) = index.get(&succs[next]) else {
                    continue;
                };
                match state[succ] {
                    ON_STACK => count = count.saturating_add(1),
                    NEW => {
                        state[succ] = ON_STACK;
                        stack.push((succ, 0));
                    }
                    _ => {}
                }
            } else {
                state[block] = DONE;
                stack.pop();
            }
        }
    }
    count
}

// ===========================================================================
// ISA-Specific Instruction Scanners
// ===========================================================================

fn scan_x86(func: &Function, bitness: u32, ctx: &SemanticsCtx<'_>, acc: &mut FnScanAcc) {
    for blk in &func.blocks {
        for insn in &blk.insns {
            if !insn.is_valid() {
                continue;
            }
            let mut decoder =
                IcedDecoder::with_ip(bitness, insn.raw(), insn.va, DecoderOptions::NONE);
            let ins = decoder.decode();
            if ins.is_invalid() {
                continue;
            }
            let m = ins.mnemonic();

            // Immediates.
            for i in 0..ins.op_count() {
                match ins.op_kind(i) {
                    OpKind::Immediate16 => {
                        let v = u64::from(ins.immediate16());
                        acc.observe_imm(insn.va, v, 2, ctx);
                    }
                    OpKind::Immediate32 => {
                        let v = u64::from(ins.immediate32());
                        acc.observe_imm(insn.va, v, 4, ctx);
                    }
                    OpKind::Immediate64 => {
                        let v = ins.immediate64();
                        acc.observe_imm(insn.va, v, 8, ctx);
                    }
                    OpKind::Immediate32to64 => {
                        let signed = ins.immediate32to64();
                        if signed >= 0 {
                            acc.observe_imm(insn.va, signed as u64, 4, ctx);
                        } else {
                            let low32 = u64::from(signed as u32);
                            acc.observe_imm(insn.va, low32, 4, ctx);
                        }
                    }
                    OpKind::Immediate8 => {
                        let v = u64::from(ins.immediate8());
                        if v == 0xff {
                            acc.saw_0xff = true;
                        }
                    }
                    OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => {
                        let v = ins.immediate8to64();
                        if v == 0xff {
                            acc.saw_0xff = true;
                        }
                    }
                    _ => {}
                }
            }

            // Profile counters.
            if matches!(
                m,
                IcedMnemonic::Imul | IcedMnemonic::Mul | IcedMnemonic::Mulx
            ) {
                acc.n_mul = acc.n_mul.saturating_add(1);
            }
            if matches!(
                m,
                IcedMnemonic::Rol
                    | IcedMnemonic::Ror
                    | IcedMnemonic::Rorx
                    | IcedMnemonic::Rcl
                    | IcedMnemonic::Rcr
                    | IcedMnemonic::Vprold
                    | IcedMnemonic::Vprolq
                    | IcedMnemonic::Vprord
                    | IcedMnemonic::Vprorq
                    | IcedMnemonic::Vprolvd
                    | IcedMnemonic::Vprolvq
                    | IcedMnemonic::Vprorvd
                    | IcedMnemonic::Vprorvq
            ) {
                acc.n_rot = acc.n_rot.saturating_add(1);
                if let Some(amt) = x86_imm_shift_amount(&ins) {
                    acc.note_rot_count(amt);
                }
            }
            if matches!(
                m,
                IcedMnemonic::Xor
                    | IcedMnemonic::Pxor
                    | IcedMnemonic::Vpxor
                    | IcedMnemonic::Vpxord
                    | IcedMnemonic::Vpxorq
                    | IcedMnemonic::Xorps
                    | IcedMnemonic::Xorpd
                    | IcedMnemonic::Vxorps
                    | IcedMnemonic::Vxorpd
            ) && !x86_is_zero_idiom_decoded(&ins)
            {
                acc.n_xor = acc.n_xor.saturating_add(1);
            }
            if x86_has_vector_reg(&ins) {
                acc.n_simd = acc.n_simd.saturating_add(1);
            }

            // Shift amounts for TEA / XTEA.
            if matches!(m, IcedMnemonic::Shl | IcedMnemonic::Sal)
                && x86_imm_shift_amount(&ins) == Some(4)
            {
                acc.has_shift_4 = true;
            }
            if matches!(m, IcedMnemonic::Shr | IcedMnemonic::Sar) {
                match x86_imm_shift_amount(&ins) {
                    Some(5) => acc.has_shift_5 = true,
                    Some(11) => acc.has_shift_11 = true,
                    _ => {}
                }
            }

            // Byte-oriented memory/swap ops (RC4).
            if matches!(m, IcedMnemonic::Movzx | IcedMnemonic::Xchg)
                || (m == IcedMnemonic::Mov
                    && (0..ins.op_count())
                        .any(|i| ins.op_kind(i) == OpKind::Memory && ins.memory_size().size() == 1))
            {
                acc.byte_mem_ops = acc.byte_mem_ops.saturating_add(1);
            }

            // Crypto ISA.
            match m {
                IcedMnemonic::Aesdec
                | IcedMnemonic::Aesdeclast
                | IcedMnemonic::Aesenc
                | IcedMnemonic::Aesenclast
                | IcedMnemonic::Aesimc
                | IcedMnemonic::Aeskeygenassist
                | IcedMnemonic::Vaesdec
                | IcedMnemonic::Vaesdeclast
                | IcedMnemonic::Vaesenc
                | IcedMnemonic::Vaesenclast
                | IcedMnemonic::Vaesimc
                | IcedMnemonic::Vaeskeygenassist
                | IcedMnemonic::Aesenc128kl
                | IcedMnemonic::Aesdec128kl
                | IcedMnemonic::Aesenc256kl
                | IcedMnemonic::Aesdec256kl
                | IcedMnemonic::Aesencwide128kl
                | IcedMnemonic::Aesdecwide128kl
                | IcedMnemonic::Aesencwide256kl
                | IcedMnemonic::Aesdecwide256kl => acc.has_aes_isa = true,
                IcedMnemonic::Sha256msg1 | IcedMnemonic::Sha256msg2 | IcedMnemonic::Sha256rnds2 => {
                    acc.has_sha256_isa = true;
                }
                IcedMnemonic::Sha1msg1
                | IcedMnemonic::Sha1msg2
                | IcedMnemonic::Sha1nexte
                | IcedMnemonic::Sha1rnds4 => acc.has_sha1_isa = true,
                IcedMnemonic::Vsha512msg1
                | IcedMnemonic::Vsha512msg2
                | IcedMnemonic::Vsha512rnds2 => acc.has_sha512_isa = true,
                IcedMnemonic::Crc32 => acc.has_crc32c_isa = true,
                _ => {}
            }
        }
    }
}

fn x86_imm_shift_amount(ins: &IcedInsn) -> Option<u32> {
    let last = ins.op_count().checked_sub(1)?;
    match ins.op_kind(last) {
        OpKind::Immediate8 => Some(u32::from(ins.immediate8())),
        OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => {
            u32::try_from(ins.immediate8to64()).ok()
        }
        _ => None,
    }
}

fn x86_is_zero_idiom_decoded(ins: &IcedInsn) -> bool {
    if ins.op_count() < 2 || ins.op0_kind() != OpKind::Register {
        return false;
    }
    let mut first_src: Option<IcedReg> = None;
    let mut src_count = 0usize;
    for i in 1..ins.op_count() {
        if ins.op_kind(i) != OpKind::Register {
            return false;
        }
        let r = ins.op_register(i);
        match first_src {
            None => first_src = Some(r),
            Some(f) if f != r => return false,
            _ => {}
        }
        src_count += 1;
    }
    match first_src {
        Some(f) => src_count >= 2 || f == ins.op0_register(),
        None => false,
    }
}

fn x86_has_vector_reg(ins: &IcedInsn) -> bool {
    (0..ins.op_count()).any(|i| {
        ins.op_kind(i) == OpKind::Register && {
            let r = ins.op_register(i);
            r.is_xmm() || r.is_ymm() || r.is_zmm()
        }
    })
}

/// In-flight AArch64 `MOVZ`/`MOVN` + `MOVK` chain for one general register.
#[derive(Clone, Copy)]
struct PendingArm64Mov {
    start_va: u64,
    val: u64,
    is64: bool,
    flushed: bool,
}

fn flush_arm64_slot(
    slot: &mut Option<PendingArm64Mov>,
    ctx: &SemanticsCtx<'_>,
    acc: &mut FnScanAcc,
) {
    if let Some(p) = slot.as_mut()
        && !p.flushed
    {
        p.flushed = true;
        let width = if p.is64 { 8 } else { 4 };
        acc.observe_imm(p.start_va, p.val, width, ctx);
    }
}

fn scan_arm64(func: &Function, ctx: &SemanticsCtx<'_>, acc: &mut FnScanAcc) {
    let decoder = ArmDecoder::default();
    for blk in &func.blocks {
        let mut regs: [Option<PendingArm64Mov>; 31] = [None; 31];
        for insn in &blk.insns {
            if !insn.is_valid() || insn.len < 4 {
                continue;
            }
            let raw = insn.raw();
            let word = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);

            // 1. Track MOVZ/MOVN + MOVK chains (emit only final completed value).
            if (word & 0x1F80_0000) == 0x1280_0000 {
                let is64 = (word >> 31) != 0;
                let opc = (word >> 29) & 3;
                let hw = (word >> 21) & 3;
                let rd = (word & 0x1F) as usize;
                if rd < 31 && opc != 1 && (is64 || hw <= 1) {
                    let shift = hw * 16;
                    let imm = u64::from((word >> 5) & 0xFFFF) << shift;
                    let mask = if is64 { u64::MAX } else { 0xFFFF_FFFF };
                    if opc == 0 || opc == 2 {
                        // MOVN (0) or MOVZ (2): flush any previous unconsumed chain in rd.
                        flush_arm64_slot(&mut regs[rd], ctx, acc);
                        let val = if opc == 0 { !imm & mask } else { imm };
                        regs[rd] = Some(PendingArm64Mov {
                            start_va: insn.va,
                            val,
                            is64,
                            flushed: false,
                        });
                    } else if opc == 3 {
                        // MOVK: extend an existing MOVZ/MOVN chain on rd (ignored if none).
                        if let Some(p) = regs[rd].as_mut() {
                            let mut v = (p.val & !(0xFFFF_u64 << shift)) | imm;
                            if !is64 {
                                v &= 0xFFFF_FFFF;
                            }
                            p.val = v;
                            p.is64 = is64;
                            p.flushed = false;
                        }
                    }
                    continue;
                }
            }

            // 2. AArch64 PC-relative literal pool loads: LDR Wt/Xt/St/Dt/Qt, #literal.
            if let Some((lit_va, lit_width)) = arm64_literal_load(insn.va, word)
                && let Some(bytes) =
                    read_virtual_bytes(ctx.segs, ctx.slice_bytes, lit_va, lit_width)
            {
                match lit_width {
                    4 => {
                        let v = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                        acc.observe_imm(insn.va, u64::from(v), 4, ctx);
                    }
                    8 => {
                        let v = u64::from_le_bytes([
                            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6],
                            bytes[7],
                        ]);
                        acc.observe_imm(insn.va, v, 8, ctx);
                    }
                    16 => {
                        let lo = u64::from_le_bytes([
                            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6],
                            bytes[7],
                        ]);
                        let hi = u64::from_le_bytes([
                            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13],
                            bytes[14], bytes[15],
                        ]);
                        acc.observe_imm(insn.va, lo, 8, ctx);
                        acc.observe_imm(insn.va, hi, 8, ctx);
                    }
                    _ => {}
                }
            }

            // 3. Decode instruction for reads/writes, profile counters, and crypto ISA.
            let mut reader = U8Reader::new(raw);
            let decoded = decoder.decode(&mut reader).ok();

            if let Some(ref dec) = decoded {
                // Flush any pending register read by this instruction.
                let touched = arm64_referenced_gprs(&dec.operands);
                for (r, slot) in regs.iter_mut().enumerate() {
                    if touched & (1u32 << r) != 0 {
                        flush_arm64_slot(slot, ctx, acc);
                    }
                }

                // Standalone logical/arithmetic immediates (excluding ADRP/ADD page pairs).
                let is_page_pair = insn
                    .mem_refs
                    .iter()
                    .any(|m| matches!(m.kind, MemRefKind::PagePair | MemRefKind::PageBase));
                if !is_page_pair {
                    for op in dec.operands {
                        match op {
                            ArmOperand::Immediate(v) => {
                                acc.observe_imm(insn.va, u64::from(v), 4, ctx);
                            }
                            ArmOperand::Imm64(v) => {
                                acc.observe_imm(insn.va, v, 8, ctx);
                            }
                            ArmOperand::Imm16(v) => {
                                acc.observe_imm(insn.va, u64::from(v), 2, ctx);
                            }
                            _ => {}
                        }
                    }
                }

                // Profile counters.
                if matches!(
                    dec.opcode,
                    ArmOpcode::MADD
                        | ArmOpcode::MSUB
                        | ArmOpcode::UMULH
                        | ArmOpcode::SMULH
                        | ArmOpcode::UMADDL
                        | ArmOpcode::UMSUBL
                        | ArmOpcode::SMADDL
                        | ArmOpcode::SMSUBL
                ) {
                    acc.n_mul = acc.n_mul.saturating_add(1);
                }

                match dec.opcode {
                    ArmOpcode::RORV | ArmOpcode::XAR => {
                        acc.n_rot = acc.n_rot.saturating_add(1);
                    }
                    ArmOpcode::EXTR => {
                        if let (
                            ArmOperand::Register(s1, r1),
                            ArmOperand::Register(s2, r2),
                            ArmOperand::Immediate(amt),
                        ) = (dec.operands[1], dec.operands[2], dec.operands[3])
                            && s1 == s2
                            && r1 == r2
                        {
                            acc.n_rot = acc.n_rot.saturating_add(1);
                            acc.note_rot_count(amt);
                        }
                    }
                    _ => {}
                }

                if matches!(
                    dec.opcode,
                    ArmOpcode::EOR | ArmOpcode::EON | ArmOpcode::EOR3
                ) && !arm64_is_zero_eor(dec.opcode, &dec.operands)
                {
                    acc.n_xor = acc.n_xor.saturating_add(1);
                }

                if arm64_has_simd_operand(&dec.operands) {
                    acc.n_simd = acc.n_simd.saturating_add(1);
                }

                // Shift amounts for TEA / XTEA (`lsl`/`lsr`/`asr` aliases via `UBFM`/`SBFM`).
                if matches!(dec.opcode, ArmOpcode::UBFM | ArmOpcode::SBFM) {
                    let top = if (word >> 31) != 0 { 63 } else { 31 };
                    let immr = (word >> 16) & 0x3F;
                    let imms = (word >> 10) & 0x3F;
                    if imms == top {
                        // LSR / ASR by immr
                        match immr {
                            5 => acc.has_shift_5 = true,
                            11 => acc.has_shift_11 = true,
                            _ => {}
                        }
                    } else if dec.opcode == ArmOpcode::UBFM && imms + 1 == immr {
                        // LSL by (top + 1 - immr)
                        if top + 1 - immr == 4 {
                            acc.has_shift_4 = true;
                        }
                    }
                }

                // Byte loads/stores for RC4.
                if matches!(
                    dec.opcode,
                    ArmOpcode::LDRB | ArmOpcode::LDURB | ArmOpcode::STRB | ArmOpcode::STURB
                ) {
                    acc.byte_mem_ops = acc.byte_mem_ops.saturating_add(1);
                }

                // Crypto ISA.
                match dec.opcode {
                    ArmOpcode::AESE | ArmOpcode::AESD | ArmOpcode::AESMC | ArmOpcode::AESIMC => {
                        acc.has_aes_isa = true;
                    }
                    ArmOpcode::SHA256H
                    | ArmOpcode::SHA256H2
                    | ArmOpcode::SHA256SU0
                    | ArmOpcode::SHA256SU1 => acc.has_sha256_isa = true,
                    ArmOpcode::SHA1C
                    | ArmOpcode::SHA1P
                    | ArmOpcode::SHA1M
                    | ArmOpcode::SHA1H
                    | ArmOpcode::SHA1SU0
                    | ArmOpcode::SHA1SU1 => acc.has_sha1_isa = true,
                    ArmOpcode::SHA512H
                    | ArmOpcode::SHA512H2
                    | ArmOpcode::SHA512SU0
                    | ArmOpcode::SHA512SU1 => acc.has_sha512_isa = true,
                    ArmOpcode::CRC32B
                    | ArmOpcode::CRC32H
                    | ArmOpcode::CRC32W
                    | ArmOpcode::CRC32X => acc.has_crc32_ieee_isa = true,
                    ArmOpcode::CRC32CB
                    | ArmOpcode::CRC32CH
                    | ArmOpcode::CRC32CW
                    | ArmOpcode::CRC32CX => acc.has_crc32c_isa = true,
                    _ => {}
                }
            } else if insn.is_fp_simd {
                acc.n_simd = acc.n_simd.saturating_add(1);
            }

            // Flush & clear registers overwritten by this instruction or across calls.
            if matches!(insn.flow, FlowKind::Call(_) | FlowKind::IndirectCall) {
                for slot in &mut regs {
                    flush_arm64_slot(slot, ctx, acc);
                    *slot = None;
                }
            } else {
                for (r, slot) in regs.iter_mut().enumerate() {
                    if insn.gpr_writes & (1u32 << r) != 0 {
                        flush_arm64_slot(slot, ctx, acc);
                        *slot = None;
                    }
                }
            }
        }
        // Flush any completed constants still live at basic-block end.
        for slot in &mut regs {
            flush_arm64_slot(slot, ctx, acc);
        }
    }
}

/// Decode AArch64 PC-relative `LDR (literal)` (`Wt`/`Xt`/`LDRSW`/`St`/`Dt`/`Qt`) -> `(va, width)`.
fn arm64_literal_load(insn_va: u64, word: u32) -> Option<(u64, usize)> {
    let width = match word & 0xFF00_0000 {
        0x1800_0000 | 0x9800_0000 | 0x1C00_0000 => 4,
        0x5800_0000 | 0x5C00_0000 => 8,
        0x9C00_0000 => 16,
        _ => return None,
    };
    let imm19 = ((word >> 5) & 0x7_FFFF) as i32;
    let signed = (imm19 << 13) >> 13;
    let target = insn_va.wrapping_add((i64::from(signed) * 4) as u64);
    Some((target, width))
}

fn arm64_referenced_gprs(ops: &[ArmOperand; 4]) -> u32 {
    let mut mask = 0u32;
    for op in ops {
        match *op {
            ArmOperand::Register(_, r)
            | ArmOperand::RegisterOrSP(_, r)
            | ArmOperand::RegShift(_, _, _, r)
            | ArmOperand::RegPreIndex(r, _, _)
            | ArmOperand::RegPostIndex(r, _) => {
                if r < 31 {
                    mask |= 1u32 << r;
                }
            }
            ArmOperand::RegPostIndexReg(r1, r2) | ArmOperand::RegRegOffset(r1, r2, _, _, _) => {
                if r1 < 31 {
                    mask |= 1u32 << r1;
                }
                if r2 < 31 {
                    mask |= 1u32 << r2;
                }
            }
            ArmOperand::RegisterPair(_, r) => {
                if r < 31 {
                    mask |= 1u32 << r;
                }
                if r + 1 < 31 {
                    mask |= 1u32 << (r + 1);
                }
            }
            _ => {}
        }
    }
    mask
}

fn arm64_is_zero_eor(op: ArmOpcode, ops: &[ArmOperand; 4]) -> bool {
    if op != ArmOpcode::EOR {
        return false;
    }
    let ArmOperand::Register(s1, r1) = ops[1] else {
        return false;
    };
    match ops[2] {
        ArmOperand::Register(s2, r2) | ArmOperand::RegShift(_, 0, s2, r2) => s1 == s2 && r1 == r2,
        _ => false,
    }
}

fn arm64_has_simd_operand(ops: &[ArmOperand; 4]) -> bool {
    ops.iter().any(|op| {
        matches!(
            op,
            ArmOperand::SIMDRegister(..)
                | ArmOperand::SIMDRegisterElements(..)
                | ArmOperand::SIMDRegisterElementsLane(..)
                | ArmOperand::SIMDRegisterElementsMultipleLane(..)
                | ArmOperand::SIMDRegisterGroup(..)
                | ArmOperand::SIMDRegisterGroupLane(..)
        )
    })
}

/// In-flight ARM32/Thumb `MOVW` + `MOVT` chain for one register.
#[derive(Clone, Copy)]
struct PendingArm32Mov {
    start_va: u64,
    val: u32,
    flushed: bool,
}

fn flush_arm32_slot(
    slot: &mut Option<PendingArm32Mov>,
    ctx: &SemanticsCtx<'_>,
    acc: &mut FnScanAcc,
) {
    if let Some(p) = slot.as_mut()
        && !p.flushed
    {
        p.flushed = true;
        acc.observe_imm(p.start_va, u64::from(p.val), 4, ctx);
    }
}

fn scan_arm32(func: &Function, ctx: &SemanticsCtx<'_>, acc: &mut FnScanAcc) {
    let decoder = if func.isa == Isa::Thumb {
        A32Decoder::default_thumb()
    } else {
        A32Decoder::default()
    };
    for blk in &func.blocks {
        let mut regs: [Option<PendingArm32Mov>; 16] = [None; 16];
        for insn in &blk.insns {
            if !insn.is_valid() {
                continue;
            }
            if insn.is_fp_simd {
                acc.n_simd = acc.n_simd.saturating_add(1);
            }
            if arm32_is_aes_or_sha_isa(func.isa, insn, acc) {
                // Flags updated inside helper.
            }

            // PC-relative literal pool loads (`ldr rN, [pc, #imm]`).
            for m in &insn.mem_refs {
                if m.kind == MemRefKind::PcRelative
                    && !m.addr_taken
                    && let Some(bytes) = read_virtual_bytes(ctx.segs, ctx.slice_bytes, m.target, 4)
                {
                    let v = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                    acc.observe_imm(insn.va, u64::from(v), 4, ctx);
                }
            }

            let mut reader = U8Reader::new(insn.raw());
            let Ok(dec) = decoder.decode(&mut reader) else {
                continue;
            };

            // MOVW + MOVT pair synthesis.
            match (dec.opcode, dec.operands[0], dec.operands[1]) {
                (A32Opcode::MOV, A32Operand::Reg(rd), A32Operand::Imm32(v)) => {
                    let r = usize::from(rd.number() & 0xF);
                    flush_arm32_slot(&mut regs[r], ctx, acc);
                    regs[r] = Some(PendingArm32Mov {
                        start_va: insn.va,
                        val: v,
                        flushed: false,
                    });
                    continue;
                }
                (A32Opcode::MOVT, A32Operand::Reg(rd), A32Operand::Imm32(v)) => {
                    let r = usize::from(rd.number() & 0xF);
                    if let Some(p) = regs[r].as_mut() {
                        p.val = (p.val & 0xFFFF) | ((v & 0xFFFF) << 16);
                        p.flushed = false;
                    } else {
                        regs[r] = Some(PendingArm32Mov {
                            start_va: insn.va,
                            val: (v & 0xFFFF) << 16,
                            flushed: false,
                        });
                    }
                    continue;
                }
                _ => {}
            }

            // Flush any register referenced by this instruction.
            for op in dec.operands {
                match op {
                    A32Operand::Reg(r)
                    | A32Operand::RegWBack(r, _)
                    | A32Operand::RegDeref(r)
                    | A32Operand::RegDerefPreindexOffset(r, ..)
                    | A32Operand::RegDerefPostindexOffset(r, ..) => {
                        flush_arm32_slot(&mut regs[usize::from(r.number() & 0xF)], ctx, acc);
                    }
                    A32Operand::Imm32(v) => acc.observe_imm(insn.va, u64::from(v), 4, ctx),
                    A32Operand::Imm12(v) => acc.observe_imm(insn.va, u64::from(v), 2, ctx),
                    _ => {}
                }
            }

            // Profile counters.
            if matches!(
                dec.opcode,
                A32Opcode::MUL
                    | A32Opcode::MLA
                    | A32Opcode::MLS
                    | A32Opcode::UMULL
                    | A32Opcode::UMLAL
                    | A32Opcode::SMULL
                    | A32Opcode::SMLAL
            ) {
                acc.n_mul = acc.n_mul.saturating_add(1);
            }
            let has_ror_shift = dec.operands.iter().any(|op| {
                matches!(
                    op,
                    A32Operand::RegShift(rs)
                        if match rs.into_shift() {
                            A32RegShiftStyle::RegImm(s) => {
                                matches!(s.stype(), A32ShiftStyle::ROR | A32ShiftStyle::RRX)
                            }
                            A32RegShiftStyle::RegReg(s) => {
                                matches!(s.stype(), A32ShiftStyle::ROR | A32ShiftStyle::RRX)
                            }
                        }
                )
            });
            if matches!(dec.opcode, A32Opcode::ROR | A32Opcode::RRX) || has_ror_shift {
                acc.n_rot = acc.n_rot.saturating_add(1);
            }
            if dec.opcode == A32Opcode::EOR {
                let is_zero = matches!(
                    (dec.operands[1], dec.operands[2]),
                    (A32Operand::Reg(r1), A32Operand::Reg(r2)) if r1.number() == r2.number()
                );
                if !is_zero {
                    acc.n_xor = acc.n_xor.saturating_add(1);
                }
            }
            if matches!(dec.opcode, A32Opcode::LDRB | A32Opcode::STRB) {
                acc.byte_mem_ops = acc.byte_mem_ops.saturating_add(1);
            }

            if matches!(insn.flow, FlowKind::Call(_) | FlowKind::IndirectCall) {
                for slot in &mut regs {
                    flush_arm32_slot(slot, ctx, acc);
                    *slot = None;
                }
            } else {
                for (r, slot) in regs.iter_mut().enumerate() {
                    if insn.gpr_writes & (1u32 << r) != 0 {
                        flush_arm32_slot(slot, ctx, acc);
                        *slot = None;
                    }
                }
            }
        }
        for slot in &mut regs {
            flush_arm32_slot(slot, ctx, acc);
        }
    }
}

fn arm32_is_aes_or_sha_isa(isa: Isa, insn: &DecodedInsn, acc: &mut FnScanAcc) -> bool {
    if insn.len != 4 {
        return false;
    }
    let raw = u32::from_le_bytes([insn.bytes[0], insn.bytes[1], insn.bytes[2], insn.bytes[3]]);
    let word = if isa == Isa::Thumb {
        let hw = raw.rotate_right(16);
        match hw >> 24 {
            0xEF => (hw & 0x00FF_FFFF) | 0xF200_0000,
            0xFF => (hw & 0x00FF_FFFF) | 0xF300_0000,
            _ => return false,
        }
    } else {
        raw
    };
    if word & 0xFFBF_0F10 == 0xF3B0_0300 {
        acc.has_aes_isa = true;
        return true;
    }
    if word & 0xFFBF_0FD0 == 0xF3B9_02C0
        || word & 0xFFBF_0F90 == 0xF3BA_0380
        || word & 0xFE80_0F50 == 0xF200_0C40
    {
        if (word >> 24) & 1 == 1 {
            acc.has_sha256_isa = true;
        } else {
            acc.has_sha1_isa = true;
        }
        return true;
    }
    false
}

// ===========================================================================
// Algorithm Classifier (All 27 `AlgoTag` Variants with Exact `hits`/`total`)
// ===========================================================================

fn classify_algos(
    func: &Function,
    fn_flags: u32,
    n_loops: u16,
    acc: &FnScanAcc,
    ro: &RodataAlgoHits,
) -> Vec<FnAlgoRecord> {
    let has64 =
        |c: u64| acc.all_imms64.contains(&c) || acc.all_imms64.contains(&0u64.wrapping_sub(c));
    let has32 =
        |c: u32| acc.all_imms32.contains(&c) || acc.all_imms32.contains(&0u32.wrapping_sub(c));

    let mut out: Vec<FnAlgoRecord> = Vec::new();
    let mut push = |tag: AlgoTag, hits: u16, total: u16| {
        if hits > 0 && hits <= total {
            out.push(FnAlgoRecord {
                fn_va: func.entry_va,
                tag,
                hits,
                total,
            });
        }
    };

    // 1. XxHash64 (5 primes)
    let xxh64_hits = XXH64_PRIMES.iter().filter(|&&c| has64(c)).count() as u16;
    if xxh64_hits > 0 {
        push(AlgoTag::XxHash64, xxh64_hits, 5);
    }

    // 2. XxHash32 (5 primes; suppressed when XxHash64 matched)
    if xxh64_hits == 0 {
        let xxh32_hits = XXH32_PRIMES.iter().filter(|&&c| has32(c)).count() as u16;
        if xxh32_hits > 0 {
            push(AlgoTag::XxHash32, xxh32_hits, 5);
        }
    }

    // 3. Murmur3 (32-bit or 64-bit constant set)
    let m3_32 = MURMUR3_32.iter().filter(|&&c| has32(c)).count() as u16;
    let m3_64 = MURMUR3_64.iter().filter(|&&c| has64(c)).count() as u16;
    let m3_hits = m3_32.max(m3_64);
    if m3_hits > 0 {
        push(AlgoTag::Murmur3, m3_hits, 4);
    }

    // 4. SipHash (4 IVs via imm or `.rodata`)
    let mut sip_mask: u8 = ro.siphash_mask;
    for (i, &c) in SIPHASH_IVS.iter().enumerate() {
        if has64(c) {
            sip_mask |= 1 << i;
        }
    }
    let sip_hits = sip_mask.count_ones() as u16;
    if sip_hits > 0 {
        push(AlgoTag::SipHash, sip_hits, 4);
    }

    // 5. Fnv1a (32-bit or 64-bit basis + prime)
    let fnv32 = FNV1A_32.iter().filter(|&&c| has32(c)).count() as u16;
    let fnv64 = FNV1A_64.iter().filter(|&&c| has64(c)).count() as u16;
    let fnv_hits = fnv32.max(fnv64);
    if fnv_hits > 0 {
        push(AlgoTag::Fnv1a, fnv_hits, 2);
    }

    // 6. SplitMix64 (3 constants)
    let sm_hits = SPLITMIX64_CONSTS.iter().filter(|&&c| has64(c)).count() as u16;
    if sm_hits > 0 {
        push(AlgoTag::SplitMix64, sm_hits, 3);
    }

    // 7. Crc32 (IEEE poly, IEEE table, AArch64 IEEE CRC32 ISA)
    let crc32_hits = u16::from(CRC32_POLYS.iter().any(|&c| has32(c)) || ro.crc32_poly)
        + u16::from(ro.crc32_table_1)
        + u16::from(ro.crc32_table_2 || acc.has_crc32_ieee_isa);
    if crc32_hits > 0 {
        push(AlgoTag::Crc32, crc32_hits, 3);
    }

    // 8. Crc32c (Castagnoli poly, CRC32C table, hardware CRC32C ISA)
    let crc32c_hits = u16::from(CRC32C_POLYS.iter().any(|&c| has32(c)) || ro.crc32c_poly)
        + u16::from(ro.crc32c_table)
        + u16::from(acc.has_crc32c_isa);
    if crc32c_hits > 0 {
        push(AlgoTag::Crc32c, crc32c_hits, 3);
    }

    // 9. Adler32 (0xfff1 + loop)
    if acc.all_imms32.contains(&ADLER32_MOD) && n_loops > 0 {
        push(AlgoTag::Adler32, 2, 2);
    }

    // 10. Blake2 (checked before SHA-256 / SHA-512 to disambiguate shared IVs)
    let blake2_param = has32(0x0101_0000) || has32(0x0101_0020) || has32(0x0101_0040);
    let blake2_iv_param = (has64(SHA512_H0) && blake2_param)
        || (has32(SHA256_H0) && has32(SHA256_H1) && has32(0x3c6e_f372) && blake2_param);
    let blake2_hits = u16::from(has64(BLAKE2B_512_H0) || has64(BLAKE2B_256_H0))
        + u16::from(has32(BLAKE2S_256_H0))
        + u16::from(ro.blake2_sigma)
        + u16::from(blake2_iv_param);
    if blake2_hits > 0 {
        push(AlgoTag::Blake2, blake2_hits, 4);
    }

    // 11. Sha256
    let sha256_k =
        u16::from(has32(SHA256_K0) || ro.sha256_k0) + u16::from(has32(SHA256_K1) || ro.sha256_k1);
    let sha256_iv = if blake2_hits == 0 {
        u16::from(has32(SHA256_H0) || ro.sha256_h0) + u16::from(has32(SHA256_H1) || ro.sha256_h1)
    } else {
        0
    };
    let sha256_hits = sha256_k + sha256_iv + u16::from(acc.has_sha256_isa);
    if sha256_hits > 0 {
        push(AlgoTag::Sha256, sha256_hits, 5);
    }

    // 12. Sha1
    let sha1_k_hits = SHA1_K.iter().filter(|&&c| has32(c)).count() as u16;
    let sha1_extra = u16::from(has32(SHA1_H4) || acc.has_sha1_isa);
    let sha1_hits = sha1_k_hits + sha1_extra;
    if sha1_hits > 0 {
        push(AlgoTag::Sha1, sha1_hits, 5);
    }

    // 13. Sha512
    let sha512_k =
        u16::from(has64(SHA512_K0) || ro.sha512_k0) + u16::from(has64(SHA512_K1) || ro.sha512_k1);
    let sha512_iv = if blake2_hits == 0 {
        u16::from(has64(SHA512_H0) || ro.sha512_h0)
    } else {
        0
    };
    let sha512_hits = sha512_k + sha512_iv + u16::from(acc.has_sha512_isa);
    if sha512_hits > 0 {
        push(AlgoTag::Sha512, sha512_hits, 4);
    }

    // 14. Md5
    let md5_iv_imm = MD5_SHA1_IV.iter().all(|&c| has32(c));
    let md5_hits = u16::from(has32(MD5_T1) || ro.md5_t1)
        + u16::from(has32(MD5_T2) || ro.md5_t2)
        + u16::from(has32(MD5_T3) || has32(MD5_T4) || ro.md5_t34)
        + u16::from((md5_iv_imm || ro.md5_iv) && sha1_hits == 0);
    if md5_hits > 0 {
        push(AlgoTag::Md5, md5_hits, 4);
    }

    // 15. Aes
    let aes_hits = u16::from(ro.aes_sbox)
        + u16::from(ro.aes_inv_sbox)
        + u16::from(ro.aes_te0 || has32(AES_TE0_0))
        + u16::from(acc.has_aes_isa);
    if aes_hits > 0 {
        push(AlgoTag::Aes, aes_hits, 4);
    }

    // 16 & 17. ChaCha / Salsa20
    let sigma_imm_hits = CHACHA_SIGMA_WORDS
        .iter()
        .zip(CHACHA_TAU_WORDS.iter())
        .filter(|&(&s, &t)| has32(s) || has32(t))
        .count() as u16;
    let chacha_salsa_hits = if ro.chacha_full {
        4
    } else if sigma_imm_hits >= 2 {
        sigma_imm_hits
    } else {
        0
    };
    if chacha_salsa_hits > 0 {
        // Salsa20 uses rotations (7, 9, 13, 18); ChaCha uses (16, 12, 8, 7).
        let salsa_rots = (acc.rot_counts & (1 << 13) != 0)
            && ((acc.rot_counts & (1 << 9) != 0) || (acc.rot_counts & (1 << 18) != 0));
        if salsa_rots {
            push(AlgoTag::Salsa20, chacha_salsa_hits, 4);
        } else {
            push(AlgoTag::ChaCha, chacha_salsa_hits, 4);
        }
    }

    // 18 & 19. Xtea / Tea
    if has32(TEA_DELTA) && sm_hits == 0 && acc.has_shift_4 && acc.has_shift_5 {
        if acc.has_shift_11 {
            push(AlgoTag::Xtea, 3, 3);
        } else {
            push(AlgoTag::Tea, 3, 3);
        }
    }

    // 20. Rc4
    if n_loops > 0 && acc.saw_0x100 && acc.saw_0xff && acc.byte_mem_ops >= 2 {
        push(AlgoTag::Rc4, 3, 3);
    }

    // 21. Des
    let des_hits = u16::from(ro.des_sbox) + u16::from(ro.des_ip);
    if des_hits > 0 {
        push(AlgoTag::Des, des_hits, 2);
    }

    // 22. Blowfish (require >= 2 distinct pi words to avoid single-word coincidences)
    let mut bf_mask = ro.blowfish_mask;
    for (i, &c) in BLOWFISH_P.iter().enumerate() {
        if has32(c) {
            bf_mask |= 1 << i;
        }
    }
    let bf_hits = bf_mask.count_ones() as u16;
    if bf_hits >= 2 {
        push(AlgoTag::Blowfish, bf_hits, 4);
    }

    // 23. Base64
    if ro.base64 {
        push(AlgoTag::Base64, 1, 1);
    }

    // 24. Zlib
    if ro.zlib {
        push(AlgoTag::Zlib, 1, 1);
    }

    // 25. SimdVector
    if acc.n_simd >= 8 {
        push(AlgoTag::SimdVector, 1, 1);
    }

    // 26. JumpTable
    if !func.jump_tables.is_empty() || (fn_flags & FN_FLAG_SWITCH) != 0 {
        push(AlgoTag::JumpTable, 1, 1);
    }

    // 27. BitmixLoop
    if n_loops > 0 && (fn_flags & FN_FLAG_BITMIX) != 0 {
        push(AlgoTag::BitmixLoop, 1, 1);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_disasm::{AnalysisInput, Seed, SeedKind, analyze};

    fn analyze_code(isa: Isa, va: u64, code: &[u8]) -> Function {
        let mut input = AnalysisInput::new(isa, va, code);
        input.seeds.push(Seed {
            va,
            kind: SeedKind::Symbol,
        });
        let a = analyze(&input);
        a.functions
            .into_iter()
            .find(|f| f.entry_va == va)
            .expect("function recovered")
    }

    fn run_semantics(func: &Function, segs: &[SegRecord], bytes: &[u8]) -> FnSemanticsOut {
        let code_regions = segs
            .iter()
            .filter(|s| s.kind == SegKind::Code)
            .map(|s| CodeRegionSpan {
                va: s.va,
                file_start: s.file_off as usize,
                file_end: (s.file_off + s.file_size) as usize,
                is_stub_section: false,
            })
            .collect::<Vec<_>>();
        let mut ctx = SemanticsCtx::new(segs, bytes, &code_regions, &[], Vec::new());
        extract_fn_semantics(&mut ctx, func, false, 0, &[])
    }

    #[test]
    fn x86_64_xxhash64_hits_5_of_5() {
        // movabs rax..r8 with all 5 XXH64 primes; ret
        let mut code = Vec::new();
        for (op, prime) in [
            ([0x48u8, 0xb8], XXH64_PRIMES[0]),
            ([0x48, 0xb9], XXH64_PRIMES[1]),
            ([0x48, 0xba], XXH64_PRIMES[2]),
            ([0x48, 0xbb], XXH64_PRIMES[3]),
            ([0x49, 0xb8], XXH64_PRIMES[4]),
        ] {
            code.extend_from_slice(&op);
            code.extend_from_slice(&prime.to_le_bytes());
        }
        code.push(0xc3);

        let segs = [SegRecord {
            va: 0x401000,
            size: code.len() as u64,
            file_off: 0,
            file_size: code.len() as u64,
            perms: 0b101,
            kind: SegKind::Code,
            slice_offset: 0,
        }];
        let func = analyze_code(Isa::X86_64, 0x401000, &code);
        let out = run_semantics(&func, &segs, &code);

        assert_eq!(out.imms.len(), 5);
        let xxh = out
            .algos
            .iter()
            .find(|a| a.tag == AlgoTag::XxHash64)
            .expect("XxHash64 detected");
        assert_eq!(xxh.hits, 5);
        assert_eq!(xxh.total, 5);
        assert!(!out.algos.iter().any(|a| a.tag == AlgoTag::XxHash32));
    }

    fn encode_arm64_movz(rd: u32, imm16: u16, hw: u32) -> [u8; 4] {
        let w = 0xD280_0000 | (hw << 21) | (u32::from(imm16) << 5) | (rd & 31);
        w.to_le_bytes()
    }

    fn encode_arm64_movk(rd: u32, imm16: u16, hw: u32) -> [u8; 4] {
        let w = 0xF280_0000 | (hw << 21) | (u32::from(imm16) << 5) | (rd & 31);
        w.to_le_bytes()
    }

    #[test]
    fn aarch64_movz_movk_xxhash64_hits_5_of_5_and_emits_only_final_values() {
        let mut code = Vec::new();
        for (idx, &prime) in XXH64_PRIMES.iter().enumerate() {
            let rd = (idx as u32) + 8;
            code.extend_from_slice(&encode_arm64_movz(rd, (prime & 0xFFFF) as u16, 0));
            code.extend_from_slice(&encode_arm64_movk(rd, ((prime >> 16) & 0xFFFF) as u16, 1));
            code.extend_from_slice(&encode_arm64_movk(rd, ((prime >> 32) & 0xFFFF) as u16, 2));
            code.extend_from_slice(&encode_arm64_movk(rd, ((prime >> 48) & 0xFFFF) as u16, 3));
        }
        // ret (0xd65f03c0)
        code.extend_from_slice(&0xd65f_03c0u32.to_le_bytes());

        let segs = [SegRecord {
            va: 0x400000,
            size: code.len() as u64,
            file_off: 0,
            file_size: code.len() as u64,
            perms: 0b101,
            kind: SegKind::Code,
            slice_offset: 0,
        }];
        let func = analyze_code(Isa::Aarch64, 0x400000, &code);
        let out = run_semantics(&func, &segs, &code);

        // Exactly the 5 final 64-bit primes (no partial MOVZ/MOVK intermediates).
        assert_eq!(out.imms.len(), 5);
        for &prime in &XXH64_PRIMES {
            assert!(
                out.imms.iter().any(|i| i.val == prime && i.width == 8),
                "missing 0x{prime:016x} in {:?}",
                out.imms
            );
        }
        let xxh = out
            .algos
            .iter()
            .find(|a| a.tag == AlgoTag::XxHash64)
            .expect("XxHash64 detected");
        assert_eq!(xxh.hits, 5);
        assert_eq!(xxh.total, 5);
    }

    #[test]
    fn aarch64_literal_pool_load_extracts_constant() {
        // ldr x8, #8 (PC+8); ret; .quad 0x9e3779b185ebca87
        let mut code = Vec::new();
        // LDR Xt: 0x58000000 | ((imm19 = 2) << 5) | rd=8
        code.extend_from_slice(&(0x5800_0000u32 | (2 << 5) | 8).to_le_bytes());
        code.extend_from_slice(&0xd65f_03c0u32.to_le_bytes());
        code.extend_from_slice(&XXH64_PRIMES[0].to_le_bytes());

        let segs = [SegRecord {
            va: 0x400000,
            size: code.len() as u64,
            file_off: 0,
            file_size: code.len() as u64,
            perms: 0b101,
            kind: SegKind::Code,
            slice_offset: 0,
        }];
        let func = analyze_code(Isa::Aarch64, 0x400000, &code);
        let out = run_semantics(&func, &segs, &code);

        assert!(
            out.imms
                .iter()
                .any(|i| i.val == XXH64_PRIMES[0] && i.width == 8 && i.insn_va == 0x400000),
            "expected literal pool prime in {:?}",
            out.imms
        );
    }

    #[test]
    fn x86_64_profile_counts_and_excludes_self_zeroing_xor() {
        // xor eax, eax         (self-zeroing -> NOT counted)
        // xorps xmm0, xmm0     (self-zeroing -> NOT counted as xor, IS counted as simd)
        // loop:
        //   imul eax, edi      (mul +1)
        //   rol eax, 5         (rot +1)
        //   xor eax, esi       (xor +1)
        //   dec ecx
        //   jne loop           (loop +1)
        // ret
        let code: Vec<u8> = vec![
            0x31, 0xc0, // xor eax, eax
            0x0f, 0x57, 0xc0, // xorps xmm0, xmm0
            0x0f, 0xaf, 0xc7, // imul eax, edi
            0xc1, 0xc0, 0x05, // rol eax, 5
            0x31, 0xf0, // xor eax, esi
            0xff, 0xc9, // dec ecx
            0x75, 0xf4, // jne -12 (back to imul)
            0xc3, // ret
        ];
        let segs = [SegRecord {
            va: 0x401000,
            size: code.len() as u64,
            file_off: 0,
            file_size: code.len() as u64,
            perms: 0b101,
            kind: SegKind::Code,
            slice_offset: 0,
        }];
        let func = analyze_code(Isa::X86_64, 0x401000, &code);
        let out = run_semantics(&func, &segs, &code);

        let p = out.profile.expect("non-empty profile");
        assert_eq!(p.n_loops, 1);
        assert_eq!(p.n_mul, 1);
        assert_eq!(p.n_rot, 1);
        assert_eq!(p.n_xor, 1, "self-zeroing xor/xorps must not be counted");
        assert_eq!(p.n_simd, 1);
        assert_eq!(p.n_tbl, 0);
    }

    #[test]
    fn x86_64_negated_const_and_per_fn_cap_prioritizes_crypto() {
        // 40 ordinary nontrivial immediates followed by negated XXH64_PRIME1 and TEA_DELTA.
        let mut code = Vec::new();
        for i in 0u32..40 {
            let v = 0x1000_0000u32 + i;
            code.push(0xb8); // mov eax, imm32
            code.extend_from_slice(&v.to_le_bytes());
        }
        // movabs rax, -XXH64_PRIMES[0]
        let neg_p1 = 0u64.wrapping_sub(XXH64_PRIMES[0]);
        code.extend_from_slice(&[0x48, 0xb8]);
        code.extend_from_slice(&neg_p1.to_le_bytes());
        code.push(0xc3);

        let segs = [SegRecord {
            va: 0x401000,
            size: code.len() as u64,
            file_off: 0,
            file_size: code.len() as u64,
            perms: 0b101,
            kind: SegKind::Code,
            slice_offset: 0,
        }];
        let func = analyze_code(Isa::X86_64, 0x401000, &code);
        let out = run_semantics(&func, &segs, &code);

        assert_eq!(out.imms.len(), MAX_IMMS_PER_FN);
        assert!(
            out.imms.iter().any(|i| i.val == neg_p1 && i.width == 8),
            "crypto constant must be kept despite 32-imm per-fn cap"
        );
        let xxh = out
            .algos
            .iter()
            .find(|a| a.tag == AlgoTag::XxHash64)
            .expect("negated XXH64 prime detected");
        assert_eq!(xxh.hits, 1);
        assert_eq!(xxh.total, 5);
    }

    #[test]
    fn rodata_aes_sbox_and_crc32_table_detected_with_n_tbl() {
        // Minimal function: ret (with xrefs to two `.rodata` tables).
        let code = [0xc3u8];
        let mut rodata = Vec::new();
        rodata.extend_from_slice(AES_SBOX_PREFIX);
        rodata.resize(32, 0);
        // CRC32 table at offset 32: table[0]=0, table[1]=0x77073096, table[2]=0xee0e612c, table[3]=0x990951ba
        rodata.extend_from_slice(&0u32.to_le_bytes());
        rodata.extend_from_slice(&0x7707_3096u32.to_le_bytes());
        rodata.extend_from_slice(&0xee0e_612cu32.to_le_bytes());
        rodata.extend_from_slice(&0x9909_51bau32.to_le_bytes());

        let mut slice = Vec::new();
        slice.extend_from_slice(&code);
        let ro_off = slice.len() as u64;
        slice.extend_from_slice(&rodata);

        let segs = [
            SegRecord {
                va: 0x401000,
                size: code.len() as u64,
                file_off: 0,
                file_size: code.len() as u64,
                perms: 0b101,
                kind: SegKind::Code,
                slice_offset: 0,
            },
            SegRecord {
                va: 0x402000,
                size: rodata.len() as u64,
                file_off: ro_off,
                file_size: rodata.len() as u64,
                perms: 0b001,
                kind: SegKind::RoData,
                slice_offset: 0,
            },
        ];
        let code_regions = [CodeRegionSpan {
            va: 0x401000,
            file_start: 0,
            file_end: code.len(),
            is_stub_section: false,
        }];
        let func = analyze_code(Isa::X86_64, 0x401000, &code);
        let xrefs = [
            XrefRecord {
                from_va: 0x401000,
                to_va: 0x402000,
                kind: XrefKind::Read,
            },
            XrefRecord {
                from_va: 0x401000,
                to_va: 0x402020,
                kind: XrefKind::Addr,
            },
        ];
        let mut ctx =
            SemanticsCtx::new(&segs, &slice, &code_regions, &[], vec![0x402000, 0x402020]);
        let out = extract_fn_semantics(&mut ctx, &func, false, 0, &xrefs);

        let p = out.profile.expect("profile emitted");
        assert_eq!(p.n_tbl, 2);
        assert!(out.algos.iter().any(|a| a.tag == AlgoTag::Aes));
        let crc = out
            .algos
            .iter()
            .find(|a| a.tag == AlgoTag::Crc32)
            .expect("CRC32 detected");
        assert_eq!(crc.hits, 2);
        assert_eq!(crc.total, 3);
    }

    #[test]
    fn aarch64_profile_mul_rot_xor_and_zero_eor() {
        // eor w0, w0, w0       (0x4a000000) -> self-zeroing, NOT counted
        // eor x0, x0, x1       (0xca010000) -> xor +1
        // mul x0, x0, x1       (0x9b017c00 = madd x0, x0, x1, xzr) -> mul +1
        // ror x0, x0, #7       (0x93c01c00 = extr x0, x0, x0, #7)  -> rot +1
        // ret                  (0xd65f03c0)
        let mut code = Vec::new();
        for w in [
            0x4a00_0000u32,
            0xca01_0000,
            0x9b01_7c00,
            0x93c0_1c00,
            0xd65f_03c0,
        ] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let segs = [SegRecord {
            va: 0x400000,
            size: code.len() as u64,
            file_off: 0,
            file_size: code.len() as u64,
            perms: 0b101,
            kind: SegKind::Code,
            slice_offset: 0,
        }];
        let func = analyze_code(Isa::Aarch64, 0x400000, &code);
        let out = run_semantics(&func, &segs, &code);
        let p = out.profile.expect("profile emitted");
        assert_eq!(p.n_xor, 1);
        assert_eq!(p.n_mul, 1);
        assert_eq!(p.n_rot, 1);
    }

    #[test]
    fn rodata_real_castagnoli_crc32c_table_hits_2_of_3() {
        let code = [0xc3u8];
        let mut rodata = Vec::with_capacity(256 * 4);
        for i in 0u32..256 {
            let mut c = i;
            for _ in 0..8 {
                if (c & 1) != 0 {
                    c = (c >> 1) ^ 0x82f6_3b78;
                } else {
                    c >>= 1;
                }
            }
            rodata.extend_from_slice(&c.to_le_bytes());
        }
        // Sanity check table[1] == 0xF26B8303 and table[128] == 0x82F63B78.
        assert_eq!(
            u32::from_le_bytes([rodata[4], rodata[5], rodata[6], rodata[7]]),
            0xf26b_8303
        );
        assert_eq!(
            u32::from_le_bytes([
                rodata[128 * 4],
                rodata[128 * 4 + 1],
                rodata[128 * 4 + 2],
                rodata[128 * 4 + 3]
            ]),
            0x82f6_3b78
        );

        let mut slice = Vec::new();
        slice.extend_from_slice(&code);
        let ro_off = slice.len() as u64;
        slice.extend_from_slice(&rodata);

        let segs = [
            SegRecord {
                va: 0x401000,
                size: code.len() as u64,
                file_off: 0,
                file_size: code.len() as u64,
                perms: 0b101,
                kind: SegKind::Code,
                slice_offset: 0,
            },
            SegRecord {
                va: 0x402000,
                size: rodata.len() as u64,
                file_off: ro_off,
                file_size: rodata.len() as u64,
                perms: 0b001,
                kind: SegKind::RoData,
                slice_offset: 0,
            },
        ];
        let code_regions = [CodeRegionSpan {
            va: 0x401000,
            file_start: 0,
            file_end: code.len(),
            is_stub_section: false,
        }];
        let func = analyze_code(Isa::X86_64, 0x401000, &code);
        let xrefs = [XrefRecord {
            from_va: 0x401000,
            to_va: 0x402000,
            kind: XrefKind::Read,
        }];
        let mut ctx = SemanticsCtx::new(&segs, &slice, &code_regions, &[], vec![0x402000]);
        let out = extract_fn_semantics(&mut ctx, &func, false, 0, &xrefs);

        let crc32c = out
            .algos
            .iter()
            .find(|a| a.tag == AlgoTag::Crc32c)
            .expect("CRC32C detected");
        assert_eq!(crc32c.hits, 2);
        assert_eq!(crc32c.total, 3);
    }
}
